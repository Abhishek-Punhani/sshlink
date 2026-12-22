// Package pair runs the conversation between two computers that pair once.
//
//	initiator (types the code)            listener (shows the code)
//	  hello, pA              ---------->
//	                         <----------  pB          the code is now used up
//	  proof cA               ---------->
//	                         <----------  proof cB    only after cA was right
//	  === from here on everything is encrypted with a key from the code run ===
//	  who I am, public keys  <--------->  who I am, public keys
//	  yes or no              <--------->  yes or no
//	  (both write their files)
//	  done                   <--------->  done
package pair

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/sshlink/internal/names"
	"github.com/Abhishek-Punhani/sshlink/internal/spake2"
)

const (
	version  = "sshlink/1"
	idA, idB = "sshlink initiator", "sshlink listener"
	maxFrame = 16 << 10
)

// Time limits. Variables so that tests need not wait minutes.
var (
	CodeLife    = 2 * time.Minute  // how long a shown code can be used
	HelloWait   = 5 * time.Second  // a stranger who connects and says nothing
	ReplyWait   = 10 * time.Second // answers that no human has to give
	ApproveWait = 2 * time.Minute  // a human reads and says yes or no
	maxWaiting  = 16
)

var (
	ErrWrongCode = errors.New("the code did not match; that code is now dead")
	ErrExpired   = errors.New("nobody used the code in time; it is now dead")
	ErrRefused   = errors.New("the other computer said no")
	ErrDeclined  = errors.New("you said no")
	ErrStopped   = errors.New("stopped")
	ErrNoLogin   = errors.New("neither computer accepts SSH logins, so there is nothing to pair")
)

// Info is what each computer tells the other, inside the protected channel.
// It holds public keys only.
type Info struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	User     string   `json:"user"`
	OS       string   `json:"os"`
	Hostname string   `json:"hostname,omitempty"`
	Address  string   `json:"address,omitempty"` // only if the user set one
	LoginKey string   `json:"login_key"`
	Port     int      `json:"port,omitempty"`
	HostKeys []string `json:"host_keys,omitempty"` // empty: no logins here
}

// LetsIn says whether this computer accepts logins from the other.
func (i Info) LetsIn() bool { return len(i.HostKeys) > 0 }

func (i *Info) check() error {
	if err := names.ID(i.ID); err != nil {
		return err
	}
	if err := names.User(i.User); err != nil {
		return err
	}
	i.Name, i.OS = names.Display(i.Name), names.Display(i.OS)
	if i.Hostname != "" && names.Address(i.Hostname) != nil {
		i.Hostname = ""
	}
	if i.Address != "" {
		if err := names.Address(i.Address); err != nil {
			return err
		}
	}
	var err error
	if i.LoginKey, err = names.Key(i.LoginKey, "ssh-ed25519"); err != nil {
		return fmt.Errorf("login key: %w", err)
	}
	if !i.LetsIn() {
		return nil
	}
	if i.Port < 1 || i.Port > 65535 || len(i.HostKeys) > 4 {
		return errors.New("bad SSH port or too many host keys")
	}
	for n, k := range i.HostKeys {
		if i.HostKeys[n], err = names.Key(k, "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"); err != nil {
			return fmt.Errorf("host key: %w", err)
		}
	}
	return nil
}

// Hooks are the steps that belong to the program, not to the conversation.
type Hooks struct {
	// Approve shows the other computer to the user and returns their answer.
	Approve func(peer Info, addr string) bool
	// Save writes the files. It runs only after both sides said yes.
	Save func(peer Info, addr string) error
}

// Result says how it ended. Saved with PeerDone false means this side is
// finished but the other one never reported that it is.
type Result struct {
	Peer     Info
	Addr     string
	Saved    bool
	PeerDone bool
}

// NewCode returns a random six-digit code.
func NewCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n), nil
}

// CleanCode accepts "123 456" and "123-456" too.
func CleanCode(s string) (string, error) {
	s = strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(strings.TrimSpace(s))
	if len(s) != 6 || strings.Trim(s, "0123456789") != "" {
		return "", errors.New("a code is six digits")
	}
	return s, nil
}

// Listen waits for one computer that knows the code. The first connection that
// speaks the protocol uses the code up, whether it was right or wrong.
func Listen(ln net.Listener, code string, me Info, h Hooks) (*Result, error) {
	type first struct {
		conn net.Conn
		pA   []byte
	}
	started := make(chan first)
	stop, closed := make(chan struct{}), make(chan struct{})
	defer close(stop)
	defer ln.Close()
	places := make(chan struct{}, maxWaiting)

	go func() {
		defer close(closed)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case places <- struct{}{}:
			default:
				c.Close()
				continue
			}
			go func() {
				defer func() { <-places }()
				c.SetDeadline(time.Now().Add(HelloWait))
				msg, err := readFrame(c)
				pA, ok := bytes.CutPrefix(msg, []byte(version))
				if err != nil || !ok || len(pA) != spake2.PointSize {
					c.Close() // a port scanner or a stranger: does not cost the code
					return
				}
				select {
				case started <- first{c, pA}:
				case <-stop:
					c.Close()
				}
			}()
		}
	}()

	select {
	case <-time.After(CodeLife):
		return nil, ErrExpired
	case <-closed: // whoever gave us the listener has closed it
		return nil, ErrStopped
	case f := <-started:
		ln.Close()
		defer f.conn.Close()
		return listenerRun(f.conn, f.pA, code, me, h)
	}
}

func listenerRun(c net.Conn, pA []byte, code string, me Info, h Hooks) (*Result, error) {
	c.SetDeadline(time.Now().Add(ReplyWait))
	side, err := spake2.New(false, code, idA, idB, []byte(version))
	if err != nil {
		return nil, err
	}
	keys, err := side.Finish(pA)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(c, side.Message()); err != nil {
		return nil, err
	}
	// The initiator proves itself first. Whoever guessed wrong learns nothing.
	cA, err := readFrame(c)
	if err != nil {
		return nil, fmt.Errorf("someone began to pair and stopped halfway; that code is now dead (%w)", err)
	}
	if keys.Verify(cA) != nil {
		return nil, ErrWrongCode
	}
	if err := writeFrame(c, keys.Confirmation()); err != nil {
		return nil, err
	}
	return finish(c, keys.Shared, false, me, h)
}

// Dial pairs with the computer at addr, which is showing the code.
func Dial(addr, code string, me Info, h Hooks) (*Result, error) {
	// The slow part comes before the connection: the listener waits only a few
	// seconds for the first message, and small computers need time for this.
	side, err := spake2.New(true, code, idA, idB, []byte(version))
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("tcp", addr, ReplyWait)
	if err != nil {
		return nil, fmt.Errorf("could not reach that computer: %w", err)
	}
	defer c.Close()
	return dialRun(c, side, me, h)
}

func dialRun(c net.Conn, side *spake2.Side, me Info, h Hooks) (*Result, error) {
	c.SetDeadline(time.Now().Add(ReplyWait))
	if err := writeFrame(c, append([]byte(version), side.Message()...)); err != nil {
		return nil, err
	}
	pB, err := readFrame(c)
	if err != nil {
		return nil, fmt.Errorf("that computer is not pairing right now: %w", err)
	}
	keys, err := side.Finish(pB)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(c, keys.Confirmation()); err != nil {
		return nil, err
	}
	cB, err := readFrame(c)
	if err != nil || keys.Verify(cB) != nil {
		return nil, ErrWrongCode
	}
	return finish(c, keys.Shared, true, me, h)
}

func finish(c net.Conn, shared []byte, initiator bool, me Info, h Hooks) (*Result, error) {
	ch, err := newChannel(c, shared, initiator)
	if err != nil {
		return nil, err
	}
	if err := ch.send(me); err != nil {
		return nil, err
	}
	var peer Info
	if err := ch.receive(&peer); err != nil {
		return nil, err
	}
	if err := peer.check(); err != nil {
		return nil, fmt.Errorf("the other computer sent something unusable: %w", err)
	}
	if peer.ID == me.ID {
		return nil, errors.New("this is the same computer")
	}
	if !me.LetsIn() && !peer.LetsIn() {
		return nil, ErrNoLogin
	}
	addr := peer.Address
	if addr == "" {
		if addr, _, err = net.SplitHostPort(c.RemoteAddr().String()); err != nil {
			return nil, err
		}
	}
	type decision struct {
		Yes bool `json:"yes"`
	}
	c.SetDeadline(time.Now().Add(ApproveWait))
	yes := h.Approve(peer, addr)
	if err := ch.send(decision{yes}); err != nil && yes {
		return nil, fmt.Errorf("the other computer went away; nothing was changed here: %w", err)
	}
	if !yes {
		return nil, ErrDeclined
	}
	var theirs decision
	if err := ch.receive(&theirs); err != nil {
		return nil, fmt.Errorf("no answer from the other computer; nothing was changed here: %w", err)
	}
	if !theirs.Yes {
		return nil, ErrRefused
	}
	res := &Result{Peer: peer, Addr: addr}
	type done struct {
		OK bool `json:"ok"`
	}
	c.SetDeadline(time.Now().Add(ReplyWait))
	if err := h.Save(peer, addr); err != nil {
		ch.send(done{false})
		return res, fmt.Errorf("saving failed on this computer: %w", err)
	}
	res.Saved = true
	ch.send(done{true})
	var d done
	res.PeerDone = ch.receive(&d) == nil && d.OK
	return res, nil
}

// channel encrypts messages with AES-256-GCM, one key per direction. The nonce
// is a counter, so a repeated, dropped or reordered message fails to open.
type channel struct {
	c           net.Conn
	out, in     cipher.AEAD
	nOut, nRead uint64
}

func newChannel(c net.Conn, shared []byte, initiator bool) (*channel, error) {
	box := func(direction string) (cipher.AEAD, error) {
		k, err := hkdf.Key(sha256.New, shared, nil, version+" "+direction, 32)
		if err != nil {
			return nil, err
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	}
	ab, err := box("initiator to listener")
	if err != nil {
		return nil, err
	}
	ba, err := box("listener to initiator")
	if err != nil {
		return nil, err
	}
	if initiator {
		return &channel{c: c, out: ab, in: ba}, nil
	}
	return &channel{c: c, out: ba, in: ab}, nil
}

func nonce(n uint64) []byte {
	return binary.BigEndian.AppendUint64(make([]byte, 4, 12), n)
}

func (ch *channel) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = ch.out.Seal(nil, nonce(ch.nOut), b, nil)
	ch.nOut++
	return writeFrame(ch.c, b)
}

func (ch *channel) receive(v any) error {
	b, err := readFrame(ch.c)
	if err != nil {
		return err
	}
	if b, err = ch.in.Open(nil, nonce(ch.nRead), b, nil); err != nil {
		return errors.New("a message was changed on the way")
	}
	ch.nRead++
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("extra data in message")
	}
	return nil
}

func writeFrame(w io.Writer, b []byte) error {
	if len(b) > maxFrame {
		return errors.New("message too long")
	}
	_, err := w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > maxFrame {
		return nil, errors.New("message too long")
	}
	b := make([]byte, size)
	_, err := io.ReadFull(r, b)
	return b, err
}
