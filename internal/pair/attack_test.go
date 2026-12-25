package pair

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Abhishek-Punhani/sshlink/internal/spake2"
)

func newKey(t testing.TB) string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func info(t testing.TB, n int) Info {
	return Info{ID: fmt.Sprintf("%032x", n), Name: fmt.Sprint("computer ", n), User: "me", OS: "Linux",
		LoginKey: newKey(t), Port: 22, HostKeys: []string{newKey(t)}}
}

// side counts what the program was asked to do. "Nothing written" is the test
// that matters in every attack.
type side struct {
	saved, asked atomic.Int32
	yes          bool
	saveErr      error
}

func (s *side) hooks() Hooks {
	return Hooks{
		Approve: func(Info, string) bool { s.asked.Add(1); return s.yes },
		Save:    func(Info, string) error { s.saved.Add(1); return s.saveErr },
	}
}

type outcome struct {
	res *Result
	err error
}

func listen(t *testing.T, code string, me Info, s *side) (string, <-chan outcome) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan outcome, 1)
	go func() { r, err := Listen(ln, code, me, s.hooks()); ch <- outcome{r, err} }()
	return ln.Addr().String(), ch
}

func untouched(t *testing.T, sides ...*side) {
	t.Helper()
	for i, s := range sides {
		if s.saved.Load() != 0 {
			t.Errorf("side %d wrote files", i)
		}
	}
}

func TestPairs(t *testing.T) {
	t.Parallel()
	a, b := info(t, 1), info(t, 2)
	sa, sb := &side{yes: true}, &side{yes: true}
	addr, ch := listen(t, "123456", b, sb)
	ra, err := Dial(addr, "123456", a, sa.hooks())
	if err != nil {
		t.Fatal(err)
	}
	rb := <-ch
	if rb.err != nil {
		t.Fatal(rb.err)
	}
	if ra.Peer.LoginKey != b.LoginKey || rb.res.Peer.LoginKey != a.LoginKey || ra.Peer.HostKeys[0] != b.HostKeys[0] {
		t.Error("keys did not arrive")
	}
	if !ra.PeerDone || !rb.res.PeerDone || sa.saved.Load() != 1 || sb.saved.Load() != 1 {
		t.Error("not finished on both sides")
	}
}

func TestWrongCodeKillsTheCode(t *testing.T) {
	t.Parallel()
	sa, sb := &side{yes: true}, &side{yes: true}
	addr, ch := listen(t, "123456", info(t, 2), sb)
	if _, err := Dial(addr, "654321", info(t, 1), sa.hooks()); !errors.Is(err, ErrWrongCode) {
		t.Errorf("initiator: %v", err)
	}
	if o := <-ch; !errors.Is(o.err, ErrWrongCode) {
		t.Errorf("listener: %v", o.err)
	}
	// The right code, one moment later, is too late.
	if _, err := Dial(addr, "123456", info(t, 1), sa.hooks()); err == nil {
		t.Error("a dead code still worked")
	}
	if sb.asked.Load() != 0 {
		t.Error("the user was asked about a stranger who did not know the code")
	}
	untouched(t, sa, sb)
}

// Many guessers at the same moment share one single guess.
func TestParallelGuessesGetOneTry(t *testing.T) {
	t.Parallel()
	sb := &side{yes: true}
	addr, ch := listen(t, "000007", info(t, 2), sb)
	var answered atomic.Int32
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			// The slow part first: the listener does not wait long for a hello.
			s, _ := spake2.New(true, fmt.Sprintf("%06d", 100+i), idA, idB, []byte(version))
			c, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(ReplyWait))
			writeFrame(c, append([]byte(version), s.Message()...))
			if _, err := readFrame(c); err == nil {
				answered.Add(1)
				writeFrame(c, make([]byte, 32))
			}
		})
	}
	wg.Wait()
	if o := <-ch; !errors.Is(o.err, ErrWrongCode) {
		t.Errorf("listener: %v", o.err)
	}
	if n := answered.Load(); n != 1 {
		t.Errorf("%d guesses were answered, want 1", n)
	}
	untouched(t, sb)
}

// Port scanners, web browsers and silent strangers do not cost the code.
func TestNoiseDoesNotKillTheCode(t *testing.T) {
	t.Parallel()
	sa, sb := &side{yes: true}, &side{yes: true}
	addr, ch := listen(t, "123456", info(t, 2), sb)
	for _, junk := range []string{"", "GET / HTTP/1.1\r\n\r\n", "\xff\xff\xff\xff", "\x00\x00\x00\x03abc", "\x00\x00\x00\x09sshlink/1", "\x00\x00\x00\x4asshlink/2" + strings.Repeat("x", 65)} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, junk)
		defer c.Close() // stays open and silent while we pair
	}
	if _, err := Dial(addr, "123456", info(t, 1), sa.hooks()); err != nil {
		t.Fatal(err)
	}
	if o := <-ch; o.err != nil {
		t.Fatal(o.err)
	}
}

// proxy sits between two honest computers and may change what passes.
func proxy(t *testing.T, to string, change func(fromInitiator bool, n int, b []byte) []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		a, err := ln.Accept()
		if err != nil {
			return
		}
		b, err := net.Dial("tcp", to)
		if err != nil {
			a.Close()
			return
		}
		pump := func(from, to net.Conn, dir bool) {
			defer from.Close()
			defer to.Close()
			for n := 0; ; n++ {
				m, err := readFrame(from)
				if err != nil {
					return
				}
				if m = change(dir, n, m); m == nil {
					return
				}
				if writeFrame(to, m) != nil {
					return
				}
			}
		}
		go pump(a, b, true)
		go pump(b, a, false)
	}()
	return ln.Addr().String()
}

// Someone in between flips one bit in each message in turn, and in each
// direction. Neither side may save anything while a yes is still unproven.
func TestInBetweenChangesAnything(t *testing.T) {
	t.Parallel()
	for _, dir := range []bool{true, false} {
		for msg := range 4 { // point, proof, info, decision
			t.Run(fmt.Sprintf("initiator=%v message=%d", dir, msg), func(t *testing.T) {
				t.Parallel()
				sa, sb := &side{yes: true}, &side{yes: true}
				addr, ch := listen(t, "123456", info(t, 2), sb)
				bad := proxy(t, addr, func(d bool, n int, b []byte) []byte {
					if d == dir && n == msg {
						b[len(b)-1] ^= 1
					}
					return b
				})
				_, errA := Dial(bad, "123456", info(t, 1), sa.hooks())
				o := <-ch
				if errA == nil && o.err == nil {
					t.Fatal("neither side noticed")
				}
				// The side that got the changed message must not have saved.
				if victim := map[bool]*side{true: sb, false: sa}[dir]; victim.saved.Load() != 0 {
					t.Error("the side that was lied to wrote files")
				}
				if msg < 3 {
					untouched(t, sa, sb)
				}
			})
		}
	}
}

// Someone in between who only passes messages on sees no code and no names.
func TestInBetweenLearnsNothing(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var seen bytes.Buffer
	a, b := info(t, 1), info(t, 2)
	sa, sb := &side{yes: true}, &side{yes: true}
	addr, ch := listen(t, "918273", b, sb)
	via := proxy(t, addr, func(_ bool, _ int, m []byte) []byte { mu.Lock(); seen.Write(m); mu.Unlock(); return m })
	if _, err := Dial(via, "918273", a, sa.hooks()); err != nil {
		t.Fatal(err)
	}
	<-ch
	mu.Lock()
	defer mu.Unlock()
	for _, secret := range []string{"918273", a.Name, b.Name, a.LoginKey[20:], b.HostKeys[0][20:], "yes"} {
		if bytes.Contains(seen.Bytes(), []byte(secret)) {
			t.Errorf("%q crossed the network readable", secret)
		}
	}
}

// Someone in between runs its own exchange with each side, guessing the code.
func TestInBetweenWithItsOwnKeys(t *testing.T) {
	t.Parallel()
	sa, sb, sm := &side{yes: true}, &side{yes: true}, &side{yes: true}
	addr, ch := listen(t, "123456", info(t, 2), sb)
	mitm, chM := listen(t, "111111", info(t, 3), sm)
	if _, err := Dial(mitm, "123456", info(t, 1), sa.hooks()); !errors.Is(err, ErrWrongCode) {
		t.Errorf("victim that typed the code: %v", err)
	}
	if _, err := Dial(addr, "222222", info(t, 3), sm.hooks()); !errors.Is(err, ErrWrongCode) {
		t.Errorf("attacker against the listener: %v", err)
	}
	<-chM
	<-ch
	untouched(t, sa, sb, sm)
}

// A recording of a good pairing is played again to a listener that, by the
// worst luck, shows the very same code.
func TestReplay(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var tape [][]byte
	sa, sb := &side{yes: true}, &side{yes: true}
	addr, ch := listen(t, "123456", info(t, 2), sb)
	via := proxy(t, addr, func(d bool, _ int, m []byte) []byte {
		if d {
			mu.Lock()
			tape = append(tape, bytes.Clone(m))
			mu.Unlock()
		}
		return m
	})
	if _, err := Dial(via, "123456", info(t, 1), sa.hooks()); err != nil {
		t.Fatal(err)
	}
	<-ch

	again := &side{yes: true}
	addr, ch = listen(t, "123456", info(t, 2), again)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	mu.Lock()
	for _, m := range tape {
		writeFrame(c, m)
	}
	mu.Unlock()
	if o := <-ch; !errors.Is(o.err, ErrWrongCode) {
		t.Errorf("replay: %v", o.err)
	}
	if again.asked.Load() != 0 {
		t.Error("the user was asked about a replay")
	}
	untouched(t, again)
}

// A fake computer sends the initiator's own messages back to it.
func TestReflection(t *testing.T) {
	t.Parallel()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		m, _ := readFrame(c)
		writeFrame(c, bytes.TrimPrefix(m, []byte(version)))
		for {
			m, err := readFrame(c)
			if err != nil || writeFrame(c, m) != nil {
				return
			}
		}
	}()
	s := &side{yes: true}
	if _, err := Dial(ln.Addr().String(), "123456", info(t, 1), s.hooks()); !errors.Is(err, ErrWrongCode) {
		t.Errorf("got %v", err)
	}
	untouched(t, s)
}

// Repeated or swapped messages inside the encrypted channel do not open.
func TestChannelOrder(t *testing.T) {
	t.Parallel()
	key := make([]byte, 16)
	var frames [][]byte
	w, r := net.Pipe()
	defer w.Close()
	tx, _ := newChannel(w, key, true)
	go func() { tx.send("one"); tx.send("two") }()
	for range 2 {
		m, _ := readFrame(r)
		frames = append(frames, m)
	}
	for name, order := range map[string][]int{"repeated": {0, 0}, "swapped": {1, 0}, "skipped": {1}} {
		w2, r2 := net.Pipe()
		go func() {
			for _, i := range order {
				writeFrame(w2, frames[i])
			}
			w2.Close()
		}()
		rx, _ := newChannel(r2, key, false)
		var s string
		var err error
		for range order {
			if err = rx.receive(&s); err != nil {
				break
			}
		}
		if err == nil {
			t.Errorf("%s messages accepted", name)
		}
	}
	// A message cannot be turned around and sent back either.
	w3, r3 := net.Pipe()
	go func() { writeFrame(w3, frames[0]); w3.Close() }()
	rx, _ := newChannel(r3, key, true)
	var s string
	if rx.receive(&s) == nil {
		t.Error("own message accepted from the other side")
	}
}

func TestSomebodySaysNo(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ a, b bool }{{true, false}, {false, true}, {false, false}} {
		sa, sb := &side{yes: c.a}, &side{yes: c.b}
		addr, ch := listen(t, "123456", info(t, 2), sb)
		_, errA := Dial(addr, "123456", info(t, 1), sa.hooks())
		o := <-ch
		if errA == nil || o.err == nil {
			t.Errorf("%v: %v / %v", c, errA, o.err)
		}
		untouched(t, sa, sb)
	}
}

func TestSaveFailsOnOneSide(t *testing.T) {
	t.Parallel()
	sa, sb := &side{yes: true}, &side{yes: true, saveErr: errors.New("disk full")}
	addr, ch := listen(t, "123456", info(t, 2), sb)
	res, err := Dial(addr, "123456", info(t, 1), sa.hooks())
	if err != nil || res.PeerDone {
		t.Errorf("the healthy side was not told: %+v %v", res, err)
	}
	if o := <-ch; o.err == nil {
		t.Error("failure hidden")
	}
}

// The computer that knows the code may still be hostile: what it sends must not
// become extra lines or options in our files.
func TestHostileInfo(t *testing.T) {
	t.Parallel()
	good := info(t, 1)
	for name, f := range map[string]func(*Info){
		"user with a new line":  func(i *Info) { i.User = "me\nProxyCommand evil" },
		"user as an option":     func(i *Info) { i.User = "-oProxyCommand=evil" },
		"user with quote":       func(i *Info) { i.User = `me" evil` },
		"user with percent":     func(i *Info) { i.User = "%h" },
		"user with dollar":      func(i *Info) { i.User = "${HOME}" },
		"address with a line":   func(i *Info) { i.Address = "1.2.3.4\nProxyCommand evil" },
		"address as an option":  func(i *Info) { i.Address = "-oProxyCommand=evil" },
		"key with a command":    func(i *Info) { i.LoginKey = `command="evil" ` + i.LoginKey },
		"two keys":              func(i *Info) { i.LoginKey += "\n" + newKey(t) },
		"key is not a key":      func(i *Info) { i.LoginKey = "ssh-ed25519 AAAA" },
		"host key as authority": func(i *Info) { i.HostKeys[0] = "@cert-authority " + i.HostKeys[0] },
		"five host keys":        func(i *Info) { k := i.HostKeys[0]; i.HostKeys = []string{k, k, k, k, k} },
		"port 0":                func(i *Info) { i.Port = 0 },
		"port 70000":            func(i *Info) { i.Port = 70000 },
		"id as a path":          func(i *Info) { i.ID = "../../../../etc/passwd" },
		"same id as ours":       func(i *Info) { i.ID = fmt.Sprintf("%032x", 2) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bad := good
			bad.HostKeys = append([]string{}, good.HostKeys...)
			f(&bad)
			sa, sb := &side{yes: true}, &side{yes: true}
			addr, ch := listen(t, "123456", info(t, 2), sb)
			Dial(addr, "123456", bad, sa.hooks())
			if o := <-ch; o.err == nil {
				t.Error("accepted")
			}
			untouched(t, sb)
		})
	}
	// A comment after the key is dropped, and the name is made harmless.
	i := good
	i.LoginKey += " comment sshlink:fake"
	i.Name = "\x1b[2Jlap\u202etop\r\nAllow? yes"
	if err := i.check(); err != nil || i.LoginKey != good.LoginKey || i.Name != "[2JlaptopAllow? yes" {
		t.Errorf("%v %q %q", err, i.LoginKey, i.Name)
	}
}

func TestNeitherLetsIn(t *testing.T) {
	t.Parallel()
	a, b := info(t, 1), info(t, 2)
	a.HostKeys, b.HostKeys = nil, nil
	sa, sb := &side{yes: true}, &side{yes: true}
	addr, ch := listen(t, "123456", b, sb)
	if _, err := Dial(addr, "123456", a, sa.hooks()); !errors.Is(err, ErrNoLogin) {
		t.Error(err)
	}
	<-ch
	untouched(t, sa, sb)
}

func TestCodes(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		c, err := NewCode()
		if err != nil || len(c) != 6 {
			t.Fatal(c, err)
		}
		seen[c] = true
	}
	if len(seen) < 190 {
		t.Error("codes repeat")
	}
	for in, want := range map[string]string{"123 456\r": "123456", " 123-456 ": "123456", "12345": "", "1234567": "", "12345a": "", "１２３４５６": ""} {
		if got, _ := CleanCode(in); got != want {
			t.Errorf("%q gave %q", in, got)
		}
	}
}

func FuzzHello(f *testing.F) {
	f.Add([]byte(version))
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := readFrame(bytes.NewReader(b)); err == nil && len(m) > maxFrame {
			t.Fatal("too long")
		}
	})
}
