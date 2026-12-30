package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/sshlink/internal/names"
	"github.com/Abhishek-Punhani/sshlink/internal/server"
	"github.com/Abhishek-Punhani/sshlink/internal/sshserver"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

// prepared is a server that was looked at, but not saved yet.
type prepared struct {
	Peer        store.Peer
	Fingerprint string
	Known       string // "yes", "no", or "changed": what the user's own known_hosts says
	Notes       []string
}

const googleWarning = "On the first connection, Google's own program may make an SSH key in ~/.ssh and add its public half to your Google project or account. sshlink never sees your Google login."

func cmdAdd(s *store.Store, args []string, in *bufio.Reader, out io.Writer) error {
	as := ""
	for len(args) > 0 && (args[0] == "--as" || strings.HasPrefix(args[0], "--as=")) {
		if v, ok := strings.CutPrefix(args[0], "--as="); ok {
			as, args = v, args[1:]
		} else if len(args) > 1 {
			as, args = args[1], args[2:]
		} else {
			return errors.New("--as needs a name")
		}
	}
	var sv *server.Server
	var err error
	if len(args) == 1 && strings.ContainsAny(args[0], " \t") {
		sv, err = server.Parse(args[0])
	} else {
		sv, err = server.FromWords(args)
	}
	if err != nil {
		return err
	}
	spin := spinner(out, "Asking the server who it is")
	pr, err := prepare(s, sv)
	spin()
	if err != nil {
		return err
	}
	p := pr.Peer
	for _, n := range pr.Notes {
		fmt.Fprintln(out, "Note:", n)
	}
	fmt.Fprintf(out, "\nServer:  %s\n", where(p))
	if p.Kind == server.GCloud {
		fmt.Fprintln(out, "\n"+googleWarning)
	} else {
		fmt.Fprintf(out, "Its key: %s\n", pr.Fingerprint)
		fmt.Fprintln(out, knownText(pr.Known))
	}
	fmt.Fprint(out, "\nAdd this server? Type yes or no: ")
	if !yes(in) {
		return errors.New("nothing was changed")
	}
	if as != "" {
		p.Alias = as
	}
	alias, err := s.Add(p)
	if err != nil {
		return err
	}
	if p.Kind == server.GCloud {
		fmt.Fprintln(out, "\nConnect once before you use ports or files, so that Google's program can ask its questions.")
	}
	fmt.Fprintf(out, "\nAdded. Connect with:  sshlink connect %s\nAI apps cannot see it unless you allow that:  sshlink agent allow %s\n", alias, alias)
	return nil
}

func knownText(k string) string {
	switch k {
	case "yes":
		return "You have connected to this server before, and the key is the same."
	case "changed":
		return "WARNING: you have connected to this address before, and the key was DIFFERENT. Either the server was set up again, or this is another computer that pretends to be it. Say no unless you know why."
	}
	return "This is the first time. If you can, compare the key with what the server's owner or its control panel shows."
}

// prepare fills in what the command left out and asks the server for its key.
// Nothing is saved and nobody logs in.
func prepare(s *store.Store, sv *server.Server) (*prepared, error) {
	if sv.Kind == server.GCloud {
		if err := fillGCloud(sv); err != nil {
			return nil, err
		}
	} else if err := fillSSH(s, sv); err != nil {
		return nil, err
	}
	b := make([]byte, 16)
	rand.Read(b)
	p := store.Peer{
		ID: hex.EncodeToString(b), Alias: sv.Host, Name: names.Display(sv.Host), User: sv.User, OS: "Server", Address: sv.Host, Port: sv.Port,
		CanConnect: true, Paired: time.Now().UTC().Truncate(time.Second), Kind: sv.Kind, Key: sv.Key, Jump: sv.Jump,
		Project: sv.Project, Zone: sv.Zone, IAP: sv.IAP, Internal: sv.Internal, Forwards: sv.Forwards,
	}
	pr := &prepared{Peer: p, Notes: sv.Notes}
	if sv.Kind == server.GCloud {
		pr.Peer.OS = "Google Cloud"
		return pr, nil
	}
	addr := net.JoinHostPort(sv.Host, strconv.Itoa(sv.Port))
	key, err := sshserver.Ask(addr, func() (net.Conn, error) {
		if sv.Jump != "" {
			return throughJump(sv.Jump, addr)
		}
		return net.DialTimeout("tcp", addr, 8*time.Second)
	})
	if err != nil {
		return nil, fmt.Errorf("no SSH server answered at %s (%w). Check the address, and whether its firewall lets you in", addr, err)
	}
	if key, err = names.Key(key, "ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"); err != nil {
		return nil, err
	}
	pr.Peer.HostKeys = []string{key}
	pr.Fingerprint = names.Fingerprint(key)
	pr.Known = known(sv.Host, sv.Port, key)
	return pr, nil
}

func fillGCloud(sv *server.Server) error {
	g, err := findGCloud()
	if err != nil {
		return err
	}
	ask := func(args ...string) string {
		b, _ := exec.Command(g, args...).Output()
		return strings.TrimSpace(string(b))
	}
	if ask("auth", "list", "--filter=status:ACTIVE", "--format=value(account)") == "" {
		return errors.New("you are not signed in to Google Cloud. Run this first, then try again: gcloud auth login")
	}
	if sv.Project == "" {
		sv.Project = ask("config", "get-value", "project")
	}
	if sv.Zone == "" {
		sv.Zone = ask("config", "get-value", "compute/zone")
	}
	return sv.CheckGCloud(true)
}

// fillSSH looks up a name that exists only in the user's own ssh settings, so
// that "ssh myserver" can be added too.
func fillSSH(s *store.Store, sv *server.Server) error {
	if st, err := s.Read(); err == nil {
		if p := st.Find(sv.Host); p != nil {
			return fmt.Errorf("%s is already in sshlink", p.Alias)
		}
	}
	if s.HostWords()[strings.ToLower(sv.Host)] {
		args := []string{"-G"}
		if s.Custom {
			args = append(args, "-F", s.ConfigPath())
		}
		b, err := exec.Command("ssh", append(args, "--", sv.Host)...).Output()
		if err != nil {
			return errors.New("ssh could not read your own settings for this name")
		}
		alias := sv.Host
		for line := range strings.Lines(string(b)) {
			k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
			switch k {
			case "hostname":
				sv.Host = v
			case "user":
				if sv.User == "" {
					sv.User = v
				}
			case "port":
				if n, err := strconv.Atoi(v); err == nil && sv.Port == 22 {
					sv.Port = n
				}
			case "proxyjump":
				if sv.Jump == "" && v != "none" {
					sv.Jump = v
				}
			case "proxycommand":
				if v != "none" {
					return fmt.Errorf("your ssh settings reach %s through a program of their own. Keep using: ssh %s", alias, alias)
				}
			case "identityfile":
				if sv.Key == "" && inConfig(s, v) {
					sv.Key = v
				}
			}
		}
		sv.Notes = append(sv.Notes, fmt.Sprintf("address and login come from your own ssh settings for %q; later changes there are not copied", alias))
		again, err := server.FromWords(words(sv))
		if err != nil {
			return err
		}
		again.Notes, again.Forwards = sv.Notes, sv.Forwards
		*sv = *again
	}
	if sv.User == "" {
		u, err := user.Current()
		if err != nil {
			return err
		}
		sv.User = u.Username
		return names.User(sv.User)
	}
	return nil
}

// inConfig: ssh -G also lists its built-in key names; keep only a named one.
func inConfig(s *store.Store, v string) bool {
	b, _ := os.ReadFile(s.ConfigPath())
	return strings.Contains(string(b), v)
}

// words writes sv as a command again, so that text from the settings file goes
// through the same checks as text that was typed.
func words(sv *server.Server) []string {
	w := []string{"ssh", "-p", strconv.Itoa(sv.Port)}
	for _, o := range [][2]string{{"-l", sv.User}, {"-i", sv.Key}, {"-J", sv.Jump}} {
		if o[1] != "" {
			w = append(w, o[0], o[1])
		}
	}
	return append(w, sv.Host)
}

// known compares the key with the user's own known_hosts.
func known(host string, port int, key string) string {
	h := host
	if port != 22 {
		h = fmt.Sprintf("[%s]:%d", host, port)
	}
	b, _ := exec.Command("ssh-keygen", "-F", h).Output()
	f := strings.Fields(key)
	out := "no"
	for line := range strings.Lines(string(b)) {
		w := strings.Fields(line)
		if len(w) < 3 || w[0] == "#" || w[1] != f[0] {
			continue
		}
		if w[2] == f[1] {
			return "yes"
		}
		out = "changed"
	}
	return out
}

// throughJump talks to addr through another server, with ssh doing the login.
func throughJump(jump, addr string) (net.Conn, error) {
	c := exec.Command("ssh", "-o", "ConnectTimeout=8", "-W", addr, "--", "ssh://"+strings.TrimPrefix(jump, "ssh://"))
	if strings.Contains(jump, ",") {
		i := strings.LastIndex(jump, ",")
		c = exec.Command("ssh", "-o", "ConnectTimeout=8", "-J", jump[:i], "-W", addr, "--", "ssh://"+strings.TrimPrefix(jump[i+1:], "ssh://"))
	}
	in, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if isTerminal(os.Stdin) {
		c.Stderr = os.Stderr
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	time.AfterFunc(60*time.Second, func() { c.Process.Kill() })
	return &pipeConn{Reader: out, WriteCloser: in, c: c}, nil
}

// pipeConn is a running program that looks like a network connection.
type pipeConn struct {
	io.Reader
	io.WriteCloser
	c *exec.Cmd
}

func (p *pipeConn) Close() error {
	p.WriteCloser.Close()
	p.c.Process.Kill()
	return p.c.Wait()
}
func (p *pipeConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (p *pipeConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (p *pipeConn) SetDeadline(time.Time) error      { return nil }
func (p *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeConn) SetWriteDeadline(time.Time) error { return nil }
