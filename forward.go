package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Abhishek-Punhani/sshlink/internal/server"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

// tunnels keeps port forwards open. They end when sshlink ends.
type tunnels struct {
	s       *store.Store
	changed func()

	mu   sync.Mutex
	open map[string]*tunnel
	wg   sync.WaitGroup
}

type tunnel struct {
	Alias string
	Rule  server.Forward
	State string // connecting, open, lost, failed
	Text  string
	stop  context.CancelFunc
}

func newTunnels(s *store.Store, changed func()) *tunnels {
	return &tunnels{s: s, changed: changed, open: map[string]*tunnel{}}
}

func tunnelKey(alias string, f server.Forward) string {
	return fmt.Sprintf("%s %v %s", alias, f.Reverse, f)
}

func (t *tunnels) list() []tunnel {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []tunnel
	for _, x := range t.open {
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b tunnel) int { return strings.Compare(tunnelKey(a.Alias, a.Rule), tunnelKey(b.Alias, b.Rule)) })
	return out
}

// start opens one forward and keeps it open. ask lets ssh ask for a passphrase
// on the terminal the first time.
func (t *tunnels) start(p store.Peer, f server.Forward, ask bool) error {
	if !f.Reverse {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", f.Port))
		if err != nil {
			return fmt.Errorf("port %d is already used on this computer; pick another, for example %d:%s:%d", f.Port, f.Port%50000+10000, f.Host, f.To)
		}
		ln.Close()
	}
	ctx, cancel := context.WithCancel(context.Background())
	key := tunnelKey(p.Alias, f)
	x := &tunnel{Alias: p.Alias, Rule: f, State: "connecting", stop: cancel}
	t.mu.Lock()
	if old := t.open[key]; old != nil && old.State != "failed" {
		t.mu.Unlock()
		cancel()
		return errors.New("that port is already forwarded")
	}
	t.open[key] = x
	t.wg.Add(1)
	t.mu.Unlock()
	t.changed()
	go func() {
		defer t.wg.Done()
		defer cancel()
		t.keep(ctx, p, x, ask)
	}()
	return nil
}

func (t *tunnels) set(x *tunnel, state, text string) {
	t.mu.Lock()
	x.State, x.Text = state, text
	t.mu.Unlock()
	t.changed()
}

func (t *tunnels) keep(ctx context.Context, p store.Peer, x *tunnel, ask bool) {
	wait := time.Second
	ever := false
	for {
		opened, why := t.once(ctx, p, x, ask && !ever)
		if ctx.Err() != nil {
			return
		}
		if opened {
			ever, wait = true, time.Second
		}
		if !ever {
			t.set(x, "failed", why)
			return
		}
		t.set(x, "lost", "Connection lost, trying again. "+why)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, 30*time.Second)
	}
}

// once runs one ssh. ssh runs the local command only after the login and after
// the ports are ready, so its word tells us that the forward is open.
func (t *tunnels) once(ctx context.Context, p store.Peer, x *tunnel, ask bool) (opened bool, why string) {
	opts := []string{"-N", "-T", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "-o", "ConnectTimeout=10",
		"-o", "ClearAllForwardings=no", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "PermitLocalCommand=yes", "-o", "LocalCommand=echo sshlink-open"}
	if !ask {
		opts = append(opts, "-o", "BatchMode=yes")
	}
	c, err := remote(t.s, p, append(opts, x.Rule.Args()...), "")
	if err != nil {
		return false, err.Error()
	}
	var errs tail
	c.Stderr = &errs
	if ask {
		c.Stdin = os.Stdin
		c.Stderr = io.MultiWriter(os.Stderr, &errs)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return false, err.Error()
	}
	ownGroup(c, ask)
	if err := c.Start(); err != nil {
		return false, err.Error()
	}
	defer guard(c)()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			endProcess(c)
		case <-done:
		}
	}()
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "sshlink-open" {
			opened = true
			t.set(x, "open", "")
		}
	}
	err = c.Wait()
	close(done)
	return opened, explain(errs.Bytes(), err)
}

// explain adds what to do to the messages people meet most.
func explain(b []byte, err error) string {
	l := lastLine(b, err)
	switch {
	case bytes.Contains(b, []byte("Permission denied")):
		return l + " If it needs a password or a passphrase, connect in a terminal, or load the key with ssh-add."
	case bytes.Contains(b, []byte("REMOTE HOST IDENTIFICATION HAS CHANGED")), bytes.Contains(b, []byte("Host key verification failed")):
		return "This is not the same server as before: its key changed. sshlink did not log in."
	}
	return l
}

func (t *tunnels) end(alias string, f server.Forward) {
	t.mu.Lock()
	x := t.open[tunnelKey(alias, f)]
	delete(t.open, tunnelKey(alias, f))
	t.mu.Unlock()
	if x != nil {
		x.stop()
	}
	t.changed()
}

func (t *tunnels) endAll() {
	t.mu.Lock()
	for k, x := range t.open {
		x.stop()
		delete(t.open, k)
	}
	t.mu.Unlock()
	t.wg.Wait()
}

func (t *tunnels) endFor(alias string) {
	for _, x := range t.list() {
		if x.Alias == alias {
			t.end(alias, x.Rule)
		}
	}
}

// tail keeps the last part of what a program said.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > 8192 {
		t.b = t.b[len(t.b)-4096:]
	}
	return len(p), nil
}
func (t *tail) Bytes() []byte { t.mu.Lock(); defer t.mu.Unlock(); return bytes.Clone(t.b) }

const forwardUse = `use: sshlink forward NAME PORT          open PORT of NAME as localhost:PORT here
     sshlink forward NAME 8080:3000     its port 3000 as localhost:8080 here
     sshlink forward NAME 5432:db:5432  a computer that only NAME can reach
     sshlink forward NAME               open all saved ports
     --reverse  the other way: a port of this computer, on NAME
     --save     remember the ports     --forget  take them off the list`

func cmdForward(s *store.Store, args []string, out io.Writer) error {
	var reverse, keep, forget bool
	var rest []string
	for _, a := range args {
		switch a {
		case "--reverse", "-R":
			reverse = true
		case "--save":
			keep = true
		case "--forget":
			forget = true
		default:
			if strings.HasPrefix(a, "-") {
				return errors.New(forwardUse)
			}
			rest = append(rest, a)
		}
	}
	if len(rest) == 0 {
		return errors.New(forwardUse)
	}
	p, err := find(s, rest[0])
	if err != nil {
		return err
	}
	var rules []server.Forward
	for _, r := range rest[1:] {
		f, err := server.ParseForward(r, reverse)
		if err != nil {
			return err
		}
		rules = append(rules, f)
	}
	if forget {
		if err := forgetForwards(s, p.Alias, rules); err != nil {
			return err
		}
		fmt.Fprintln(out, "Taken off the list.")
		return nil
	}
	if len(rules) == 0 {
		if rules = p.Forwards; len(rules) == 0 {
			return fmt.Errorf("%s has no saved ports.\n%s", p.Alias, forwardUse)
		}
	}
	if keep {
		if err := saveForwards(s, p.Alias, rules); err != nil {
			return err
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	wake := make(chan struct{}, 1)
	t := newTunnels(s, func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	defer t.endAll()
	for i, r := range rules {
		// Only one ssh at a time may ask for a passphrase.
		if err := t.start(p, r, len(rules) == 1 && i == 0 && isTerminal(os.Stdin)); err != nil {
			return err
		}
	}
	said := map[string]string{}
	for {
		failed := 0
		for _, x := range t.list() {
			k := tunnelKey(x.Alias, x.Rule)
			if x.State == "failed" {
				failed++
			}
			if said[k] == x.State {
				continue
			}
			said[k] = x.State
			switch x.State {
			case "open":
				fmt.Fprintf(out, "%s  %s\n", good(out, "open"), forwardText(x.Rule, p.Alias))
			case "lost":
				fmt.Fprintf(out, "%s  %s\n", warn(out, "lost"), x.Text)
			case "failed":
				fmt.Fprintf(out, "%s  %s: %s\n", bad(out, "failed"), forwardText(x.Rule, p.Alias), x.Text)
			}
		}
		if failed == len(rules) {
			return errors.New("no port is open")
		}
		select {
		case <-ctx.Done():
			fmt.Fprintln(out, "\nClosed.")
			return nil
		case <-wake:
		}
	}
}

func forwardText(f server.Forward, alias string) string {
	if f.Reverse {
		return fmt.Sprintf("localhost:%d on %s  ->  %s:%d from this computer", f.Port, alias, f.Host, f.To)
	}
	h := f.Host
	if h == "localhost" {
		h = alias
	}
	return fmt.Sprintf("localhost:%d here  ->  %s:%d", f.Port, h, f.To)
}

func saveForwards(s *store.Store, alias string, rules []server.Forward) error {
	return s.Update(alias, func(p *store.Peer) {
		for _, r := range rules {
			if !slices.Contains(p.Forwards, r) {
				p.Forwards = append(p.Forwards, r)
			}
		}
	})
}

func forgetForwards(s *store.Store, alias string, rules []server.Forward) error {
	return s.Update(alias, func(p *store.Peer) {
		if len(rules) == 0 {
			p.Forwards = nil
		}
		p.Forwards = slices.DeleteFunc(p.Forwards, func(f server.Forward) bool { return slices.Contains(rules, f) })
	})
}
