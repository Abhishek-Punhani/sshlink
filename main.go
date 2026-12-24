// Command sshlink pairs your own computers once, so that SSH between them needs
// no passwords and no copying of keys afterwards.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"crypto/rand"

	"github.com/Abhishek-Punhani/sshlink/internal/discover"
	"github.com/Abhishek-Punhani/sshlink/internal/names"
	"github.com/Abhishek-Punhani/sshlink/internal/pair"
	"github.com/Abhishek-Punhani/sshlink/internal/sshserver"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

const (
	version     = "0.2.0"
	defaultPort = 47822
)

const usage = `sshlink pairs your own computers once, then SSH just works.

  sshlink listen                show a code and wait for the other computer
  sshlink pair [ADDRESS]        find that computer (or use ADDRESS) and type its code
  sshlink list                  paired computers and what each may do
  sshlink connect NAME [CMD]    open an SSH session, or run one command
  sshlink remove NAME | --all   undo a pairing on this computer
  sshlink address NAME ADDRESS  the computer has a new address
  sshlink agent allow NAME      let AI agents get the ssh command for NAME
  sshlink agent deny NAME       take that back
  sshlink app                   the same with a window and buttons
  sshlink mcp                   the MCP server for AI apps (reads only)
  sshlink mcp add               add it to Claude Code
  sshlink mcp bundle FILE       write a .mcpb file for the Claude desktop app
  sshlink doctor                check this computer's SSH setup

Options for listen and pair:
  --name NAME        what the other computer should call this one
  --as NAME          what to call the other computer here
  --outgoing-only    never let the other computer log in to this one
  --ssh-port N       this computer's SSH server listens on N (normally 22)
  --address ADDR     tell the other computer to use ADDR for this one
  --no-passphrase    make the login key without asking for a passphrase
  --port N           (listen) port for pairing, normally 47822
  --bind ADDR        (listen) accept pairing only on this address
  --interface NAME   use only this network card for the search
`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode()) // ssh has already said what is wrong
		}
		fmt.Fprintln(os.Stderr, "sshlink:", err)
		os.Exit(1)
	}
}

func openStore() (*store.Store, error) {
	home, custom := os.Getenv("SSHLINK_HOME"), true
	if home == "" {
		custom = false
		var err error
		if home, err = os.UserHomeDir(); err != nil {
			return nil, err
		}
	}
	home, err := filepath.Abs(home)
	if err != nil {
		return nil, err
	}
	s, err := store.Open(home, custom)
	if err != nil {
		return nil, err
	}
	if !custom {
		s.AuthKeys, s.AfterWrite = sshserver.AuthorizedKeys(s.AuthKeys)
	}
	return s, nil
}

func run(args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return nil
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "listen", "pair":
		return cmdPair(cmd == "listen", s, args, bufio.NewReader(stdin), out)
	case "list":
		return cmdList(s, out)
	case "connect":
		return cmdConnect(s, args)
	case "remove":
		return cmdRemove(s, args, bufio.NewReader(stdin), out)
	case "address":
		if len(args) != 2 {
			return errors.New("use: sshlink address NAME ADDRESS")
		}
		if err := names.Address(args[1]); err != nil {
			return err
		}
		return s.Update(args[0], func(p *store.Peer) { p.Address = args[1] })
	case "agent":
		return cmdAgent(s, args, out)
	case "mcp":
		return cmdMCP(s, args, out)
	case "app":
		return cmdApp(s, args, stdin, out)
	case "key":
		_, err := loginKey(s, false, out)
		if err == nil {
			fmt.Fprintln(out, "This computer has its login key. You can close this window.")
		}
		return err
	case "doctor":
		return cmdDoctor(s, out)
	case "version", "--version":
		fmt.Fprintln(out, "sshlink", version)
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q; run sshlink without anything to see the list", cmd)
}

// ---- pairing

type pairOptions struct {
	name, as, address, bind, iface string
	outgoingOnly, noPass           bool
	sshPort, port                  int
}

func cmdPair(listen bool, s *store.Store, args []string, in *bufio.Reader, out io.Writer) error {
	var o pairOptions
	fs := flag.NewFlagSet("sshlink", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	host := shortHostname()
	fs.StringVar(&o.name, "name", host, "")
	fs.StringVar(&o.as, "as", "", "")
	fs.StringVar(&o.address, "address", "", "")
	fs.StringVar(&o.bind, "bind", "", "")
	fs.StringVar(&o.iface, "interface", "", "")
	fs.BoolVar(&o.outgoingOnly, "outgoing-only", false, "")
	fs.BoolVar(&o.noPass, "no-passphrase", false, "")
	fs.IntVar(&o.sshPort, "ssh-port", 22, "")
	fs.IntVar(&o.port, "port", defaultPort, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if listen && len(rest) > 0 || len(rest) > 1 {
		return errors.New("too many words; options go before the address")
	}

	me, err := describe(s, o, host, out)
	if err != nil {
		return err
	}
	hooks := pair.Hooks{
		Approve: func(p pair.Info, addr string) bool { return approve(s, me, p, addr, in, out) },
		Save:    save(s, me, o.as),
	}
	var res *pair.Result
	if listen {
		res, err = doListen(o, me, hooks, out)
	} else {
		target := ""
		if len(rest) == 1 {
			target = rest[0]
		}
		res, err = doDial(o, target, me, hooks, in, out)
	}
	if err != nil {
		return err
	}
	st, err := s.Read()
	if err != nil {
		return err
	}
	for _, p := range st.Peers {
		if p.ID != res.Peer.ID {
			continue
		}
		fmt.Fprintf(out, "\nPaired with %s.\n", p.Name)
		if p.CanConnect {
			fmt.Fprintf(out, "Connect any time with:  sshlink connect %s   (or: %s)\n", p.Alias, strings.Join(sshCommand(s, p.Alias), " "))
		}
		if p.LetIn {
			fmt.Fprintf(out, "%s can now log in to this computer.\n", p.Name)
		}
	}
	if !res.PeerDone {
		fmt.Fprintln(out, "Careful: the other computer did not report that it finished. Run 'sshlink list' there; if this computer is missing, pair again.")
	}
	return nil
}

// save returns the step that writes a new pairing down.
func save(s *store.Store, me pair.Info, as string) func(pair.Info, string) error {
	return func(p pair.Info, addr string) error {
		alias := as
		if alias == "" {
			alias = p.Name
		}
		_, err := s.Add(store.Peer{
			ID: p.ID, Alias: alias, Name: p.Name, User: p.User, OS: p.OS, Address: addr,
			Hostname: p.Hostname, Port: p.Port, HostKeys: p.HostKeys, LoginKey: p.LoginKey,
			CanConnect: p.LetsIn(), LetIn: me.LetsIn(), Paired: time.Now().UTC().Truncate(time.Second),
		})
		return err
	}
}

func shortHostname() string {
	h, _ := os.Hostname()
	return strings.TrimSuffix(h, ".local")
}

func describe(s *store.Store, o pairOptions, host string, out io.Writer) (pair.Info, error) {
	me := pair.Info{Name: names.Display(o.name), OS: osName(), Address: o.address}
	if o.address != "" {
		if err := names.Address(o.address); err != nil {
			return me, err
		}
	}
	if names.Address(host) == nil {
		me.Hostname = host
	}
	u, err := user.Current()
	if err != nil {
		return me, err
	}
	me.User = u.Username
	if err := names.User(me.User); err != nil {
		return me, err
	}
	if me.ID, err = s.DeviceID(); err != nil {
		return me, err
	}
	if me.LoginKey, err = loginKey(s, o.noPass, out); err != nil {
		return me, err
	}
	if o.outgoingOnly {
		fmt.Fprintln(out, "The other computer will not be able to log in to this one (--outgoing-only).")
		return me, nil
	}
	key, err := sshserver.HostKey(o.sshPort)
	if err != nil {
		fmt.Fprintf(out, "This computer has no SSH server running on port %d, so the other one cannot log in here.\n", o.sshPort)
		fmt.Fprintf(out, "To allow that, stop now and do this first:\n%s\n\n", sshserver.HowToTurnOn(runtime.GOOS))
		return me, nil
	}
	me.HostKeys, me.Port = []string{key}, o.sshPort
	return me, nil
}

func osName() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	}
	return runtime.GOOS
}

// loginKey makes this computer's own key with ssh-keygen. A passphrase is typed
// into ssh-keygen itself; this program never sees it.
func loginKey(s *store.Store, noPass bool, out io.Writer) (string, error) {
	pub := s.KeyPath() + ".pub"
	if _, err := os.Stat(s.KeyPath()); errors.Is(err, os.ErrNotExist) {
		args := []string{"-q", "-t", "ed25519", "-C", "sshlink", "-f", s.KeyPath()}
		if noPass {
			args = append(args, "-N", "")
		} else {
			fmt.Fprintln(out, "Making this computer's login key. Choose a passphrase: without one, every program that runs as you can use the key.")
		}
		c := exec.Command("ssh-keygen", args...)
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			return "", fmt.Errorf("ssh-keygen could not make the key: %w", err)
		}
	}
	b, err := os.ReadFile(pub)
	if err != nil {
		return "", err
	}
	return names.Key(string(b), "ssh-ed25519")
}

func approve(s *store.Store, me, p pair.Info, addr string, in *bufio.Reader, out io.Writer) bool {
	fmt.Fprintf(out, "\nThe codes match. The other computer is %q (%s, user %s, at %s).\n\nIf you say yes:\n", p.Name, p.OS, p.User, addr)
	if p.LetsIn() {
		fmt.Fprintf(out, "  - this computer can log in to %q as %s\n      its host key: %s\n", p.Name, p.User, names.Fingerprint(p.HostKeys[0]))
	}
	if me.LetsIn() {
		fmt.Fprintf(out, "  - %q can log in to THIS computer as %s, with everything you can do here\n      its login key: %s\n", p.Name, me.User, names.Fingerprint(p.LoginKey))
	}
	if st, err := s.Read(); err == nil {
		for _, old := range st.Peers {
			if old.ID == p.ID {
				fmt.Fprintf(out, "  - this replaces the pairing you have as %q\n", old.Alias)
			}
		}
	}
	fmt.Fprint(out, "\nAllow this? Type yes or no: ")
	return yes(in)
}

func yes(in *bufio.Reader) bool {
	line, _ := in.ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "yes")
}

func doListen(o pairOptions, me pair.Info, h pair.Hooks, out io.Writer) (*pair.Result, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(o.bind, strconv.Itoa(o.port)))
	if err != nil {
		if ln, err = net.Listen("tcp", net.JoinHostPort(o.bind, "0")); err != nil {
			return nil, err
		}
	}
	port := ln.Addr().(*net.TCPAddr).Port
	code, err := pair.NewCode()
	if err != nil {
		return nil, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	go func() { <-ctx.Done(); ln.Close() }()
	b := make([]byte, 8)
	rand.Read(b)
	announce, stopAnnounce := context.WithCancel(ctx)
	defer stopAnnounce()
	if err := discover.Announce(announce, o.iface, hex.EncodeToString(b), me.Name, me.OS, port); err != nil {
		fmt.Fprintln(out, "Other computers cannot find this one by themselves; type its address there.")
	}
	fmt.Fprintf(out, "Code:  %s %s\n\nOn the other computer run:  sshlink pair\nThe code works once, for %d minutes.\n", code[:3], code[3:], int(pair.CodeLife.Minutes()))
	if a := addresses(port); len(a) > 0 && o.bind == "" {
		fmt.Fprintf(out, "If it does not find this computer:  sshlink pair %s\n", strings.Join(a, "  or  "))
	} else if o.bind != "" {
		fmt.Fprintf(out, "If it does not find this computer:  sshlink pair %s\n", net.JoinHostPort(o.bind, strconv.Itoa(port)))
	}
	hApprove := h.Approve
	h.Approve = func(p pair.Info, a string) bool { stopAnnounce(); return hApprove(p, a) }
	type answer struct {
		res *pair.Result
		err error
	}
	ch := make(chan answer, 1)
	go func() { r, err := pair.Listen(ln, code, me, h); ch <- answer{r, err} }()
	select {
	case a := <-ch:
		return a.res, a.err
	case <-ctx.Done():
		return nil, errors.New("stopped")
	}
}

// addresses lists where other computers on the local network can reach us.
func addresses(port int) []string {
	var out []string
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() && len(out) < 3 {
			out = append(out, net.JoinHostPort(n.IP.String(), strconv.Itoa(port)))
		}
	}
	return out
}

// pairTarget checks a typed address and adds the usual port.
func pairTarget(s string) (string, error) {
	s = strings.TrimSpace(s)
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.Trim(s, "[]"), strconv.Itoa(defaultPort)
	}
	if err := names.Address(host); err != nil {
		return "", err
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", errors.New("not a usable port")
	}
	return net.JoinHostPort(host, port), nil
}

func doDial(o pairOptions, target string, me pair.Info, h pair.Hooks, in *bufio.Reader, out io.Writer) (*pair.Result, error) {
	if target == "" {
		fmt.Fprintln(out, "Looking for computers that show a code...")
		found, err := discover.Search(context.Background(), o.iface, 3*time.Second)
		if err != nil {
			return nil, err
		}
		if len(found) == 0 {
			return nil, errors.New("found none. Run 'sshlink listen' on the other computer. If it is running, use the address it shows: sshlink pair ADDRESS. Guest and office Wi-Fi often hides computers from each other")
		}
		for i, f := range found {
			fmt.Fprintf(out, "  %d. %s (%s) at %s\n", i+1, f.Name, f.OS, f.Addr)
		}
		n := 1
		if len(found) > 1 {
			fmt.Fprint(out, "Which number? ")
			line, _ := in.ReadString('\n')
			if n, err = strconv.Atoi(strings.TrimSpace(line)); err != nil || n < 1 || n > len(found) {
				return nil, errors.New("not a number from the list")
			}
		}
		target = found[n-1].Addr.String()
	} else {
		var err error
		if target, err = pairTarget(target); err != nil {
			return nil, err
		}
	}
	fmt.Fprint(out, "Type the code that the other computer shows: ")
	line, _ := in.ReadString('\n')
	code, err := pair.CleanCode(line)
	if err != nil {
		return nil, err
	}
	res, err := pair.Dial(target, code, me, h)
	if errors.Is(err, pair.ErrWrongCode) {
		return nil, fmt.Errorf("%w. Run 'sshlink listen' again there for a new one, and check that you picked the right computer", err)
	}
	return res, err
}

// ---- everything else

// sshCommand is what a person or an agent types. No secret is in it.
func sshCommand(s *store.Store, alias string) []string {
	if s.Custom {
		return []string{"ssh", "-F", "'" + strings.ReplaceAll(s.ConfigPath(), "'", `'\''`) + "'", alias}
	}
	return []string{"ssh", alias}
}

func cmdConnect(s *store.Store, args []string) error {
	if len(args) == 0 {
		return errors.New("use: sshlink connect NAME")
	}
	st, err := s.Read()
	if err != nil {
		return err
	}
	p := st.Find(args[0])
	if p == nil {
		return fmt.Errorf("no computer called %q; see sshlink list", names.Display(args[0]))
	}
	if !p.CanConnect {
		return fmt.Errorf("%s does not accept logins from here", p.Alias)
	}
	var a []string
	if s.Custom {
		a = append(a, "-F", s.ConfigPath())
	}
	if h := reachable(*p); h != p.Address {
		a = append(a, "-o", "HostName="+h) // the pinned host key still decides
	}
	a = append(a, p.Alias)
	c := exec.Command("ssh", append(a, args[1:]...)...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

// reachable tries the saved address, then the computer's name on the local
// network, because routers hand out new addresses.
func reachable(p store.Peer) string {
	try := []string{p.Address}
	if p.Hostname != "" {
		try = append(try, p.Hostname+".local")
	}
	for _, h := range try {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(h, strconv.Itoa(p.Port)), 2*time.Second); err == nil {
			c.Close()
			return h
		}
	}
	return p.Address
}

func cmdList(s *store.Store, out io.Writer) error {
	st, err := s.Read()
	if err != nil {
		return err
	}
	if st.Pending != nil {
		fmt.Fprint(out, "A change was cut off halfway. The next change, or 'sshlink doctor', finishes it.\n\n")
	}
	if len(st.Peers) == 0 {
		fmt.Fprintln(out, "No paired computers. Start with 'sshlink listen' on one and 'sshlink pair' on the other.")
		return nil
	}
	for _, p := range st.Peers {
		fmt.Fprintf(out, "%s   %q, %s, paired %s\n", p.Alias, p.Name, p.OS, p.Paired.Format("2 Jan 2006"))
		if p.CanConnect {
			fmt.Fprintf(out, "    you can log in there:    %s at %s port %d\n", p.User, p.Address, p.Port)
		} else {
			fmt.Fprintln(out, "    you can log in there:    no")
		}
		switch {
		case !p.LetIn:
			fmt.Fprintln(out, "    it can log in here:      no")
		case s.HasLine(p):
			fmt.Fprintln(out, "    it can log in here:      yes, with full access")
		default:
			fmt.Fprintln(out, "    it can log in here:      no (its line was taken out of authorized_keys by hand)")
		}
		a := "no"
		if p.Agents {
			a = "YES, with the same full access as you"
		}
		fmt.Fprintf(out, "    AI agents get its command: %s\n", a)
	}
	return nil
}

func cmdRemove(s *store.Store, args []string, in *bufio.Reader, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("use: sshlink remove NAME, or sshlink remove --all")
	}
	st, err := s.Read()
	if err != nil {
		return err
	}
	all := args[0] == "--all"
	list := args
	if all {
		list = nil
		for _, p := range st.Peers {
			list = append(list, p.Alias)
		}
		fmt.Fprintf(out, "This removes %d paired computer(s) and deletes this computer's sshlink key for good. Type yes or no: ", len(list))
		if !yes(in) {
			return errors.New("nothing was changed")
		}
	}
	warn, err := s.Remove(list...)
	if err != nil {
		return err
	}
	for _, w := range warn {
		fmt.Fprintln(out, "Warning:", w)
	}
	if s.BlockLeft() {
		fmt.Fprintf(out, "Warning: you changed the sshlink block in %s, so it was left there.\n", s.ConfigPath())
	}
	if all {
		if err := s.Forget(); err != nil {
			return err
		}
		fmt.Fprintln(out, "Everything sshlink added to this computer is gone.")
	} else {
		fmt.Fprintf(out, "Removed %s from this computer. Sessions that are open now stay open until they end.\n", list[0])
	}
	fmt.Fprintln(out, "The other computer still trusts this one until you run 'sshlink remove' there too.")
	return nil
}

func cmdAgent(s *store.Store, args []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "allow" && args[0] != "deny" {
		return errors.New("use: sshlink agent allow NAME, or sshlink agent deny NAME")
	}
	allow := args[0] == "allow"
	st, err := s.Read()
	if err != nil {
		return err
	}
	if p := st.Find(args[1]); allow && p != nil && !p.CanConnect {
		return fmt.Errorf("%s does not accept logins from here", p.Alias)
	}
	if err := s.Update(args[1], func(p *store.Peer) { p.Agents = allow }); err != nil {
		return err
	}
	if allow {
		fmt.Fprintf(out, `AI agents can now ask for the ssh command of %s.
In this version they log in with YOUR key, so they can do everything there that
you can. A separate, limited key for agents comes in phase 2.
`, args[1])
	} else {
		fmt.Fprintf(out, `The MCP no longer gives out the command for %s. This is not a lock: an agent
that can run commands on this computer can still run ssh by itself.
`, args[1])
	}
	return nil
}

func cmdDoctor(s *store.Store, out io.Writer) error {
	if did, err := s.Repair(); err != nil {
		return err
	} else if did {
		fmt.Fprintln(out, "Finished a change that was cut off earlier.")
	}
	if key, err := sshserver.HostKey(22); err == nil {
		fmt.Fprintln(out, "SSH server: running, host key", names.Fingerprint(key))
	} else {
		fmt.Fprintf(out, "SSH server: not running on port 22, so no computer can log in here.\n%s\n", sshserver.HowToTurnOn(runtime.GOOS))
	}
	fmt.Fprintln(out, "Keys that may log in are read from:", s.AuthKeys)
	if runtime.GOOS != "windows" {
		for _, p := range []string{filepath.Dir(s.SSHDir), s.SSHDir, s.AuthKeys} {
			if fi, err := os.Stat(p); err == nil && fi.Mode().Perm()&0o022 != 0 {
				fmt.Fprintf(out, "Problem: other users may change %s, so the SSH server will ignore your keys. Fix: chmod go-w %q\n", p, p)
			}
		}
	}
	if _, err := os.Stat(s.KeyPath()); err == nil {
		c := exec.Command("ssh-keygen", "-y", "-P", "", "-f", s.KeyPath())
		if c.Run() == nil {
			fmt.Fprintln(out, "Login key: has no passphrase. Every program that runs as you, AI apps too, can use it. Add one with: ssh-keygen -p -f", strconv.Quote(s.KeyPath()))
		} else {
			fmt.Fprintln(out, "Login key: protected with a passphrase.")
		}
	}
	return nil
}
