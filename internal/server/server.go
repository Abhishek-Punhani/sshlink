// Package server reads the command a person already uses to reach a server, such
// as "ssh -i key.pem ubuntu@1.2.3.4", and turns it into plain settings. The text
// is never given to a shell. What it does not know, it refuses: some ssh options
// run programs on this computer.
package server

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Abhishek-Punhani/sshlink/internal/names"
)

const (
	SSH    = "ssh"
	GCloud = "gcloud"
)

// Forward is one port that is carried through the SSH connection. Both ends
// only listen on their own computer, never on the network.
type Forward struct {
	Port    int    `json:"port"`              // where it can be used
	Host    string `json:"host"`              // where it goes, seen from the other end
	To      int    `json:"to"`                // the port there
	Reverse bool   `json:"reverse,omitempty"` // the server gets a port of this computer
}

type Server struct {
	Kind     string
	User     string
	Host     string // address, or the name of the Google machine
	Port     int
	Key      string // path of the user's own key; never read or copied
	Jump     string // go through this computer first
	Project  string
	Zone     string
	IAP      bool // Google's tunnel for machines without a public address
	Internal bool
	Forwards []Forward
	Notes    []string // what was left out of the command, for the user
}

var (
	instanceRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	zoneRE     = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]+-[a-z]$`)
	projectRE  = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]{0,60}:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
)

// Parse reads the whole command.
func Parse(line string) (*Server, error) {
	w, err := Words(line)
	if err != nil {
		return nil, err
	}
	return FromWords(w)
}

func FromWords(w []string) (*Server, error) {
	if len(w) == 0 {
		return nil, errors.New("nothing to add; give the command you use, for example: ssh ubuntu@203.0.113.7")
	}
	var s *Server
	var err error
	switch {
	case w[0] == "gcloud":
		s, err = parseGCloud(w[1:])
	case w[0] == "ssh":
		s, err = parseSSH(w[1:])
	default:
		s, err = parseSSH(w)
	}
	if err != nil {
		return nil, err
	}
	return s, s.check()
}

func (s *Server) note(format string, a ...any) { s.Notes = append(s.Notes, fmt.Sprintf(format, a...)) }

func parseSSH(w []string) (*Server, error) {
	s := &Server{Kind: SSH, Port: 22}
	for i := 0; i < len(w); i++ {
		a := w[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			if s.Host != "" {
				return nil, fmt.Errorf("leave out %q: add the server first, then run commands with 'sshlink connect NAME COMMAND'", names.Display(a))
			}
			if err := s.target(a); err != nil {
				return nil, err
			}
			continue
		}
		// ssh allows "-p22", "-p 22" and "-tt".
		for j := 1; j < len(a); j++ {
			c := a[j]
			if strings.IndexByte("46CTfgNnqtv", c) >= 0 {
				if c == 'C' {
					s.note("-C was left out: sshlink compresses files itself, which is faster and leaks less")
				}
				continue
			}
			switch c {
			case 'A', 'X', 'Y', 'a', 'x', 'k', 'K':
				s.note("-%c was left out", c)
				continue
			}
			if strings.IndexByte("piloJLR", c) < 0 {
				return nil, fmt.Errorf("ssh option -%s is not accepted here; use only -i, -p, -l, -J, -L, -R and simple -o settings", names.Display(string(c)))
			}
			v := a[j+1:]
			if v == "" {
				if i++; i >= len(w) {
					return nil, fmt.Errorf("-%c needs a value", c)
				}
				v = w[i]
			}
			if err := s.option(c, v); err != nil {
				return nil, err
			}
			break
		}
	}
	return s, nil
}

func (s *Server) target(a string) error {
	if rest, is := strings.CutPrefix(a, "ssh://"); is {
		a = strings.TrimSuffix(rest, "/")
		if i := strings.LastIndex(a, ":"); i > strings.LastIndex(a, "]") {
			if err := s.port(a[i+1:]); err != nil {
				return err
			}
			a = a[:i]
		}
	}
	if i := strings.LastIndex(a, "@"); i >= 0 {
		s.User, a = a[:i], a[i+1:]
	}
	s.Host = strings.Trim(a, "[]")
	return names.Address(s.Host)
}

func (s *Server) port(v string) error {
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("not a usable port: %s", strconv.QuoteToASCII(v))
	}
	s.Port = n
	return nil
}

func (s *Server) option(c byte, v string) error {
	switch c {
	case 'p':
		return s.port(v)
	case 'i':
		s.Key = v
	case 'l':
		s.User = v
	case 'J':
		s.Jump = v
	case 'L', 'R':
		f, err := ParseForward(v, c == 'R')
		if err != nil {
			return err
		}
		s.Forwards = append(s.Forwards, f)
	case 'o':
		k, val, ok := strings.Cut(v, "=")
		if !ok {
			k, val, ok = strings.Cut(v, " ")
		}
		if !ok {
			return fmt.Errorf("-o needs NAME=VALUE, not %q", names.Display(v))
		}
		val = strings.TrimSpace(val)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "port":
			return s.option('p', val)
		case "user":
			return s.option('l', val)
		case "identityfile":
			return s.option('i', val)
		case "proxyjump":
			return s.option('J', val)
		case "stricthostkeychecking", "userknownhostsfile", "globalknownhostsfile", "checkhostip":
			s.note("%s was left out: sshlink always checks that it is the same server", names.Display(k))
		case "identitiesonly", "serveraliveinterval", "serveralivecountmax", "connecttimeout", "loglevel", "compression", "tcpkeepalive", "addkeystoagent", "forwardagent", "preferredauthentications", "batchmode":
			s.note("%s was left out", names.Display(k))
		default:
			return fmt.Errorf("the setting %q is not accepted: some ssh settings start programs on this computer", names.Display(k))
		}
	}
	return nil
}

func parseGCloud(w []string) (*Server, error) {
	s := &Server{Kind: GCloud, Port: 22}
	for len(w) > 0 && (w[0] == "beta" || w[0] == "alpha") {
		w = w[1:]
	}
	if len(w) < 2 || w[0] != "compute" || w[1] != "ssh" {
		return nil, errors.New("for Google Cloud, give the whole command: gcloud compute ssh NAME --zone ZONE --project PROJECT")
	}
	for i := 2; i < len(w); i++ {
		a := w[i]
		if !strings.HasPrefix(a, "-") {
			if s.Host != "" {
				return nil, fmt.Errorf("leave out %q", names.Display(a))
			}
			if u, h, ok := strings.Cut(a, "@"); ok {
				s.User, a = u, h
			}
			s.Host = a
			continue
		}
		k, v, has := strings.Cut(a, "=")
		switch k {
		case "--tunnel-through-iap":
			s.IAP = true
			continue
		case "--internal-ip":
			s.Internal = true
			continue
		case "--zone", "--project":
		default:
			return nil, fmt.Errorf("gcloud option %q is not accepted here; use only --zone, --project, --tunnel-through-iap and --internal-ip", names.Display(k))
		}
		if !has {
			if i++; i >= len(w) {
				return nil, fmt.Errorf("%s needs a value", k)
			}
			v = w[i]
		}
		if k == "--zone" {
			s.Zone = v
		} else {
			s.Project = v
		}
	}
	return s, nil
}

func (s *Server) check() error {
	if s.User != "" {
		if err := names.User(s.User); err != nil {
			return err
		}
	}
	if s.Kind == GCloud {
		return s.CheckGCloud(false)
	}
	if s.Host == "" {
		return errors.New("the command has no server in it")
	}
	if err := names.Address(s.Host); err != nil {
		return err
	}
	if s.Jump != "" {
		for _, j := range strings.Split(s.Jump, ",") {
			t := Server{Port: 22}
			if err := t.target("ssh://" + strings.TrimPrefix(j, "ssh://")); err != nil {
				return err
			}
			if t.User != "" {
				if err := names.User(t.User); err != nil || strings.ContainsAny(t.User, ` \`) {
					return errors.New("the jump server's login name is not usable")
				}
			}
		}
	}
	if s.Key != "" {
		return s.checkKey()
	}
	return nil
}

// CheckGCloud checks the names. full also asks for project and zone, which may
// first be filled in from gcloud's own settings.
func (s *Server) CheckGCloud(full bool) error {
	switch {
	case !instanceRE.MatchString(s.Host):
		return errors.New("the Google Cloud command has no usable machine name")
	case s.Zone != "" && !zoneRE.MatchString(s.Zone):
		return fmt.Errorf("not a Google Cloud zone: %s", strconv.QuoteToASCII(s.Zone))
	case s.Project != "" && !projectRE.MatchString(s.Project):
		return fmt.Errorf("not a Google Cloud project: %s", strconv.QuoteToASCII(s.Project))
	case s.IAP && s.Internal:
		return errors.New("use --tunnel-through-iap or --internal-ip, not both")
	case full && (s.Zone == "" || s.Project == ""):
		return errors.New("add --zone and --project to the command, so that it always means the same machine")
	}
	return nil
}

func (s *Server) checkKey() error {
	p := s.Key
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		p = filepath.Join(home, p[1:])
	}
	p, err := filepath.Abs(p)
	if err != nil {
		return err
	}
	if strings.ContainsAny(p, "\"\r\n") || strings.Contains(p, "${") {
		return errors.New("the key's path has characters that SSH settings cannot hold")
	}
	fi, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("there is no key at %s", p)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a key file", p)
	}
	if strings.HasSuffix(p, ".pub") {
		return errors.New("that is the public half; give the file without .pub")
	}
	if fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		return fmt.Errorf("other users can read this key, so ssh will refuse it. Fix: chmod 600 %q", p)
	}
	s.Key = p
	return nil
}

// ParseForward reads 8080, 8080:3000 or 5432:db.internal:5432.
func ParseForward(v string, reverse bool) (Forward, error) {
	f := Forward{Host: "localhost", Reverse: reverse}
	bad := fmt.Errorf("not a port rule: %s. Use 8080, 8080:3000 or 5432:db.internal:5432", strconv.QuoteToASCII(v))
	v = strings.TrimSpace(v)
	for _, p := range []string{"127.0.0.1:", "localhost:"} {
		if rest, ok := strings.CutPrefix(v, p); ok {
			v = rest
			break
		}
	}
	num := func(s string) int {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return 0
		}
		return n
	}
	first, rest, more := strings.Cut(v, ":")
	if f.Port = num(first); f.Port == 0 {
		return f, bad
	}
	f.To = f.Port
	if !more {
		return f, nil
	}
	if i := strings.LastIndex(rest, ":"); i >= 0 {
		f.Host = strings.Trim(rest[:i], "[]")
		rest = rest[i+1:]
		if names.Address(f.Host) != nil || strings.Contains(f.Host, "%") {
			return f, bad
		}
	}
	if f.To = num(rest); f.To == 0 {
		return f, bad
	}
	return f, nil
}

// Rule is the form that ssh reads after -L or -R.
func (f Forward) Rule() string {
	h := f.Host
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		h = "[" + h + "]"
	}
	return fmt.Sprintf("127.0.0.1:%d:%s:%d", f.Port, h, f.To)
}

// Args is the ssh option for it.
func (f Forward) Args() []string {
	if f.Reverse {
		return []string{"-R", f.Rule()}
	}
	return []string{"-L", f.Rule()}
}

// String is the short form that people type.
func (f Forward) String() string {
	switch {
	case f.Host != "localhost":
		return fmt.Sprintf("%d:%s:%d", f.Port, f.Host, f.To)
	case f.Port != f.To:
		return fmt.Sprintf("%d:%d", f.Port, f.To)
	}
	return strconv.Itoa(f.Port)
}

// Words splits a line the way a shell does, but understands only quotes and
// backslashes. Anything that a shell would run or fill in is refused.
func Words(line string) ([]string, error) { return split(line, true) }

// Paths splits file names the way terminals write them when files are dropped
// in: "my\\ file" or 'my file'. A file name may hold any character.
func Paths(line string) ([]string, error) {
	line = strings.TrimSpace(line)
	if _, err := os.Lstat(line); err == nil {
		return []string{line}, nil // typed without any quotes
	}
	return split(line, false)
}

func split(line string, strict bool) ([]string, error) {
	line = strings.TrimSpace(line)
	line = strings.ReplaceAll(line, "\\\r\n", " ")
	line = strings.ReplaceAll(line, "\\\n", " ") // a long command over several lines
	if len(line) > 4096 {
		return nil, errors.New("the command is too long")
	}
	var out []string
	var b strings.Builder
	in, quote := false, rune(0)
	r := []rune(line)
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case c < 32 && c != '\t' || c == 127:
			return nil, errors.New("write everything on one line")
		case quote == '\'' && c != '\'':
			b.WriteRune(c)
		case strict && (c == '$' || c == '`'):
			return nil, errors.New("write the real value instead of $ or `; sshlink does not run anything in the command")
		case quote != 0 && c == quote:
			quote = 0
		case c == '\\':
			if i++; i >= len(r) {
				return nil, errors.New("the command ends in the middle")
			}
			if quote == '"' && r[i] != '"' && r[i] != '\\' {
				b.WriteRune('\\')
			}
			b.WriteRune(r[i])
			in = true
		case quote != 0:
			b.WriteRune(c)
		case c == '\'' || c == '"':
			quote, in = c, true
		case strict && strings.ContainsRune(";|&<>(){}*?", c):
			return nil, fmt.Errorf("the command has %q in it; give only the ssh command itself", c)
		case c == ' ' || c == '\t':
			if in {
				out = append(out, b.String())
				b.Reset()
				in = false
			}
		default:
			b.WriteRune(c)
			in = true
		}
	}
	if quote != 0 {
		return nil, errors.New("a quote is not closed")
	}
	if in {
		out = append(out, b.String())
	}
	return out, nil
}
