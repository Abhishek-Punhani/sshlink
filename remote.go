package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Abhishek-Punhani/sshlink/internal/names"
	"github.com/Abhishek-Punhani/sshlink/internal/server"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

// sshCommand is what a person or an agent types. No secret is in it.
func sshCommand(s *store.Store, p store.Peer) []string {
	if p.Kind == server.GCloud {
		return append([]string{"gcloud"}, gcloudArgs(p)...)
	}
	if s.Custom {
		return []string{"ssh", "-F", shellQuote(s.ConfigPath()), p.Alias}
	}
	return []string{"ssh", p.Alias}
}

// gcloudArgs lets Google's own program do the login. sshlink never sees a token.
// By itself gcloud trusts a new machine without asking, so we tell it to ask.
func gcloudArgs(p store.Peer) []string {
	host := p.Address
	if p.User != "" {
		host = p.User + "@" + host
	}
	a := []string{"compute", "ssh", host, "--project=" + p.Project, "--zone=" + p.Zone, "--strict-host-key-checking=ask"}
	if p.IAP {
		a = append(a, "--tunnel-through-iap")
	}
	if p.Internal {
		a = append(a, "--internal-ip")
	}
	return a
}

// remote prepares a connection to p. opts are ssh options, line is what runs
// there; without a line it is a normal session.
func remote(s *store.Store, p store.Peer, opts []string, line string) (*exec.Cmd, error) {
	if !p.CanConnect {
		return nil, fmt.Errorf("%s does not accept logins from here", p.Alias)
	}
	if p.Kind == server.GCloud {
		g, err := findGCloud()
		if err != nil {
			return nil, err
		}
		a := gcloudArgs(p)
		if line != "" {
			a = append(a, "--command="+line)
		}
		if len(opts) > 0 {
			a = append(append(a, "--"), opts...)
		}
		return exec.Command(g, a...), nil
	}
	var a []string
	if s.Custom {
		a = append(a, "-F", s.ConfigPath())
	}
	if h := reachable(p); h != p.Address {
		a = append(a, "-o", "HostName="+h) // the pinned host key still decides
	}
	a = append(append(a, opts...), p.Alias)
	if line != "" {
		a = append(a, line)
	}
	return exec.Command("ssh", a...), nil
}

// findGCloud also looks where Google's installers put it, because an app that
// was started with a click does not get the PATH of a terminal.
func findGCloud() (string, error) {
	if p, err := exec.LookPath("gcloud"); err == nil {
		return p, nil
	}
	home, _ := os.UserHomeDir()
	for _, p := range []string{filepath.Join(home, "google-cloud-sdk/bin/gcloud"), "/opt/homebrew/bin/gcloud", "/usr/local/bin/gcloud", "/usr/lib/google-cloud-sdk/bin/gcloud", "/snap/bin/gcloud"} {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("this server needs Google's gcloud program: https://cloud.google.com/sdk/docs/install")
}

// find returns one computer, with an error a person can use.
func find(s *store.Store, alias string) (store.Peer, error) {
	st, err := s.Read()
	if err != nil {
		return store.Peer{}, err
	}
	p := st.Find(alias)
	if p == nil {
		return store.Peer{}, fmt.Errorf("no computer called %q; see sshlink list", names.Display(alias))
	}
	return *p, nil
}

// where is the short description of a computer in lists.
func where(p store.Peer) string {
	switch {
	case p.Kind == server.GCloud:
		return p.Project + ", " + p.Zone
	case p.Port != 22 && p.Port != 0:
		return p.User + "@" + net.JoinHostPort(p.Address, strconv.Itoa(p.Port))
	}
	return p.User + "@" + p.Address
}

// lastLine is the part of a program's complaint that says what is wrong.
func lastLine(b []byte, err error) string {
	l := strings.Split(strings.TrimSpace(string(b)), "\n")
	for i := len(l) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(l[i]); t != "" {
			if len(t) > 200 {
				t = t[:200]
			}
			return cleanText(t)
		}
	}
	if err != nil {
		return err.Error()
	}
	return "it ended without saying why"
}

// cleanText removes control characters: this text came from another computer.
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r >= 127 && r < 160 || r == 0x2028 || r == 0x202e {
			return -1
		}
		return r
	}, s)
}
