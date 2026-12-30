package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Abhishek-Punhani/sshlink/internal/server"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

// The window's new actions take only saved names and checked values.
func TestWindowRefuses(t *testing.T) {
	x := newScreen(t, 1)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPcYJYbTl2tKz0OQ4nXgQvN1e2Y2Yl3m8rQm3mJb0aX"
	for i, p := range []store.Peer{
		{Alias: "web", Name: "web", User: "u", OS: "Server", Address: "127.0.0.1", Port: 1, HostKeys: []string{key}, CanConnect: true, Kind: server.SSH},
		{Alias: "in-only", Name: "in-only", OS: "Linux", LoginKey: key, LetIn: true},
	} {
		p.ID = strings.Repeat(string(rune('a'+i)), 32)
		if _, err := x.a.s.Add(p); err != nil {
			t.Fatal(err)
		}
	}
	mark := filepath.Join(t.TempDir(), "ran")
	for name, c := range map[string]struct {
		f    func([]byte) (any, error)
		body string
	}{
		"command with a program":   {x.a.addCheck, `{"command":"ssh -o ProxyCommand='touch ` + mark + `' u@127.0.0.1"}`},
		"two commands":             {x.a.addCheck, `{"command":"ssh u@127.0.0.1; touch ` + mark + `"}`},
		"save without a look":      {x.a.addSave, `{"id":"","name":"x"}`},
		"port of nobody":           {x.a.port, `{"name":"nobody","rule":"8080","do":"open"}`},
		"port with an option":      {x.a.port, `{"name":"web","rule":"-oProxyCommand=id","do":"open"}`},
		"port for the network":     {x.a.port, `{"name":"web","rule":"0.0.0.0:8080:a:1","do":"open"}`},
		"page of a closed port":    {x.a.port, `{"name":"web","rule":"8080","do":"browse"}`},
		"unknown verb":             {x.a.port, `{"name":"web","rule":"8080","do":"x"}`},
		"copy nothing":             {x.a.copy, `{"name":"web","send":true,"paths":[]}`},
		"send what is not there":   {x.a.copy, `{"name":"web","send":true,"paths":["/no/such/file"]}`},
		"get a line break":         {x.a.copy, `{"name":"web","paths":["a\nb"]}`},
		"get the whole disk":       {x.a.copy, `{"name":"web","paths":["/"]}`},
		"copy to who only logs in": {x.a.copy, `{"name":"in-only","send":true,"paths":["/etc/hosts"]}`},
		"clipboard of nobody":      {x.a.clipboard, `{"name":"nobody"}`},
		"not JSON":                 {x.a.copy, `x`},
	} {
		if _, err := c.f([]byte(c.body)); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	if _, err := os.Stat(mark); err == nil {
		t.Error("a pasted command ran")
	}
	if n := len(x.a.work.list()) + len(x.a.tun.list()); n != 0 {
		t.Errorf("%d things were started", n)
	}
	st, _ := x.a.s.Read()
	if len(st.Peers) != 2 || len(st.Peers[0].Forwards) != 0 {
		t.Error("something was saved")
	}
}
