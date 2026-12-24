package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/ssh"

	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

type screen struct {
	t      *testing.T
	a      *app
	srv    *httptest.Server
	token  string
	opened []string
}

func newScreen(t *testing.T, sshPort int) *screen {
	t.Helper()
	s, err := store.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	x := &screen{t: t, a: newApp(s, "")}
	x.a.sshPort, x.a.bind, x.a.iface = sshPort, "127.0.0.1", "no-such-card"
	x.a.terminal = func(a ...string) error { x.opened = append(x.opened, strings.Join(a, " ")); return nil }
	x.srv = httptest.NewServer(x.a.handler())
	x.a.host = strings.TrimPrefix(x.srv.URL, "http://")
	t.Cleanup(func() { x.a.stopJob(); x.srv.Close() })
	return x
}

func (x *screen) raw(method, path, key string, change func(*http.Request)) (int, string) {
	x.t.Helper()
	r, _ := http.NewRequest(method, x.srv.URL+path, strings.NewReader("{}"))
	if key != "" {
		r.Header.Set("X-Sshlink", key)
	}
	if change != nil {
		change(r)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		x.t.Fatal(err)
	}
	defer res.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(res.Body)
	if res.Header.Get("Access-Control-Allow-Origin") != "" {
		x.t.Error("other web pages are invited")
	}
	return res.StatusCode, b.String()
}

func (x *screen) login() {
	x.t.Helper()
	code, b := x.raw("POST", "/api/login", x.a.ticket, nil)
	var v struct{ Token string }
	json.Unmarshal([]byte(b), &v)
	if x.token = v.Token; code != 200 || x.token == "" {
		x.t.Fatal("login:", code, b)
	}
}

func (x *screen) call(name string, in any) (string, bool) {
	x.t.Helper()
	b, _ := json.Marshal(in)
	r, _ := http.NewRequest("POST", x.srv.URL+"/api/"+name, bytes.NewReader(b))
	r.Header.Set("X-Sshlink", x.token)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		x.t.Fatal(err)
	}
	defer res.Body.Close()
	var out bytes.Buffer
	out.ReadFrom(res.Body)
	return out.String(), res.StatusCode == 200
}

func (x *screen) must(name string, in any) string {
	x.t.Helper()
	out, ok := x.call(name, in)
	if !ok {
		x.t.Fatal(name, out)
	}
	return out
}

// until waits for the pairing to reach a phase, as the page does.
func (x *screen) until(phase string) job {
	x.t.Helper()
	for range 200 {
		var v struct{ Job *job }
		json.Unmarshal([]byte(x.must("state", nil)), &v)
		if v.Job != nil && v.Job.Phase == phase {
			return *v.Job
		}
		if v.Job != nil && v.Job.Phase == "failed" {
			x.t.Fatal("failed: ", v.Job.Message)
		}
		time.Sleep(25 * time.Millisecond)
	}
	x.t.Fatal("never reached ", phase)
	return job{}
}

// sshServer only shows a host key, which is all that pairing asks for.
func sshServer(t *testing.T) int {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	c := &ssh.ServerConfig{NoClientAuth: false, PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, os.ErrPermission }}
	c.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			n, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { ssh.NewServerConn(n, c); n.Close() }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestScreenRefusesStrangers(t *testing.T) {
	x := newScreen(t, 1)
	ticket := x.a.ticket
	if code, b := x.raw("GET", "/", "", nil); code != 200 || strings.Contains(b, ticket) {
		t.Error("page:", code)
	}
	x.login()
	if code, _ := x.raw("POST", "/api/login", ticket, nil); code != 403 {
		t.Error("the link worked twice")
	}
	if code, _ := x.raw("POST", "/api/login", "", func(r *http.Request) { r.Header["X-Sshlink"] = []string{""} }); code != 403 {
		t.Error("an empty ticket works after the real one is used")
	}
	for name, c := range map[string]struct {
		method, key string
		f           func(*http.Request)
	}{
		"no secret":             {"POST", "", nil},
		"wrong secret":          {"POST", strings.Repeat("0", 64), nil},
		"used ticket":           {"POST", ticket, nil},
		"plain link":            {"GET", x.token, nil},
		"name that points here": {"POST", x.token, func(r *http.Request) { r.Host = "evil.example" }},
		"localhost by name":     {"POST", x.token, func(r *http.Request) { r.Host = strings.Replace(x.a.host, "127.0.0.1", "localhost", 1) }},
		"other web page":        {"POST", x.token, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }},
		"other local page":      {"POST", x.token, func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:1") }},
		"sandboxed page":        {"POST", x.token, func(r *http.Request) { r.Header.Set("Origin", "null") }},
		"asking first":          {"OPTIONS", "", func(r *http.Request) { r.Header.Set("Access-Control-Request-Headers", "x-sshlink") }},
	} {
		if code, b := x.raw(c.method, "/api/state", c.key, c.f); code != 403 || strings.Contains(b, "peers") {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	if _, ok := x.call("state", nil); !ok {
		t.Error("the real window is refused")
	}
	if code, _ := x.raw("POST", "/api/state", x.token, func(r *http.Request) {
		r.Body = http.NoBody
		r.ContentLength = 0
		r.URL.Path = "/api/x/state"
	}); code != 404 {
		t.Error("odd path accepted", code)
	}
}

// Two computers pair with clicks only.
func TestPairWithClicks(t *testing.T) {
	a, b := newScreen(t, sshServer(t)), newScreen(t, sshServer(t))
	a.login()
	b.login()
	if out, ok := a.call("listen", map[string]any{}); ok || !strings.Contains(out, "no login key") {
		t.Error("paired without a key:", out)
	}
	for _, x := range []*screen{a, b} {
		x.must("check", nil)
		x.must("key", map[string]any{"passphrase": false})
	}
	b.must("listen", map[string]any{})
	if out, ok := b.call("listen", map[string]any{}); ok {
		t.Error("two pairings at once:", out)
	}
	j := b.until("code")
	if out, ok := a.call("answer", map[string]any{"yes": true}); ok {
		t.Error("an answer before the question:", out)
	}
	a.must("pair", map[string]any{"address": j.Address[0], "code": j.Code[:3] + " " + j.Code[3:]})
	q := a.until("asking").Question
	if !q.WeGo || !q.TheyCome || !strings.HasPrefix(q.HostKey, "SHA256:") || !strings.HasPrefix(q.LoginKey, "SHA256:") {
		t.Errorf("%+v", q)
	}
	if st, _ := a.a.s.Read(); len(st.Peers) != 0 {
		t.Error("saved before the yes")
	}
	a.must("answer", map[string]any{"yes": true, "name": "Old Laptop\nProxyCommand x"})
	b.until("asking")
	b.must("answer", map[string]any{"yes": true})
	a.until("done")
	b.until("done")
	st, _ := a.a.s.Read()
	if len(st.Peers) != 1 || st.Peers[0].Agents {
		t.Fatalf("%+v", st.Peers)
	}
	name := st.Peers[0].Alias
	if name != "old-laptop-proxycommand-x" {
		t.Errorf("called %q", name)
	}
	a.must("connect", map[string]any{"name": name})
	for _, bad := range []string{"", "x; touch /tmp/x", "-oProxyCommand=x", "$(id)"} {
		if _, ok := a.call("connect", map[string]any{"name": bad}); ok {
			t.Errorf("connects to %q", bad)
		}
	}
	if len(a.opened) != 1 || a.opened[0] != "connect "+name {
		t.Errorf("terminal got %q", a.opened)
	}
	a.must("agent", map[string]any{"name": name, "allow": true})
	if out, err := agentAnswer(a.a.s, name); err != nil || out.Command == "" {
		t.Error("MCP:", err)
	}
	a.must("remove", map[string]any{"name": name})
	if st, _ := a.a.s.Read(); len(st.Peers) != 0 {
		t.Error("still there")
	}
}

func TestCancelAndNo(t *testing.T) {
	port := sshServer(t)
	a, b := newScreen(t, port), newScreen(t, port)
	for _, x := range []*screen{a, b} {
		x.login()
		x.must("key", map[string]any{"passphrase": false})
	}
	// Cancel while the code shows: the code is dead and the port is closed.
	b.must("listen", map[string]any{})
	j := b.until("code")
	b.must("cancel", nil)
	time.Sleep(50 * time.Millisecond)
	if c, err := net.Dial("tcp", j.Address[0]); err == nil {
		c.Close()
		t.Error("still listening after cancel")
	}
	// Cancel while the question shows counts as no, on both sides.
	b.must("listen", map[string]any{})
	j = b.until("code")
	a.must("pair", map[string]any{"address": j.Address[0], "code": j.Code})
	a.until("asking")
	b.until("asking")
	b.must("cancel", nil)
	a.must("answer", map[string]any{"yes": true})
	time.Sleep(300 * time.Millisecond)
	for _, x := range []*screen{a, b} {
		if st, _ := x.a.s.Read(); len(st.Peers) != 0 {
			t.Error("saved after cancel")
		}
	}
	for _, bad := range []map[string]any{{"address": "-x", "code": "123456"}, {"address": "1.2.3.4:99999", "code": "123456"}, {"address": "1.2.3.4", "code": "12"}} {
		if _, ok := a.call("pair", bad); ok {
			t.Errorf("accepted %v", bad)
		}
	}
}

// The file for the Claude desktop app is a zip with a program that runs.
func TestBundle(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x.mcpb")
	if err := writeBundle(f); err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	if len(z.File) != 2 || z.File[1].Mode().Perm() != 0o755 {
		t.Error("wrong contents")
	}
	r, _ := z.File[0].Open()
	var m struct {
		Server struct {
			Entry  string                   `json:"entry_point"`
			Config struct{ Command string } `json:"mcp_config"`
		}
	}
	if err := json.NewDecoder(r).Decode(&m); err != nil || m.Server.Entry != z.File[1].Name || m.Server.Config.Command != "${__dirname}/"+z.File[1].Name {
		t.Errorf("%+v %v", m, err)
	}
}

func TestShellQuote(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	for _, s := range []string{"a b", "it's", "$(id)", "`id`", "a\nb", `"\`} {
		if b, _ := exec.Command("sh", "-c", "printf %s "+shellQuote(s)).Output(); string(b) != s {
			t.Errorf("%q became %q", s, b)
		}
	}
}
