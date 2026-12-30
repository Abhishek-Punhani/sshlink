package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/Abhishek-Punhani/sshlink/internal/discover"
	"github.com/Abhishek-Punhani/sshlink/internal/names"
	"github.com/Abhishek-Punhani/sshlink/internal/pair"
	"github.com/Abhishek-Punhani/sshlink/internal/sshserver"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

//go:embed ui/index.html
var page []byte

// app is the screen with buttons. It is a small web server that only this
// computer can reach, and only with a secret that the window gets at the start.
//
// Three kinds of strangers could try to use it: another user on this computer,
// a web page open in the browser, and a web page that points its own name at
// 127.0.0.1. The secret stops the first, the special header the second, and the
// check of the Host line the third.
type app struct {
	s        *store.Store
	terminal func(args ...string) error
	open     func(string) error
	sshPort  int
	iface    string
	bind     string

	mu       sync.Mutex
	host     string // the only Host line we answer to
	ticket   string // works once, to get the token
	token    string
	lastSeen time.Time
	server   bool
	job      *job
	alive    map[string]string
	adding   *prepared
	lookNow  chan struct{}

	tun  *tunnels
	work *work
}

// job is one pairing in progress. There is never more than one.
type job struct {
	Phase    string    `json:"phase"` // working, code, asking, done, failed
	Code     string    `json:"code,omitempty"`
	Ends     time.Time `json:"ends,omitzero"`
	Address  []string  `json:"address,omitempty"`
	Question *question `json:"question,omitempty"`
	Message  string    `json:"message,omitempty"`

	cancel context.CancelFunc
	answer chan reply
}

type reply struct {
	Yes  bool   `json:"yes"`
	Name string `json:"name"` // what the user calls the other computer
}

type question struct {
	Name     string `json:"name"`
	Alias    string `json:"alias"`
	OS       string `json:"os"`
	User     string `json:"user"`
	Address  string `json:"address"`
	WeGo     bool   `json:"we_go"`
	TheyCome bool   `json:"they_come"`
	Me       string `json:"me"`
	HostKey  string `json:"host_key,omitempty"`
	LoginKey string `json:"login_key"`
	Replaces string `json:"replaces,omitempty"`
}

func secret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func newApp(s *store.Store, host string) *app {
	a := &app{s: s, host: host, ticket: secret(), sshPort: 22, lastSeen: time.Now(), open: openFile, alive: map[string]string{}, lookNow: make(chan struct{}, 1)}
	a.tun = newTunnels(s, func() {})
	a.work = &work{s: s, changed: func() {}}
	a.terminal = func(args ...string) error { return openTerminal(s, args...) }
	return a
}

func cmdApp(s *store.Store, args []string, stdin io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("app", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	window := fs.Bool("window", false, "")
	sshPort := fs.Int("ssh-port", 22, "")
	iface := fs.String("interface", "", "")
	bind := fs.String("bind", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	a := newApp(s, ln.Addr().String())
	a.sshPort, a.iface, a.bind = *sshPort, *iface, *bind
	srv := &http.Server{Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	// The part after # is never sent over a connection. It works once.
	url := "http://" + a.host + "/#" + a.ticket
	if *window {
		// The Mac app starts us, reads this line, and owns our stdin: when the
		// app ends, however it ends, stdin closes and we end too.
		fmt.Fprintln(out, url)
		go func() { io.Copy(io.Discard, stdin); srv.Close() }()
	} else {
		if err := openWindow(url); err != nil {
			return fmt.Errorf("could not open the browser: %w", err)
		}
		fmt.Fprintln(out, "sshlink is open in your browser. It stops by itself after the page is closed.")
		go func() {
			for range time.Tick(20 * time.Second) {
				a.mu.Lock()
				idle := time.Since(a.lastSeen) > 5*time.Minute // hidden tabs ask rarely
				a.mu.Unlock()
				if idle && !a.busy() {
					srv.Close()
				}
			}
		}()
	}
	go a.watch()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	go func() { <-ctx.Done(); srv.Close() }()
	defer a.work.stopAll()
	defer a.tun.endAll()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	a.stopJob()
	return nil
}

// busy: a transfer runs. An open port alone does not keep a closed window alive.
func (a *app) busy() bool {
	return slices.ContainsFunc(a.work.list(), func(t task) bool { return t.state == "running" })
}

func (a *app) handler() http.Handler {
	api := map[string]func([]byte) (any, error){
		"state": a.state, "check": a.check, "key": a.makeKey, "listen": a.listen, "search": a.search, "pair": a.pairWith,
		"answer": a.answerJob, "cancel": func([]byte) (any, error) { a.stopJob(); return nil, nil },
		"connect": a.connect, "remove": a.remove, "agent": a.agent, "mcp": a.mcp,
		"addcheck": a.addCheck, "addsave": a.addSave, "port": a.port, "copy": a.copy, "clipboard": a.clipboard, "stop": a.stopTask, "pick": a.pick, "setup": a.setup,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if r.Host != a.host {
			http.Error(w, "wrong address", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/" && r.Method == http.MethodGet {
			h.Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page) // holds nothing private
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+a.host {
			http.Error(w, "wrong origin", http.StatusForbidden)
			return
		}
		// A page from elsewhere cannot send this header without asking us first,
		// and we never say yes.
		if r.Method != http.MethodPost || r.Header.Get("X-Sshlink") == "" {
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			http.Error(w, "too long", http.StatusRequestEntityTooLarge)
			return
		}
		key := r.Header.Get("X-Sshlink")
		if r.URL.Path == "/api/login" {
			tok, ok := a.login(key)
			if !ok {
				http.Error(w, "this link was already used", http.StatusForbidden)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"token": tok})
			return
		}
		a.mu.Lock()
		ok := a.token != "" && subtle.ConstantTimeCompare([]byte(key), []byte(a.token)) == 1
		if ok {
			a.lastSeen = time.Now()
		}
		a.mu.Unlock()
		if !ok {
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		f := api[filepath.Base(r.URL.Path)]
		if f == nil || r.URL.Path != "/api/"+filepath.Base(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		h.Set("Content-Type", "application/json")
		v, err := f(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			v = map[string]string{"error": err.Error()}
		}
		json.NewEncoder(w).Encode(v)
	})
}

func (a *app) login(ticket string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ticket == "" || subtle.ConstantTimeCompare([]byte(ticket), []byte(a.ticket)) != 1 {
		return "", false
	}
	a.ticket, a.token, a.lastSeen = "", secret(), time.Now()
	return a.token, true
}

func read[T any](b []byte) (v T, err error) {
	if err = json.Unmarshal(b, &v); err != nil {
		err = errors.New("bad request")
	}
	return v, err
}

type peerView struct {
	Alias   string `json:"alias"`
	Name    string `json:"name"`
	OS      string `json:"os"`
	User    string `json:"user"`
	Address string `json:"address"`
	WeGo    bool   `json:"we_go"`
	TheyGo  bool   `json:"they_come"`
	Agents  bool   `json:"agents"`

	Kind  string     `json:"kind"`
	Where string     `json:"where"`
	Jump  string     `json:"jump,omitempty"`
	Alive string     `json:"alive"`
	Ports []portView `json:"ports"`
}

func (a *app) state([]byte) (any, error) {
	st, err := a.s.Read()
	if err != nil {
		return nil, err
	}
	peers := []peerView{}
	for _, p := range st.Peers {
		peers = append(peers, peerView{Alias: p.Alias, Name: p.Name, OS: p.OS, User: p.User, Address: p.Address, WeGo: p.CanConnect, TheyGo: p.LetIn && a.s.HasLine(p), Agents: p.Agents,
			Kind: p.Kind, Where: where(p), Jump: p.Jump, Ports: a.portViews(p)})
	}
	tasks := a.taskViews()
	_, err = os.Stat(a.s.KeyPath())
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range peers {
		peers[i].Alive = a.alive[peers[i].Alias]
	}
	var j *job
	if a.job != nil {
		c := *a.job
		j = &c
	}
	return map[string]any{"name": names.Display(shortHostname()), "has_key": err == nil, "server": a.server,
		"how": sshserver.HowToTurnOn(runtime.GOOS), "peers": peers, "job": j, "tasks": tasks}, nil
}

// check runs when the window opens and on "Check again": it finishes a change
// that was cut off and looks whether the SSH server runs.
func (a *app) check([]byte) (any, error) {
	if _, err := a.s.Repair(); err != nil {
		return nil, err
	}
	_, err := sshserver.HostKey(a.sshPort)
	a.mu.Lock()
	a.server = err == nil
	a.mu.Unlock()
	return nil, nil
}

func (a *app) makeKey(b []byte) (any, error) {
	in, err := read[struct {
		Passphrase bool `json:"passphrase"`
	}](b)
	if err != nil {
		return nil, err
	}
	if in.Passphrase {
		return nil, a.terminal("key") // typed into ssh-keygen, never into our page
	}
	if _, err := a.s.DeviceID(); err != nil { // makes the folder
		return nil, err
	}
	_, err = loginKey(a.s, true, io.Discard)
	return nil, err
}

// begin starts a job and gives f what it needs. f runs on its own.
func (a *app) begin(oneWay bool, f func(ctx context.Context, me pair.Info, j *job) (*pair.Result, error)) error {
	if _, err := os.Stat(a.s.KeyPath()); err != nil {
		return errors.New("this computer has no login key yet")
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &job{Phase: "working", cancel: cancel, answer: make(chan reply, 1)}
	a.mu.Lock()
	if a.job != nil && a.job.Phase != "done" && a.job.Phase != "failed" {
		a.mu.Unlock()
		cancel()
		return errors.New("a pairing is already running")
	}
	a.job = j
	a.mu.Unlock()
	go func() {
		defer cancel()
		host := shortHostname()
		me, err := describe(a.s, pairOptions{name: host, sshPort: a.sshPort, outgoingOnly: oneWay}, host, io.Discard)
		var res *pair.Result
		if err == nil {
			res, err = f(ctx, me, j)
		}
		a.set(j, func() {
			j.Code, j.Question, j.Address = "", nil, nil
			switch {
			case err != nil:
				j.Phase, j.Message = "failed", err.Error()
			case !res.PeerDone:
				j.Phase, j.Message = "done", "Saved here, but the other computer did not report that it finished. If this computer is missing there, pair again."
			default:
				j.Phase, j.Message = "done", "Paired with "+res.Peer.Name+"."
			}
		})
	}()
	return nil
}

func (a *app) set(j *job, f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f()
}

func (a *app) stopJob() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.job != nil {
		a.job.cancel()
		a.job = nil
	}
}

func (a *app) hooks(ctx context.Context, me pair.Info, j *job) pair.Hooks {
	called := ""
	return pair.Hooks{
		Approve: func(p pair.Info, addr string) bool {
			q := &question{Name: p.Name, Alias: names.Alias(p.Name), OS: p.OS, User: p.User, Address: addr, WeGo: p.LetsIn(), TheyCome: me.LetsIn(),
				Me: me.User, LoginKey: names.Fingerprint(p.LoginKey)}
			if p.LetsIn() {
				q.HostKey = names.Fingerprint(p.HostKeys[0])
			}
			if st, err := a.s.Read(); err == nil {
				for _, old := range st.Peers {
					if old.ID == p.ID {
						q.Replaces = old.Alias
					}
				}
			}
			a.set(j, func() { j.Phase, j.Question, j.Code = "asking", q, "" })
			var r reply
			select {
			case r = <-j.answer:
			case <-ctx.Done():
			case <-time.After(pair.ApproveWait):
			}
			a.set(j, func() { j.Phase, j.Question = "working", nil })
			called = r.Name
			return r.Yes
		},
		Save: func(p pair.Info, addr string) error {
			if ctx.Err() != nil {
				return pair.ErrStopped
			}
			return save(a.s, me, called)(p, addr)
		},
	}
}

type oneWay struct {
	OneWay bool `json:"one_way"`
}

func (a *app) listen(b []byte) (any, error) {
	in, err := read[oneWay](b)
	if err != nil {
		return nil, err
	}
	return nil, a.begin(in.OneWay, func(ctx context.Context, me pair.Info, j *job) (*pair.Result, error) {
		ln, err := net.Listen("tcp", net.JoinHostPort(a.bind, strconv.Itoa(defaultPort)))
		if err != nil {
			if ln, err = net.Listen("tcp", net.JoinHostPort(a.bind, "0")); err != nil {
				return nil, err
			}
		}
		defer ln.Close()
		go func() { <-ctx.Done(); ln.Close() }()
		code, err := pair.NewCode()
		if err != nil {
			return nil, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ann, stop := context.WithCancel(ctx)
		defer stop()
		discover.Announce(ann, a.iface, secret()[:16], me.Name, me.OS, port) // the address is shown as well
		addrs := addresses(port)
		if a.bind != "" {
			addrs = []string{ln.Addr().String()}
		}
		a.set(j, func() { j.Phase, j.Code, j.Ends, j.Address = "code", code, time.Now().Add(pair.CodeLife), addrs })
		h := a.hooks(ctx, me, j)
		ask := h.Approve
		h.Approve = func(p pair.Info, addr string) bool { stop(); return ask(p, addr) }
		return pair.Listen(ln, code, me, h)
	})
}

func (a *app) search([]byte) (any, error) {
	found, err := discover.Search(context.Background(), a.iface, 2*time.Second)
	if err != nil {
		return nil, err
	}
	type item struct {
		Name    string `json:"name"`
		OS      string `json:"os"`
		Address string `json:"address"`
	}
	out := []item{}
	for _, f := range found {
		out = append(out, item{f.Name, f.OS, f.Addr.String()})
	}
	return out, nil
}

func (a *app) pairWith(b []byte) (any, error) {
	in, err := read[struct {
		oneWay
		Address string `json:"address"`
		Code    string `json:"code"`
	}](b)
	if err != nil {
		return nil, err
	}
	code, err := pair.CleanCode(in.Code)
	if err != nil {
		return nil, err
	}
	target, err := pairTarget(in.Address)
	if err != nil {
		return nil, err
	}
	return nil, a.begin(in.OneWay, func(ctx context.Context, me pair.Info, j *job) (*pair.Result, error) {
		return pair.Dial(target, code, me, a.hooks(ctx, me, j))
	})
}

func (a *app) answerJob(b []byte) (any, error) {
	in, err := read[reply](b)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.job == nil || a.job.Phase != "asking" {
		return nil, errors.New("there is nothing to answer")
	}
	select {
	case a.job.answer <- in:
	default:
	}
	return nil, nil
}

func (a *app) peer(b []byte) (*store.Peer, bool, error) {
	in, err := read[struct {
		Name  string `json:"name"`
		Allow bool   `json:"allow"`
	}](b)
	if err != nil {
		return nil, false, err
	}
	st, err := a.s.Read()
	if err != nil {
		return nil, false, err
	}
	p := st.Find(in.Name)
	if p == nil {
		return nil, false, errors.New("no such computer")
	}
	return p, in.Allow, nil
}

func (a *app) connect(b []byte) (any, error) {
	p, _, err := a.peer(b)
	if err != nil {
		return nil, err
	}
	if !p.CanConnect {
		return nil, errors.New("that computer does not accept logins from here")
	}
	return nil, a.terminal("connect", p.Alias)
}

func (a *app) remove(b []byte) (any, error) {
	p, _, err := a.peer(b)
	if err != nil {
		return nil, err
	}
	a.tun.endFor(p.Alias)
	warn, err := a.s.Remove(p.Alias)
	return map[string]any{"warnings": warn}, err
}

func (a *app) agent(b []byte) (any, error) {
	p, allow, err := a.peer(b)
	if err != nil {
		return nil, err
	}
	if allow && !p.CanConnect {
		return nil, errors.New("that computer does not accept logins from here")
	}
	return nil, a.s.Update(p.Alias, func(p *store.Peer) { p.Agents = allow })
}

func (a *app) mcp(b []byte) (any, error) {
	in, err := read[struct {
		To string `json:"to"`
	}](b)
	if err != nil {
		return nil, err
	}
	switch in.To {
	case "code":
		return nil, addToCodingTool()
	case "desktop":
		dir, err := os.MkdirTemp("", "sshlink-")
		if err != nil {
			return nil, err
		}
		f := filepath.Join(dir, "sshlink.mcpb")
		if err := writeBundle(f); err != nil {
			return nil, err
		}
		if err := a.open(f); err != nil {
			return nil, errors.New("no app opened the file; is the desktop AI app installed?")
		}
		return nil, nil
	}
	return nil, errors.New("bad request")
}
