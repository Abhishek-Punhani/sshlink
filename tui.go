package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Abhishek-Punhani/sshlink/internal/files"
	"github.com/Abhishek-Punhani/sshlink/internal/names"
	_ "github.com/Abhishek-Punhani/sshlink/internal/quiet"
	"github.com/Abhishek-Punhani/sshlink/internal/server"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

// The full-screen view: computers on the left, everything about one of them on
// the right.

type task struct {
	id     int
	alias  string
	title  string
	pr     *files.Progress
	m      meter
	rate   string
	state  string // running, done, failed
	text   string
	cancel context.CancelFunc
}

// work runs transfers in the background. The window and the terminal share it.
type work struct {
	s       *store.Store
	changed func()
	mu      sync.Mutex
	next    int
	tasks   []*task
	wg      sync.WaitGroup
}

func (w *work) start(alias, title string, f func(context.Context, *files.Progress) (string, error)) {
	ctx, cancel := context.WithCancel(context.Background())
	w.mu.Lock()
	w.next++
	t := &task{id: w.next, alias: alias, title: title, pr: &files.Progress{}, state: "running", cancel: cancel}
	w.tasks = append(w.tasks, t)
	if len(w.tasks) > 30 {
		i := slices.IndexFunc(w.tasks, func(t *task) bool { return t.state != "running" })
		if i >= 0 {
			w.tasks = slices.Delete(w.tasks, i, i+1)
		}
	}
	w.wg.Add(1)
	w.mu.Unlock()
	go func() {
		defer w.wg.Done()
		text, err := f(ctx, t.pr)
		w.mu.Lock()
		t.state, t.text = "done", text
		if err != nil {
			t.state, t.text = "failed", err.Error()
		}
		if ctx.Err() != nil {
			t.state, t.text = "failed", "Stopped. Start it again and it goes on where it was."
		}
		w.mu.Unlock()
		cancel()
		w.changed()
	}()
}

func (w *work) list() []task {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []task
	for _, t := range w.tasks {
		if t.state == "running" {
			t.rate = t.m.rate(t.pr.Done.Load(), t.pr.Total.Load())
		}
		out = append(out, *t)
	}
	return out
}

func (w *work) stop(id int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i, t := range w.tasks {
		if t.id == id {
			if t.state == "running" {
				t.cancel()
			} else {
				w.tasks = slices.Delete(w.tasks, i, i+1)
			}
			return
		}
	}
}

func (w *work) stopAll() {
	w.mu.Lock()
	for _, t := range w.tasks {
		t.cancel()
	}
	w.mu.Unlock()
	w.wg.Wait()
}

// copyFiles is send or get with a result in words.
func (w *work) copyFiles(p store.Peer, sending bool, paths []string, dir string) {
	what := filepath.Base(paths[0])
	if len(paths) > 1 {
		what = count(len(paths), "item")
	}
	title, f := "Getting "+what, get
	if sending {
		title, f = "Sending "+what, send
	}
	w.start(p.Alias, files.Clean(title), func(ctx context.Context, pr *files.Progress) (string, error) {
		sm, err := f(ctx, w.s, p, paths, dir, pr, false)
		if err != nil {
			return "", err
		}
		t := summary(sm)
		if len(sm.Problems) > 0 {
			t += fmt.Sprintf(" %d not copied, first: %s", len(sm.Problems), sm.Problems[0])
		}
		return t, nil
	})
}

func (w *work) clipboard(p store.Peer, sending bool) {
	title := "Getting the clipboard"
	if sending {
		title = "Sending the clipboard"
	}
	w.start(p.Alias, title, func(ctx context.Context, pr *files.Progress) (string, error) {
		return clipboard(ctx, w.s, p, sending, pr, false)
	})
}

// alive asks only whether something listens there.
func alive(p store.Peer) string {
	if !p.CanConnect {
		return ""
	}
	if p.Kind == server.GCloud || p.Jump != "" {
		return "unknown"
	}
	for _, h := range []string{p.Address, p.Hostname + ".local"} {
		if h == ".local" {
			continue
		}
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(h, strconv.Itoa(p.Port)), 2*time.Second); err == nil {
			c.Close()
			return "on"
		}
	}
	return "off"
}

// ---- the screen

type (
	tickMsg     time.Time
	wakeMsg     struct{}
	aliveMsg    struct{ alias, state string }
	checkMsg    struct{}
	saidMsg     struct{ text, kind string }
	preparedMsg struct {
		pr  *prepared
		err error
	}
)

type tui struct {
	s      *store.Store
	tun    *tunnels
	work   *work
	peers  []store.Peer
	alive  map[string]string
	sel    int
	w, h   int
	frame  int
	born   time.Time
	mode   string // "", input, confirm, help, busy
	ask    string // title of the question
	hint   string
	body   string
	text   []rune
	then   func(string) tea.Cmd
	said   string
	kind   string
	saidAt time.Time
}

var (
	cGreen = lipgloss.Color("79")
	cBlue  = lipgloss.Color("75")
	cSoft  = lipgloss.Color("245")
	cLine  = lipgloss.Color("238")
	cWarn  = lipgloss.Color("221")
	cBad   = lipgloss.Color("210")
	stGood = lipgloss.NewStyle().Foreground(cGreen).Bold(true)
	stBlue = lipgloss.NewStyle().Foreground(cBlue).Bold(true)
	stSoft = lipgloss.NewStyle().Foreground(cSoft)
	stWarn = lipgloss.NewStyle().Foreground(cWarn).Bold(true)
	stBad  = lipgloss.NewStyle().Foreground(cBad).Bold(true)
	stBold = lipgloss.NewStyle().Bold(true)
	stSel  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("231")).Background(lipgloss.Color("29"))
	stKey  = lipgloss.NewStyle().Foreground(cGreen).Bold(true)
	pane   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(0, 1)
)

func cmdScreen(s *store.Store) error {
	m := &tui{s: s, alive: map[string]string{}, born: time.Now(), w: 80, h: 24}
	var prog *tea.Program
	wake := func() { go prog.Send(wakeMsg{}) }
	m.tun = newTunnels(s, wake)
	m.work = &work{s: s, changed: wake}
	m.load()
	prog = tea.NewProgram(m, tea.WithAltScreen())
	_, err := prog.Run()
	m.tun.endAll()
	m.work.stopAll()
	return err
}

func (m *tui) load() {
	st, err := m.s.Read()
	if err != nil {
		m.say(err.Error(), "bad")
		return
	}
	m.peers = st.Peers
	m.sel = max(0, min(m.sel, len(m.peers)-1))
}

func (m *tui) say(text, kind string) { m.said, m.kind, m.saidAt = text, kind, time.Now() }

func (m *tui) cur() *store.Peer {
	if len(m.peers) == 0 {
		return nil
	}
	return &m.peers[m.sel]
}

func (m *tui) Init() tea.Cmd { return tea.Batch(m.tick(), m.check()) }

// tick is quick only while something moves.
func (m *tui) tick() tea.Cmd {
	d := 700 * time.Millisecond
	if m.busy() || time.Since(m.born) < 4*time.Second {
		d = 90 * time.Millisecond
	}
	return tea.Tick(d, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m *tui) busy() bool {
	if m.mode == "busy" {
		return true
	}
	for _, t := range m.work.list() {
		if t.state == "running" {
			return true
		}
	}
	for _, t := range m.tun.list() {
		if t.State != "failed" {
			return true
		}
	}
	return false
}

func (m *tui) check() tea.Cmd {
	cmds := []tea.Cmd{tea.Tick(15*time.Second, func(time.Time) tea.Msg { return checkMsg{} })}
	for _, p := range m.peers {
		cmds = append(cmds, func() tea.Msg { return aliveMsg{p.Alias, alive(p)} })
	}
	return tea.Batch(cmds...)
}

func (m *tui) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch x := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = x.Width, x.Height
	case tickMsg:
		m.frame++
		return m, m.tick()
	case checkMsg:
		m.load()
		return m, m.check()
	case aliveMsg:
		m.alive[x.alias] = x.state
	case saidMsg:
		m.load()
		m.say(x.text, x.kind)
		if m.mode == "busy" {
			m.mode = ""
		}
	case preparedMsg:
		m.mode = ""
		if x.err != nil {
			m.say(x.err.Error(), "bad")
			return m, nil
		}
		m.confirmAdd(x.pr)
	case tea.KeyMsg:
		return m, m.key(x)
	}
	return m, nil
}

func (m *tui) input(title, hint, start string, then func(string) tea.Cmd) {
	m.mode, m.ask, m.hint, m.text, m.then = "input", title, hint, []rune(start), then
}

func (m *tui) confirm(title, body string, then func() tea.Cmd) {
	m.mode, m.ask, m.body, m.then = "confirm", title, body, func(string) tea.Cmd { return then() }
}

// run gives the whole terminal to another command and comes back afterwards.
func (m *tui) run(args ...string) tea.Cmd {
	exe, err := os.Executable()
	if err != nil {
		m.say(err.Error(), "bad")
		return nil
	}
	c := exec.Command(exe, args...)
	if runtime.GOOS != "windows" {
		line := shellQuote(exe)
		for _, a := range args {
			line += " " + shellQuote(a)
		}
		c = exec.Command("sh", "-c", "clear; "+line+` || { printf '\nPress Enter to go back. '; read x; }`)
	}
	return tea.ExecProcess(c, func(err error) tea.Msg {
		if err != nil {
			return saidMsg{"That did not work: " + err.Error(), "bad"}
		}
		return saidMsg{"", ""}
	})
}

func (m *tui) key(k tea.KeyMsg) tea.Cmd {
	s := k.String()
	if s == "ctrl+c" {
		return tea.Quit
	}
	switch m.mode {
	case "help":
		m.mode = ""
		return nil
	case "busy":
		return nil
	case "confirm":
		switch s {
		case "y":
			m.mode = ""
			return m.then("")
		case "n", "esc", "q":
			m.mode = ""
		}
		return nil
	case "input":
		switch k.Type {
		case tea.KeyEsc:
			m.mode = ""
		case tea.KeyEnter:
			v := strings.TrimSpace(string(m.text))
			if v == "" {
				return nil
			}
			m.mode = ""
			return m.then(v)
		case tea.KeyBackspace:
			if len(m.text) > 0 {
				m.text = m.text[:len(m.text)-1]
			}
		case tea.KeyCtrlU:
			m.text = nil
		case tea.KeyRunes, tea.KeySpace:
			for _, r := range k.Runes {
				if r == '\n' || r == '\r' || r == '\t' {
					r = ' '
				}
				if r >= 32 && r != 127 && len(m.text) < 4096 {
					m.text = append(m.text, r)
				}
			}
		}
		return nil
	}

	switch s {
	case "q", "esc":
		n := 0
		for _, t := range m.tun.list() {
			if t.State != "failed" {
				n++
			}
		}
		for _, t := range m.work.list() {
			if t.state == "running" {
				n++
			}
		}
		if n > 0 {
			m.confirm("Quit?", "Open ports and running transfers end with sshlink.", func() tea.Cmd { return tea.Quit })
			return nil
		}
		return tea.Quit
	case "up", "k":
		m.sel = max(0, m.sel-1)
		return nil
	case "down", "j":
		m.sel = max(0, min(len(m.peers)-1, m.sel+1))
		return nil
	case "?":
		m.mode = "help"
		return nil
	case "a":
		m.input("Add a server", "Paste the command you use, like: ssh -i key.pem ubuntu@203.0.113.7  or  gcloud compute ssh ...", "", func(v string) tea.Cmd {
			sv, err := server.Parse(v)
			if err != nil {
				m.say(err.Error(), "bad")
				return nil
			}
			m.mode, m.ask = "busy", "Asking the server who it is"
			return func() tea.Msg { pr, err := prepare(m.s, sv); return preparedMsg{pr, err} }
		})
		return nil
	case "p":
		return m.run("pair")
	case "l":
		return m.run("listen")
	}
	p := m.cur()
	if p == nil {
		return nil
	}
	c := *p
	if strings.Contains(" enter o f s g v b A ", " "+s+" ") && !c.CanConnect {
		m.say("You cannot log in to "+c.Alias+" from here.", "warn")
		return nil
	}
	switch s {
	case "enter":
		return m.run("connect", c.Alias)
	case "o":
		if err := openTerminal(m.s, "connect", c.Alias); err != nil {
			m.say(err.Error(), "bad")
		}
	case "f":
		m.input("Open a port of "+c.Alias+" here", "8080, or 8080:3000 (its port 3000 as 8080 here), or 5432:db:5432. Start with - for the other way", "", func(v string) tea.Cmd {
			rev := strings.HasPrefix(v, "-")
			f, err := server.ParseForward(strings.TrimSpace(strings.TrimPrefix(v, "-")), rev)
			if err == nil {
				err = m.tun.start(c, f, false)
			}
			if err == nil {
				err = saveForwards(m.s, c.Alias, []server.Forward{f})
			}
			if err != nil {
				m.say(err.Error(), "bad")
			}
			m.load()
			return nil
		})
	case "1", "2", "3", "4", "5", "6", "7", "8", "9":
		i := int(s[0] - '1')
		if rows := m.ports(c); i < len(rows) {
			if rows[i].State != "" && rows[i].State != "failed" {
				m.tun.end(c.Alias, rows[i].Rule)
			} else if err := m.tun.start(c, rows[i].Rule, false); err != nil {
				m.say(err.Error(), "bad")
			}
		}
	case "F":
		m.input("Take a port off the list", "The number in front of it", "", func(v string) tea.Cmd {
			n, _ := strconv.Atoi(v)
			rows := m.ports(c)
			if n < 1 || n > len(rows) {
				m.say("There is no port with that number.", "bad")
				return nil
			}
			m.tun.end(c.Alias, rows[n-1].Rule)
			if err := forgetForwards(m.s, c.Alias, []server.Forward{rows[n-1].Rule}); err != nil {
				m.say(err.Error(), "bad")
			}
			m.load()
			return nil
		})
	case "s":
		m.input("Send files to "+c.Alias, "Drag files into this window, or type a path. They land in Downloads there", "", func(v string) tea.Cmd {
			paths, err := server.Paths(v)
			if err != nil {
				m.say(err.Error(), "bad")
				return nil
			}
			for i := range paths {
				paths[i] = atHome(paths[i])
			}
			m.work.copyFiles(c, true, paths, "")
			return nil
		})
	case "g":
		m.input("Get files from "+c.Alias, "The path there, like ~/notes.txt or /var/log/syslog. It lands in Downloads here", "", func(v string) tea.Cmd {
			m.work.copyFiles(c, false, []string{v}, "")
			return nil
		})
	case "v":
		m.work.clipboard(c, true)
	case "b":
		m.work.clipboard(c, false)
	case "c":
		for _, t := range m.work.list() {
			if t.alias == c.Alias {
				m.work.stop(t.id)
			}
		}
	case "A":
		set := func(on bool) tea.Cmd {
			if err := m.s.Update(c.Alias, func(p *store.Peer) { p.Agents = on }); err != nil {
				m.say(err.Error(), "bad")
			}
			m.load()
			return nil
		}
		if c.Agents {
			return set(false)
		}
		m.confirm("Let AI apps connect to "+c.Alias+"?", "They log in with your own key and can do everything there that you can.", func() tea.Cmd { return set(true) })
	case "x":
		m.confirm("Remove "+c.Alias+"?", "This computer forgets it. "+removeHint(c), func() tea.Cmd {
			m.tun.endFor(c.Alias)
			w, err := m.s.Remove(c.Alias)
			m.load()
			if err != nil {
				m.say(err.Error(), "bad")
			} else {
				m.say(strings.Join(append([]string{"Removed."}, w...), " "), "good")
			}
			return nil
		})
	}
	return nil
}

func removeHint(p store.Peer) string {
	if p.Kind != "" {
		return "Nothing changes on the server, and your own key stays where it is."
	}
	return "Remove this computer over there too, or it stays trusted there."
}

func (m *tui) confirmAdd(pr *prepared) {
	body := where(pr.Peer) + "\n"
	if pr.Peer.Kind == server.GCloud {
		body += "\n" + googleWarning
	} else {
		body += "Its key: " + pr.Fingerprint + "\n\n" + knownText(pr.Known)
	}
	for _, n := range pr.Notes {
		body += "\n\nNote: " + n
	}
	m.confirm("Add this server?", body, func() tea.Cmd {
		m.input("What do you want to call it?", "A short name; you type it to connect", names.Alias(pr.Peer.Alias), func(v string) tea.Cmd {
			pr.Peer.Alias = v
			a, err := m.s.Add(pr.Peer)
			m.load()
			if err != nil {
				m.say(err.Error(), "bad")
				return nil
			}
			m.sel = slices.IndexFunc(m.peers, func(p store.Peer) bool { return p.Alias == a })
			m.say("Added "+a+". Press Enter to connect.", "good")
			p := *m.cur()
			return func() tea.Msg { return aliveMsg{p.Alias, alive(p)} }
		})
		return nil
	})
}

// ports lists saved rules and open ones once each.
func (m *tui) ports(p store.Peer) []tunnel { return ports(m.tun, p) }

func ports(t *tunnels, p store.Peer) []tunnel {
	var out []tunnel
	open := t.list()
	for _, f := range p.Forwards {
		x := tunnel{Alias: p.Alias, Rule: f}
		for _, o := range open {
			if o.Alias == p.Alias && o.Rule == f {
				x = o
			}
		}
		out = append(out, x)
	}
	for _, o := range open {
		if o.Alias == p.Alias && !slices.Contains(p.Forwards, o.Rule) {
			out = append(out, o)
		}
	}
	return out
}

func (m *tui) View() string {
	if m.w < 40 || m.h < 12 {
		return lipgloss.NewStyle().MaxWidth(m.w).MaxHeight(m.h).Render("Please make this\nwindow bigger.")
	}
	head := m.header()
	foot := m.footer()
	h := m.h - lipgloss.Height(head) - lipgloss.Height(foot) - 2
	left := min(max(m.w*32/100, 24), 38)
	var body string
	if m.w < 72 {
		n := min(len(m.peers)+2, h/3+1)
		body = lipgloss.JoinVertical(lipgloss.Left, m.box(m.list(m.w-4), m.w, n, false), m.box(m.right(m.w-4), m.w, h-n-2, true))
	} else {
		body = lipgloss.JoinHorizontal(lipgloss.Top, m.box(m.list(left-4), left, h, false), m.box(m.right(m.w-left-4), m.w-left, h, true))
	}
	return lipgloss.JoinVertical(lipgloss.Left, head, body, foot)
}

// box: w includes the frame, h does not. Text that is too long is cut, so that
// nothing can push the frame around.
func (m *tui) box(text string, w, h int, bright bool) string {
	c := cLine
	if bright {
		c = cGreen
	}
	l := strings.Split(text, "\n")
	if len(l) > h {
		l = append(l[:max(h-1, 0)], stSoft.Render("..."))
	}
	for i := range l {
		l[i] = lipgloss.NewStyle().MaxWidth(w - 4).Render(l[i])
	}
	return pane.BorderForeground(c).Width(w - 2).Height(h).Render(strings.Join(l, "\n"))
}

func (m *tui) header() string {
	sub := "your computers and servers, one key away"
	if m.h < 28 || m.w < 60 {
		return lipgloss.NewStyle().MaxWidth(m.w).Render(" " + stGood.Render("[]") + stSoft.Render("──") + stBlue.Render("[]") + " " + stBold.Render("sshlink") + "  " + stSoft.Render(sub))
	}
	var b strings.Builder
	shift := 0
	if time.Since(m.born) < 4*time.Second || m.busy() {
		shift = m.frame / 2
	}
	for i, l := range logo {
		var t strings.Builder
		for j, r := range l {
			if r == ' ' {
				t.WriteByte(' ')
				continue
			}
			t.WriteString(lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(strconv.Itoa(shades[(j/5+i+shift)%len(shades)]))).Render(string(r)))
		}
		b.WriteString(" " + t.String())
		if i == 3 {
			b.WriteString("   " + stSoft.Render(version))
		}
		b.WriteByte('\n')
	}
	return b.String() + "  " + stSoft.Render(sub)
}

func dot(state string, frame int) string {
	switch state {
	case "on":
		return stGood.Render("●")
	case "off":
		return stBad.Render("○")
	case "unknown":
		return stBlue.Render("◆")
	case "":
		return stSoft.Render("·")
	}
	return stSoft.Render(string([]rune("◐◓◑◒")[frame%4]))
}

func (m *tui) list(w int) string {
	if len(m.peers) == 0 {
		return stBold.Render("Nothing here yet") + "\n\n" + wrap("Press a to add a server with its ssh command, or p to pair one of your own computers.", w)
	}
	var out []string
	for i, p := range m.peers {
		st, ok := m.alive[p.Alias]
		if !ok && p.CanConnect {
			st = "checking"
		}
		name := p.Alias
		n := 0
		for _, t := range m.tun.list() {
			if t.Alias == p.Alias && t.State == "open" {
				n++
			}
		}
		if n > 0 {
			name += fmt.Sprintf(" ⇄%d", n)
		}
		line := " " + name + strings.Repeat(" ", max(0, w-3-lipgloss.Width(name)))
		if i == m.sel {
			line = stSel.Render(line)
		}
		out = append(out, dot(st, m.frame)+" "+line)
	}
	return strings.Join(out, "\n")
}

func wrap(s string, w int) string { return lipgloss.NewStyle().Width(max(w, 10)).Render(s) }

func (m *tui) right(w int) string {
	switch m.mode {
	case "input":
		t := string(m.text)
		cur := stGood.Render("█")
		if m.frame%2 == 1 {
			cur = " "
		}
		return stBold.Render(m.ask) + "\n\n" + wrap("> "+t+cur, w) + "\n\n" + stSoft.Render(wrap(m.hint, w)) + "\n\n" + keys("enter", "ok", "esc", "cancel", "ctrl+u", "clear")
	case "confirm":
		return stWarn.Render(m.ask) + "\n\n" + wrap(m.body, w) + "\n\n" + keys("y", "yes", "n", "no")
	case "busy":
		return stBold.Render(m.ask) + "\n\n" + m.wire(m.frame, w)
	case "help":
		return m.help()
	}
	p := m.cur()
	if p == nil {
		return m.wire(m.frame, w) + "\n\n" + m.help()
	}
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%s %s\n", stSoft.Render(fmt.Sprintf("%-10s", k)), v) }
	fmt.Fprintf(&b, "%s\n", stBold.Render(p.Alias))
	switch m.alive[p.Alias] {
	case "on":
		b.WriteString(m.wire(m.frame, w) + "\n")
	case "off":
		b.WriteString(stBad.Render("does not answer") + stSoft.Render("  is it switched on and in reach?") + "\n")
	default:
		b.WriteString("\n")
	}
	b.WriteString("\n")
	what := "paired, " + p.OS
	if p.Kind == server.SSH {
		what = "server, added by its ssh command"
	} else if p.Kind == server.GCloud {
		what = "Google Cloud, through gcloud"
	}
	line("Kind", what)
	if p.CanConnect {
		line("Login", where(*p))
	} else {
		line("Login", "not from here")
	}
	if p.Jump != "" {
		line("Through", p.Jump)
	}
	if p.LetIn {
		line("Way back", "it can log in to this computer")
	}
	ai := "off"
	if p.Agents {
		ai = stWarn.Render("on") + stSoft.Render("  with your full access")
	}
	line("AI apps", ai)
	if rows := m.ports(*p); len(rows) > 0 {
		b.WriteString("\n" + stBold.Render("Ports") + "\n")
		for i, r := range rows {
			st := stSoft.Render("off ")
			switch r.State {
			case "open":
				st = stGood.Render("open")
			case "connecting", "lost":
				st = stWarn.Render("wait")
			case "failed":
				st = stBad.Render("fail")
			}
			fmt.Fprintf(&b, "%s %s %s\n", stKey.Render(strconv.Itoa(i+1)), st, forwardText(r.Rule, p.Alias))
			if r.Text != "" {
				b.WriteString(stSoft.Render(wrap("  "+r.Text, w)) + "\n")
			}
		}
	}
	first := true
	tasks := m.work.list()
	for i := len(tasks) - 1; i >= 0 && i >= len(tasks)-6; i-- {
		t := tasks[i]
		if t.alias != p.Alias {
			continue
		}
		if first {
			b.WriteString("\n" + stBold.Render("Activity") + "\n")
			first = false
		}
		switch t.state {
		case "running":
			b.WriteString(stBlue.Render(t.title) + "\n" + progressLine(t, m.frame, w) + "\n")
		case "done":
			b.WriteString(stGood.Render("✓ ") + wrap(t.title+". "+t.text, w-2) + "\n")
		default:
			b.WriteString(stBad.Render("✗ ") + wrap(t.title+". "+t.text, w-2) + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func progressLine(t task, frame, w int) string {
	total, now := t.pr.Total.Load(), t.pr.Done.Load()
	if total == 0 {
		return stSoft.Render("  connecting" + strings.Repeat(".", frame/3%4))
	}
	part := min(float64(now)/float64(total), 1)
	n := min(max(w-40, 8), 40)
	full := int(part * float64(n))
	return fmt.Sprintf("  %s%s %3.0f%%  %s", stGood.Render(strings.Repeat("━", full)), stSoft.Render(strings.Repeat("─", n-full)), part*100, stSoft.Render(t.rate))
}

// wire is the light between this computer and the other one.
func (m *tui) wire(frame, w int) string {
	n := min(max(w-6, 6), 30)
	at := frame % (2 * n)
	if at >= n {
		at = 2*n - 1 - at
	}
	var b strings.Builder
	b.WriteString(stGood.Render("[]"))
	for i := range n {
		switch d := max(i-at, at-i); {
		case d == 0:
			b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color("229")).Bold(true).Render("●"))
		case d < 3:
			b.WriteString(stGood.Render("━"))
		default:
			b.WriteString(stSoft.Render("─"))
		}
	}
	return b.String() + stBlue.Render("[]")
}

func keys(kv ...string) string {
	var out []string
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, stKey.Render(kv[i])+" "+stSoft.Render(kv[i+1]))
	}
	return strings.Join(out, "  ")
}

func (m *tui) help() string {
	return strings.Join([]string{
		stBold.Render("Add"), keys("a", "a server, with its ssh or gcloud command"), keys("p", "pair: type the code another computer shows"), keys("l", "pair: show a code here"), "",
		stBold.Render("Use"), keys("enter", "connect", "o", "connect in a new window"), keys("f", "open a port", "1-9", "port on or off", "F", "forget a port"),
		keys("s", "send files", "g", "get files", "c", "stop or clear"), keys("v", "send clipboard", "b", "bring clipboard"), "",
		stBold.Render("Manage"), keys("A", "AI apps on or off", "x", "remove"), keys("q", "quit"),
	}, "\n")
}

func (m *tui) footer() string {
	line := ""
	if m.said != "" && time.Since(m.saidAt) < 12*time.Second {
		st := map[string]lipgloss.Style{"good": stGood, "bad": stBad, "warn": stWarn}[m.kind]
		line = lipgloss.NewStyle().MaxHeight(2).Render(wrap(st.Render(m.said), m.w-2)) + "\n"
	}
	k := keys("enter", "connect", "a", "add", "f", "port", "s", "send", "g", "get", "v", "clipboard", "?", "all keys", "q", "quit")
	return line + " " + lipgloss.NewStyle().MaxWidth(m.w-1).Render(k)
}
