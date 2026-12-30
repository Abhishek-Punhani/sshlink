package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/sshlink/internal/clip"
	"github.com/Abhishek-Punhani/sshlink/internal/files"
	"github.com/Abhishek-Punhani/sshlink/internal/names"
	"github.com/Abhishek-Punhani/sshlink/internal/server"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

// What the window can do besides pairing. Every request names a computer from
// the saved list; text from the page never becomes a command.

type portView struct {
	Rule    string `json:"rule"`
	Reverse bool   `json:"reverse"`
	Text    string `json:"text"`
	State   string `json:"state"` // "", connecting, open, lost, failed
	Why     string `json:"why,omitempty"`
	URL     string `json:"url,omitempty"`
}

type taskView struct {
	ID    int     `json:"id"`
	Alias string  `json:"alias"`
	Title string  `json:"title"`
	State string  `json:"state"`
	Text  string  `json:"text,omitempty"`
	Part  float64 `json:"part"` // 0 to 1, below 0 if not known yet
	Rate  string  `json:"rate,omitempty"`
}

func (a *app) portViews(p store.Peer) []portView {
	out := []portView{}
	for _, x := range ports(a.tun, p) {
		v := portView{Rule: x.Rule.String(), Reverse: x.Rule.Reverse, Text: forwardText(x.Rule, p.Alias), State: x.State, Why: x.Text}
		if x.State == "open" && !x.Rule.Reverse {
			v.URL = "http://localhost:" + strings.Split(x.Rule.String(), ":")[0]
		}
		out = append(out, v)
	}
	return out
}

func (a *app) taskViews() []taskView {
	out := []taskView{}
	for _, t := range a.work.list() {
		v := taskView{ID: t.id, Alias: t.alias, Title: t.title, State: t.state, Text: t.text, Part: -1, Rate: t.rate}
		if n := t.pr.Total.Load(); n > 0 {
			v.Part = min(float64(t.pr.Done.Load())/float64(n), 1)
		}
		out = append(out, v)
	}
	return out
}

// watch looks every few seconds which computers answer, while the page is open.
func (a *app) watch() {
	for {
		a.mu.Lock()
		idle := time.Since(a.lastSeen) > time.Minute
		a.mu.Unlock()
		if st, err := a.s.Read(); err == nil && !idle {
			for _, p := range st.Peers {
				go func() {
					v := alive(p)
					a.mu.Lock()
					a.alive[p.Alias] = v
					a.mu.Unlock()
				}()
			}
		}
		select {
		case <-a.lookNow:
		case <-time.After(15 * time.Second):
		}
	}
}

func (a *app) look() {
	select {
	case a.lookNow <- struct{}{}:
	default:
	}
}

func (a *app) addCheck(b []byte) (any, error) {
	in, err := read[struct {
		Command string `json:"command"`
	}](b)
	if err != nil {
		return nil, err
	}
	sv, err := server.Parse(in.Command)
	if err != nil {
		return nil, err
	}
	pr, err := prepare(a.s, sv)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.adding = pr
	a.mu.Unlock()
	text := knownText(pr.Known)
	if pr.Peer.Kind == server.GCloud {
		text = googleWarning
	}
	return map[string]any{"id": pr.Peer.ID, "where": where(pr.Peer), "name": names.Alias(pr.Peer.Alias), "key": pr.Fingerprint, "known": pr.Known, "text": text, "notes": pr.Notes}, nil
}

func (a *app) addSave(b []byte) (any, error) {
	in, err := read[struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}](b)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	pr := a.adding
	a.adding = nil
	a.mu.Unlock()
	if pr == nil || pr.Peer.ID != in.ID {
		return nil, errors.New("paste the command again")
	}
	pr.Peer.Alias = in.Name
	alias, err := a.s.Add(pr.Peer)
	a.look()
	return map[string]string{"name": alias}, err
}

func (a *app) port(b []byte) (any, error) {
	p, _, err := a.peer(b)
	if err != nil {
		return nil, err
	}
	in, err := read[struct {
		Rule    string `json:"rule"`
		Reverse bool   `json:"reverse"`
		Do      string `json:"do"` // open, browse, close, forget
	}](b)
	if err != nil {
		return nil, err
	}
	f, err := server.ParseForward(in.Rule, in.Reverse)
	if err != nil {
		return nil, err
	}
	switch in.Do {
	case "open":
		if err := a.tun.start(*p, f, false); err != nil {
			return nil, err
		}
		return nil, saveForwards(a.s, p.Alias, []server.Forward{f})
	case "browse":
		for _, v := range a.portViews(*p) {
			if v.Rule == f.String() && !v.Reverse && v.URL != "" {
				return nil, a.open(v.URL)
			}
		}
		return nil, errors.New("that port is not open")
	case "close":
		a.tun.end(p.Alias, f)
		return nil, nil
	case "forget":
		a.tun.end(p.Alias, f)
		return nil, forgetForwards(a.s, p.Alias, []server.Forward{f})
	}
	return nil, errors.New("bad request")
}

func (a *app) copy(b []byte) (any, error) {
	p, _, err := a.peer(b)
	if err != nil {
		return nil, err
	}
	in, err := read[struct {
		Paths []string `json:"paths"`
		Send  bool     `json:"send"`
	}](b)
	if err != nil {
		return nil, err
	}
	if !p.CanConnect {
		return nil, errors.New("that computer does not accept logins from here")
	}
	if len(in.Paths) == 0 {
		return nil, errors.New("pick a file or a folder first")
	}
	for i, x := range in.Paths {
		if !in.Send {
			if _, err := files.Top(x); err != nil {
				return nil, err
			}
			continue
		}
		in.Paths[i] = atHome(x)
		if _, err := os.Stat(in.Paths[i]); err != nil {
			return nil, errors.New("there is no " + files.Clean(x))
		}
	}
	a.work.copyFiles(*p, in.Send, in.Paths, "")
	return nil, nil
}

func (a *app) clipboard(b []byte) (any, error) {
	p, sending, err := a.peer(b) // allow means: from here to there
	if err != nil {
		return nil, err
	}
	if !p.CanConnect {
		return nil, errors.New("that computer does not accept logins from here")
	}
	a.work.clipboard(*p, sending)
	return nil, nil
}

func (a *app) stopTask(b []byte) (any, error) {
	in, err := read[struct {
		ID int `json:"id"`
	}](b)
	if err == nil {
		a.work.stop(in.ID)
	}
	return nil, err
}

// pick opens the system's own file dialog. The page itself never learns more
// than the names that were picked.
func (a *app) pick(b []byte) (any, error) {
	in, err := read[struct {
		Folder bool `json:"folder"`
	}](b)
	if err != nil {
		return nil, err
	}
	var c *exec.Cmd
	have := func(n string) bool { _, err := exec.LookPath(n); return err == nil }
	switch {
	case runtime.GOOS == "darwin":
		what := `choose file with prompt "Send which files?" with multiple selections allowed`
		if in.Folder {
			what = `choose folder with prompt "Send which folders?" with multiple selections allowed`
		}
		c = exec.Command("/usr/bin/osascript", "-e", "activate", "-e", `set o to ""`, "-e", "repeat with f in ("+what+")", "-e", "set o to o & POSIX path of f & linefeed", "-e", "end repeat", "-e", "return o")
	case have("zenity"):
		c = exec.Command("zenity", "--file-selection", "--multiple", "--separator=\n", "--title=Send which files?")
		if in.Folder {
			c.Args = append(c.Args, "--directory")
		}
	case have("kdialog"):
		c = exec.Command("kdialog", "--multiple", "--separate-output", "--getopenfilename", ".")
		if in.Folder {
			c = exec.Command("kdialog", "--getexistingdirectory", ".")
		}
	default:
		return nil, errors.New("no file dialog was found here; type the path instead")
	}
	out, _ := c.Output() // cancel is also an error
	paths := []string{}
	for l := range strings.Lines(string(out)) {
		if l = strings.TrimRight(l, "\r\n"); l != "" {
			paths = append(paths, strings.TrimSuffix(l, "/"))
		}
	}
	return map[string]any{"paths": paths}, nil
}

// setup puts what other AI apps ask for on the clipboard.
func (a *app) setup([]byte) (any, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"sshlink": map[string]any{"command": exe, "args": []string{"mcp"}}}}, "", "  ")
	if err != nil {
		return nil, err
	}
	return nil, clip.Set(&clip.Content{Kind: clip.Text, Data: b})
}

// openWindow shows the page. A Chromium browser gives it a window of its own;
// otherwise it is a normal tab.
func openWindow(url string) error {
	if runtime.GOOS == "linux" {
		for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge"} {
			if p, err := exec.LookPath(n); err == nil {
				c := exec.Command(p, "--app="+url, "--window-size=980,760", "--class=sshlink")
				ownGroup(c, false)
				if c.Start() == nil {
					go c.Wait()
					return nil
				}
			}
		}
	}
	return openFile(url)
}
