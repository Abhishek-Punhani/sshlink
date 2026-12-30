package main

import (
	"os"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/Abhishek-Punhani/sshlink/internal/files"
	"github.com/Abhishek-Punhani/sshlink/internal/server"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

func fakeScreen(t *testing.T) *tui {
	t.Helper()
	s, err := store.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPcYJYbTl2tKz0OQ4nXgQvN1e2Y2Yl3m8rQm3mJb0aX"
	for i, p := range []store.Peer{
		{Alias: "old-laptop", Name: "old-laptop", User: "me", OS: "Linux", Address: "192.0.2.9", Port: 22, HostKeys: []string{key}, LoginKey: key, CanConnect: true},
		{Alias: "web", Name: "web", User: "ubuntu", OS: "Server", Address: "203.0.113.7", Port: 2222, HostKeys: []string{key}, CanConnect: true, Kind: server.SSH, Jump: "me@jump.example.com",
			Forwards: []server.Forward{{Port: 8080, Host: "localhost", To: 3000}, {Port: 5432, Host: "db.internal", To: 5432}}},
		{Alias: "gpu-box", Name: "gpu-box", OS: "Google Cloud", Address: "gpu-box", Port: 22, CanConnect: true, Kind: server.GCloud, Project: "my-proj-1", Zone: "us-central1-a", IAP: true},
	} {
		p.ID = strings.Repeat(string(rune('a'+i)), 32)
		if _, err := s.Add(p); err != nil {
			t.Fatal(err)
		}
	}
	m := &tui{s: s, alive: map[string]string{"old-laptop": "on", "web": "on", "gpu-box": "unknown"}, born: time.Now(), w: 110, h: 34}
	m.tun = newTunnels(s, func() {})
	m.work = &work{s: s, changed: func() {}}
	m.load()
	return m
}

func press(m *tui, keys ...string) (last tea.Cmd) {
	for _, k := range keys {
		msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		switch k {
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "down":
			msg = tea.KeyMsg{Type: tea.KeyDown}
		}
		_, last = m.Update(msg)
	}
	return last
}

func fits(t *testing.T, m *tui, what string) {
	t.Helper()
	l := strings.Split(m.View(), "\n")
	if len(l) > m.h {
		t.Errorf("%s at %dx%d: %d lines", what, m.w, m.h, len(l))
	}
	for _, x := range l {
		if n := lipgloss.Width(x); n > m.w {
			t.Errorf("%s at %dx%d: a line of %d", what, m.w, m.h, n)
			return
		}
	}
}

func TestScreenFitsEverySize(t *testing.T) {
	m := fakeScreen(t)
	m.work.tasks = []*task{
		{id: 1, alias: "web", title: "Sending film.mp4", pr: &files.Progress{}, state: "running", cancel: func() {}},
		{id: 2, alias: "web", title: "Getting notes", pr: &files.Progress{}, state: "done", text: strings.Repeat("long result ", 30), cancel: func() {}},
	}
	m.work.tasks[0].pr.Total.Store(100)
	m.work.tasks[0].pr.Done.Store(42)
	m.say(strings.Repeat("something went wrong ", 20), "bad")
	for w := 10; w <= 200; w += 7 {
		for h := 5; h <= 60; h += 4 {
			m.w, m.h = w, h
			for i := range m.peers {
				m.sel = i
				m.mode = ""
				fits(t, m, "list")
			}
			for _, k := range []string{"?", "a", "x"} {
				m.mode = ""
				press(m, k)
				fits(t, m, k)
			}
			m.mode = ""
		}
	}
}

func TestScreenKeys(t *testing.T) {
	m := fakeScreen(t)
	press(m, "down", "A")
	if m.mode != "confirm" || !strings.Contains(m.View(), "everything there") {
		t.Fatal("AI access needs a question first")
	}
	press(m, "enter") // Enter is not yes
	press(m, "n")
	if m.peers[1].Agents {
		t.Fatal("no means no")
	}
	press(m, "A", "y")
	if !m.peers[1].Agents {
		t.Fatal("yes did nothing")
	}
	press(m, "a", "ssh -o ProxyCommand=id a@b", "enter")
	if !strings.Contains(m.said, "not accepted") {
		t.Fatal(m.said)
	}
	press(m, "a", "\x1b[31mred\x07", "esc")
	if strings.ContainsAny(string(m.text), "\x1b\x07") {
		t.Fatal("control characters in the text field")
	}
	press(m, "x", "y")
	if len(m.peers) != 2 {
		t.Fatal("remove")
	}
	if cmd := press(m, "q"); cmd == nil {
		t.Fatal("q does not quit")
	}
}

// Writes pictures for a person to look at: SSHLINK_SHOW=folder go test -run Show
func TestShow(t *testing.T) {
	dir := os.Getenv("SSHLINK_SHOW")
	if dir == "" {
		t.Skip()
	}
	lipgloss.SetColorProfile(termenv.ANSI256)
	defer lipgloss.SetColorProfile(termenv.Ascii)
	m := fakeScreen(t)
	m.frame = 9
	save := func(n string) { os.WriteFile(dir+"/"+n+".ansi", []byte(m.View()), 0o600) }
	m.tun.open["x"] = &tunnel{Alias: "web", Rule: m.peers[1].Forwards[0], State: "open", stop: func() {}}
	m.work.tasks = []*task{{id: 1, alias: "web", title: "Sending film.mp4", pr: &files.Progress{}, state: "running", rate: "31.2 MB/s  12s left", cancel: func() {}},
		{id: 2, alias: "web", title: "Getting logs", pr: &files.Progress{}, state: "done", text: "214 files, 141 MB in 2.1s. Only 33.0 MB went over the network.", cancel: func() {}}}
	m.work.tasks[0].pr.Total.Store(100)
	m.work.tasks[0].pr.Done.Store(62)
	m.sel = 1
	save("1-main")
	press(m, "a", "ssh -i ~/.ssh/key.pem ubuntu@203.0.113.7")
	save("2-add")
	m.mode = "help"
	save("3-help")
	m.mode, m.w, m.h, m.sel = "", 62, 26, 0
	save("4-narrow")
}
