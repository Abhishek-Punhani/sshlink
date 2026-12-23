package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newKey(t testing.TB) string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func peer(t testing.TB, n int, alias string) Peer {
	return Peer{ID: fmt.Sprintf("%032x", n), Alias: alias, Name: alias, User: "me", Address: "192.168.1.5", Port: 22,
		HostKeys: []string{newKey(t)}, LoginKey: newKey(t), CanConnect: true, LetIn: true}
}

func home(t testing.TB) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func put(t testing.TB, path, text string, mode os.FileMode) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

func get(path string) string { b, _ := os.ReadFile(path); return string(b) }

const oldConfig = "# my notes\nHost work\n\tHostName 10.0.0.1\n\tUser me\nHost *\n  ServerAliveInterval 30" // no line break at the end

func TestAddKeepsEverythingAndRemoveRestoresIt(t *testing.T) {
	for name, old := range map[string][2]string{
		"none":            {"", ""},
		"normal":          {oldConfig, "ssh-ed25519 AAAAold someone@else\n"},
		"no last newline": {"Host a", "ssh-ed25519 AAAAold x"},
		"windows lines":   {"Host a\r\n  User b\r\n", "# note\r\nssh-ed25519 AAAAold x\r\n"},
		"odd bytes":       {"\xff\x00Host a\n", "\x00\xfe\n\n\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := home(t)
			if name != "none" {
				put(t, s.ConfigPath(), old[0], 0o644)
				put(t, s.AuthKeys, old[1], 0o600)
			}
			p := peer(t, 1, "laptop")
			if _, err := s.Add(p); err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(get(s.ConfigPath()), old[0]) || !strings.HasSuffix(get(s.AuthKeys), old[1]) {
				t.Error("existing text changed")
			}
			if !s.HasLine(p) || !strings.Contains(get(s.path("config")), "Host laptop\n") {
				t.Error("nothing added")
			}
			if name != "none" && runtime.GOOS != "windows" {
				if fi, _ := os.Stat(s.ConfigPath()); fi.Mode().Perm() != 0o644 {
					t.Error("permissions changed to", fi.Mode())
				}
			}
			if _, err := s.Remove("laptop"); err != nil {
				t.Fatal(err)
			}
			if get(s.ConfigPath()) != old[0] || get(s.AuthKeys) != old[1] {
				t.Errorf("not restored byte for byte: %q %q", get(s.ConfigPath()), get(s.AuthKeys))
			}
			if name == "none" && (exists(s.ConfigPath()) || exists(s.AuthKeys)) {
				t.Error("files we made were left behind")
			}
		})
	}
}

type crash struct{}

// The program is stopped after each step in turn. The next run must finish the
// change, and the user's own lines must be whole at every moment.
func TestCrashHalfway(t *testing.T) {
	steps := []string{"written down", "old keys removed", "own files written", "config written", "new key added"}
	for _, at := range steps {
		for _, op := range []string{"add", "remove", "replace"} {
			t.Run(op+" "+at, func(t *testing.T) {
				t.Parallel()
				s := home(t)
				keys := "ssh-ed25519 AAAAold someone@else\n"
				put(t, s.ConfigPath(), oldConfig, 0o600)
				put(t, s.AuthKeys, keys, 0o600)
				old, now := peer(t, 1, "laptop"), peer(t, 1, "laptop") // same computer, new keys
				if op != "add" {
					if _, err := s.Add(old); err != nil {
						t.Fatal(err)
					}
				}
				s.step = func(n string) {
					if n == at {
						panic(crash{})
					}
				}
				func() {
					defer func() {
						if r := recover(); r != (crash{}) {
							t.Fatal("did not crash:", r)
						}
					}()
					if op == "remove" {
						s.Remove("laptop")
					} else {
						s.Add(now)
					}
				}()
				if !strings.HasSuffix(get(s.ConfigPath()), oldConfig) || !strings.HasSuffix(get(s.AuthKeys), keys) {
					t.Fatal("the user's lines were damaged by the crash")
				}
				s.step = func(string) {}
				if did, err := s.Repair(); err != nil || !did {
					t.Fatal("repair:", did, err)
				}
				st, _ := s.Read()
				if st.Pending != nil {
					t.Error("still unfinished")
				}
				if s.HasLine(old) {
					t.Error("the old key can still log in")
				}
				if op == "remove" {
					if len(st.Peers) != 0 || get(s.ConfigPath()) != oldConfig || get(s.AuthKeys) != keys {
						t.Error("removal not complete")
					}
				} else if len(st.Peers) != 1 || !s.HasLine(now) || strings.Count(get(s.AuthKeys), "sshlink:") != 1 {
					t.Error("addition not complete, or done twice")
				}
			})
		}
	}
}

func TestAliasNeverHidesTheUsersOwnHost(t *testing.T) {
	s := home(t)
	put(t, s.ConfigPath(), "host = work\nHost LAPTOP other\n", 0o600)
	for i, want := range []string{"laptop-2", "laptop-3"} {
		if a, err := s.Add(peer(t, i+1, "Laptop")); err != nil || a != want {
			t.Errorf("%q %v", a, err)
		}
	}
	if a, _ := s.Add(peer(t, 3, "-oProxyCommand=x\nHost *")); a != "oproxycommand-x-host" {
		t.Errorf("%q", a)
	}
}

func TestLinkedConfigStaysALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	s := home(t)
	dot := filepath.Join(t.TempDir(), "dotfiles-config")
	put(t, dot, oldConfig, 0o600)
	os.MkdirAll(s.SSHDir, 0o700)
	os.Symlink(dot, s.ConfigPath())
	if _, err := s.Add(peer(t, 1, "a")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(s.ConfigPath()); fi.Mode()&os.ModeSymlink == 0 || !strings.Contains(get(dot), "Include") {
		t.Error("the link was replaced by a file")
	}
}

func TestHandEditsAreRespected(t *testing.T) {
	s := home(t)
	a, b := peer(t, 1, "a"), peer(t, 2, "b")
	s.Add(a)
	os.WriteFile(s.AuthKeys, nil, 0o600) // the user locks a out by hand
	s.Add(b)
	if s.HasLine(a) || !s.HasLine(b) {
		t.Error("a line that the user deleted came back")
	}
	// The user adds a restriction to our line: removal still finds it.
	os.WriteFile(s.AuthKeys, []byte(`from="10.0.0.0/8" `+get(s.AuthKeys)), 0o600)
	s.Remove("b")
	if s.HasLine(b) {
		t.Error("edited line left behind")
	}
	// The same key on a line without our mark is reported, not deleted.
	s.Add(b)
	os.WriteFile(s.AuthKeys, []byte(get(s.AuthKeys)+b.LoginKey+" mine\n"), 0o600)
	if warn, err := s.Remove("b"); err != nil || len(warn) != 1 {
		t.Error("no warning that the key still works:", warn, err)
	}
}

// Another entry's mark must not protect or delete a line.
func TestForgedMark(t *testing.T) {
	s := home(t)
	p := peer(t, 1, "a")
	s.Add(p)
	forged := newKey(t) + " " + tagPrefix + p.ID + ":a\n"
	os.WriteFile(s.AuthKeys, []byte(get(s.AuthKeys)+forged), 0o600)
	s.Remove("a")
	if get(s.AuthKeys) != forged {
		t.Errorf("%q", get(s.AuthKeys))
	}
}

func TestUTF16IsRefusedUntouched(t *testing.T) {
	s := home(t)
	put(t, s.AuthKeys, "\xff\xfes\x00", 0o600)
	if _, err := s.Add(peer(t, 1, "a")); err == nil {
		t.Error("accepted")
	}
	if st, _ := s.Read(); get(s.AuthKeys) != "\xff\xfes\x00" || st.Pending != nil || exists(s.ConfigPath()) {
		t.Error("something was changed")
	}
}

func TestManyAtOnce(t *testing.T) {
	s := home(t)
	put(t, s.AuthKeys, "mine\n", 0o600)
	var wg sync.WaitGroup
	for i := range 12 {
		p := peer(t, i+1, "same name")
		wg.Go(func() {
			if _, err := s.Add(p); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	st, _ := s.Read()
	names := map[string]bool{}
	for _, p := range st.Peers {
		names[p.Alias] = true
	}
	if len(names) != 12 || strings.Count(get(s.AuthKeys), "sshlink:") != 12 || !strings.HasSuffix(get(s.AuthKeys), "mine\n") {
		t.Error("lost an entry:", len(names))
	}
}

func TestAgentsStartOff(t *testing.T) {
	s := home(t)
	p := peer(t, 1, "a")
	p.Agents = true
	s.Add(p)
	if st, _ := s.Read(); st.Peers[0].Agents {
		t.Error("on without the user")
	}
	s.Update("a", func(p *Peer) { p.Agents = true })
	s.Add(p) // pairing again starts from off
	if st, _ := s.Read(); st.Peers[0].Agents {
		t.Error("permission survived a new pairing")
	}
}
