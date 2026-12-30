// Package store owns every file this program changes.
//
// Our own folder, ~/.ssh/sshlink, holds the login key, the list of computers,
// the pinned host keys and the SSH settings. Outside it we add exactly two
// things, both marked: one block in ~/.ssh/config, and one line per computer in
// authorized_keys.
package store

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/sshlink/internal/names"
	"github.com/Abhishek-Punhani/sshlink/internal/server"
)

const (
	blockStart = "# >>> sshlink >>> added by sshlink; 'sshlink remove' takes it out again"
	blockEnd   = "# <<< sshlink <<<"
	tagPrefix  = "sshlink:"
)

type Peer struct {
	ID         string    `json:"id"`
	Alias      string    `json:"alias"`
	Name       string    `json:"name"`
	User       string    `json:"user"`
	OS         string    `json:"os"`
	Address    string    `json:"address"`
	Hostname   string    `json:"hostname,omitempty"`
	Port       int       `json:"port,omitempty"`
	HostKeys   []string  `json:"host_keys,omitempty"`
	LoginKey   string    `json:"login_key"`
	CanConnect bool      `json:"can_connect"` // we may log in there
	LetIn      bool      `json:"let_in"`      // they may log in here
	Agents     bool      `json:"agents"`      // the MCP may hand out the command
	Paired     time.Time `json:"paired"`

	// Servers that were added by their command instead of paired.
	Kind     string           `json:"kind,omitempty"` // "" is a paired computer
	Key      string           `json:"key,omitempty"`  // path of the user's own key
	Jump     string           `json:"jump,omitempty"`
	Project  string           `json:"project,omitempty"`
	Zone     string           `json:"zone,omitempty"`
	IAP      bool             `json:"iap,omitempty"`
	Internal bool             `json:"internal,omitempty"`
	Forwards []server.Forward `json:"forwards,omitempty"` // saved port rules
	AES      bool             `json:"aes,omitempty"`      // its processor does AES by itself
}

type State struct {
	DeviceID   string   `json:"device_id"`
	Peers      []Peer   `json:"peers"`
	Pending    *Pending `json:"pending,omitempty"`
	MadeKeys   bool     `json:"made_authorized_keys,omitempty"`
	MadeConfig bool     `json:"made_config,omitempty"`
}

// Pending is written down before any other file is touched. If the computer
// stops halfway, the next run reads it and finishes the same change.
type Pending struct {
	Remove []Peer `json:"remove,omitempty"`
	Add    *Peer  `json:"add,omitempty"`
}

type Store struct {
	SSHDir   string // ~/.ssh
	Dir      string // ~/.ssh/sshlink
	AuthKeys string // the file the SSH server reads
	Custom   bool   // a home folder other than the user's own (tests)

	// AfterWrite fixes permissions of authorized_keys where the system needs it.
	AfterWrite func(path string) error
	step       func(string) // tests stop the program here
}

func Open(home string, custom bool) (*Store, error) {
	s := &Store{SSHDir: filepath.Join(home, ".ssh"), Custom: custom, step: func(string) {}}
	s.Dir = filepath.Join(s.SSHDir, "sshlink")
	s.AuthKeys = filepath.Join(s.SSHDir, "authorized_keys")
	if strings.ContainsAny(home, "\"\r\n") || strings.Contains(home, "${") {
		return nil, errors.New("the home folder's path has characters that SSH settings cannot hold")
	}
	return s, nil
}

func (s *Store) path(name string) string { return filepath.Join(s.Dir, name) }

func (s *Store) KeyPath() string    { return s.path("id_ed25519") }
func (s *Store) ConfigPath() string { return filepath.Join(s.SSHDir, "config") }

func (s *Store) ensureDir() error {
	return os.MkdirAll(s.Dir, 0o700) // makes ~/.ssh too, private from the start
}

// Read returns the saved state without changing anything.
func (s *Store) Read() (*State, error) {
	b, err := os.ReadFile(s.path("state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	st := &State{}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", s.path("state.json"), err)
	}
	return st, nil
}

func (s *Store) save(st *State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(s.path("state.json"), append(b, '\n'), 0o600)
}

// change runs f alone: two copies of the program cannot edit at the same time.
// Before f, it finishes a change that an earlier run left halfway.
func (s *Store) change(f func(*State) error) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	unlock, err := lock(s.path("lock"))
	if err != nil {
		return err
	}
	defer unlock()
	st, err := s.Read()
	if err != nil {
		return err
	}
	if st.Pending != nil {
		if err := s.carryOut(st); err != nil {
			return fmt.Errorf("finishing an earlier change: %w", err)
		}
	}
	return f(st)
}

// Repair finishes a change that was cut off. It reports whether there was one.
func (s *Store) Repair() (bool, error) {
	st, err := s.Read()
	if err != nil || st.Pending == nil {
		return false, err
	}
	return true, s.change(func(*State) error { return nil })
}

// DeviceID returns this computer's own random number, making it once.
func (s *Store) DeviceID() (string, error) {
	var id string
	err := s.change(func(st *State) error {
		if st.DeviceID == "" {
			b := make([]byte, 16)
			rand.Read(b)
			st.DeviceID = hex.EncodeToString(b)
			if err := s.save(st); err != nil {
				return err
			}
		}
		id = st.DeviceID
		return nil
	})
	return id, err
}

// Add saves a paired computer. An older entry of the same computer is replaced.
// The alias it got is returned.
func (s *Store) Add(p Peer) (string, error) {
	err := s.change(func(st *State) error {
		op := &Pending{Add: &p}
		taken := s.HostWords()
		for _, old := range st.Peers {
			if old.ID == p.ID {
				op.Remove = append(op.Remove, old)
			} else {
				taken[old.Alias] = true
			}
		}
		base := names.Alias(p.Alias)
		p.Alias = base
		for n := 2; taken[p.Alias]; n++ {
			p.Alias = fmt.Sprintf("%s-%d", base, n)
		}
		p.Agents = false // always off until the user says otherwise
		st.Pending = op
		return s.begin(st)
	})
	return p.Alias, err
}

// Remove takes computers out again. It returns warnings for the user.
func (s *Store) Remove(aliases ...string) ([]string, error) {
	var warn []string
	err := s.change(func(st *State) error {
		op := &Pending{}
		for _, a := range aliases {
			p := st.Find(a)
			if p == nil {
				return fmt.Errorf("no computer called %q", names.Display(a))
			}
			op.Remove = append(op.Remove, *p)
		}
		st.Pending = op
		if err := s.begin(st); err != nil {
			return err
		}
		left, err := os.ReadFile(s.AuthKeys)
		if err != nil {
			return nil
		}
		for _, p := range op.Remove {
			if hasKey(left, p.LoginKey) {
				warn = append(warn, fmt.Sprintf("the key of %s is also on a line in %s that sshlink did not write; it can still log in", p.Alias, s.AuthKeys))
			}
		}
		return nil
	})
	return warn, err
}

// Update changes small things about one computer.
func (s *Store) Update(alias string, f func(*Peer)) error {
	return s.change(func(st *State) error {
		p := st.Find(alias)
		if p == nil {
			return fmt.Errorf("no computer called %q", names.Display(alias))
		}
		f(p)
		if err := s.save(st); err != nil {
			return err
		}
		return s.writeOurs(st.Peers)
	})
}

func (st *State) Find(alias string) *Peer {
	for i := range st.Peers {
		if st.Peers[i].Alias == alias {
			return &st.Peers[i]
		}
	}
	return nil
}

func (s *Store) begin(st *State) error {
	if !exists(s.AuthKeys) {
		st.MadeKeys = true
	}
	if !exists(s.ConfigPath()) {
		st.MadeConfig = true
	}
	// Look for problems before the first file changes.
	if b, err := os.ReadFile(s.AuthKeys); err == nil && looksUTF16(b) {
		return fmt.Errorf("%s is saved as UTF-16, which SSH cannot read; save it as UTF-8 first", s.AuthKeys)
	}
	if err := s.save(st); err != nil {
		return err
	}
	s.step("written down")
	return s.carryOut(st)
}

// carryOut does st.Pending. Every step can be repeated without harm.
func (s *Store) carryOut(st *State) error {
	op := st.Pending
	// Access is taken away first and given last.
	for _, p := range op.Remove {
		if err := s.editAuthKeys(st, func(b []byte) []byte { return dropLine(b, p) }); err != nil {
			return err
		}
	}
	s.step("old keys removed")
	var peers []Peer
	for _, p := range st.Peers {
		gone := false
		for _, r := range op.Remove {
			gone = gone || r.ID == p.ID
		}
		if op.Add != nil && op.Add.ID == p.ID {
			gone = true
		}
		if !gone {
			peers = append(peers, p)
		}
	}
	if op.Add != nil {
		peers = append(peers, *op.Add)
	}
	if err := s.writeOurs(peers); err != nil {
		return err
	}
	s.step("own files written")
	if err := s.editConfig(st, anyConnect(peers)); err != nil {
		return err
	}
	s.step("config written")
	if op.Add != nil && op.Add.LetIn {
		if err := s.editAuthKeys(st, func(b []byte) []byte {
			return append([]byte(authLine(*op.Add)+"\n"), dropLine(b, *op.Add)...)
		}); err != nil {
			return err
		}
	}
	s.step("new key added")
	st.Peers, st.Pending = peers, nil
	return s.save(st)
}

func anyConnect(peers []Peer) bool {
	for _, p := range peers {
		if p.CanConnect && p.Kind != server.GCloud {
			return true
		}
	}
	return false
}

// ---- authorized_keys

func authLine(p Peer) string {
	return fmt.Sprintf("%s %s%s:%s", p.LoginKey, tagPrefix, p.ID, p.Alias)
}

// ours: the line holds this computer's key and our mark for it.
func ours(line []byte, p Peer) bool {
	return hasKey(line, p.LoginKey) && bytes.Contains(line, []byte(tagPrefix+p.ID+":"))
}

func hasKey(b []byte, key string) bool {
	f := strings.Fields(key)
	if len(f) < 2 {
		return false // a server has no key of its own here
	}
	blob := f[1]
	for line := range bytes.Lines(b) {
		if !bytes.HasPrefix(bytes.TrimSpace(line), []byte("#")) && bytes.Contains(line, []byte(blob)) {
			return true
		}
	}
	return false
}

func dropLine(b []byte, p Peer) []byte {
	out := make([]byte, 0, len(b))
	for line := range bytes.Lines(b) {
		if !ours(line, p) {
			out = append(out, line...)
		}
	}
	return out
}

// HasLine reports whether the computer's line is still in authorized_keys. The
// user may have deleted it by hand, which is a fine way to lock it out.
func (s *Store) HasLine(p Peer) bool {
	b, _ := os.ReadFile(s.AuthKeys)
	for line := range bytes.Lines(b) {
		if ours(line, p) {
			return true
		}
	}
	return false
}

func looksUTF16(b []byte) bool {
	return bytes.HasPrefix(b, []byte{0xff, 0xfe}) || bytes.HasPrefix(b, []byte{0xfe, 0xff})
}

func (s *Store) editAuthKeys(st *State, f func([]byte) []byte) error {
	changed, err := edit(s.AuthKeys, st.MadeKeys, f)
	if err == nil && changed && s.AfterWrite != nil && exists(s.AuthKeys) {
		err = s.AfterWrite(s.AuthKeys)
	}
	return err
}

// ---- config

func (s *Store) block() []byte {
	inc := "sshlink/config" // ssh looks for this inside ~/.ssh
	if s.Custom {
		inc = quote(s.path("config"))
	}
	return []byte(blockStart + "\nInclude " + inc + "\n" + blockEnd + "\n")
}

// The block goes first: an Include further down could end up inside someone's
// Host section and then count only for that host.
func (s *Store) editConfig(st *State, want bool) error {
	block := s.block()
	_, err := edit(s.ConfigPath(), st.MadeConfig, func(b []byte) []byte {
		has := bytes.Contains(b, block)
		switch {
		case want && !has:
			return append(append([]byte{}, block...), b...)
		case !want && has:
			return bytes.Replace(b, block, nil, 1)
		}
		return b
	})
	return err
}

// BlockLeft reports a block that the user edited, so we did not dare remove it.
func (s *Store) BlockLeft() bool {
	b, _ := os.ReadFile(s.ConfigPath())
	return bytes.Contains(b, []byte(blockStart)) && !bytes.Contains(b, s.block())
}

// HostWords lists names the user's own config already uses.
func (s *Store) HostWords() map[string]bool {
	out := map[string]bool{}
	b, _ := os.ReadFile(s.ConfigPath())
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(strings.Replace(line, "=", " ", 1))
		if len(f) > 1 && strings.EqualFold(f[0], "host") {
			for _, w := range f[1:] {
				out[strings.ToLower(strings.Trim(w, `"`))] = true
			}
		}
	}
	return out
}

// ---- our own files

func quote(p string) string {
	return `"` + strings.ReplaceAll(filepath.ToSlash(p), "%", "%%") + `"`
}

// writeOurs makes known_hosts and config again from the list.
func (s *Store) writeOurs(peers []Peer) error {
	var hosts, conf strings.Builder
	conf.WriteString("# Written by sshlink. Changes here are lost; use the sshlink command.\n")
	null := "/dev/null"
	if runtime.GOOS == "windows" {
		null = "NUL"
	}
	for _, p := range peers {
		if !p.CanConnect || p.Kind == server.GCloud { // gcloud keeps its own settings
			continue
		}
		for _, k := range p.HostKeys {
			fmt.Fprintf(&hosts, "%s%s %s\n", "sshlink-", p.ID, k)
		}
		fmt.Fprintf(&conf, `
Host %s
    HostName %s
    Port %d
    User "%s"
%s    HostKeyAlias sshlink-%s
    UserKnownHostsFile %s
    GlobalKnownHostsFile %s
    StrictHostKeyChecking yes
    UpdateHostKeys no
    ForwardAgent no
`, p.Alias, strings.ReplaceAll(p.Address, "%", "%%"), p.Port, strings.ReplaceAll(p.User, `\`, `\\`),
			s.login(p), p.ID, quote(s.path("known_hosts")), null)
	}
	if err := writeFile(s.path("known_hosts"), []byte(hosts.String()), 0o600); err != nil {
		return err
	}
	return writeFile(s.path("config"), []byte(conf.String()), 0o600)
}

// login says which key ssh may use. A paired computer knows only our own key. For
// a server it is the key the user named, or else whatever ssh tries by itself.
func (s *Store) login(p Peer) string {
	switch {
	case p.Kind == "":
		return "    IdentityFile " + quote(s.KeyPath()) + "\n    IdentitiesOnly yes\n    PreferredAuthentications publickey\n"
	case p.Key != "":
		out := "    IdentityFile " + quote(p.Key) + "\n    IdentitiesOnly yes\n"
		return out + jump(p)
	}
	return jump(p)
}

func jump(p Peer) string {
	if p.Jump == "" {
		return ""
	}
	return "    ProxyJump " + p.Jump + "\n"
}

// Forget deletes our folder with the login key in it. Only for remove --all.
func (s *Store) Forget() error {
	for _, f := range []string{"id_ed25519", "id_ed25519.pub", "config", "known_hosts", "state.json", "lock"} {
		if err := os.Remove(s.path(f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.Remove(s.Dir) // fails if the user put something else in there
}

// ---- safe writing

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// edit changes a file that belongs to the user. If someone else saves the file
// in the same moment, it starts again with their version.
func edit(path string, made bool, f func([]byte) []byte) (bool, error) {
	real, err := target(path)
	if err != nil {
		return false, err
	}
	for range 5 {
		old, err := os.ReadFile(real)
		missing := errors.Is(err, os.ErrNotExist)
		if err != nil && !missing {
			return false, err
		}
		now := f(old)
		if bytes.Equal(old, now) {
			return false, nil
		}
		if len(now) == 0 && made {
			return true, os.Remove(real) // we made it, so we take it away again
		}
		mode := os.FileMode(0o600)
		if fi, err := os.Stat(real); err == nil {
			mode = fi.Mode().Perm()
		}
		if err := os.MkdirAll(filepath.Dir(real), 0o700); err != nil {
			return false, err
		}
		tmp, err := writeTemp(real, now, mode)
		if err != nil {
			return false, err
		}
		again, err := os.ReadFile(real)
		if missing == errors.Is(err, os.ErrNotExist) && bytes.Equal(old, again) {
			return true, replace(tmp, real)
		}
		os.Remove(tmp)
	}
	return false, fmt.Errorf("%s keeps changing; close the program that edits it and try again", path)
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp, err := writeTemp(path, b, mode)
	if err != nil {
		return err
	}
	return replace(tmp, path)
}

// target follows a symlink, so that a config kept in a dotfiles folder stays a
// symlink and the real file is changed.
func target(path string) (string, error) {
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("%s is a link to a file that is not there: %w", path, err)
	}
	return real, nil
}

// writeTemp writes the full text next to the target and waits for the disk.
func writeTemp(path string, b []byte, mode os.FileMode) (string, error) {
	tmp := path + ".sshlink-tmp"
	os.Remove(tmp) // from an earlier crash
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if runtime.GOOS == "windows" && err != nil && errors.Is(err, errors.ErrUnsupported) {
		err = nil
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// replace swaps the new file in with one rename: readers see the old file or
// the new file, never half of one.
func replace(tmp, path string) error {
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
