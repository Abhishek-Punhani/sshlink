package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/cpu"

	"github.com/Abhishek-Punhani/sshlink/internal/clip"
	"github.com/Abhishek-Punhani/sshlink/internal/files"
	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

// The other side of a transfer is this same program, started through ssh. There
// is no open port and no login of our own. If it is not installed there, files
// go through tar instead.
const (
	helperVersion = "2"
	marker        = "sshlink-ready "
)

// cmdHelper is what runs on the other computer.
func cmdHelper(args []string) error {
	if len(args) == 0 {
		return errors.New("for sshlink itself")
	}
	pr := &files.Progress{}
	switch args[0] {
	case "version":
		fmt.Print(helperVersion)
		if hasAES() {
			fmt.Print(" aes")
		}
		return nil
	case "receive":
		dir, err := landing(strings.Join(args[1:], " "))
		if err != nil {
			return err
		}
		_, err = files.Receive(os.Stdin, os.Stdout, dir, nil, pr)
		return err
	case "send":
		paths := args[1:]
		for i := range paths {
			paths[i] = atHome(paths[i])
		}
		_, err := files.Send(os.Stdin, os.Stdout, paths, pr)
		return err
	case "clip-get":
		c, err := clip.Get()
		if err != nil {
			return err
		}
		return c.Write(os.Stdout)
	case "clip-set":
		c, err := clip.Read(os.Stdin)
		if err != nil {
			return err
		}
		if err := clip.Set(c); err != nil {
			return err
		}
		fmt.Println("ok")
		return nil
	}
	return errors.New("for sshlink itself")
}

func hasAES() bool { return cpu.X86.HasAES || cpu.ARM64.HasAES }

func atHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[1:])
		}
	}
	return p
}

// landing is the folder where files arrive: the one that was named, or Downloads.
func landing(dir string) (string, error) {
	if dir != "" {
		dir = atHome(dir)
		return dir, os.MkdirAll(dir, 0o755)
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if fi, err := os.Stat(filepath.Join(h, "Downloads")); err == nil && fi.IsDir() {
		return filepath.Join(h, "Downloads"), nil
	}
	return h, nil
}

// script finds sshlink on the other side and starts it. Without it, rest runs.
// Every text from the user is inside single quotes.
func script(helper []string, rest string) string {
	q := make([]string, len(helper))
	for i, a := range helper {
		q[i] = shellQuote(a)
	}
	return "sh -c " + shellQuote(`for x in sshlink "$HOME/.local/bin/sshlink" /usr/local/bin/sshlink "$HOME/Applications/sshlink.app/Contents/MacOS/sshlink" /Applications/sshlink.app/Contents/MacOS/sshlink; do
v=$("$x" helper version 2>/dev/null) && { echo "`+marker+`helper $v"; exec "$x" helper `+strings.Join(q, " ")+`; }
done
z=gzip; command -v zstd >/dev/null 2>&1 && z=zstd
`+rest)
}

func shellPath(p string) string {
	if p == "~" {
		return `"$HOME"`
	}
	if r, ok := strings.CutPrefix(p, "~/"); ok {
		return `"$HOME"/` + shellQuote(r)
	}
	if strings.HasPrefix(p, "-") {
		p = "./" + p
	}
	return shellQuote(p)
}

// link is a running helper on the other side.
type link struct {
	c      *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	errs   tail
	how    string // helper, zstd or gzip
	cancel func()
}

func openLink(ctx context.Context, s *store.Store, p store.Peer, line string, ask bool) (*link, error) {
	opts := []string{"-T", "-o", "ClearAllForwardings=yes", "-o", "Compression=no", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3"}
	if hasAES() && p.AES {
		// Both processors do AES by themselves, which is several times faster.
		// ^ only changes the order; what the server does not know is skipped.
		opts = append(opts, "-o", "Ciphers=^aes128-gcm@openssh.com,aes256-gcm@openssh.com")
	}
	if !ask {
		opts = append(opts, "-o", "BatchMode=yes")
	}
	c, err := remote(s, p, opts, line)
	if err != nil {
		return nil, err
	}
	l := &link{c: c}
	c.Stderr = &l.errs
	if l.in, err = c.StdinPipe(); err != nil {
		return nil, err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	l.out = bufio.NewReaderSize(out, 256<<10)
	ownGroup(c, ask)
	if err := c.Start(); err != nil {
		return nil, err
	}
	ctx, l.cancel = context.WithCancel(ctx)
	go func() { <-ctx.Done(); endProcess(c) }()
	// A login script may print things first.
	for seen := 0; seen < 64<<10; {
		t, err := l.out.ReadString('\n')
		seen += len(t)
		if _, after, ok := strings.Cut(strings.TrimSpace(t), strings.TrimSpace(marker)); ok {
			f := strings.Fields(after)
			if len(f) > 0 {
				l.how = f[0]
				if aes := strings.HasSuffix(after, " aes"); aes != p.AES {
					s.Update(p.Alias, func(p *store.Peer) { p.AES = aes })
				}
				return l, nil
			}
		}
		if err != nil {
			break
		}
	}
	return nil, l.end(errors.New("the server did not answer in a way sshlink understands"))
}

// end closes the connection. err is what went wrong so far; what ssh or the
// other side said explains it better.
func (l *link) end(err error) error {
	l.in.Close()
	if err != nil {
		time.AfterFunc(2*time.Second, l.cancel)
	}
	io.Copy(io.Discard, l.out)
	w := l.c.Wait()
	l.cancel()
	if err == nil {
		err = w
	}
	if err != nil && len(strings.TrimSpace(string(l.errs.Bytes()))) > 0 {
		return errors.New(explain(l.errs.Bytes(), err))
	}
	return err
}

// send copies files to p, into the folder dir there.
func send(ctx context.Context, s *store.Store, p store.Peer, paths []string, dir string, pr *files.Progress, ask bool) (*files.Summary, error) {
	if strings.ContainsAny(dir, "\x00\r\n") {
		return nil, errors.New("not a usable folder name")
	}
	to := `if [ -d "$HOME/Downloads" ]; then cd "$HOME/Downloads"; else cd; fi`
	if dir != "" {
		to = "mkdir -p " + shellPath(dir) + " && cd " + shellPath(dir)
	}
	l, err := openLink(ctx, s, p, script([]string{"receive", dir}, to+" || exit 1\ncommand -v tar >/dev/null || { echo 'tar is not installed there' >&2; exit 1; }\na=; grep -qw aes /proc/cpuinfo 2>/dev/null && a=' aes'\necho \""+marker+"$z$a\"; $z -dc | tar -xf -"), ask)
	if err != nil {
		return nil, err
	}
	var sm *files.Summary
	if l.how == "helper" {
		sm, err = files.Send(l.out, l.in, paths, pr)
	} else {
		sm, err = files.SendTar(l.in, l.how, paths, pr)
	}
	return sm, l.end(err)
}

// get copies files from p into dir here.
func get(ctx context.Context, s *store.Store, p store.Peer, paths []string, dir string, pr *files.Progress, ask bool) (*files.Summary, error) {
	var tops []string
	for _, f := range paths {
		t, err := files.Top(f)
		if err != nil {
			return nil, err
		}
		tops = append(tops, t)
	}
	dir, err := landing(dir)
	if err != nil {
		return nil, err
	}
	rest := "a=; grep -qw aes /proc/cpuinfo 2>/dev/null && a=' aes'\n"
	if len(paths) > 1 {
		rest += "echo 'without sshlink on the server, get one file or folder at a time' >&2; exit 1"
	} else {
		at := strings.TrimRight(paths[0], "/")
		rest += `f=` + shellPath(at) + `; [ -e "$f" ] || { echo 'it is not there' >&2; exit 1; }` + "\n" +
			`cd "$(dirname "$f")" || exit 1; echo "` + marker + `$z$a"; COPYFILE_DISABLE=1 tar -cf - ./"$(basename "$f")" | $z -1 -c`
	}
	l, err := openLink(ctx, s, p, script(append([]string{"send"}, paths...), rest), ask)
	if err != nil {
		return nil, err
	}
	var sm *files.Summary
	if l.how == "helper" {
		sm, err = files.Receive(l.out, l.in, dir, tops, pr)
	} else {
		sm, err = files.ReceiveTar(l.out, l.how, dir, tops, pr)
	}
	return sm, l.end(err)
}

func cmdCopy(s *store.Store, sending bool, args []string, out io.Writer) error {
	word, use := "get", "use: sshlink get NAME FILE_OR_FOLDER_THERE... [--to FOLDER_HERE]"
	if sending {
		word, use = "send", "use: sshlink send NAME FILE_OR_FOLDER... [--to FOLDER_THERE]"
	}
	var rest []string
	dir, plain := "", false
	for i := 0; i < len(args); i++ {
		switch v, is := strings.CutPrefix(args[i], "--to="); {
		case plain:
			rest = append(rest, args[i])
		case is:
			dir = v
		case args[i] == "--to" && i+1 < len(args):
			i++
			dir = args[i]
		case args[i] == "--":
			plain = true
		case strings.HasPrefix(args[i], "-"):
			return errors.New(use)
		default:
			rest = append(rest, args[i])
		}
	}
	if len(rest) < 2 {
		return errors.New(use)
	}
	p, err := find(s, rest[0])
	if err != nil {
		return err
	}
	if !sending && dir == "" {
		dir = "." // where you are, like cp
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	pr := &files.Progress{}
	stop := bar(out, pr, word+" "+p.Alias)
	var sm *files.Summary
	if sending {
		sm, err = send(ctx, s, p, rest[1:], dir, pr, true)
	} else {
		sm, err = get(ctx, s, p, rest[1:], dir, pr, true)
	}
	stop()
	if ctx.Err() != nil {
		return errors.New("stopped. Run the same command again and it goes on where it stopped")
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(out, good(out, "Done.")+" "+summary(sm))
	for _, x := range sm.Problems {
		fmt.Fprintln(out, warn(out, "Not copied:"), x)
	}
	if len(sm.Problems) > 0 {
		return fmt.Errorf("%d not copied", len(sm.Problems))
	}
	return nil
}

func summary(sm *files.Summary) string {
	t := fmt.Sprintf("%s, %s in %s", count(sm.Files, "file"), size(sm.Bytes), sm.Took.Round(10*time.Millisecond))
	if sec := sm.Took.Seconds(); sm.Bytes > 1<<20 && sec > 0 {
		t += fmt.Sprintf(" (%s/s)", size(int64(float64(sm.Bytes)/sec)))
	}
	if sm.Bytes > 1<<20 && sm.Wire < sm.Bytes*95/100 {
		t += fmt.Sprintf(". Only %s went over the network", size(sm.Wire))
	}
	if sm.Same > 0 {
		t += fmt.Sprintf(". %s already there", count(sm.Same, "file"))
	}
	return t + "."
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func size(n int64) string {
	f, u := float64(n), "B"
	for _, next := range []string{"KB", "MB", "GB", "TB"} {
		if f < 1000 {
			break
		}
		f, u = f/1000, next
	}
	if u == "B" || f >= 100 {
		return fmt.Sprintf("%.0f %s", f, u)
	}
	return fmt.Sprintf("%.1f %s", f, u)
}

// bar draws how far it is, for people only.
func bar(out io.Writer, pr *files.Progress, title string) func() {
	if !fancy(out) {
		return func() {}
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		var m meter
		for i := 0; ; i++ {
			total, now := pr.Total.Load(), pr.Done.Load()
			line := "  " + linkFrame(i) + "  " + title
			if total > 0 {
				const n = 28
				part := min(float64(now)/float64(total), 1)
				full := int(part * n)
				line = fmt.Sprintf("  %s %s%s %3.0f%%  %s of %s  %s", title, good(out, strings.Repeat("━", full)), soft(out, strings.Repeat("─", n-full)), part*100, size(now), size(total), m.rate(now, total))
			}
			fmt.Fprint(out, "\r\x1b[K"+line)
			select {
			case <-stop:
				fmt.Fprint(out, "\r\x1b[K")
				return
			case <-t.C:
			}
		}
	}()
	return func() { close(stop); <-done }
}

// meter turns a growing number into a calm speed and the time that is left.
type meter struct {
	at    time.Time
	last  int64
	speed float64
}

func (m *meter) rate(now, total int64) string {
	t := time.Now()
	if m.at.IsZero() {
		m.at, m.last = t, now
		return ""
	}
	if d := t.Sub(m.at).Seconds(); d >= 0.4 {
		v := float64(now-m.last) / d
		if m.speed == 0 {
			m.speed = v
		}
		m.speed = 0.7*m.speed + 0.3*v
		m.at, m.last = t, now
	}
	if m.speed < 1 {
		return ""
	}
	left := time.Duration(float64(total-now)/m.speed) * time.Second
	return fmt.Sprintf("%s/s  %s left", size(int64(m.speed)), left)
}

// ---- clipboard

func cmdClip(s *store.Store, args []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "send" && args[0] != "get" {
		return errors.New("use: sshlink clip send NAME (your clipboard goes there), or sshlink clip get NAME (its clipboard comes here)")
	}
	p, err := find(s, args[1])
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	stop := spinner(out, "Clipboard")
	text, err := clipboard(ctx, s, p, args[0] == "send", &files.Progress{}, true)
	stop()
	if err == nil {
		fmt.Fprintln(out, text)
	}
	return err
}

// clipboard moves it once, when the user asks. The result says what kind of
// thing it was, never what was in it.
func clipboard(ctx context.Context, s *store.Store, p store.Peer, sending bool, pr *files.Progress, ask bool) (string, error) {
	none := "echo 'sshlink is not installed there, or it is too old for the clipboard' >&2; exit 1"
	var c *clip.Content
	var err error
	if sending {
		if c, err = clip.Get(); err != nil {
			return "", errors.New(strings.ReplaceAll(err.Error(), "that Linux computer", "this computer"))
		}
	} else {
		l, err := openLink(ctx, s, p, script([]string{"clip-get"}, none), ask)
		if err != nil {
			return "", err
		}
		c, err = clip.Read(l.out)
		if err = l.end(err); err != nil {
			return "", err
		}
	}
	switch c.Kind {
	case clip.Secret:
		return "", errors.New("a password manager marked this as secret, so it was not sent")
	case clip.Empty:
		return "", errors.New("there is nothing on the clipboard that can be sent")
	case clip.Files:
		var sm *files.Summary
		if sending {
			sm, err = send(ctx, s, p, c.Files, "", pr, ask)
		} else {
			sm, err = get(ctx, s, p, c.Files, "", pr, ask)
		}
		if err != nil {
			return "", err
		}
		return "The copied files are in the Downloads folder: " + summary(sm), nil
	}
	what := fmt.Sprintf("Text with %s", count(len([]rune(string(c.Data))), "character"))
	if c.Kind == clip.Image {
		what = "A picture (" + size(int64(len(c.Data))) + ")"
	}
	if !sending {
		return what + " is on this computer's clipboard.", clip.Set(c)
	}
	l, err := openLink(ctx, s, p, script([]string{"clip-set"}, none), ask)
	if err != nil {
		return "", err
	}
	if err = c.Write(l.in); err == nil {
		l.in.Close()
		var ok string
		if ok, err = l.out.ReadString('\n'); strings.TrimSpace(ok) == "ok" {
			err = nil
		}
	}
	return what + " is on the clipboard of " + p.Alias + ".", l.end(err)
}
