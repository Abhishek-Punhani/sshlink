// Package clip reads and writes the clipboard when the user asks for it. What is
// on it is never logged and never written to a file.
package clip

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	Text   = "text"
	Image  = "png"
	Files  = "files"
	Empty  = "empty"
	Secret = "secret" // a password manager marked it; we do not even read it

	Max = 64 << 20
)

type Content struct {
	Kind  string
	Data  []byte   // text or a PNG picture
	Files []string // full paths of copied files
}

func Get() (*Content, error) {
	switch runtime.GOOS {
	case "darwin":
		return macGet()
	case "linux":
		return linuxGet()
	}
	return nil, errors.New("the clipboard works on macOS and Linux only for now")
}

func Set(c *Content) error {
	if c.Kind != Text && c.Kind != Image || len(c.Data) > Max {
		return errors.New("this cannot go on the clipboard")
	}
	switch runtime.GOOS {
	case "darwin":
		return macSet(c)
	case "linux":
		return linuxSet(c)
	}
	return errors.New("the clipboard works on macOS and Linux only for now")
}

// Write and Read are the form it has on the way through ssh.
func (c *Content) Write(w io.Writer) error {
	data := c.Data
	if c.Kind == Files {
		data, _ = json.Marshal(c.Files)
	}
	if _, err := fmt.Fprintf(w, "%s %d\n", c.Kind, len(data)); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func Read(r io.Reader) (*Content, error) {
	bad := errors.New("the clipboard did not arrive")
	c := &Content{}
	n := 0
	var line []byte
	for one := make([]byte, 1); ; line = append(line, one[0]) {
		if _, err := io.ReadFull(r, one); err != nil || len(line) > 40 {
			return nil, bad
		}
		if one[0] == '\n' {
			break
		}
	}
	if _, err := fmt.Sscanf(string(line), "%s %d", &c.Kind, &n); err != nil || n < 0 || n > Max {
		return nil, bad
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(n)))
	if err != nil || len(b) != n {
		return nil, bad
	}
	switch c.Kind {
	case Files:
		if json.Unmarshal(b, &c.Files) != nil {
			return nil, bad
		}
	case Text:
		if !utf8.Valid(b) {
			return nil, bad
		}
		c.Data = b
	case Image:
		if !bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")) {
			return nil, bad
		}
		c.Data = b
	case Empty, Secret:
	default:
		return nil, bad
	}
	return c, nil
}

func run(env []string, in []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Env = append(os.Environ(), env...)
	c.WaitDelay = time.Second
	if in != nil {
		c.Stdin = bytes.NewReader(in)
		return nil, c.Run() // no pipes for the answer: xclip stays alive and would keep them open
	}
	return c.Output()
}

// ---- macOS. The system's own script language reaches the types, which pbpaste
// does not show, and is right about letters without a language setting.

const macBoard = `ObjC.import('AppKit');
const env=$.NSProcessInfo.processInfo.environment.objectForKey('SSHLINK_PASTEBOARD');
const b=env.isNil()?$.NSPasteboard.generalPasteboard:$.NSPasteboard.pasteboardWithName(env);
`

// The marks are the ones that password managers set, see nspasteboard.org.
const macRead = macBoard + `
const t=(ObjC.deepUnwrap(b.types)||[]), has=x=>t.includes(x);
const say=(k,d)=>k+' '+(d?d.base64EncodedStringWithOptions(0).js:'');
(()=>{
 if(['org.nspasteboard.ConcealedType','org.nspasteboard.TransientType','com.agilebits.onepassword','de.petermaurer.TransientPasteboardType'].some(has))return 'secret ';
 if(has('public.file-url')){
  const out=[],items=b.pasteboardItems;
  for(let i=0;i<items.count;i++){const u=items.objectAtIndex(i).stringForType('public.file-url');if(!u.isNil())out.push($.NSURL.URLWithString(u).filePathURL.path.js)}
  return 'files '+$(JSON.stringify(out)).dataUsingEncoding(4).base64EncodedStringWithOptions(0).js}
 const s=b.stringForType('public.utf8-plain-text');
 if(!s.isNil()&&s.length>0)return say('text',s.dataUsingEncoding(4));
 if(has('public.png'))return say('png',b.dataForType('public.png'));
 if(has('public.tiff'))return say('png',$.NSBitmapImageRep.imageRepWithData(b.dataForType('public.tiff')).representationUsingTypeProperties(4,$()));
 return 'empty '})()`

const macWrite = macBoard + `
function run(a){const d=$.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;b.clearContents;
 if(!b.setDataForType(d,a[0]))throw new Error('no')}`

func macGet() (*Content, error) {
	out, err := run(nil, nil, "/usr/bin/osascript", "-l", "JavaScript", "-e", macRead)
	if err != nil {
		return nil, errors.New("macOS did not let sshlink read the clipboard")
	}
	kind, b64, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	return content(kind, b)
}

func macSet(c *Content) error {
	t := "public.utf8-plain-text"
	if c.Kind == Image {
		t = "public.png"
	}
	if _, err := run(nil, c.Data, "/usr/bin/osascript", "-l", "JavaScript", "-e", macWrite, t); err != nil {
		return errors.New("macOS did not let sshlink change the clipboard")
	}
	return nil
}

func content(kind string, b []byte) (*Content, error) {
	c := &Content{Kind: kind, Data: b}
	if kind == Files {
		c.Data = nil
		if err := json.Unmarshal(b, &c.Files); err != nil {
			return nil, err
		}
	}
	if len(b) > Max {
		return nil, errors.New("this is too big for the clipboard; send it as a file")
	}
	if len(b) == 0 && kind != Secret {
		c.Kind = Empty
	}
	return c, nil
}

// ---- Linux. A login through ssh does not know the user's screen, so we ask
// the user's own session manager for it.

type tool struct {
	env   []string
	types []string // command that lists what is there
	get   func(t string) []string
	set   func(t string) []string
}

func linuxTool() (*tool, error) {
	env := map[string]string{}
	take := func(line string) {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && (k == "DISPLAY" || k == "WAYLAND_DISPLAY" || k == "XAUTHORITY" || k == "XDG_RUNTIME_DIR") && v != "" {
			env[k] = v
		}
	}
	dir := fmt.Sprintf("/run/user/%d", os.Getuid())
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		if _, err := os.Stat(dir); err == nil {
			take("XDG_RUNTIME_DIR=" + dir)
		}
		if b, err := run([]string{"XDG_RUNTIME_DIR=" + dir}, nil, "systemctl", "--user", "show-environment"); err == nil {
			for l := range strings.Lines(string(b)) {
				take(l)
			}
		}
	}
	for _, l := range os.Environ() {
		take(l)
	}
	if env["DISPLAY"] == "" && env["WAYLAND_DISPLAY"] == "" {
		return nil, errors.New("nobody is logged in at the screen of that Linux computer, so it has no clipboard")
	}
	t := &tool{}
	for k, v := range env {
		t.env = append(t.env, k+"="+v)
	}
	have := func(n string) bool { _, err := exec.LookPath(n); return err == nil }
	if env["WAYLAND_DISPLAY"] != "" && have("wl-paste") {
		t.types = []string{"wl-paste", "--list-types"}
		t.get = func(x string) []string { return []string{"wl-paste", "--no-newline", "--type", x} }
		t.set = func(x string) []string { return []string{"wl-copy", "--type", x} }
		return t, nil
	}
	if env["DISPLAY"] != "" && have("xclip") {
		x := []string{"xclip", "-selection", "clipboard"}
		t.types = append(x[:3:3], "-o", "-t", "TARGETS")
		t.get = func(y string) []string { return append(x[:3:3], "-o", "-t", y) }
		t.set = func(y string) []string { return append(x[:3:3], "-i", "-t", y) }
		return t, nil
	}
	if env["WAYLAND_DISPLAY"] != "" {
		return nil, errors.New("that Linux computer needs a small program for the clipboard: sudo apt install wl-clipboard")
	}
	return nil, errors.New("that Linux computer needs a small program for the clipboard: sudo apt install xclip")
}

func linuxGet() (*Content, error) {
	t, err := linuxTool()
	if err != nil {
		return nil, err
	}
	out, err := run(t.env, nil, t.types[0], t.types[1:]...)
	if err != nil {
		return &Content{Kind: Empty}, nil // both programs fail if nothing is there
	}
	has := map[string]bool{}
	for l := range strings.Lines(string(out)) {
		has[strings.TrimSpace(l)] = true
	}
	if has["x-kde-passwordManagerHint"] {
		return &Content{Kind: Secret}, nil
	}
	read := func(x string) ([]byte, error) { a := t.get(x); return run(t.env, nil, a[0], a[1:]...) }
	if has["text/uri-list"] {
		b, err := read("text/uri-list")
		if err != nil {
			return nil, err
		}
		if f := uris(string(b)); len(f) > 0 {
			return &Content{Kind: Files, Files: f}, nil
		}
	}
	for _, x := range []string{"text/plain;charset=utf-8", "UTF8_STRING", "text/plain"} {
		if has[x] {
			b, err := read(x)
			if err != nil {
				return nil, err
			}
			return content(Text, b)
		}
	}
	if has["image/png"] {
		b, err := read("image/png")
		if err != nil {
			return nil, err
		}
		return content(Image, b)
	}
	return &Content{Kind: Empty}, nil
}

func uris(s string) (out []string) {
	for l := range strings.Lines(s) {
		u, err := url.Parse(strings.TrimSpace(l))
		if err == nil && u.Scheme == "file" && u.Path != "" {
			out = append(out, u.Path)
		}
	}
	return out
}

func linuxSet(c *Content) error {
	t, err := linuxTool()
	if err != nil {
		return err
	}
	x := "text/plain;charset=utf-8"
	if c.Kind == Image {
		x = "image/png"
	} else if a := t.set("x"); a[0] == "xclip" {
		x = "UTF8_STRING"
	}
	a := t.set(x)
	if _, err := run(t.env, c.Data, a[0], a[1:]...); err != nil {
		return errors.New("the clipboard program did not work")
	}
	return nil
}
