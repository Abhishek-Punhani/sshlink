package clip

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"testing"
)

func TestOnTheWay(t *testing.T) {
	for _, c := range []*Content{{Kind: Text, Data: []byte("two\nlines, ü 日本")}, {Kind: Files, Files: []string{"/a b/c"}}, {Kind: Secret}, {Kind: Empty}, {Kind: Image, Data: []byte("\x89PNG\r\n\x1a\nxx")}} {
		var b bytes.Buffer
		c.Write(&b)
		got, err := Read(&b)
		if err != nil || got.Kind != c.Kind || !bytes.Equal(got.Data, c.Data) || !reflect.DeepEqual(got.Files, c.Files) {
			t.Errorf("%+v became %+v, %v", c, got, err)
		}
	}
	for _, bad := range []string{"", "text", "text 5\nabc", "text -1\n", "text 99999999999\n", "exe 1\nx", "text 1\n\xff", "png 3\nabc", "files 1\nx"} {
		if c, err := Read(bytes.NewReader([]byte(bad))); err == nil {
			t.Errorf("accepted %q as %+v", bad, c)
		}
	}
}

// Uses a clipboard of its own, never the one the user has something on.
func TestMac(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	t.Setenv("SSHLINK_PASTEBOARD", fmt.Sprintf("sshlink-test-%d", os.Getpid()))
	if c, err := Get(); err != nil || c.Kind != Empty {
		t.Fatal(c, err)
	}
	want := "héllo 'quoted' \"$(id)\"\nline 2 日本 🙂"
	if err := Set(&Content{Kind: Text, Data: []byte(want)}); err != nil {
		t.Fatal(err)
	}
	if c, err := Get(); err != nil || c.Kind != Text || string(c.Data) != want {
		t.Fatalf("%q %v", c.Data, err)
	}
	mark := func(typ, val string) {
		out, err := exec.Command("/usr/bin/osascript", "-l", "JavaScript", "-e", macBoard+`function run(a){b.clearContents;b.setStringForType(a[1],a[0]);b.setStringForType('hunter2','public.utf8-plain-text')}`, typ, val).CombinedOutput()
		if err != nil {
			t.Fatal(string(out))
		}
	}
	mark("org.nspasteboard.ConcealedType", "1")
	if c, err := Get(); err != nil || c.Kind != Secret || c.Data != nil && len(c.Data) > 0 {
		t.Fatalf("a password got through: %+v %v", c, err)
	}
	mark("public.file-url", "file:///private/tmp/a%20b.txt")
	if c, err := Get(); err != nil || c.Kind != Files || len(c.Files) != 1 || c.Files[0] != "/private/tmp/a b.txt" {
		t.Fatalf("%+v %v", c, err)
	}
}

// Needs a screen of its own, so that it never touches the user's clipboard:
// SSHLINK_CLIP_TEST=1 xvfb-run go test ./internal/clip
func TestLinux(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("SSHLINK_CLIP_TEST") == "" {
		t.Skip("Linux with a test screen only")
	}
	t.Setenv("WAYLAND_DISPLAY", "")
	png := "\x89PNG\r\n\x1a\n" + string(bytes.Repeat([]byte{0, 1, 255}, 100000))
	for _, c := range []*Content{{Kind: Text, Data: []byte("grüße 日本 '$(id)'\n2")}, {Kind: Image, Data: []byte(png)}} {
		if err := Set(c); err != nil {
			t.Fatal(err)
		}
		if got, err := Get(); err != nil || got.Kind != c.Kind || !bytes.Equal(got.Data, c.Data) {
			t.Fatalf("%s came back as %+v, %v", c.Kind, got, err)
		}
	}
	put := func(typ, val string) {
		c := exec.Command("xclip", "-selection", "clipboard", "-i", "-t", typ)
		c.Stdin = bytes.NewReader([]byte(val))
		if err := c.Run(); err != nil {
			t.Fatal(err)
		}
	}
	put("text/uri-list", "file:///tmp/a%20b.txt\r\n")
	if c, err := Get(); err != nil || c.Kind != Files || c.Files[0] != "/tmp/a b.txt" {
		t.Fatalf("%+v %v", c, err)
	}
	put("x-kde-passwordManagerHint", "secret")
	if c, err := Get(); err != nil || c.Kind != Secret {
		t.Fatalf("%+v %v", c, err)
	}
}
