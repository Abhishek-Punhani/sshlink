package files

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/gzip"
)

func pack(t *testing.T, hs ...tar.Header) *bytes.Buffer {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, h := range hs {
		h.Mode = 0o4777
		if h.Typeflag == tar.TypeReg {
			h.Size = 3
		}
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			w.Write([]byte("bad"))
		}
	}
	w.Close()
	z.Close()
	return &b
}

// A hostile server answers "get docs" with something else.
func TestTarHostile(t *testing.T) {
	for name, hs := range map[string][]tar.Header{
		"up":       {{Name: "../x", Typeflag: tar.TypeReg}},
		"inside":   {{Name: "docs/../../x", Typeflag: tar.TypeReg}},
		"absolute": {{Name: "/tmp/x", Typeflag: tar.TypeReg}},
		"other":    {{Name: ".bashrc", Typeflag: tar.TypeReg}},
		"link":     {{Name: "docs", Typeflag: tar.TypeSymlink, Linkname: ".."}, {Name: "docs/x", Typeflag: tar.TypeReg}},
		"hard":     {{Name: "docs/p", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"}},
		"device":   {{Name: "docs/d", Typeflag: tar.TypeChar}},
	} {
		up := t.TempDir()
		dir := filepath.Join(up, "in")
		os.Mkdir(dir, 0o755)
		os.WriteFile(filepath.Join(up, "x"), []byte("mine"), 0o600)
		ReceiveTar(pack(t, hs...), "gzip", dir, []string{"docs"}, &Progress{})
		if b, _ := os.ReadFile(filepath.Join(up, "x")); string(b) != "mine" {
			t.Errorf("%s: wrote outside", name)
		}
		for _, bad := range []string{".bashrc", "docs/p", "docs/d", "x"} {
			if _, err := os.Lstat(filepath.Join(dir, bad)); err == nil {
				t.Errorf("%s: made %s", name, bad)
			}
		}
		if to, err := os.Readlink(filepath.Join(dir, "docs")); err == nil {
			t.Errorf("%s: made a link to %s", name, to)
		}
	}
	dir := t.TempDir()
	if _, err := ReceiveTar(pack(t, tar.Header{Name: "docs/a", Typeflag: tar.TypeReg}), "gzip", dir, []string{"docs"}, &Progress{}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "docs/a"))
	if err != nil || fi.Mode()&os.ModeSetuid != 0 {
		t.Fatal("a setuid file came through", err)
	}
	// Half a stream must be an error, not a short file.
	b := pack(t, tar.Header{Name: "docs/a", Typeflag: tar.TypeReg})
	if _, err := ReceiveTar(bytes.NewReader(b.Bytes()[:b.Len()/2]), "gzip", t.TempDir(), []string{"docs"}, &Progress{}); err == nil {
		t.Fatal("half a stream was fine")
	}
}
