package files

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type pipe struct {
	io.Reader
	io.Writer
}

// copyTo runs both sides against each other. broken cuts the line after so many
// bytes from the sender.
func copyTo(t *testing.T, dir string, broken int64, paths ...string) (*Summary, error, error) {
	t.Helper()
	ar, aw := io.Pipe()
	br, bw := io.Pipe()
	var recvErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, recvErr = Receive(ar, bw, dir, nil, &Progress{})
		ar.CloseWithError(io.ErrClosedPipe)
		bw.Close()
	}()
	var w io.Writer = aw
	if broken > 0 {
		w = &cutter{aw, broken}
	}
	sm, err := Send(br, w, paths, &Progress{})
	aw.Close()
	br.CloseWithError(io.ErrClosedPipe)
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the receiver hangs")
	}
	return sm, err, recvErr
}

type cutter struct {
	w    *io.PipeWriter
	left int64
}

func (c *cutter) Write(b []byte) (int, error) {
	if c.left -= int64(len(b)); c.left < 0 {
		c.w.Close()
		return 0, errors.New("cable pulled out")
	}
	return c.w.Write(b)
}

func random(n int) []byte { b := make([]byte, n); rand.Read(b); return b }

func put(t *testing.T, p string, b []byte) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func same(t *testing.T, a, b string) {
	t.Helper()
	x, err := os.ReadFile(a)
	y, err2 := os.ReadFile(b)
	if err != nil || err2 != nil || !bytes.Equal(x, y) {
		t.Fatalf("%s and %s differ (%v, %v)", a, b, err, err2)
	}
}

func noParts(t *testing.T, dir string) {
	t.Helper()
	filepath.WalkDir(dir, func(p string, _ os.DirEntry, _ error) error {
		if strings.Contains(p, partPrefix) {
			t.Errorf("left behind: %s", p)
		}
		return nil
	})
}

func TestFolder(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "my stuff"), t.TempDir()
	put(t, src+"/empty", nil)
	put(t, src+"/small.txt", []byte("hello"))
	put(t, src+"/deep/er/file with 'quotes'\n", random(1000))
	put(t, src+"/big.bin", random(3<<20+7))
	put(t, src+"/text.log", bytes.Repeat([]byte("the same line again\n"), 200_000))
	put(t, src+"/run.sh", []byte("#!/bin/sh"))
	os.Chmod(src+"/run.sh", 0o755)
	os.Symlink("small.txt", src+"/link")
	os.Symlink("/etc/passwd", src+"/outside")
	os.Symlink("../../x", src+"/outside2")
	os.MkdirAll(src+"/nothing here", 0o755)
	for i := range 700 {
		put(t, fmt.Sprintf("%s/many/%d", src, i), random(i))
	}
	old := time.Unix(1_600_000_000, 123_000_000)
	os.Chtimes(src+"/small.txt", old, old)

	sm, err, e2 := copyTo(t, dst, 0, src)
	if err != nil || e2 != nil {
		t.Fatal(err, e2)
	}
	if sm.Files != 707 || len(sm.Problems) != 2 {
		t.Fatalf("%+v", sm)
	}
	if sm.Wire > sm.Bytes*85/100 {
		t.Errorf("the log did not shrink: %d of %d", sm.Wire, sm.Bytes)
	}
	filepath.WalkDir(src, func(p string, d os.DirEntry, _ error) error {
		if d.Type().IsRegular() {
			rel, _ := filepath.Rel(filepath.Dir(src), p)
			same(t, p, filepath.Join(dst, rel))
		}
		return nil
	})
	out := filepath.Join(dst, "my stuff")
	if fi, err := os.Stat(out + "/run.sh"); err != nil || fi.Mode().Perm() != 0o755 {
		t.Error("run.sh", err)
	}
	if fi, _ := os.Stat(out + "/small.txt"); !fi.ModTime().Equal(old) {
		t.Error("time", fi.ModTime())
	}
	if to, _ := os.Readlink(out + "/link"); to != "small.txt" {
		t.Error("link", to)
	}
	if _, err := os.Lstat(out + "/outside"); err == nil {
		t.Error("a link to outside was copied")
	}
	if _, err := os.Stat(out + "/nothing here"); err != nil {
		t.Error(err)
	}
	noParts(t, dst)

	sm, err, e2 = copyTo(t, dst, 0, src)
	if err != nil || e2 != nil || sm.Files != 0 || sm.Same != 707 {
		t.Fatalf("second time: %+v %v %v", sm, err, e2)
	}
}

func TestOnlyTheChangeIsSent(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "disk.img"), t.TempDir()
	b := random(20 << 20)
	put(t, src, b)
	copyTo(t, dst, 0, src)
	b = append(append(append([]byte{}, b[:7<<20]...), "one more line"...), b[7<<20:]...) // everything after it moves
	put(t, src, b)
	sm, err, _ := copyTo(t, dst, 0, src)
	if err != nil {
		t.Fatal(err)
	}
	same(t, src, filepath.Join(dst, "disk.img"))
	if sm.Wire > 600<<10 {
		t.Errorf("sent %d bytes for a change of 13", sm.Wire)
	}
	noParts(t, dst)
}

func TestGoesOnAfterABreak(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "film.mp4"), t.TempDir()
	put(t, src, random(30<<20))
	for _, at := range []int64{10 << 20, 9 << 20} { // the second try breaks too
		if _, err, e2 := copyTo(t, dst, at, src); err == nil || e2 == nil {
			t.Fatal("the break was not noticed", err, e2)
		}
		if _, err := os.Stat(filepath.Join(dst, "film.mp4")); err == nil {
			t.Fatal("half a file has the real name")
		}
	}
	sm, err, e2 := copyTo(t, dst, 0, src)
	if err != nil || e2 != nil {
		t.Fatal(err, e2)
	}
	same(t, src, filepath.Join(dst, "film.mp4"))
	if sm.Wire > 23<<20 {
		t.Errorf("started from the beginning: %d", sm.Wire)
	}
	noParts(t, dst)
}

// forged builds what a hostile sender would send.
func forged(f func(s *stream)) []byte {
	var b bytes.Buffer
	s := newStream(strings.NewReader(""), &b)
	f(s)
	s.w.Close()
	return b.Bytes()
}

func TestHostileSender(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "in")
	put(t, filepath.Join(top, "secret"), []byte("mine"))
	os.Mkdir(dir, 0o755)
	os.Symlink(top, filepath.Join(dir, "way-out"))
	list := func(es ...entry) func(*stream) {
		return func(s *stream) {
			for _, e := range es {
				b, _ := json.Marshal(e)
				s.send('f', b)
			}
			s.send('e', nil)
			for range es {
				s.send('d', []byte("evil"))
				s.send('h', nil)
			}
		}
	}
	for name, f := range map[string]func(*stream){
		"dots":           list(entry{Path: []byte("../secret"), Size: 4}),
		"inner dots":     list(entry{Path: []byte("a/../../secret"), Size: 4}),
		"absolute":       list(entry{Path: []byte("/etc/x"), Size: 4}),
		"empty":          list(entry{Path: nil, Size: 4}),
		"zero byte":      list(entry{Path: []byte("a\x00b"), Size: 4}),
		"through a link": list(entry{Path: []byte("way-out/secret"), Size: 4}),
		"own link":       list(entry{Path: []byte("l"), Link: []byte("..")}, entry{Path: []byte("l/secret"), Size: 4}),
		"negative":       list(entry{Path: []byte("a"), Size: -1}),
		"wrong hash":     list(entry{Path: []byte("a"), Size: 4}),
		"not asked for":  list(entry{Path: []byte("b"), Size: 4}),
		"no such chunk": func(s *stream) {
			b, _ := json.Marshal(entry{Path: []byte("a"), Size: 4})
			s.send('f', b)
			s.send('e', nil)
			s.send('r', []byte{0, 0, 0, 9})
		},
		"huge length": func(s *stream) { s.w.Write([]byte{'f', 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}) },
		"garbage":     func(s *stream) { s.w.Write(random(5000)) },
		"nothing":     func(*stream) {},
	} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			tops := []string{"a", "l", "way-out"}
			Receive(bytes.NewReader(forged(f)), io.Discard, dir, tops, &Progress{})
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: hangs", name)
		}
		if b, _ := os.ReadFile(filepath.Join(top, "secret")); string(b) != "mine" {
			t.Fatalf("%s: a file outside was changed", name)
		}
		for _, p := range []string{"a", "b"} {
			if _, err := os.Lstat(filepath.Join(dir, p)); err == nil {
				t.Errorf("%s: %s was written", name, p)
			}
		}
		if l, _ := os.ReadDir(top); len(l) != 2 {
			t.Fatalf("%s: something appeared outside: %v", name, l)
		}
	}
	// A small block that claims to be huge when unpacked.
	big := newPacker(io.Discard).fast.EncodeAll(make([]byte, 100<<20), nil)
	raw := append([]byte{packed, byte(len(big) >> 24), byte(len(big) >> 16), byte(len(big) >> 8), byte(len(big))}, big...)
	if _, err := io.Copy(io.Discard, newUnpacker(bytes.NewReader(raw))); err == nil {
		t.Error("a zip bomb was unpacked")
	}
}

func FuzzReceive(f *testing.F) {
	b, _ := json.Marshal(entry{Path: []byte("a"), Size: 3})
	f.Add(append(append([]byte{'f', byte(len(b))}, b...), 'e', 0, 'd', 3, 1, 2, 3, 'h', 0))
	f.Fuzz(func(t *testing.T, in []byte) {
		top := t.TempDir()
		dir := filepath.Join(top, "in")
		os.Mkdir(dir, 0o755)
		Receive(bytes.NewReader(forged(func(s *stream) { s.w.Write(in) })), io.Discard, dir, nil, &Progress{})
		if l, _ := os.ReadDir(top); len(l) != 1 {
			t.Fatal("wrote outside")
		}
	})
}

func BenchmarkRandom(b *testing.B) { bench(b, random(64<<20)) }
func BenchmarkLogText(b *testing.B) {
	bench(b, bytes.Repeat([]byte("2026-12-30 request 17 took 3 ms\n"), 2<<20))
}

func bench(b *testing.B, data []byte) {
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		r, w := io.Pipe()
		go func() { p := newPacker(w); p.Write(data); p.Close(); w.Close() }()
		if n, err := io.Copy(io.Discard, newUnpacker(r)); err != nil || int(n) != len(data) {
			b.Fatal(n, err)
		}
	}
}

// A log after a film must still be compressed, however the work is timed.
func TestFilmThenLog(t *testing.T) {
	p := newPacker(io.Discard)
	p.Write(random(40 << 20))
	film := p.In.Load()
	p.NewFile()
	p.Write(bytes.Repeat([]byte("the same line again\n"), 1<<20))
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if extra := p.Out.Load() - film; extra > 2<<20 {
		t.Fatalf("the log took %d bytes", extra)
	}
}
