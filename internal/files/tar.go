package files

import (
	"archive/tar"
	"bufio"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

// For servers without sshlink: one compressed tar stream, which every Linux and
// Mac understands. It cannot skip what is there or go on after a break.

func SendTar(w io.Writer, how string, paths []string, pr *Progress) (*Summary, error) {
	start := time.Now()
	list, left, err := collect(paths)
	if err != nil {
		return nil, err
	}
	for _, e := range list {
		if !e.Dir && e.Link == nil {
			pr.Total.Add(e.Size)
			pr.Of.Add(1)
		}
	}
	cw := &counter{w: w, n: &pr.Wire}
	var z io.WriteCloser
	if how == "zstd" {
		z, err = zstd.NewWriter(cw, zstd.WithEncoderLevel(zstd.SpeedFastest))
	} else {
		z, err = gzip.NewWriterLevel(cw, gzip.BestSpeed)
	}
	if err != nil {
		return nil, err
	}
	t := tar.NewWriter(z)
	sm := &Summary{Problems: left}
	buf := make([]byte, 256<<10)
	for i := range list {
		e := &list[i]
		h := &tar.Header{Name: "./" + string(e.Path), Mode: int64(mode(e.Mode)), ModTime: time.Unix(0, e.Time), Format: tar.FormatPAX, Typeflag: tar.TypeReg}
		h.ModTime = h.ModTime.Truncate(time.Second)
		if e.Dir {
			h.Typeflag, h.Name, h.Mode = tar.TypeDir, h.Name+"/", h.Mode|0o700
		} else if e.Link != nil {
			h.Typeflag, h.Linkname = tar.TypeSymlink, string(e.Link)
		}
		if h.Typeflag != tar.TypeReg {
			if err := t.WriteHeader(h); err != nil {
				return nil, err
			}
			continue
		}
		pr.Now.Store(string(e.Path))
		f, err := os.Open(e.from)
		if err != nil {
			sm.problem(e, err)
			continue
		}
		fi, err := f.Stat()
		if err == nil {
			h.Size = fi.Size()
			err = t.WriteHeader(h)
		}
		if err == nil {
			_, err = io.CopyBuffer(struct{ io.Writer }{t}, struct{ io.Reader }{&counter{r: io.LimitReader(f, h.Size), n: &pr.Done}}, buf)
		}
		f.Close()
		if err == nil {
			err = t.Flush() // fails if the file got shorter meanwhile
		}
		if err != nil {
			return nil, errors.New(string(e.Path) + ": " + reason(err))
		}
		sm.Files++
		sm.Bytes += h.Size
		pr.Files.Add(1)
	}
	if err := t.Close(); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	sm.Wire, sm.Took = pr.Wire.Load(), time.Since(start)
	return sm, nil
}

// ReceiveTar takes only names under tops, for the same reason as Receive.
func ReceiveTar(r io.Reader, how, dir string, tops []string, pr *Progress) (*Summary, error) {
	start := time.Now()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	cr := bufio.NewReaderSize(&counter{r: r, n: &pr.Wire}, 256<<10)
	var z io.Reader
	if how == "zstd" {
		d, err := zstd.NewReader(cr, zstd.WithDecoderMaxWindow(128<<20))
		if err != nil {
			return nil, err
		}
		defer d.Close()
		z = d
	} else if z, err = gzip.NewReader(cr); err != nil {
		return nil, noEOF(err)
	}
	t := tar.NewReader(z)
	sm := &Summary{}
	type later struct {
		p string
		h *tar.Header
	}
	var dirs, links []later
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, noEOF(err)
		}
		p := path.Clean(h.Name)
		if !allowed(p, tops) {
			return nil, errBad
		}
		e := &entry{Path: []byte(p)}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(p, 0o700); err != nil {
				sm.problem(e, err)
				continue
			}
			dirs = append(dirs, later{p, h})
		case tar.TypeSymlink:
			links = append(links, later{p, h})
		case tar.TypeReg:
			pr.Now.Store(p)
			pr.Total.Add(h.Size)
			part := path.Join(path.Dir(p), partPrefix+"tar")
			root.MkdirAll(path.Dir(p), 0o755)
			f, err := root.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			if err != nil {
				sm.problem(e, err)
				continue
			}
			_, err = io.Copy(f, &counter{r: t, n: &pr.Done})
			if err != nil {
				f.Close()
				root.Remove(part)
				return nil, noEOF(err)
			}
			f.Chmod(mode(uint32(h.Mode)))
			if err = f.Close(); err == nil {
				root.Chtimes(part, time.Time{}, h.ModTime)
				err = root.Rename(part, p)
			}
			if err != nil {
				root.Remove(part)
				sm.problem(e, err)
				continue
			}
			sm.Files++
			sm.Bytes += h.Size
			pr.Files.Add(1)
		default:
			sm.problem(e, errors.New("not a normal file"))
		}
	}
	for _, l := range links {
		if !stays(l.p, l.h.Linkname) {
			sm.problem(&entry{Path: []byte(l.p)}, errors.New("a link that points outside the folder"))
			continue
		}
		if fi, err := root.Lstat(l.p); err == nil && !fi.IsDir() {
			root.Remove(l.p)
		}
		if err := root.Symlink(l.h.Linkname, l.p); err != nil {
			sm.problem(&entry{Path: []byte(l.p)}, err)
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		root.Chmod(dirs[i].p, mode(uint32(dirs[i].h.Mode))|0o700)
		root.Chtimes(dirs[i].p, time.Time{}, dirs[i].h.ModTime)
	}
	sm.Wire, sm.Took = pr.Wire.Load(), time.Since(start)
	return sm, nil
}

type adder interface{ Add(int64) int64 }

type counter struct {
	r io.Reader
	w io.Writer
	n adder
}

func (c *counter) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n.Add(int64(n))
	return n, err
}
func (c *counter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n.Add(int64(n))
	return n, err
}

// Top is the name that a remote path will have here.
func Top(p string) (string, error) {
	b := path.Base(path.Clean(p))
	if b == "." || b == "/" || b == ".." || b == "~" || strings.ContainsAny(p, "\x00\n\r") {
		return "", errors.New("give a file or a folder with a name")
	}
	return b, nil
}
