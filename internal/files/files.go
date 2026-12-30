package files

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// The talk between the two sides:
//
//	sender                              receiver
//	list of all files, 'e'         ->
//	                               <-   for each file: 's' have it, 'w' send it,
//	                                    or 'c' send it, and I have these chunks
//	for each wanted file:
//	'd' bytes or 'r' chunk number  ->
//	'h' SHA-256 of the whole file  ->
//	                               <-   'z' summary
//
// The list goes first and as a whole, so thousands of small files do not wait
// for thousands of answers.
type entry struct {
	Path []byte `json:"p"` // with /, and as bytes: Linux names need not be text
	Size int64  `json:"s,omitempty"`
	Mode uint32 `json:"m,omitempty"`
	Time int64  `json:"t,omitempty"`
	Dir  bool   `json:"d,omitempty"`
	Link []byte `json:"l,omitempty"`

	from string
}

type Summary struct {
	Files    int           `json:"files"`    // written
	Same     int           `json:"same"`     // were there already
	Bytes    int64         `json:"bytes"`    // size of the written files
	Reused   int64         `json:"reused"`   // bytes taken from what was there
	Problems []string      `json:"problems"` // files that did not make it
	Wire     int64         `json:"-"`        // bytes that really went over the line
	Took     time.Duration `json:"-"`
}

// Progress is read by whoever draws the bar.
type Progress struct {
	Total, Done, Wire atomic.Int64
	Files, Of         atomic.Int64
	Now               atomic.Value // string
}

const (
	maxEntries = 2_000_000
	maxFrame   = 64 << 20
	partPrefix = ".sshlink-part-"
)

type stream struct {
	w   *packer
	r   *bufio.Reader
	u   *unpacker
	buf []byte
}

func newStream(r io.Reader, w io.Writer) *stream {
	u := newUnpacker(r)
	return &stream{w: newPacker(w), u: u, r: bufio.NewReaderSize(u, 64<<10)}
}

func (s *stream) send(kind byte, b []byte) error {
	var h [11]byte
	h[0] = kind
	n := binary.PutUvarint(h[1:], uint64(len(b)))
	if _, err := s.w.Write(h[:1+n]); err != nil {
		return err
	}
	_, err := s.w.Write(b)
	return err
}

// next reads one message. The result is valid until the next call.
func (s *stream) next(limit uint64) (byte, []byte, error) {
	kind, err := s.r.ReadByte()
	if err != nil {
		return 0, nil, noEOF(err)
	}
	n, err := binary.ReadUvarint(s.r)
	if err != nil {
		return 0, nil, noEOF(err)
	}
	if n > limit {
		return 0, nil, errBad
	}
	if n > uint64(cap(s.buf)) {
		if n > 1<<20 { // grow only as the bytes really arrive
			var b bytes.Buffer
			if _, err := io.CopyN(&b, s.r, int64(n)); err != nil {
				return 0, nil, noEOF(err)
			}
			s.buf = b.Bytes()
			return kind, s.buf, nil
		}
		s.buf = make([]byte, max(n, 64<<10))
	}
	b := s.buf[:n]
	_, err = io.ReadFull(s.r, b)
	return kind, b, noEOF(err)
}

// ---- sending

// Send sends the files and folders named by paths.
func Send(r io.Reader, w io.Writer, paths []string, pr *Progress) (*Summary, error) {
	s := newStream(r, w)
	sm, err := s.sendAll(paths, pr)
	if err != nil && s.w.failed() != nil {
		// The other side hung up. It may have said why.
		for {
			kind, b, e := s.next(maxFrame)
			if e != nil {
				break
			}
			if kind == 'x' {
				return nil, errors.New(clean(b))
			}
		}
	}
	return sm, err
}

func (s *stream) sendAll(paths []string, pr *Progress) (*Summary, error) {
	start := time.Now()
	list, left, err := collect(paths)
	if err != nil {
		s.send('x', []byte(err.Error()))
		s.w.Close()
		return nil, err
	}
	for i := range list {
		b, err := json.Marshal(&list[i])
		if err != nil {
			return nil, err
		}
		if err := s.send('f', b); err != nil {
			return nil, err
		}
		if !list[i].Dir && list[i].Link == nil {
			pr.Total.Add(list[i].Size)
			pr.Of.Add(1)
		}
	}
	s.send('e', nil)
	if err := s.w.Flush(); err != nil {
		return nil, err
	}
	for i := range list {
		e := &list[i]
		if e.Dir || e.Link != nil {
			continue
		}
		kind, b, err := s.next(maxFrame)
		if err != nil {
			return nil, err
		}
		pr.Now.Store(string(e.Path))
		switch kind {
		case 's':
			pr.Done.Add(e.Size)
		case 'w', 'c':
			var have map[sum]uint32
			if kind == 'c' {
				if len(b)%16 != 0 {
					return nil, errBad
				}
				have = make(map[sum]uint32, len(b)/16)
				for i := 0; i < len(b); i += 16 {
					have[sum(b[i:i+16])] = uint32(i / 16)
				}
			}
			if err := s.sendFile(e, have, pr); err != nil {
				return nil, err
			}
		case 'x':
			return nil, errors.New(clean(b))
		default:
			return nil, errBad
		}
		pr.Files.Add(1)
		pr.Wire.Store(s.w.Out.Load())
	}
	if err := s.w.Close(); err != nil {
		return nil, err
	}
	kind, b, err := s.next(maxFrame)
	if err != nil {
		return nil, err
	}
	if kind == 'x' {
		return nil, errors.New(clean(b))
	}
	sm := &Summary{}
	if kind != 'z' || json.Unmarshal(b, sm) != nil {
		return nil, errBad
	}
	for i, p := range sm.Problems {
		sm.Problems[i] = clean([]byte(p))
	}
	sm.Problems = append(left, sm.Problems...)
	sm.Wire, sm.Took = s.w.Out.Load()+s.u.In.Load(), time.Since(start)
	return sm, nil
}

func (s *stream) sendFile(e *entry, have map[sum]uint32, pr *Progress) error {
	f, err := os.Open(e.from)
	if err != nil {
		return s.send('n', []byte(reason(err))) // this one failed; go on with the rest
	}
	defer f.Close()
	s.w.NewFile()
	h := sha256.New()
	data := func(b []byte) error {
		h.Write(b)
		pr.Done.Add(int64(len(b)))
		pr.Wire.Store(s.w.Out.Load())
		return s.send('d', b)
	}
	if have == nil {
		buf := make([]byte, min(max(e.Size, 1), 256<<10))
		for {
			n, err := f.Read(buf)
			if n > 0 {
				if err := data(buf[:n]); err != nil {
					return err
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return s.send('n', []byte(reason(err)))
			}
		}
	} else {
		var broken error
		err := chunks(f, func(b []byte) error {
			if i, ok := have[short(b)]; ok {
				h.Write(b)
				pr.Done.Add(int64(len(b)))
				broken = s.send('r', binary.BigEndian.AppendUint32(nil, i))
			} else {
				broken = data(b)
			}
			return broken
		})
		if broken != nil {
			return broken
		}
		if err != nil {
			return s.send('n', []byte(reason(err)))
		}
	}
	return s.send('h', h.Sum(nil))
}

// collect lists everything under paths, folders before what is in them.
func collect(paths []string) (list []entry, left []string, err error) {
	tops := map[string]bool{}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, nil, err
		}
		top := filepath.Base(abs)
		if !filepath.IsLocal(top) || top == "." {
			return nil, nil, fmt.Errorf("give a file or a folder with a name, not %s", p)
		}
		if tops[top] {
			return nil, nil, fmt.Errorf("two of the files are called %s; send them one after the other", top)
		}
		tops[top] = true
		if fi, err := os.Stat(abs); err != nil {
			return nil, nil, errors.New(reason(err) + ": " + p)
		} else if abs, err = filepath.EvalSymlinks(abs); err != nil { // the named thing itself may be a link
			return nil, nil, err
		} else if !fi.IsDir() && !fi.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("not a file or a folder: %s", p)
		}
		err = filepath.WalkDir(abs, func(at string, d fs.DirEntry, err error) error {
			rel, e2 := filepath.Rel(abs, at)
			if e2 != nil {
				return e2
			}
			name := path.Join(top, filepath.ToSlash(rel))
			if err != nil {
				left = append(left, name+": "+reason(err))
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if strings.HasPrefix(d.Name(), partPrefix) {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				left = append(left, name+": "+reason(err))
				return nil
			}
			e := entry{Path: []byte(name), Mode: uint32(fi.Mode().Perm()), Time: fi.ModTime().UnixNano(), from: at}
			switch {
			case fi.IsDir():
				e.Dir = true
			case fi.Mode()&fs.ModeSymlink != 0:
				to, err := os.Readlink(at)
				if err != nil || !stays(name, filepath.ToSlash(to)) {
					left = append(left, name+": a link that points outside the folder")
					return nil
				}
				e.Link = []byte(filepath.ToSlash(to))
			case fi.Mode().IsRegular():
				e.Size = fi.Size()
			default:
				left = append(left, name+": not a normal file")
				return nil
			}
			if len(list) >= maxEntries {
				return errors.New("too many files at once")
			}
			list = append(list, e)
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return list, left, nil
}

// stays: a link inside the copied folder that points to something in it.
func stays(name, to string) bool {
	if to == "" || path.IsAbs(to) || strings.ContainsAny(to, "\x00\\") {
		return false
	}
	at := path.Join(path.Dir(name), to)
	top, _, _ := strings.Cut(name, "/")
	return at == top || strings.HasPrefix(at, top+"/")
}

// ---- receiving

type job struct {
	e     entry
	kind  byte
	have  []piece
	base  *os.File
	part  string
	ready chan struct{}
}

type piece struct {
	at int64
	n  int
}

// Receive writes what the other side sends into dir. tops are the names we
// asked for; nil accepts any. os.Root makes sure that no name, and no link that
// is already there, leads outside dir.
func Receive(r io.Reader, w io.Writer, dir string, tops []string, pr *Progress) (*Summary, error) {
	start := time.Now()
	s := newStream(r, w)
	sm, err := s.receive(dir, tops, pr, func() {
		if c, ok := w.(io.Closer); ok {
			c.Close()
		}
	})
	if err != nil {
		s.send('x', []byte(err.Error()))
		s.w.Close()
		return nil, err
	}
	b, _ := json.Marshal(sm)
	s.send('z', b)
	if err := s.w.Close(); err != nil {
		return nil, err
	}
	sm.Wire, sm.Took = s.w.Out.Load()+s.u.In.Load(), time.Since(start)
	return sm, nil
}

func (s *stream) receive(dir string, tops []string, pr *Progress, hangUp func()) (sum *Summary, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	sm := &Summary{}
	var jobs []*job
	var dirs, links []entry
	seen := map[string]bool{}
	for done := false; !done; {
		kind, b, err := s.next(1 << 20)
		if err != nil {
			return nil, err
		}
		switch kind {
		case 'x':
			return nil, errors.New(clean(b))
		case 'e':
			done = true
		case 'f':
			var e entry
			if json.Unmarshal(b, &e) != nil || !allowed(string(e.Path), tops) || e.Size < 0 {
				return nil, errBad
			}
			key := string(e.Path)
			if runtime.GOOS != "linux" {
				key = strings.ToLower(key) // A and a are one file here
			}
			if len(seen) >= maxEntries {
				return nil, errBad
			}
			twice := seen[key]
			seen[key] = true
			switch {
			case e.Dir && !twice:
				dirs = append(dirs, e)
			case e.Link != nil && !twice:
				links = append(links, e)
			case !e.Dir && e.Link == nil:
				j := &job{e: e, ready: make(chan struct{})}
				if twice {
					j.kind = 'q'
				}
				jobs = append(jobs, j)
				pr.Total.Add(e.Size)
				pr.Of.Add(1)
			}
		default:
			return nil, errBad
		}
	}
	for _, d := range dirs {
		if err := root.MkdirAll(string(d.Path), 0o700); err != nil {
			sm.problem(&d, err)
		}
	}

	stop := make(chan struct{})
	sent := make(chan struct{})
	defer func() { // before root closes, and before anybody else uses s.w
		close(stop)
		if err != nil {
			hangUp() // the other side may not be reading any more
		}
		<-sent
		for _, j := range jobs {
			if j.base != nil {
				j.base.Close()
			}
		}
	}()
	go func() { // answers run ahead of the data
		defer close(sent)
		last := time.Now()
		for _, j := range jobs {
			select {
			case <-stop:
				return
			default:
			}
			if j.e.Size > 4<<20 {
				s.w.Flush() // looking at a big file takes a while
			}
			sums := j.look(root)
			close(j.ready)
			k := j.kind
			if k == 'q' {
				k = 's'
			}
			if s.send(k, sums) != nil {
				return
			}
			if time.Since(last) > 5*time.Millisecond {
				s.w.Flush()
				last = time.Now()
			}
		}
		s.w.Flush()
	}()

	for _, j := range jobs {
		select {
		case <-j.ready:
		case <-sent:
			select {
			case <-j.ready:
			default:
				return nil, errors.New("the connection broke")
			}
		}
		pr.Now.Store(string(j.e.Path))
		switch j.kind {
		case 'q':
			sm.problem(&j.e, errors.New("this computer does not tell its name apart from another one"))
			pr.Done.Add(j.e.Size)
		case 's':
			sm.Same++
			pr.Done.Add(j.e.Size)
		default:
			n, again, bad, err := s.receiveFile(root, j, pr)
			if err != nil {
				return nil, err
			}
			if bad != nil {
				sm.problem(&j.e, bad)
			} else {
				sm.Files++
				sm.Bytes += n
				sm.Reused += again
			}
		}
		pr.Files.Add(1)
		pr.Wire.Store(s.u.In.Load())
	}
	for _, l := range links {
		if !stays(string(l.Path), string(l.Link)) {
			sm.problem(&l, errors.New("a link that points outside the folder"))
			continue
		}
		p := string(l.Path)
		if to, err := root.Readlink(p); err == nil && to == string(l.Link) {
			sm.Same++
			continue
		}
		if fi, err := root.Lstat(p); err == nil && fi.IsDir() {
			sm.problem(&l, errors.New("there is a folder with this name"))
			continue
		}
		root.Remove(p)
		if err := root.Symlink(string(l.Link), p); err != nil {
			sm.problem(&l, err)
		} else {
			sm.Files++
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- { // last, because writing inside changes the time
		d := dirs[i]
		root.Chmod(string(d.Path), mode(d.Mode)|0o700)
		root.Chtimes(string(d.Path), time.Time{}, time.Unix(0, d.Time))
	}
	return sm, nil
}

func (sm *Summary) problem(e *entry, err error) {
	if len(sm.Problems) < 100 {
		sm.Problems = append(sm.Problems, clean(e.Path)+": "+reason(err))
	}
}

// mode: never more open than the usual rights, and never setuid.
func mode(m uint32) os.FileMode { return os.FileMode(m) & 0o755 }

func allowed(p string, tops []string) bool {
	if p == "" || p == "." || !filepath.IsLocal(filepath.FromSlash(p)) || path.Clean(p) != p || strings.ContainsAny(p, "\x00") || len(p) > 4096 {
		return false
	}
	if tops == nil {
		return true
	}
	top, _, _ := strings.Cut(p, "/")
	for _, t := range tops {
		if t == top {
			return true
		}
	}
	return false
}

// look decides what we need of one file. What an earlier try left behind counts
// as an old version, so going on after a break and sending a change are the same.
func (j *job) look(root *os.Root) []byte {
	if j.kind != 0 {
		return nil
	}
	p := string(j.e.Path)
	h := sha256.Sum256(j.e.Path)
	j.part = path.Join(path.Dir(p), partPrefix+hex.EncodeToString(h[:8]))
	j.kind = 'w'
	if old, err := root.Lstat(p); err == nil && old.Mode().IsRegular() && old.Size() == j.e.Size && old.ModTime().UnixNano() == j.e.Time {
		j.kind = 's'
		return nil
	}
	if j.small() {
		return nil
	}
	// The biggest leftover helps most.
	name, best := "", int64(0)
	for _, n := range []string{p, j.part + "-old", j.part} {
		if fi, err := root.Lstat(n); err == nil && fi.Mode().IsRegular() && fi.Size() > best {
			name, best = n, fi.Size()
		}
	}
	if name == "" {
		return nil
	}
	if name == j.part { // out of the way: the new version is written under this name
		if root.Rename(j.part, j.part+"-old") != nil {
			return nil
		}
		name = j.part + "-old"
	}
	f, err := root.Open(name)
	if err != nil {
		return nil
	}
	var sums []byte
	var at int64
	err = chunks(f, func(b []byte) error {
		if len(sums) >= maxFrame-16 {
			return io.ErrShortBuffer
		}
		x := short(b)
		sums = append(sums, x[:]...)
		j.have = append(j.have, piece{at, len(b)})
		at += int64(len(b))
		return nil
	})
	if err != nil && err != io.ErrShortBuffer || len(sums) == 0 {
		f.Close()
		j.have = nil
		return nil
	}
	j.base, j.kind = f, 'c'
	return sums
}

func (j *job) small() bool { return j.e.Size < 2*minChunk }

// receiveFile returns err if the connection is broken, and bad if only this
// file did not work; then the rest goes on.
func (s *stream) receiveFile(root *os.Root, j *job, pr *Progress) (size, reused int64, bad, err error) {
	p := string(j.e.Path)
	f, bad := root.OpenFile(j.part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if bad == nil {
		defer f.Close()
	}
	h := sha256.New()
	mem := make([]byte, 0)
	write := func(b []byte) {
		h.Write(b)
		size += int64(len(b))
		pr.Done.Add(int64(len(b)))
		if bad == nil {
			_, bad = f.Write(b)
		}
	}
	for {
		kind, b, err := s.next(maxChunk)
		if err != nil {
			return 0, 0, nil, fmt.Errorf("the connection broke; run the same command again and it goes on where it stopped (%w)", err)
		}
		pr.Wire.Store(s.u.In.Load())
		switch kind {
		case 'd':
			write(b)
		case 'r':
			if len(b) != 4 || int(binary.BigEndian.Uint32(b)) >= len(j.have) {
				return 0, 0, nil, errBad
			}
			c := j.have[binary.BigEndian.Uint32(b)]
			if cap(mem) < c.n {
				mem = make([]byte, maxChunk)
			}
			if _, e := j.base.ReadAt(mem[:c.n], c.at); e != nil && bad == nil {
				bad = e
			}
			write(mem[:c.n])
			reused += int64(c.n)
		case 'n':
			root.Remove(j.part)
			return 0, 0, errors.New(clean(b)), nil
		case 'h':
			if bad == nil && !bytes.Equal(h.Sum(nil), b) {
				bad = errors.New("it did not arrive complete; send it again")
			}
			if bad == nil {
				bad = f.Chmod(mode(j.e.Mode))
			}
			if bad == nil {
				bad = f.Close()
			}
			if bad == nil {
				bad = root.Chtimes(j.part, time.Time{}, time.Unix(0, j.e.Time))
			}
			if bad == nil {
				if fi, e := root.Lstat(p); e == nil && fi.IsDir() {
					bad = errors.New("there is a folder with this name")
				} else {
					bad = root.Rename(j.part, p) // readers see the old or the new file, never half of one
				}
			}
			if bad != nil {
				root.Remove(j.part)
			}
			if j.base != nil {
				j.base.Close()
				j.base = nil
			}
			if !j.small() {
				root.Remove(j.part + "-old")
			}
			return size, reused, bad, nil
		default:
			return 0, 0, nil, errBad
		}
	}
}

func reason(err error) string {
	var pe *fs.PathError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "it is not there"
	case errors.Is(err, fs.ErrPermission):
		return "no permission"
	case errors.As(err, &pe):
		return pe.Err.Error()
	}
	return err.Error()
}

// clean makes text from the other computer safe to print.
func clean(b []byte) string {
	if len(b) > 300 {
		b = b[:300]
	}
	return strings.Map(func(r rune) rune {
		if r < 32 || r >= 127 && r < 160 || r == utf8.RuneError || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return '?'
		}
		return r
	}, string(b))
}

// Clean is the same for file names that a screen shows.
func Clean(s string) string { return clean([]byte(s)) }
