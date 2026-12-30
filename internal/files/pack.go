// Package files copies files and folders over a connection that somebody else
// already made safe: ssh does the login, the encryption and the check of every
// byte on the way. This package only decides what to send.
package files

import (
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/klauspost/compress/zstd"
)

const (
	blockSize = 512 << 10
	plain     = 0
	packed    = 1
)

// packer cuts a stream into blocks and compresses the blocks that get smaller.
// Several processors work at once; the blocks leave in their old order.
type packer struct {
	w       io.Writer
	buf     []byte
	jobs    chan *block
	slots   chan struct{}
	done    chan struct{}
	mu      sync.Mutex
	err     error
	fast    *zstd.Encoder
	better  *zstd.Encoder
	skip    int // blocks to send as they are before trying again
	run     int // blocks in a row that did not shrink
	verdict *atomic.Int32

	In, Out atomic.Int64
}

type block struct {
	raw, out []byte
	kind     byte
	ready    chan struct{}
}

func newPacker(w io.Writer) *packer {
	n := min(max(runtime.GOMAXPROCS(0)-1, 1), 6)
	p := &packer{w: w, jobs: make(chan *block, n+2), slots: make(chan struct{}, n), done: make(chan struct{}), verdict: new(atomic.Int32)}
	p.fast, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(n), zstd.WithEncoderCRC(false))
	p.better, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBetterCompression), zstd.WithEncoderConcurrency(n), zstd.WithEncoderCRC(false))
	go p.drain()
	return p
}

func (p *packer) Write(b []byte) (int, error) {
	n := len(b)
	for len(b) > 0 {
		if p.buf == nil {
			p.buf = make([]byte, 0, blockSize)
		}
		k := min(len(b), blockSize-len(p.buf))
		p.buf = append(p.buf, b[:k]...)
		b = b[k:]
		if len(p.buf) == blockSize {
			if err := p.Flush(); err != nil {
				return 0, err
			}
		}
	}
	return n, p.failed()
}

// NewFile forgets what the last file was like: a film says nothing about the log
// that follows it. Blocks of the old file that are still being compressed keep
// the old verdict and cannot speak about the new one.
func (p *packer) NewFile() { p.verdict, p.run, p.skip = new(atomic.Int32), 0, 0 }

// Flush sends what is waiting, without waiting for it to arrive.
func (p *packer) Flush() error {
	if len(p.buf) == 0 {
		return p.failed()
	}
	j := &block{raw: p.buf, ready: make(chan struct{})}
	p.buf = nil
	// The verdict on recent blocks: films and zip files do not shrink, so only
	// one block in a while is tried again.
	switch p.verdict.Swap(0) {
	case 1:
		p.run, p.skip = 0, 0
	case -1:
		p.run++
		p.skip = min(1<<p.run, 64)
	}
	try := len(j.raw) >= 128 && p.skip == 0
	if p.skip > 0 {
		p.skip--
	}
	// If blocks pile up, the network is the slow part and the processors have
	// time to compress harder.
	enc := p.fast
	if len(p.jobs) >= cap(p.jobs)-2 {
		enc = p.better
	}
	p.In.Add(int64(len(j.raw)))
	verdict := p.verdict
	if try {
		p.slots <- struct{}{}
		go func() {
			defer func() { <-p.slots; close(j.ready) }()
			out := enc.EncodeAll(j.raw, make([]byte, 0, len(j.raw)/2))
			if len(out) < len(j.raw)-len(j.raw)/32 {
				j.out, j.kind = out, packed
				verdict.Store(1)
				return
			}
			j.out = j.raw
			if len(j.raw) == blockSize {
				verdict.CompareAndSwap(0, -1)
			}
		}()
	} else {
		j.out = j.raw
		close(j.ready)
	}
	p.jobs <- j
	return p.failed()
}

func (p *packer) drain() {
	defer close(p.done)
	var head [5]byte
	for j := range p.jobs {
		<-j.ready
		if p.failed() != nil {
			continue // keep emptying, so that nobody waits forever
		}
		head[0] = j.kind
		binary.BigEndian.PutUint32(head[1:], uint32(len(j.out)))
		_, err := p.w.Write(head[:])
		if err == nil {
			_, err = p.w.Write(j.out)
		}
		p.Out.Add(int64(len(j.out) + 5))
		if err != nil {
			p.mu.Lock()
			p.err = err
			p.mu.Unlock()
		}
	}
}

func (p *packer) failed() error { p.mu.Lock(); defer p.mu.Unlock(); return p.err }

// Close sends the rest and waits until it left.
func (p *packer) Close() error {
	p.Flush()
	close(p.jobs)
	<-p.done
	p.fast.Close()
	p.better.Close()
	return p.failed()
}

// unpacker is the other direction. The sizes come from the other computer, so
// each is checked before memory is set aside.
type unpacker struct {
	r    io.Reader
	dec  *zstd.Decoder
	in   []byte
	mem  []byte
	rest []byte
	In   atomic.Int64
}

var errBad = errors.New("the other computer sent something that sshlink does not understand")

func newUnpacker(r io.Reader) *unpacker {
	d, _ := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(blockSize))
	return &unpacker{r: r, dec: d}
}

func (u *unpacker) Read(b []byte) (int, error) {
	for len(u.rest) == 0 {
		var head [5]byte
		if _, err := io.ReadFull(u.r, head[:]); err != nil {
			return 0, err
		}
		n := binary.BigEndian.Uint32(head[1:])
		if n == 0 || n > blockSize || head[0] > packed {
			return 0, errBad
		}
		if cap(u.in) < int(n) {
			u.in = make([]byte, blockSize)
		}
		u.in = u.in[:n]
		if _, err := io.ReadFull(u.r, u.in); err != nil {
			return 0, noEOF(err)
		}
		u.In.Add(int64(n) + 5)
		if head[0] == plain {
			u.rest = u.in
			break
		}
		out, err := u.dec.DecodeAll(u.in, u.mem[:0])
		if err != nil || len(out) > blockSize {
			return 0, errBad
		}
		u.mem, u.rest = out, out
	}
	n := copy(b, u.rest)
	u.rest = u.rest[n:]
	return n, nil
}

func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
