package files

import (
	"bufio"
	"crypto/sha256"
	"io"
)

// Files that exist on both sides are cut into chunks, and only new chunks are
// sent. The cuts depend on the content (Xia and others, FastCDC, USENIX ATC
// 2016), so one inserted byte moves one chunk and not all that follow.
const (
	minChunk = 16 << 10
	avgBits  = 16 // about 64 KB
	maxChunk = 256 << 10
)

type sum [16]byte // short name of a chunk; the whole file is checked with SHA-256

var gear = func() (t [256]uint64) {
	// Any fixed random-looking table works; both sides need the same one.
	x := uint64(0x9E3779B97F4A7C15)
	for i := range t {
		x += 0x9E3779B97F4A7C15
		z := x
		z = (z ^ z>>30) * 0xBF58476D1CE4E5B9
		z = (z ^ z>>27) * 0x94D049BB133111EB
		t[i] = z ^ z>>31
	}
	return
}()

// Two masks: harder to cut before the average size, easier after it.
const (
	maskHard = (1<<(avgBits+2) - 1) << (64 - avgBits - 2)
	maskEasy = (1<<(avgBits-2) - 1) << (64 - avgBits + 2)
)

func cut(b []byte) int {
	if len(b) <= minChunk {
		return len(b)
	}
	n := min(len(b), maxChunk)
	var h uint64
	i := minChunk
	for ; i < min(n, 1<<avgBits); i++ {
		if h = h<<1 + gear[b[i]]; h&maskHard == 0 {
			return i + 1
		}
	}
	for ; i < n; i++ {
		if h = h<<1 + gear[b[i]]; h&maskEasy == 0 {
			return i + 1
		}
	}
	return n
}

// chunks calls f for each piece of r in order. b is only valid during the call.
func chunks(r io.Reader, f func(b []byte) error) error {
	br := bufio.NewReaderSize(r, 4*maxChunk)
	for {
		b, err := br.Peek(maxChunk)
		if len(b) == 0 {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if err != nil && err != io.EOF {
			return err
		}
		n := cut(b)
		if err := f(b[:n]); err != nil {
			return err
		}
		br.Discard(n)
	}
}

func short(b []byte) (s sum) {
	h := sha256.Sum256(b)
	copy(s[:], h[:])
	return
}
