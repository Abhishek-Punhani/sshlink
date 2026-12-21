// Package spake2 implements SPAKE2 from RFC 9382 with the ciphersuite
// P256-SHA256-HKDF-HMAC, roles A (goes first, uses M) and B (uses N).
//
// The curve arithmetic, hashing, HKDF and HMAC are the Go standard library's.
// Only the recipe that joins them is written here, and the tests check every
// step against Appendix B of the RFC.
//
// crypto/elliptic marks its point functions as deprecated because they are easy
// to misuse; most programs want plain ECDH. A PAKE needs to add points, which
// crypto/ecdh cannot do. For P-256 these functions run the same constant-time
// code as crypto/ecdh. The conversions through big.Int around them are not
// constant time; a code is used once and then dead, so there is nothing to
// measure repeatedly.
package spake2

import (
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"

	"golang.org/x/crypto/scrypt"
)

const (
	// PointSize is the length of the one public message each side sends.
	PointSize = 65
	// ConfirmSize is the length of a key confirmation.
	ConfirmSize = sha256.Size
)

var (
	ErrBadPoint = errors.New("spake2: not a valid curve point")
	ErrConfirm  = errors.New("spake2: the other side does not know the same code")

	curve = elliptic.P256()
	// The two fixed points of RFC 9382, section 6. Nobody knows how they relate
	// to the generator; that is what stops offline guessing.
	pointM = fixed("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f")
	pointN = fixed("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49")
)

type point struct{ x, y *big.Int }

func fixed(s string) point {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	x, y := elliptic.UnmarshalCompressed(curve, b)
	if x == nil {
		panic("spake2: bad constant")
	}
	return point{x, y}
}

func (p point) mul(k []byte) point {
	x, y := curve.ScalarMult(p.x, p.y, k)
	return point{x, y}
}

func (p point) add(q point) point {
	x, y := curve.Add(p.x, p.y, q.x, q.y)
	return point{x, y}
}

func (p point) neg() point {
	return point{p.x, new(big.Int).Sub(curve.Params().P, p.y)}
}

// Go writes the point at infinity as (0, 0).
func (p point) infinity() bool { return p.x.Sign() == 0 && p.y.Sign() == 0 }

func (p point) bytes() []byte { return elliptic.Marshal(curve, p.x, p.y) }

// Side is one party's half of a single run. It must never be used twice.
type Side struct {
	first    bool
	idA, idB string
	aad      []byte
	w, x     []byte // big-endian, 32 bytes
	msg      []byte
}

// Keys is what a finished run gives. Shared may be used only after the other
// side's confirmation has been checked with Verify.
type Keys struct {
	Shared []byte
	mine   []byte
	theirs []byte
}

// New starts a run. first is true for role A.
func New(first bool, code, idA, idB string, aad []byte) (*Side, error) {
	// RFC 9382 asks for a memory-hard hash, 64 bits longer than the group order.
	h, err := scrypt.Key([]byte(code), []byte("sshlink/1 code"), 1<<15, 8, 1, 40)
	if err != nil {
		return nil, err
	}
	n := curve.Params().N
	w := new(big.Int).Mod(new(big.Int).SetBytes(h), n)
	x, err := rand.Int(rand.Reader, new(big.Int).Sub(n, big.NewInt(1)))
	if err != nil {
		return nil, err
	}
	x.Add(x, big.NewInt(1)) // 1 to n-1
	return start(first, w.FillBytes(make([]byte, 32)), x.FillBytes(make([]byte, 32)), idA, idB, aad), nil
}

func start(first bool, w, x []byte, idA, idB string, aad []byte) *Side {
	s := &Side{first: first, idA: idA, idB: idB, aad: aad, w: w, x: x}
	gx, gy := curve.ScalarBaseMult(x)
	s.msg = s.blind(first).mul(w).add(point{gx, gy}).bytes()
	return s
}

func (s *Side) blind(first bool) point {
	if first {
		return pointM
	}
	return pointN
}

// Message is the public value to send.
func (s *Side) Message() []byte { return s.msg }

// Finish takes the other side's public value and derives the keys.
func (s *Side) Finish(peer []byte) (*Keys, error) {
	_, tt, err := s.transcript(peer)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(tt)
	ke, ka := sum[:16], sum[16:]
	kc, err := hkdf.Key(sha256.New, ka, nil, "ConfirmationKeys"+string(s.aad), 32)
	if err != nil {
		return nil, err
	}
	a, b := mac(kc[:16], tt), mac(kc[16:], tt)
	if s.first {
		return &Keys{Shared: ke, mine: a, theirs: b}, nil
	}
	return &Keys{Shared: ke, mine: b, theirs: a}, nil
}

func (s *Side) transcript(peer []byte) (k, tt []byte, err error) {
	if len(peer) != PointSize || peer[0] != 4 {
		return nil, nil, ErrBadPoint
	}
	x, y := elliptic.Unmarshal(curve, peer) // checks that the point is on the curve
	if x == nil {
		return nil, nil, ErrBadPoint
	}
	mask := s.blind(!s.first).mul(s.w)
	shared := point{x, y}.add(mask.neg()).mul(s.x)
	if shared.infinity() {
		return nil, nil, ErrBadPoint
	}
	k = shared.bytes()
	pA, pB := s.msg, peer
	if !s.first {
		pA, pB = peer, s.msg
	}
	for _, part := range [][]byte{[]byte(s.idA), []byte(s.idB), pA, pB, k, s.w} {
		tt = binary.LittleEndian.AppendUint64(tt, uint64(len(part)))
		tt = append(tt, part...)
	}
	return k, tt, nil
}

func mac(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

// Confirmation proves to the other side that this side has the same keys.
func (k *Keys) Confirmation() []byte { return k.mine }

// Verify checks the other side's proof in constant time.
func (k *Keys) Verify(got []byte) error {
	if !hmac.Equal(got, k.theirs) {
		return ErrConfirm
	}
	return nil
}
