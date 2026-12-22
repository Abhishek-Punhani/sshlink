package pair

import (
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

type quietListener struct{ done chan struct{} }

func (q quietListener) Accept() (net.Conn, error) { <-q.done; return nil, net.ErrClosed }
func (q quietListener) Close() error {
	select {
	case <-q.done:
	default:
		close(q.done)
	}
	return nil
}
func (q quietListener) Addr() net.Addr { return &net.TCPAddr{} }

// Runs on a pretend clock: two minutes pass at once.
func TestCodeExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		_, err := Listen(quietListener{make(chan struct{})}, "123456", Info{}, Hooks{})
		if !errors.Is(err, ErrExpired) || time.Since(begin) != CodeLife {
			t.Errorf("%v after %v", err, time.Since(begin))
		}
	})
}
