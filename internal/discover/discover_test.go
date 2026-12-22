package discover

import (
	"context"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
)

func loopback() string {
	if runtime.GOOS == "linux" {
		return "lo"
	}
	return "lo0"
}

func TestFindsAnAnnouncedComputer(t *testing.T) {
	if _, err := interfaces(loopback()); err != nil {
		t.Skip("this system has no multicast on its loopback card")
	}
	ctx, cancel := context.WithCancel(t.Context())
	if err := Announce(ctx, loopback(), "00ff", "Old \x1b[31mLaptop", "Linux", 4711); err != nil {
		t.Fatal(err)
	}
	// Something else on this computer may be pairing too, so look for our own port.
	mine := func(wait time.Duration) (names []string) {
		f, err := Search(t.Context(), loopback(), wait)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range f {
			if c.Addr.Port() == 4711 {
				names = append(names, c.Name)
			}
		}
		return names
	}
	if n := mine(time.Second); len(n) != 1 || n[0] != "Old [31mLaptop" {
		t.Fatalf("%q", n)
	}
	cancel()
	time.Sleep(50 * time.Millisecond)
	if n := mine(500 * time.Millisecond); len(n) != 0 {
		t.Errorf("still answers after stopping: %q", n)
	}
}

func TestForgedAnswersAreHarmless(t *testing.T) {
	b, err := answer(1, "x", strings.Repeat("long", 50), "Linux", 1)
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := parse(b); !ok || len(f.Name) > 40 || f.Addr.Addr().IsValid() {
		t.Errorf("%+v %v", f, ok)
	}
	if !local(netip.MustParseAddr("192.168.1.2")) || local(netip.MustParseAddr("8.8.8.8")) {
		t.Error("wrong idea of the local network")
	}
}

func FuzzPackets(f *testing.F) {
	b, _ := answer(1, "x", "n", "o", 1)
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) { parse(b); asksForUs(b) })
}
