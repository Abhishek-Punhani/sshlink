package store

import (
	"math/rand/v2"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const childHome = "SSHLINK_TEST_CHILD_HOME"

// Not a test by itself: the program that TestKilledForReal kills.
func TestChild(t *testing.T) {
	h := os.Getenv(childHome)
	if h == "" {
		t.Skip("only runs as a child")
	}
	s, _ := Open(h, true)
	for i := 0; ; i++ {
		p := peer(t, i%3+1, "laptop")
		if a, err := s.Add(p); err != nil {
			t.Fatal(err)
		} else if i%2 == 0 {
			s.Remove(a)
		}
		if i == 0 {
			os.Stdout.WriteString("working\n")
		}
	}
}

// A real program is killed (SIGKILL, no time to clean up) at random moments
// while it adds and removes computers as fast as it can.
func TestKilledForReal(t *testing.T) {
	s := home(t)
	keys := "ssh-ed25519 AAAAold someone@else\n"
	put(t, s.ConfigPath(), oldConfig, 0o600)
	put(t, s.AuthKeys, keys, 0o600)
	cut := 0
	for range 25 {
		c := exec.Command(os.Args[0], "-test.run=^TestChild$")
		c.Env = append(os.Environ(), childHome+"="+strings.TrimSuffix(s.SSHDir, "/.ssh"))
		out, err := c.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		// Slow machines need long to start it, so wait for its first change.
		if _, err := out.Read(make([]byte, 1)); err != nil {
			t.Fatal("the child did no work: ", err)
		}
		time.Sleep(time.Duration(rand.IntN(40_000)) * time.Microsecond)
		c.Process.Kill()
		c.Wait()
		if !strings.HasSuffix(get(s.ConfigPath()), oldConfig) || !strings.HasSuffix(get(s.AuthKeys), keys) {
			t.Fatal("the user's lines were damaged")
		}
		did, err := s.Repair()
		if err != nil {
			t.Fatal(err)
		}
		if did {
			cut++
		}
		st, err := s.Read()
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(get(s.AuthKeys), tagPrefix); n != len(st.Peers) {
			t.Fatalf("%d computers in the list, %d lines", len(st.Peers), n)
		}
		for _, p := range st.Peers {
			if !s.HasLine(p) {
				t.Fatal("list and authorized_keys disagree")
			}
		}
	}
	t.Logf("%d of 25 kills cut a change in half; all were finished afterwards", cut)
	if cut == 0 {
		t.Error("no kill hit a change; the test proves nothing")
	}
}
