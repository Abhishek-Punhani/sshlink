package names

import (
	"strings"
	"testing"
	"unicode"
)

func TestAccepted(t *testing.T) {
	for _, u := range []string{"alice", "first last", `CORP\jane`, "jürgen", "a.b_c-d", "me@corp.example"} {
		if err := User(u); err != nil {
			t.Error(err)
		}
	}
	for _, a := range []string{"192.168.1.5", "fe80::1%en0", "old-laptop.local", "::1"} {
		if err := Address(a); err != nil {
			t.Error(err)
		}
	}
}

func FuzzNames(f *testing.F) {
	f.Add("lap\ntop")
	f.Add("\x1b]0;x\x07")
	f.Add("-oProxyCommand=x")
	f.Fuzz(func(t *testing.T, s string) {
		a := Alias(s)
		if a == "" || a[0] == '-' || len(a) > 40 || strings.Trim(a, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			t.Fatalf("alias %q", a)
		}
		for _, r := range Display(s) {
			if !unicode.IsPrint(r) {
				t.Fatalf("display %q", Display(s))
			}
		}
		if User(s) == nil && (strings.ContainsAny(s, "\r\n\"'%$") || s[0] == '-') {
			t.Fatalf("user %q", s)
		}
		if Address(s) == nil && (strings.ContainsAny(s, "\r\n\"' $") || s[0] == '-') {
			t.Fatalf("address %q", s)
		}
	})
}
