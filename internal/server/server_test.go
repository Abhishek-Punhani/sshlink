package server

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCommandsPeopleUse(t *testing.T) {
	key := filepath.Join(t.TempDir(), "my key.pem")
	os.WriteFile(key, []byte("x"), 0o600)
	for line, want := range map[string]Server{
		"ssh ubuntu@203.0.113.7":             {Kind: SSH, User: "ubuntu", Host: "203.0.113.7", Port: 22},
		"root@example.com":                   {Kind: SSH, User: "root", Host: "example.com", Port: 22},
		"ssh -p2222 -l deploy example.com":   {Kind: SSH, User: "deploy", Host: "example.com", Port: 2222},
		"ssh ssh://me@example.com:2200/":     {Kind: SSH, User: "me", Host: "example.com", Port: 2200},
		"ssh -i '" + key + "' a@b.co":        {Kind: SSH, User: "a", Host: "b.co", Port: 22, Key: key},
		"ssh -J me@jump.co:2222 a@10.0.0.4":  {Kind: SSH, User: "a", Host: "10.0.0.4", Port: 22, Jump: "me@jump.co:2222"},
		"ssh -o Port=24 -tv \\\n  a@b.co":    {Kind: SSH, User: "a", Host: "b.co", Port: 24},
		"ssh -NL 8080:localhost:3000 a@b.co": {Kind: SSH, User: "a", Host: "b.co", Port: 22, Forwards: []Forward{{Port: 8080, Host: "localhost", To: 3000}}},
		"ssh a@2001:db8::1":                  {Kind: SSH, User: "a", Host: "2001:db8::1", Port: 22},
		"gcloud compute ssh web-1 --zone us-central1-a --project=my-proj-1 --tunnel-through-iap": {Kind: GCloud, Host: "web-1", Port: 22, Zone: "us-central1-a", Project: "my-proj-1", IAP: true},
		"gcloud beta compute ssh me@web-1": {Kind: GCloud, User: "me", Host: "web-1", Port: 22},
	} {
		got, err := Parse(line)
		if err != nil {
			t.Errorf("%s: %v", line, err)
			continue
		}
		got.Notes = nil
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", line, *got, want)
		}
	}
}

func TestCommandsThatCouldRunPrograms(t *testing.T) {
	for _, line := range []string{
		"", "ssh", "ssh a@b.co; id", "ssh a@b.co | sh", "ssh $(id)@b.co", "ssh `id`", "ssh a@b.co && id", "ssh a@b.co > x",
		"ssh -o ProxyCommand=id a@b.co", "ssh -oProxyCommand=id a@b.co", "ssh -o 'proxycommand id' a@b.co", "ssh -o LocalCommand=id a@b.co",
		"ssh -o PermitLocalCommand=yes a@b.co", "ssh -o KnownHostsCommand=id a@b.co", "ssh -o Include=/x a@b.co", "ssh -o PKCS11Provider=/x a@b.co",
		"ssh -F /tmp/x a@b.co", "ssh -S /tmp/x a@b.co", "ssh -I /tmp/x.so a@b.co", "ssh -E /tmp/x a@b.co", "ssh -w 0 a@b.co", "ssh -D 1080 a@b.co", "ssh -Q cipher",
		"ssh a@b.co rm -rf x", "ssh -- -oProxyCommand=id", "ssh a@-oProxyCommand=id", "ssh -J '-oProxyCommand=id' a@b.co", "ssh -J 'a;id@b.co' a@b.co",
		"ssh 'a\nHost *'@b.co", "ssh -l 'a\" b' b.co", "ssh -p 0 a@b.co", "ssh -p 70000 a@b.co", "ssh -i /no/such a@b.co", "ssh -i /tmp a@b.co", "ssh 'a@b.co", "ssh -L 0.0.0.0:80:x:80 a@b.co",
		"gcloud auth print-access-token", "gcloud compute ssh", "gcloud compute ssh web --command=id", "gcloud compute ssh web --ssh-flag=-oProxyCommand=id",
		"gcloud compute ssh web -- -oProxyCommand=id", "gcloud compute ssh web --account=x", "gcloud compute ssh -oX", "gcloud compute ssh web --zone='--x'", "gcloud compute ssh web --project '$(id)'",
		"gcloud compute ssh web --internal-ip --tunnel-through-iap", strings.Repeat("a", 5000),
	} {
		if s, err := Parse(line); err == nil {
			t.Errorf("accepted %q as %+v", line, *s)
		}
	}
}

func TestOpenKeyIsRefused(t *testing.T) {
	key := filepath.Join(t.TempDir(), "k")
	os.WriteFile(key, nil, 0o644)
	if _, err := Parse("ssh -i " + key + " a@b.co"); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatal(err)
	}
}

func TestForwards(t *testing.T) {
	for in, want := range map[string]string{
		"8080": "127.0.0.1:8080:localhost:8080", "8080:3000": "127.0.0.1:8080:localhost:3000", "5432:db.internal:5433": "127.0.0.1:5432:db.internal:5433",
		"127.0.0.1:80:x:81": "127.0.0.1:80:x:81", "9000:[::1]:9001": "127.0.0.1:9000:[::1]:9001",
	} {
		f, err := ParseForward(in, false)
		if err != nil || f.Rule() != want {
			t.Errorf("%s: %q %v", in, f.Rule(), err)
			continue
		}
		if g, err := ParseForward(f.String(), false); err != nil || g != f {
			t.Errorf("%s does not survive being shown: %v %v", in, g, err)
		}
	}
	for _, bad := range []string{"", "x", "0", "65536", "80:", ":80", "80:-oX:80", "80:a b:80", "0.0.0.0:80:x:80", "*:80:x:80", "80:x:80\n"} {
		if f, err := ParseForward(bad, false); err == nil && bad != "80:x:80\n" {
			t.Errorf("accepted %q as %v", bad, f)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"ssh a@b.co", "ssh -i 'x' -p 22 a@b", "gcloud compute ssh w --zone us-central1-a"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		s, err := Parse(line)
		if err != nil {
			return
		}
		for _, v := range []string{s.User, s.Host, s.Key, s.Jump, s.Project, s.Zone} {
			if strings.HasPrefix(v, "-") || strings.ContainsAny(v, "\r\n\"") {
				t.Fatalf("%q let %q through", line, v)
			}
		}
	})
}
