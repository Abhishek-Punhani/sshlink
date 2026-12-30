// Command pack makes .deb and .tar.gz files on any system, without dpkg. A .deb
// is an "ar" archive with three parts: a version, a description and the files.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type file struct {
	name string
	mode int64
	data []byte
}

// One fixed time, so that the same source gives the same package.
var when = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func targz(files []file, prefix string, dirs bool) []byte {
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	t := tar.NewWriter(g)
	seen := map[string]bool{}
	add := func(h *tar.Header, data []byte) {
		h.ModTime, h.Uname, h.Gname, h.Format = when, "root", "root", tar.FormatGNU
		check(t.WriteHeader(h))
		_, err := t.Write(data)
		check(err)
	}
	var parents func(string)
	parents = func(d string) {
		if d == "." || d == "/" || seen[d] {
			return
		}
		parents(path.Dir(d))
		seen[d] = true
		add(&tar.Header{Typeflag: tar.TypeDir, Name: prefix + d + "/", Mode: 0o755}, nil)
	}
	for _, f := range files {
		if dirs {
			parents(path.Dir(f.name))
		}
		add(&tar.Header{Typeflag: tar.TypeReg, Name: prefix + f.name, Mode: f.mode, Size: int64(len(f.data))}, f.data)
	}
	check(t.Close())
	check(g.Close())
	return b.Bytes()
}

func deb(arch, version string, files []file) []byte {
	size := 0
	var sums strings.Builder
	for _, f := range files {
		size += len(f.data)
		fmt.Fprintf(&sums, "%x  %s\n", md5.Sum(f.data), f.name)
	}
	// openssh-server is only a suggestion: installing it would switch on logins
	// to this computer, and that is the owner's decision.
	control := fmt.Sprintf(`Package: sshlink
Version: %s
Architecture: %s
Maintainer: sshlink <sshlink@localhost>
Installed-Size: %d
Depends: openssh-client
Suggests: openssh-server, xdg-utils, wl-clipboard | xclip
Section: net
Priority: optional
Description: connect your own computers and servers with one click
 Pair two computers with a six-digit code, or add a server with its ssh
 command. Then connect, forward ports, copy files and share the clipboard.
`, version, arch, size/1024)
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, p := range []struct {
		name string
		data []byte
	}{
		{"debian-binary", []byte("2.0\n")},
		{"control.tar.gz", targz([]file{{"control", 0o644, []byte(control)}, {"md5sums", 0o644, []byte(sums.String())}}, "./", false)},
		{"data.tar.gz", targz(files, "./", true)},
	} {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", p.name, when.Unix(), 0, 0, "100644", len(p.data))
		b.Write(p.data)
		if len(p.data)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func load(p string) []byte { b, err := os.ReadFile(p); check(err); return b }

func main() {
	log.SetFlags(0)
	m := regexp.MustCompile(`(?m)^\tversion\s+= "(.+)"`).FindSubmatch(load("main.go"))
	version := string(m[1])
	check(os.MkdirAll("dist", 0o755))
	tmp, err := os.MkdirTemp("", "pack")
	check(err)
	defer os.RemoveAll(tmp)
	desktop, icon, install := load("packaging/linux/sshlink.desktop"), load("packaging/linux/sshlink.svg"), load("packaging/linux/install.sh")
	var wg sync.WaitGroup
	for _, a := range []struct{ deb, arch, arm string }{{"arm64", "arm64", ""}, {"amd64", "amd64", ""}, {"armhf", "arm", "7"}} {
		wg.Go(func() {
			bin := filepath.Join(tmp, a.deb)
			c := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", bin, ".")
			c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+a.arch, "GOARM="+a.arm)
			c.Stderr = os.Stderr
			check(c.Run())
			prog := load(bin)
			out := func(name string, b []byte) {
				check(os.WriteFile(filepath.Join("dist", name), b, 0o644))
				fmt.Fprintf(io.Writer(os.Stdout), "dist/%s\n", name)
			}
			out(fmt.Sprintf("sshlink_%s_%s.deb", version, a.deb), deb(a.deb, version, []file{
				{"usr/bin/sshlink", 0o755, prog},
				{"usr/share/applications/sshlink.desktop", 0o644, desktop},
				{"usr/share/icons/hicolor/scalable/apps/sshlink.svg", 0o644, icon},
			}))
			d := fmt.Sprintf("sshlink-%s-linux-%s", version, a.deb)
			out(d+".tar.gz", targz([]file{{"sshlink", 0o755, prog}, {"install.sh", 0o755, install}, {"sshlink.desktop", 0o644, desktop}, {"sshlink.svg", 0o644, icon}}, d+"/", false))
		})
	}
	wg.Wait()
}
