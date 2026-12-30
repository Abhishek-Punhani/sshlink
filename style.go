package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"
)

// Colour and movement are only for people. Pipes, scripts, the MCP, NO_COLOR and
// simple terminals get plain text.

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

func fancy(out io.Writer) bool {
	f, ok := out.(*os.File)
	return ok && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && isTerminal(f)
}

func paint(out io.Writer, code, s string) string {
	if !fancy(out) {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func good(out io.Writer, s string) string { return paint(out, "1;38;5;79", s) }
func warn(out io.Writer, s string) string { return paint(out, "1;38;5;221", s) }
func bad(out io.Writer, s string) string  { return paint(out, "1;38;5;210", s) }
func soft(out io.Writer, s string) string { return paint(out, "38;5;245", s) }

var logo = []string{
	`          _     _ _       _    `,
	`  ___ ___| |__ | (_)_ __ | | __`,
	` / __/ __| '_ \| | | '_ \| |/ /`,
	` \__ \__ \ | | | | | | | |   < `,
	` |___/___/_| |_|_|_|_| |_|_|\_\`,
}

// green to blue, the colours of the website's night scene
var shades = []int{84, 79, 79, 80, 80, 74, 75}

func colourLine(s string, shift int) string {
	var b strings.Builder
	for i, r := range s {
		if r == ' ' {
			b.WriteRune(r)
			continue
		}
		fmt.Fprintf(&b, "\x1b[1;38;5;%dm%c", shades[(i/5+shift)%len(shades)], r)
	}
	return b.String() + "\x1b[0m"
}

func printLogo(out io.Writer) {
	if !fancy(out) {
		return
	}
	for i, l := range logo {
		fmt.Fprintln(out, colourLine(l, i))
	}
	fmt.Fprintln(out)
}

// spinner shows that something is going on. The function it returns ends it.
func spinner(out io.Writer, text string) func() {
	if !fancy(out) {
		fmt.Fprintln(out, text+"...")
		return func() {}
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(90 * time.Millisecond)
		defer t.Stop()
		for i := 0; ; i++ {
			fmt.Fprintf(out, "\r\x1b[K  %s  %s", linkFrame(i), text)
			select {
			case <-stop:
				fmt.Fprint(out, "\r\x1b[K")
				return
			case <-t.C:
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(stop); <-done }) }
}

// linkFrame is a light that runs between two computers.
func linkFrame(i int) string {
	const n = 8
	at := i % (2 * n)
	if at >= n {
		at = 2*n - 1 - at
	}
	var b strings.Builder
	b.WriteString("\x1b[38;5;79m[]")
	for j := range n {
		if j == at {
			b.WriteString("\x1b[1;38;5;229m*\x1b[0m")
		} else {
			b.WriteString("\x1b[38;5;240m-")
		}
	}
	return b.String() + "\x1b[38;5;75m[]\x1b[0m"
}
