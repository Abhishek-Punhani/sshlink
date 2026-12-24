package main

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// openTerminal opens the user's own terminal program and runs sshlink in it.
// The words after it are our own commands and checked names, never free text.
func openTerminal(s *store.Store, args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	line := shellQuote(exe)
	for _, a := range args {
		line += " " + shellQuote(a)
	}
	if s.Custom {
		line = "SSHLINK_HOME=" + shellQuote(os.Getenv("SSHLINK_HOME")) + " " + line
	}
	switch runtime.GOOS {
	case "darwin":
		// Terminal, or whichever app the user chose for .command files, runs this.
		f, err := os.CreateTemp("", "sshlink-*.command")
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := f.WriteString("#!/bin/sh\nrm -f \"$0\"\nclear\n" + line + "\n"); err != nil {
			return err
		}
		if err := f.Chmod(0o700); err != nil {
			return err
		}
		return exec.Command("/usr/bin/open", f.Name()).Run()
	case "windows":
		return exec.Command("cmd", append([]string{"/c", "start", "sshlink", exe}, args...)...).Run()
	}
	keep := line + ` || { printf '\nPress Enter to close this window. '; read x; }`
	for _, t := range [][]string{
		{"x-terminal-emulator", "-e"}, {"gnome-terminal", "--"}, {"konsole", "-e"}, {"xfce4-terminal", "-x"},
		{"lxterminal", "-e"}, {"kitty"}, {"alacritty", "-e"}, {"foot"}, {"xterm", "-e"},
	} {
		if p, err := exec.LookPath(t[0]); err == nil {
			c := exec.Command(p, append(t[1:], "sh", "-c", keep)...)
			if err := c.Start(); err != nil {
				return err
			}
			go c.Wait()
			return nil
		}
	}
	return errors.New("no terminal program was found; run this in one: sshlink " + strings.Join(args, " "))
}

func openFile(path string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("/usr/bin/open", path).Run()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", path).Run()
	}
	return exec.Command("xdg-open", path).Start()
}
