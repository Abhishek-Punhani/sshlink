//go:build !windows

package main

import (
	"os/exec"
	"strconv"
	"syscall"
)

// ownGroup keeps Ctrl+C in the terminal away from ssh, so that we end it
// ourselves. A program that asks for a passphrase must stay in the group.
func ownGroup(c *exec.Cmd, ask bool) {
	if !ask {
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
}

// endProcess ends the program and what it started (gcloud starts ssh).
func endProcess(c *exec.Cmd) {
	if c.SysProcAttr != nil && c.SysProcAttr.Setpgid {
		syscall.Kill(-c.Process.Pid, syscall.SIGTERM)
		return
	}
	c.Process.Signal(syscall.SIGTERM)
}

// guard ends the program if we die without a chance to do it ourselves, for
// example by kill -9: the pipe closes then, and the waiting shell sees that.
// The returned function calls it off after a normal end.
func guard(c *exec.Cmd) func() {
	who := strconv.Itoa(c.Process.Pid)
	if c.SysProcAttr != nil && c.SysProcAttr.Setpgid {
		who = "-" + who
	}
	g := exec.Command("/bin/sh", "-c", `read x || kill -s TERM -- "$1"`, "sshlink-guard", who)
	g.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, err := g.StdinPipe()
	if err != nil || g.Start() != nil {
		return func() {}
	}
	return func() { in.Write([]byte("ok\n")); in.Close(); g.Wait() }
}
