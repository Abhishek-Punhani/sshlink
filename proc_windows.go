package main

import "os/exec"

func ownGroup(*exec.Cmd, bool) {}
func endProcess(c *exec.Cmd)   { c.Process.Kill() }
func guard(*exec.Cmd) func()   { return func() {} }
