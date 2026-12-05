//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// ownGroup starts c in a process group of its own.
func ownGroup(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
