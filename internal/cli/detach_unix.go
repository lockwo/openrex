//go:build !windows

package cli

import (
	"os/exec"
	"syscall"
)

// detach starts cmd in its own session, so that it outlives this command
// and its terminal.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func processAlive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// limitRights leaves a server's rights as they are: only Windows hands a
// server reduced rights.
func limitRights(*exec.Cmd) error { return nil }
