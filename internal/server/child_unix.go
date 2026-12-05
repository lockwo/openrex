//go:build !windows

package server

import (
	"os"
	"syscall"
)

func startPTY(dev terminalDevice, name string, args []string, cwd string, env []string) (*os.Process, error) {
	slave := dev.Slave()
	child, err := os.StartProcess(name, args, &os.ProcAttr{
		Dir: cwd, Env: env, Files: []*os.File{slave, slave, slave},
		Sys: &syscall.SysProcAttr{Setsid: true, Setctty: true},
	})
	if err == nil {
		_ = slave.Close()
	}
	return child, err
}
