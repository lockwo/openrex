//go:build !windows

package script

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func configureProcess(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }
func signalProcess(p *os.Process, name string) error {
	sig := unix.SignalNum("SIG" + strings.TrimPrefix(strings.ToUpper(name), "SIG"))
	if sig == 0 {
		n, err := strconv.Atoi(name)
		if err != nil || n <= 0 || unix.SignalName(syscall.Signal(n)) == "" {
			return fmt.Errorf("unknown signal %q", name)
		}
		sig = syscall.Signal(n)
	}
	return unix.Kill(-p.Pid, sig)
}
func processSignal(p *os.ProcessState) string {
	if ws, ok := p.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return unix.SignalName(ws.Signal())
	}
	return ""
}
