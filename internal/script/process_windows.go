package script

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func configureProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
}
func signalProcess(p *os.Process, s string) error {
	switch strings.ToUpper(s) {
	case "BREAK", "SIGBREAK":
		return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(p.Pid))
	case "KILL", "TERM", "SIGKILL", "SIGTERM", "9", "15":
		return p.Kill()
	default:
		return fmt.Errorf("signal %s is unsupported on Windows", s)
	}
}
func processSignal(p *os.ProcessState) string { return "" }
