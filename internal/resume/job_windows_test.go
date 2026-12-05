package resume

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/procinfo"
	"golang.org/x/sys/windows"
)

func TestWindowsTerminalJobOwnsDescendant(t *testing.T) {
	if _, ok := userID(); !ok {
		t.Skip("resume requires an ordinary, non-elevated account")
	}
	job, err := procinfo.NewProcessJob()
	if err != nil {
		t.Fatal(err)
	}
	defer job.Close()
	cmd := exec.Command("cmd.exe", "/d", "/q", "/k")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Process.Kill(); cmd.Wait() }()
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	err = job.Attach(h, cmd.Process.Pid)
	windows.CloseHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	// No startup command ran: the first child is launched only after the
	// shell belongs to its terminal's job.
	if _, err := in.Write([]byte("ping -n 30 127.0.0.1\r\n")); err != nil {
		t.Fatal(err)
	}
	var child int
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		pid := job.Foreground(true)
		if strings.EqualFold(procinfo.Name(pid), "ping.exe") {
			child = pid
			break
		}
	}
	if child == 0 {
		t.Fatal("ping did not become the foreground command")
	}
	p, err := os.FindProcess(child)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { p.Kill(); p.Release() }()
	pane := &Pane{root: cmd.Process.Pid}
	owner, _, ok := pane.owns(child)
	if !ok || owner.sid != cmd.Process.Pid {
		t.Fatalf("terminal rejected descendant: owner=%+v, ok=%v", owner, ok)
	}
	other := &Pane{root: os.Getpid()}
	if _, _, ok := other.owns(child); ok {
		t.Fatal("another terminal accepted this terminal's child")
	}
}
