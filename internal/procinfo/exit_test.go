//go:build darwin || freebsd || linux

package procinfo

import (
	"errors"
	"os/exec"
	"testing"
	"time"
)

func TestWatchExit(t *testing.T) {
	cmd := exec.Command("cat")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	if err := WatchExit(cmd.Process.Pid, func() { close(exited) }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
		t.Fatal("reported an exit before the process exited")
	case <-time.After(50 * time.Millisecond):
	}
	in.Close()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("did not report the exit")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := WatchExit(cmd.Process.Pid, func() {}); !errors.Is(err, ErrNoProcess) {
		t.Fatalf("watching a process that is gone: %v, want ErrNoProcess", err)
	}
}
