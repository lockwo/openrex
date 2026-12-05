package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/procinfo"
)

func TestWindowsForegroundCommand(t *testing.T) {
	// Cleanups run last-first: the shell's directory must outlive Close,
	// which waits for the shell, or Windows refuses to delete it.
	dir := t.TempDir()
	s := New()
	t.Cleanup(func() { s.Close() })
	shell := os.Getenv("ComSpec")
	if shell == "" {
		shell = "cmd.exe"
	}
	a, err := s.create("sessions", launch{CWD: dir, Argv: []string{shell, "/d", "/q"}, Exit: keepOpen})
	if err != nil {
		t.Fatal(err)
	}
	term, err := s.get(a.Block, false)
	if err != nil {
		t.Fatal(err)
	}
	await := func(name string) int {
		t.Helper()
		var got *procinfo.Process
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			got = term.processes().foreground
			if got != nil && strings.EqualFold(filepath.Base(got.Path), name) {
				return got.PID
			}
		}
		t.Fatalf("foreground = %+v, want %s", got, name)
		return 0
	}
	if pid := await("cmd.exe"); pid != term.cmd.Process.Pid {
		t.Fatalf("initial foreground pid %d, want shell %d", pid, term.cmd.Process.Pid)
	}
	if err := term.writeBytes([]byte("ping -n 30 127.0.0.1\r")); err != nil {
		t.Fatal(err)
	}
	child := await("ping.exe")
	p, err := os.FindProcess(child)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Release() })
	if got := foregroundPID(term.dev); got != child {
		t.Errorf("newest process = %d, want ping pid %d", got, child)
	}
	if got := term.processDir(); !strings.EqualFold(got, dir) {
		t.Errorf("foreground cwd = %q, want %q", got, dir)
	}
	args, _, ok := procinfo.Launch(child)
	if !ok || len(args) < 2 || args[1] != "-n" {
		t.Errorf("foreground launch = %q, ok %v", args, ok)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	if pid := await("cmd.exe"); pid != term.cmd.Process.Pid {
		t.Fatalf("returned foreground pid %d, want shell %d", pid, term.cmd.Process.Pid)
	}
}
