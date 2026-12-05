package procinfo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCwdOfChild(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "child dir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	shell := os.Getenv("ComSpec")
	if shell == "" {
		shell = "cmd.exe"
	}
	// cmd reads commands from its standard input until it closes.
	cmd := exec.Command(shell, "/d", "/q", "/k")
	cmd.Dir = dir
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		cmd.Wait()
	}()
	got := ""
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if got = Cwd(cmd.Process.Pid); got != "" {
			break
		}
	}
	if !strings.EqualFold(got, dir) {
		t.Fatalf("Cwd(child) = %q, want %q", got, dir)
	}
	if _, err := in.Write([]byte("cd ..\r\n")); err != nil {
		t.Fatal(err)
	}
	want := filepath.Dir(dir)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && !strings.EqualFold(got, want); time.Sleep(20 * time.Millisecond) {
		got = Cwd(cmd.Process.Pid)
	}
	if !strings.EqualFold(got, want) {
		t.Fatalf("Cwd(child) after cd .. = %q, want %q", got, want)
	}
}
