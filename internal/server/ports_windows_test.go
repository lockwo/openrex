package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWindowsTerminalPorts(t *testing.T) {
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
	// A program in the terminal listens on a loopback port and says which.
	file := filepath.Join(dir, "listener.txt")
	listen := fmt.Sprintf(`powershell -NoProfile -Command "$l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$l.Start();Set-Content -LiteralPath '%s' -Value ([string]$PID+' '+$l.LocalEndpoint.Port);Start-Sleep 60"`+"\r", file)
	if err := term.writeBytes([]byte(listen)); err != nil {
		t.Fatal(err)
	}
	var pid, port int
	for deadline := time.Now().Add(30 * time.Second); pid == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the listener did not start")
		}
		b, err := os.ReadFile(file)
		if f := strings.Fields(string(b)); err == nil && len(f) == 2 {
			pid, _ = strconv.Atoi(f[0])
			port, _ = strconv.Atoi(f[1])
		}
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Kill(); p.Release() })
	listed := func() bool {
		for _, e := range term.rexPorts().Ports {
			if int(e.Port) == port && e.Address == "127.0.0.1" && e.PID == pid {
				return true
			}
		}
		return false
	}
	await := func(want bool, what string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); listed() != want; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: ports = %+v", what, term.rexPorts())
			}
		}
	}
	await(true, fmt.Sprintf("port %d of pid %d not reported", port, pid))
	if r := term.rexPorts(); r.Status != "ok" {
		t.Errorf("status = %q, want ok", r.Status)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	await(false, "port still reported after its program exited")
}
