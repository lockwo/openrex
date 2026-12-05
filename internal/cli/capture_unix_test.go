//go:build darwin || linux || freebsd

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/server"
)

func TestCaptureMatchesStock(t *testing.T) {
	var fixture struct {
		Command string
		Cases   []struct {
			Args   []string
			Stdout string
		}
	}
	b, err := os.ReadFile("testdata/rex-capture-1.0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "rx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("HOME", dir)
	s := server.New()
	t.Cleanup(func() { s.Close() })
	socket := setupServer(t, s)
	// run --wait gives the synchronization the removed new --wait provided:
	// it returns once the fixture command has exited.
	sid := strings.TrimSpace(runCLI(t, 0, "new", "work", "--shell=none", "--keep-open", "--", "/bin/sh", "-c", fixture.Command))
	runCLI(t, 0, "run", "-s", "work", "--shell=none", "--wait", "--", "/bin/sh", "-c", "true")
	stock := os.Getenv("REX_REFERENCE_BINARY")
	for _, tc := range fixture.Cases {
		t.Run(strings.Join(tc.Args, " "), func(t *testing.T) {
			args := append([]string{"capture", "-s", sid}, tc.Args...)
			if got := runCLI(t, 0, args...); got != tc.Stdout {
				t.Fatalf("formatted bytes differ from stock\n got %q\nwant %q", got, tc.Stdout)
			}
			if stock != "" {
				ctx, done := context.WithTimeout(t.Context(), 5*time.Second)
				defer done()
				cmd := exec.CommandContext(ctx, stock, append([]string{"--autostart=false", "--timeout", "4s", "-S", "unix://" + socket}, args...)...)
				cmd.Dir = dir
				cmd.Env = []string{"PATH=/bin:/usr/bin", "SHELL=/bin/sh", "HOME=" + dir, "TMPDIR=" + dir, "XDG_CONFIG_HOME=" + dir, "XDG_STATE_HOME=" + dir}
				got, err := cmd.Output()
				if err != nil || string(got) != tc.Stdout {
					t.Fatalf("stock CLI reading OpenRex: %v, got %q", err, got)
				}
			}
		})
	}
}

func TestPagedCaptureAcrossRawEviction(t *testing.T) {
	s := server.New()
	t.Cleanup(func() { s.Close() })
	setupServer(t, s)
	const line = "<&><&><&><&><&><&><&><&>"
	sh := `printf 'first\n'; dd if=/dev/zero bs=16384 count=65 2>/dev/null; awk 'BEGIN { for(i=0; i<512; i++) print "` + line + `" }'`
	// run --wait returns once the generator command has exited, as new --wait
	// did.
	runCLI(t, 0, "new", "work", "--shell=none", "--", "/bin/cat")
	runCLI(t, 0, "run", "-s", "work", "--keep-open", "--shell=none", "--wait", "--", "/bin/sh", "-c", sh)
	got := runCLI(t, 0, "capture", "-s", "work", "--trim")
	if want := "first\n" + strings.Repeat(line+"\n", 512); got != want {
		t.Fatalf("paged capture lost screen content across raw eviction: %d bytes, want %d", len(got), len(want))
	}
	raw := runCLI(t, 0, "capture", "-s", "work", "--raw")
	if bytes.Contains([]byte(raw), []byte("first")) || !strings.HasSuffix(raw, line+"\r\n") {
		t.Fatal("raw capture did not preserve independent retained PTY history")
	}
}

func TestCaptureKeepsCursorPlacementAcrossResize(t *testing.T) {
	s := server.New()
	t.Cleanup(func() { s.Close() })
	setupServer(t, s)
	cursor := s.Events.Tail()
	sid := strings.TrimSpace(runCLI(t, 0, "new", "work", "--shell=none", "--", "/bin/sh", "-c", `printf '\033[?7l\033[1;100HA\033]2;ready\007'; exec cat`))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		batch, wake := s.Events.Watch(cursor)
		cursor = batch.Next
		ready := false
		for _, e := range batch.Events {
			if e.Kind == "terminal.title_changed" && e.Session == sid {
				ready = true
				break
			}
		}
		if ready {
			break
		}
		select {
		case <-wake:
		case <-ctx.Done():
			t.Fatal("terminal did not reach its cursor marker")
		}
	}
	runCLI(t, 0, "block", "call", "-s", sid, "resize", `{"columns":100,"rows":24}`)
	// CUP was clamped to column 80 at the time it was written. Replaying
	// these same bytes against only the final dimensions puts A at 100.
	if got := runCLI(t, 0, "capture", "-s", sid, "--trim"); got != strings.Repeat(" ", 79)+"A\n" {
		t.Fatalf("capture moved the pre-resize cursor mark: %q", got)
	}
}
