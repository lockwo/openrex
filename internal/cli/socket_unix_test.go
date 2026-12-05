//go:build darwin || linux || freebsd

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/rexcontrol"
	"github.com/lockwo/openrex/internal/server"
)

// setupServer serves s on a control socket, as server run does, and points
// the CLI at it with REX_SERVER.
func setupServer(t *testing.T, s *server.Server) string {
	t.Helper()
	clearContext(t)
	dir, err := os.MkdirTemp("", "rx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := rexcontrol.ListenLocal(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := rexcontrol.New(ctx, s, ln)
	done := make(chan struct{})
	go func() { defer close(done); _ = h.Serve(ln, rexcontrol.PeerAdmit) }()
	t.Cleanup(func() { cancel(); ln.Close(); <-done })
	t.Setenv("REX_SERVER", "unix://"+path)
	return path
}

// The CLI is a client of its own on the server's socket, identified by its
// account as Rex's is, not an anonymous caller.
func TestClientIdentifiesOverSocket(t *testing.T) {
	s := server.New()
	t.Cleanup(func() { s.Close() })
	setupServer(t, s)
	runCLI(t, 0, "new", "Work", "--shell=none", "--", "/bin/cat")
	out := runCLI(t, 0, "client", "ls", "--all")
	if !strings.Contains(out, " over unix (you) ") || !strings.Contains(out, "openrex ") {
		t.Fatalf("client ls does not list this CLI over the socket:\n%s", out)
	}
	if out := runCLI(t, 0, "whoami"); !strings.Contains(out, " over unix") {
		t.Fatalf("whoami: %s", out)
	}
}

func TestSendCaptureAndWait(t *testing.T) {
	s := server.New()
	t.Cleanup(func() { s.Close() })
	setupServer(t, s)
	runCLI(t, 0, "new", "Work", "--shell=none", "--", "/bin/cat")
	// Text from stdin goes in one write, newlines and all.
	var stderr bytes.Buffer
	if code := run([]string{"send", "-s", "Work"}, strings.NewReader("one\ntwo\n"), &bytes.Buffer{}, &stderr); code != 0 {
		t.Fatalf("send: %d %s", code, &stderr)
	}
	for i := 0; ; i++ {
		got := runCLI(t, 0, "capture", "-s", "Work", "--trim")
		if strings.Contains(got, "one\ntwo\n") {
			break
		}
		if i == 200 {
			t.Fatalf("capture never showed the input: %q", got)
		}
	}
	// A child killed by a signal ends wait with status 1 and the signal as
	// the error; wait --json writes the payload, even after the fact.
	stderr.Reset()
	var out bytes.Buffer
	code := run([]string{"run", "-s", "Work", "--label", "sig", "--keep-open", "--shell=none", "--wait", "--", "/bin/sh", "-c", "kill -TERM $$"}, nil, &out, &stderr)
	if code != 1 || stderr.String() != "Error: signal: terminated\n" {
		t.Fatalf("run --wait: status %d, stderr %q", code, stderr.String())
	}
	stderr.Reset()
	out.Reset()
	code = run([]string{"wait", "-s", "Work", "--json", "sig"}, nil, &out, &stderr)
	if code != 1 || out.String() != `{"exit_code":-1,"error":"signal: terminated"}`+"\n" {
		t.Fatalf("wait: status %d, stdout %q, stderr %q", code, out.String(), stderr.String())
	}
	if code := run([]string{"wait", "-s", "Work", "--for", "50ms", "1"}, nil, &out, &stderr); code != 1 || !strings.Contains(stderr.String(), "wait timed out after 50ms") {
		t.Fatalf("wait --for: status %d, stderr %q", code, stderr.String())
	}
}

// Like Rex, --timeout 0 or less is a deadline already past, not none.
func TestTimeoutZeroFailsAtOnce(t *testing.T) {
	s := server.New()
	t.Cleanup(func() { s.Close() })
	setupServer(t, s)
	for _, d := range []string{"0", "-1s"} {
		var stderr bytes.Buffer
		done := make(chan int, 1)
		go func() { done <- run([]string{"--timeout", d, "ls"}, nil, &bytes.Buffer{}, &stderr) }()
		select {
		case code := <-done:
			want := "timed out after " + map[string]string{"0": "0s", "-1s": "-1s"}[d] + "; increase --timeout"
			if code != 4 || !strings.Contains(stderr.String(), want) {
				t.Errorf("--timeout %s: status %d, stderr %q", d, code, stderr.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("--timeout %s: still waiting after 5s", d)
		}
	}
}
