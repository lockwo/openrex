package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lockwo/openrex/internal/endpoint"
)

func clearContext(t *testing.T) {
	t.Helper()
	for _, kind := range []string{"BLOCK", "WINDOW", "SESSION"} {
		for _, k := range []string{"OPENREX_" + kind + "_ID", "OPENREX_" + kind, "REX_" + kind} {
			t.Setenv(k, "")
		}
	}
	for _, k := range []string{"REX_SERVER", "REX_CLIENT", "OPENREX_URL", "OPENREX_TOKEN"} {
		t.Setenv(k, "")
	}
}

func runCLI(t *testing.T, expected int, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	if code := Run(args, &out, &stderr); code != expected {
		t.Fatalf("%q status=%d want %d (stdout=%q stderr=%q)", args, code, expected, out.String(), stderr.String())
	}
	return out.String()
}

func TestBadArgumentsAndUnreachable(t *testing.T) {
	clearContext(t)
	dir, err := os.MkdirTemp("", "rx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "missing.sock")
	t.Setenv("REX_SERVER", endpoint.SocketURL(socket))
	for _, cmd := range [][]string{{"nonesuch"}, {"split", "--split=diagonal"}, {"send", "--key", "bogus"}, {"capture", "--raw", "--trim"}, {"wait"}, {"-S", "ftp://x", "ls"}, {"-S", "tailnet://x:1", "ls"}} {
		runCLI(t, 2, cmd...)
	}
	var help bytes.Buffer
	if code := Run([]string{"help", "capture"}, &help, io.Discard); code != 0 || !strings.Contains(help.String(), "--trim") {
		t.Fatalf("help %d %s", code, &help)
	}
	// A socket outside the personal runtime directory is never started.
	var stderr bytes.Buffer
	if code := Run([]string{"ls"}, io.Discard, &stderr); code != 4 || !strings.HasPrefix(stderr.String(), "Error: REX_SERVER: no OpenRex server is running at "+socket+". ") {
		t.Fatalf("missing server: status %d, %q", code, stderr.String())
	}
	stderr.Reset()
	if code := Run([]string{"--autostart=false", "-S", socket, "ls"}, io.Discard, &stderr); code != 4 || stderr.String() != "Error: no OpenRex server is running at "+socket+", and autostart is disabled\n" {
		t.Fatalf("missing server without autostart: status %d, %q", code, stderr.String())
	}
}
