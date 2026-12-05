//go:build darwin || linux || freebsd

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/server"
)

// Even a live endpoint must not be stopped using a record for another
// instance or pid. Missing and malformed records also refuse the stop.
func TestStopRequiresMatchingRuntimeRecord(t *testing.T) {
	s := server.New()
	t.Cleanup(func() { s.Close() })
	socket := setupServer(t, s)
	t.Setenv("REX_RUNTIME_DIR", t.TempDir())
	path, err := endpoint.RecordPath(endpoint.SocketURL(socket))
	if err != nil {
		t.Fatal(err)
	}
	_, out, code := adminCLI(t, "server", "stop")
	if code != 1 || !strings.Contains(out, "open "+path+":") {
		t.Fatalf("missing record (exit %d): %s", code, out)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, out, code := adminCLI(t, "server", "stop"); code != 1 || !strings.Contains(out, "decoding server runtime record: unexpected end of JSON input") {
		t.Fatalf("malformed record (exit %d): %s", code, out)
	}
	for _, rec := range []endpoint.Record{
		{Endpoint: endpoint.SocketURL(socket), PID: os.Getpid(), InstanceID: "another-instance"},
		{Endpoint: endpoint.SocketURL(socket), PID: os.Getpid() + 1, InstanceID: s.InstanceID},
	} {
		if err := endpoint.WriteRecord(path, rec); err != nil {
			t.Fatal(err)
		}
		if _, out, code := adminCLI(t, "server", "stop"); code != 1 || !strings.Contains(out, "refusing to signal server: runtime identity does not match endpoint "+endpoint.SocketURL(socket)) {
			t.Fatalf("mismatched record (exit %d): %s", code, out)
		}
		runCLI(t, 0, "server", "status")
	}
}
