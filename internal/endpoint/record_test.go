package endpoint

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A server's runtime record sits where Rex keeps it, private to the
// account, and a server removes only its own.
func TestRuntimeRecord(t *testing.T) {
	root := t.TempDir()
	t.Setenv("REX_RUNTIME_DIR", root)
	path, err := RecordPath("unix:///tmp/x/server.sock")
	if err != nil {
		t.Fatal(err)
	}
	// sha256("unix:///tmp/x/server.sock")
	want := filepath.Join(root, "servers", "6fc740ac1c258aa3a2813ceb9c5c0d033e6a44cff2684bb9f64c9fd632d934bd", "runtime.json")
	if path != want {
		t.Fatalf("path %s, want %s", path, want)
	}
	var pe *os.PathError
	if _, err := ReadRecord(path); !os.IsNotExist(err) || !errors.As(err, &pe) || pe.Op != "open" || pe.Path != path {
		t.Fatalf("missing record: %v", err)
	}
	rec := Record{Endpoint: "unix:///tmp/x/server.sock", PID: 42, InstanceID: "one", StartID: "1.000001"}
	if err := WriteRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != `{"endpoint":"unix:///tmp/x/server.sock","pid":42,"instance_id":"one","start_id":"1.000001"}` {
		t.Fatalf("record %s", b)
	}
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s is not private: %v", p, fi.Mode())
		}
	}
	RemoveRecord(path, "two")
	if got, err := ReadRecord(path); err != nil || got != rec {
		t.Fatalf("another instance removed the record: %+v %v", got, err)
	}
	RemoveRecord(path, "one")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("record left after its server: %v", err)
	}
}
