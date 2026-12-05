package hostid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// A state directory gets a host ID of its own on first use and keeps it;
// another state directory is another host.
func TestIDPerStateDirectory(t *testing.T) {
	a, b := filepath.Join(t.TempDir(), "a"), t.TempDir()
	id, err := ID(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(id); err != nil {
		t.Fatalf("host ID %q: %v", id, err)
	}
	raw, err := os.ReadFile(filepath.Join(a, FileName))
	if err != nil || string(raw) != id+"\n" {
		t.Fatalf("host-id file = %q, %v", raw, err)
	}
	if again, err := ID(a); err != nil || again != id {
		t.Fatalf("second ID = %q, %v, want %q", again, err, id)
	}
	if other, err := ID(b); err != nil || other == id {
		t.Fatalf("other state directory's ID = %q, %v", other, err)
	}
	if entries, _ := os.ReadDir(a); len(entries) != 1 {
		t.Fatalf("state directory holds %d entries, want only host-id", len(entries))
	}
}

// A hand-edited file is read trimmed, and an empty one is an error, not a
// new identity.
func TestIDReadsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	os.WriteFile(path, []byte("  abc-def \n"), 0o600)
	if id, err := ID(dir); err != nil || id != "abc-def" {
		t.Fatalf("ID = %q, %v", id, err)
	}
	os.WriteFile(path, []byte(" \n"), 0o600)
	if _, err := ID(dir); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("empty file: %v", err)
	}
}
