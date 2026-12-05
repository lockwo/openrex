package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofrs/flock"
	"github.com/lockwo/openrex/internal/hostid"
)

// Discarding deletes the server's sessions and those OpenRex 1.0.1 left at
// the top of the state directory, which the next start would adopt.
func TestDiscardSessionsRemovesLegacy(t *testing.T) {
	state := t.TempDir()
	dir := hostid.SessionDir(state, "unix:///tmp/x.sock")
	resume := "resume-" + strings.Repeat("f", 64) + ".json"
	for _, path := range []string{filepath.Join(dir, "layout.json"), filepath.Join(state, "layout.json"), filepath.Join(state, resume), filepath.Join(state, "host-id")} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if removed, err := discardSessions(state, dir); err != nil || !removed {
		t.Fatalf("discardSessions = %v, %v", removed, err)
	}
	for _, path := range []string{dir, filepath.Join(state, "layout.json"), filepath.Join(state, resume), filepath.Join(filepath.Dir(dir), hostid.ServerLock)} {
		if _, err := os.Lstat(path); err == nil {
			t.Errorf("%s survived the discard", path)
		}
	}
	if _, err := os.Lstat(filepath.Join(state, "host-id")); err != nil {
		t.Errorf("host-id went: %v", err)
	}

	// Legacy sessions alone are sessions too.
	if err := os.WriteFile(filepath.Join(state, "layout.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if removed, err := discardSessions(state, dir); err != nil || !removed {
		t.Fatalf("legacy only: %v, %v", removed, err)
	}
	if removed, err := discardSessions(state, dir); err != nil || removed {
		t.Fatalf("nothing left: %v, %v", removed, err)
	}
}

// A server that holds the sessions keeps them.
func TestDiscardSessionsHeld(t *testing.T) {
	state := t.TempDir()
	dir := hostid.SessionDir(state, "unix:///tmp/x.sock")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l := flock.New(filepath.Join(filepath.Dir(dir), hostid.ServerLock))
	if ok, err := l.TryLock(); err != nil || !ok {
		t.Fatal(ok, err)
	}
	defer l.Unlock()
	if _, err := discardSessions(state, dir); !errors.Is(err, errSessionsHeld) {
		t.Fatalf("discardSessions = %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("held sessions went: %v", err)
	}
}
