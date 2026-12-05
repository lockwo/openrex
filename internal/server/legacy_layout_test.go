package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofrs/flock"
)

// The sessions OpenRex 1.0.1 saved at the top of the state directory move
// into the session directory of the first server that starts, and that
// server restores them.
func TestAdoptLegacySessions(t *testing.T) {
	state, cwd := t.TempDir(), t.TempDir()
	dir := filepath.Join(state, "servers", "x", "snapshot")
	// A 1.0.1 server saved its sessions in state itself.
	old, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(old)
	var root ids
	clientFor(h).call(t, "POST", "sessions", launch{Label: "work", CWD: cwd, Argv: shellScript(`sleep 60`, `ping -n 60 127.0.0.1`), Exit: keepOpen}, 201, &root)
	h.Close()
	_ = old.Close()
	resume := "resume-" + strings.Repeat("a", 64) + ".json"
	writeLegacyFile(t, filepath.Join(state, resume), `{}`)
	writeLegacyFile(t, filepath.Join(state, "resume-other.json"), `{}`)
	writeLegacyFile(t, filepath.Join(state, "server.lock"), ``)
	if err := AdoptLegacySessions(state, dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"layout.json", resume} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s was not moved: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(state, name)); err == nil {
			t.Errorf("%s is still at the top", name)
		}
	}
	for _, name := range []string{"resume-other.json"} {
		if _, err := os.Stat(filepath.Join(state, name)); err != nil {
			t.Errorf("%s, not a resume record, moved: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(state, "server.lock")); err == nil {
		t.Error("the 1.0.1 server lock is left behind")
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("restoring the moved layout: %v", err)
	}
	defer s.Close()
	if v, err := s.list(); err != nil || len(v.Sessions) != 1 || v.Sessions[0].ID != root.Session {
		t.Fatalf("restored sessions = %+v, %v", v, err)
	}
}

// A directory that holds a layout of its own keeps it, and a layout a
// running 1.0.1 server holds stays with that server.
func TestAdoptLegacySessionsLeaves(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "servers", "x", "snapshot")
	writeLegacyFile(t, filepath.Join(state, "layout.json"), `old`)
	writeLegacyFile(t, filepath.Join(dir, "layout.json"), `new`)
	if err := AdoptLegacySessions(state, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "layout.json")); string(b) != "new" {
		t.Fatalf("the server's own layout was replaced: %q", b)
	}

	other := filepath.Join(state, "servers", "y", "snapshot")
	l := flock.New(filepath.Join(state, "server.lock"))
	if ok, err := l.TryLock(); err != nil || !ok {
		t.Fatal(ok, err)
	}
	defer l.Unlock()
	if err := AdoptLegacySessions(state, other); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(state, "layout.json")); err != nil {
		t.Fatalf("a running 1.0.1 server's layout moved: %v", err)
	}
}

func writeLegacyFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}
