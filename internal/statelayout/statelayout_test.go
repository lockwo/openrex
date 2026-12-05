package statelayout

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gofrs/flock"
)

func writeFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The sessions of a 1.0.1 server are its layout and resume records, the
// layout last, and the lock it left goes with them.
func TestEachLegacy(t *testing.T) {
	state := t.TempDir()
	resume := "resume-" + strings.Repeat("0", 64) + ".json"
	writeFiles(t, state, Layout, resume, "resume-short.json", "host-id", legacyLock)
	var got []string
	found, err := EachLegacy(state, func(name string) error {
		got = append(got, name)
		return nil
	})
	if err != nil || !found || !reflect.DeepEqual(got, []string{resume, Layout}) {
		t.Fatalf("EachLegacy = %v, %v, files %q", found, err, got)
	}
	if _, err := os.Stat(filepath.Join(state, legacyLock)); err == nil {
		t.Error("the 1.0.1 server lock is left behind")
	}
}

// Without a layout there are no sessions, and a running 1.0.1 server keeps
// its own.
func TestEachLegacyNone(t *testing.T) {
	never := func(name string) error { t.Errorf("called with %s", name); return nil }
	if found, err := EachLegacy(t.TempDir(), never); found || err != nil {
		t.Fatalf("empty state: %v, %v", found, err)
	}
	state := t.TempDir()
	writeFiles(t, state, Layout, legacyLock)
	l := flock.New(filepath.Join(state, legacyLock))
	if ok, err := l.TryLock(); err != nil || !ok {
		t.Fatal(ok, err)
	}
	defer l.Unlock()
	if found, err := EachLegacy(state, never); found || err != nil {
		t.Fatalf("held state: %v, %v", found, err)
	}
}
