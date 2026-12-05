package home

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Where this machine keeps what it knows of a home, and what a home is
// called without a label, as Rex 1.0.1 names them.
func TestNamesMatchRex(t *testing.T) {
	dir := filepath.Join("state")
	for _, c := range []struct {
		rec  Record
		data string
	}{
		{Record{Endpoint: "unix:///tmp/rh.QpIV/b/b.sock", Source: Env}, "homes/endpoint-355818a93bb6a5285f1b7372cc6b8496"},
		{Record{Endpoint: "unix:///tmp/x.sock", HostID: "c2e4e6f8-422b-436e-bb9f-602a50473c55", Source: File}, "homes/c2e4e6f8-422b-436e-bb9f-602a50473c55"},
	} {
		if got, want := DataDir(dir, c.rec), filepath.Join(dir, filepath.FromSlash(c.data)); got != want {
			t.Errorf("DataDir(%q) = %q, want %q", c.rec.Endpoint, got, want)
		}
	}
	for endpoint, want := range map[string]string{
		"unix:///tmp/rh/b/b.sock":     "b.sock",
		"/tmp/rh/b/b.sock":            "b.sock",
		"127.0.0.1:1":                 "127.0.0.1",
		"studio":                      "studio",
		"https://studio.ts.net:7297/": "studio.ts.net",
		"ssh://me@attic:2222":         "attic",
	} {
		if got := DefaultLabel(endpoint); got != want {
			t.Errorf("DefaultLabel(%q) = %q, want %q", endpoint, got, want)
		}
	}
}

// A home.json written by set reads back as the file's home, REX_HOME takes
// precedence over it and blocks changes, and unset returns to this machine.
func TestSetResolveUnset(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("REX_HOME", "")
	if r, err := Resolve(dir); err != nil || !r.IsThisMachine() || r.Name() != "this machine" {
		t.Fatalf("Resolve with no home = %+v, %v", r, err)
	}
	if err := Set(dir, Record{Endpoint: "unix:///tmp/b.sock", HostID: "id", Label: "studio"}); err != nil {
		t.Fatal(err)
	}
	// Windows has no Unix permission bits to check.
	if info, err := os.Stat(Path(dir)); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("home.json: %v, %v", info, err)
	}
	r, err := Resolve(dir)
	if err != nil || r.Source != File || r.Name() != "studio" || r.HostID != "id" || r.Path != Path(dir) {
		t.Fatalf("Resolve after Set = %+v, %v", r, err)
	}
	t.Setenv("REX_HOME", "unix:///tmp/other.sock")
	if r, err := Resolve(dir); err != nil || r.Source != Env || r.Name() != "other.sock" {
		t.Fatalf("Resolve with REX_HOME = %+v, %v", r, err)
	}
	if err := Unset(dir); err != ErrEnvSet {
		t.Fatalf("Unset with REX_HOME = %v", err)
	}
	t.Setenv("REX_HOME", "")
	if err := Unset(dir); err != nil {
		t.Fatal(err)
	}
	if err := Unset(dir); err != nil {
		t.Fatalf("Unset with no home: %v", err)
	}
}
