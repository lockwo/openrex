//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// A server start is refused, as Rex refuses it, only where the account
// may not create files: in the socket's directory, or the nearest existing
// one above it. A shared directory the account can write to is fine.
func TestCheckSocketDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may create files anywhere")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	shared := filepath.Join(dir, "shared")
	for d, mode := range map[string]os.FileMode{locked: 0o500, shared: 0o777} {
		if err := os.Mkdir(d, 0o700); err != nil || os.Chmod(d, mode) != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	for path, want := range map[string]string{
		filepath.Join(locked, "server.sock"):        "cannot start an OpenRex server at " + filepath.Join(locked, "server.sock") + ": this user may not create files in " + locked + ": permission denied",
		filepath.Join(locked, "rex", "server.sock"): "cannot start an OpenRex server at " + filepath.Join(locked, "rex", "server.sock") + ": this user may not create files in " + locked + ": permission denied",
		filepath.Join(shared, "server.sock"):        "",
		filepath.Join(dir, "new", "server.sock"):    "",
	} {
		got := ""
		if err := checkSocketDir(path); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%s:\n got %q\nwant %q", path, got, want)
		}
	}
}
