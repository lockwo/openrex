package machineid

import (
	"os"
	"path/filepath"
	"testing"
)

// A file that holds no ID, as systemd's is before first boot, gives way to
// the next one, as on Rex.
func TestFirstIDSkipsFilesWithoutAnID(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	id := "e1b15604c51c5698bb8200b081c7a8c3\n"
	for _, first := range []string{"", "uninitialized\n", "00000000000000000000000000000000\n", "not hex\n"} {
		if got := firstID(write("a", first), write("b", id)); got != id {
			t.Errorf("first file %q: got %q, want the second file's", first, got)
		}
	}
	if got := firstID(filepath.Join(dir, "missing"), write("b", id)); got != id {
		t.Errorf("missing first file: got %q", got)
	}
	if got := firstID(write("a", ""), write("b", "uninitialized\n")); got != "" {
		t.Errorf("no ID anywhere: got %q", got)
	}
}
