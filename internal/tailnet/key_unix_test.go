//go:build darwin || linux || freebsd

package tailnet

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadKeyRejectsLinkToPrivateFile(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("fixture-only\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readKey(key); err != nil || got != "fixture-only" {
		t.Fatalf("read private fixture: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	if got, err := readKey(link); err == nil || got != "" {
		t.Fatal("returned a key through a symbolic link")
	}
}
