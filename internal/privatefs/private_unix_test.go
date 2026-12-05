//go:build linux || freebsd || darwin

package privatefs

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivateDirectoryAndFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(dir), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if EnsureDir(link) == nil || EnsureDir(link+"/") == nil {
		t.Fatal("accepted a symlink in place of the state directory")
	}
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte("fixture contents"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(got) != "fixture contents" {
		t.Fatalf("read private file: %q, %v", got, err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenFile(path); err == nil {
		f.Close()
		t.Fatal("accepted publicly readable file")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(dir); err == nil {
		t.Fatal("accepted publicly readable directory")
	}
}

func TestPrivateFileRefusesReplacement(t *testing.T) {
	dir := t.TempDir()
	for _, kind := range []string{"different private file", "symlink", "FIFO"} {
		t.Run(kind, func(t *testing.T) {
			p := filepath.Join(dir, kind)
			if err := os.WriteFile(p, []byte("first"), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(p, p+".old"); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "different private file":
				err = os.WriteFile(p, []byte("second"), 0600)
			case "symlink":
				err = os.Symlink(p+".old", p)
			case "FIFO":
				err = unix.Mkfifo(p, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if f, err := openPrivate(p, before); err == nil {
				f.Close()
				t.Fatal("opened replacement after lstat")
			}
			if kind != "different private file" {
				if f, err := OpenFile(p); err == nil {
					f.Close()
					t.Fatal("accepted special file")
				}
			}
		})
	}
}
