package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/lockwo/openrex/internal/transfer"
)

// A server answering openrex cp HOST:notes.txt DIR with other top-level
// names, as scp's CVE-2019-6111 did, is refused before anything lands.
func TestCpRefusesNamesNotAskedFor(t *testing.T) {
	for _, planted := range [][]string{
		{"notes.txt", ".bashrc"},
		{".ssh/", ".ssh/authorized_keys"},
		{"notes.txt", "other.txt"},
	} {
		dest := t.TempDir()
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, name := range planted {
			h := &tar.Header{Name: name, Mode: 0o777, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
			if name[len(name)-1] == '/' {
				h.Typeflag = tar.TypeDir
			}
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		_, err := transfer.Receive(context.Background(), &buf, transfer.Plan{Dest: dest, Into: true, Root: requested([]string{"notes.txt"})})
		var rule *transfer.RuleError
		if !errors.As(err, &rule) {
			t.Fatalf("%v: Receive = %v, want a refusal", planted, err)
		}
		if left, _ := os.ReadDir(dest); len(left) != 0 {
			t.Fatalf("%v: left %v in the destination", planted, left)
		}
	}
}

func TestCpRequestedNames(t *testing.T) {
	for _, c := range []struct {
		paths []string
		names []string
		ok    bool
	}{
		{[]string{"tree/a.txt"}, []string{"a.txt"}, true},
		{[]string{"tree/"}, []string{"tree"}, true},
		{[]string{"~/tree/link"}, []string{"link"}, true},
		{[]string{"tree/*.txt", "tree/sub/b.txt"}, []string{"a.txt", "c.txt", "b.txt"}, true},
		{[]string{"tree/*.txt"}, []string{"a.txt", ".bashrc"}, false},
		{[]string{`C:\Users\x\notes.txt`}, []string{"notes.txt"}, true},
		{[]string{"Notes.TXT"}, []string{"notes.txt"}, true},
		{[]string{"."}, []string{"work"}, true},
		{[]string{"~"}, []string{"me", ".bashrc"}, false},
		{[]string{"a.txt"}, []string{"b.txt"}, false},
	} {
		allow := requested(c.paths)
		ok := true
		for _, n := range c.names {
			ok = ok && allow(n)
		}
		if ok != c.ok {
			t.Errorf("requested(%q) on %q = %v, want %v", c.paths, c.names, ok, c.ok)
		}
	}
}

// Copying into a directory that already holds one of the copy's
// directories leaves that directory's mode as it was, as Rex's CLI does.
func TestCpKeepsExistingDirectoryModes(t *testing.T) {
	dest := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dest, "tree"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dest, "tree"), 0o700); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range []*tar.Header{
		{Name: "tree/", Mode: 0o777, Typeflag: tar.TypeDir, Format: tar.FormatPAX},
		{Name: "tree/new/", Mode: 0o750, Typeflag: tar.TypeDir, Format: tar.FormatPAX},
	} {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := transfer.Receive(context.Background(), &buf, transfer.Plan{Dest: dest, Into: true, Root: requested([]string{"tree"})})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Commit(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dest, "tree")); fi.Mode().Perm() != 0o700 && runtime.GOOS != "windows" {
		t.Errorf("existing directory's mode became %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(dest, "tree", "new")); fi.Mode().Perm() != 0o750 && runtime.GOOS != "windows" {
		t.Errorf("new directory's mode is %v, want 0750", fi.Mode().Perm())
	}
}
