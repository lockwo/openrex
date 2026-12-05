package transfer

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// A tree sent and received lands with its modes, file times, links as
// links, and merges into a directory already at the destination.
func TestRoundTripMerges(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	root := filepath.Join(src, "tree")
	when := time.Date(2025, 1, 2, 3, 4, 5, 600, time.UTC)
	must(t, os.MkdirAll(filepath.Join(root, "sub"), 0o750))
	must(t, os.WriteFile(filepath.Join(root, "sub", "a"), []byte("hello"), 0o640))
	must(t, os.Symlink("../../elsewhere", filepath.Join(root, "sub", "link")))
	must(t, os.Chtimes(filepath.Join(root, "sub", "a"), when, when))
	must(t, os.MkdirAll(filepath.Join(dst, "tree", "sub"), 0o755))
	must(t, os.WriteFile(filepath.Join(dst, "tree", "keep"), []byte("kept"), 0o600))

	fi, _ := os.Stat(root)
	entries, size, err := Count(root, fi)
	if err != nil || entries != 4 || size != 5 {
		t.Fatalf("Count = %d, %d, %v", entries, size, err)
	}
	var buf bytes.Buffer
	must(t, Send(context.Background(), &buf, []string{root}, nil))
	st, err := Receive(context.Background(), &buf, Plan{Dest: dst, Into: true, Roots: 1, Entries: entries, Size: size})
	must(t, err)
	must(t, st.Commit())

	got, err := os.Stat(filepath.Join(dst, "tree", "sub", "a"))
	// Windows has no Unix modes to carry.
	unixModes := runtime.GOOS != "windows"
	if err != nil || unixModes && got.Mode().Perm() != 0o640 || !got.ModTime().Equal(when) {
		t.Fatalf("file: %v %v %v", got.Mode(), got.ModTime(), err)
	}
	if l, err := os.Readlink(filepath.Join(dst, "tree", "sub", "link")); err != nil || l != filepath.FromSlash("../../elsewhere") {
		t.Fatalf("link: %q %v", l, err)
	}
	// A directory already there keeps its own mode, as with Rex.
	if d, _ := os.Stat(filepath.Join(dst, "tree", "sub")); unixModes && d.Mode().Perm() != 0o755 {
		t.Fatalf("dir mode %v", d.Mode())
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "tree", "keep")); string(b) != "kept" {
		t.Fatal("merge removed a file that was not sent")
	}
}

// A link where the copy needs a directory stops the copy before anything
// changes, so nothing is written through it.
func TestNeverWritesThroughALink(t *testing.T) {
	dst, outside := t.TempDir(), t.TempDir()
	must(t, os.Symlink(outside, filepath.Join(dst, "trap")))
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	must(t, tw.WriteHeader(&tar.Header{Name: "trap/", Typeflag: tar.TypeDir, Mode: 0o755}))
	must(t, tw.WriteHeader(&tar.Header{Name: "trap/planted", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1}))
	_, _ = tw.Write([]byte("x"))
	must(t, tw.Close())
	st, err := Receive(context.Background(), &buf, Plan{Dest: dst, Into: true, Roots: 1, Entries: 2, Size: 1})
	must(t, err)
	var conflict *ConflictError
	if err := st.Commit(); !errors.As(err, &conflict) {
		t.Fatalf("Commit = %v, want a conflict", err)
	}
	if list, _ := os.ReadDir(outside); len(list) != 0 {
		t.Fatal("the copy wrote through the link")
	}
	if list, _ := os.ReadDir(dst); len(list) != 1 {
		t.Fatalf("stage left behind: %v", list)
	}
}

// Names that leave the destination, and counts other than announced, are
// refused while staging.
func TestRefusesUnsafeTars(t *testing.T) {
	for _, name := range []string{"../x", "/abs", "a/../../x"} {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		must(t, tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644}))
		must(t, tw.Close())
		var rule *RuleError
		if _, err := Receive(context.Background(), &buf, Plan{Dest: t.TempDir(), Into: true, Roots: 1, Entries: 1}); !errors.As(err, &rule) {
			t.Errorf("%q: Receive = %v, want a rule error", name, err)
		}
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	must(t, tw.WriteHeader(&tar.Header{Name: "a", Typeflag: tar.TypeReg, Mode: 0o644}))
	must(t, tw.Close())
	var rule *RuleError
	if _, err := Receive(context.Background(), &buf, Plan{Dest: t.TempDir(), Into: true, Roots: 2, Entries: 2}); !errors.As(err, &rule) {
		t.Errorf("short tar: Receive = %v, want a rule error", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
