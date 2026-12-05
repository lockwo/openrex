//go:build linux || ((darwin || freebsd) && cgo)

package resume

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSavedRecordIsTriedOnce(t *testing.T) {
	if _, ok := userID(); !ok {
		t.Skip("elevated terminal")
	}
	for _, kind := range []string{"crash", "saved-again", "public-file", "newer-server"} {
		t.Run(kind, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(base, "state")
			if err := os.Mkdir(state, 0o700); err != nil {
				t.Fatal(err)
			}
			s := NewStore(state)
			const block = "block:test"
			cmd := []string{"claude", "--resume", "015d3962-6f9e-45c3-92bc-c7cef5068215", "$(reboot)", ""}
			s.save(block, &Saved{Rule: "claude", Program: "claude", Command: cmd, CWD: base})
			path := s.path(block)
			switch kind {
			case "public-file":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
				if _, got := s.Take(block); got != Nothing {
					t.Fatalf("a file others can read was taken: %v", got)
				}
				return
			case "newer-server":
				if err := os.WriteFile(path, []byte(`{"version":2,"program":"claude","later":1}`), 0600); err != nil {
					t.Fatal(err)
				}
				if rec, got := s.Take(block); got != Unknown || rec.Program != "claude" {
					t.Fatalf("Take = %v, %v", rec, got)
				}
				return
			}
			rec, got := s.Take(block)
			if got != Ready || !slices.Equal(rec.Command, cmd) || rec.CWD != base {
				t.Fatalf("first Take = %+v, %v", rec, got)
			}
			if kind == "saved-again" {
				// The resumed terminal saved its own state: nothing to retry.
				s.save(block, nil)
				if _, got := s.Take(block); got != Nothing {
					t.Fatalf("Take after the terminal saved = %v", got)
				}
				return
			}
			// The server stopped before the resumed terminal saved.
			if _, got := s.Take(block); got != Tried {
				t.Fatalf("second Take = %v, want Tried", got)
			}
		})
	}
}
