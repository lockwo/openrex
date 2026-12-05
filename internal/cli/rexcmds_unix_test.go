//go:build darwin || linux || freebsd

package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lockwo/openrex/internal/server"
)

func runFull(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, stderr bytes.Buffer
	if code := Run(args, &out, &stderr); code != want {
		t.Fatalf("%q status=%d want %d (stdout=%q stderr=%q)", args, code, want, out.String(), stderr.String())
	}
	return out.String(), stderr.String()
}

func TestRexLayoutCommands(t *testing.T) {
	s := server.New()
	t.Cleanup(func() { s.Close() })
	setupServer(t, s)
	runCLI(t, 0, "new", "Work", "--shell=none", "--", "/bin/cat")
	right := strings.TrimSpace(runCLI(t, 0, "run", "-s", "Work", "--split=right", "--label", "Right", "--shell=none", "--", "/bin/cat"))
	runCLI(t, 0, "run", "-s", "Work", "--split=below", "--label", "Bottom", "--shell=none", "--", "/bin/cat")

	if got := strings.Count(runCLI(t, 0, "block", "ls", "-s", "Work", "-q"), "\n"); got != 3 {
		t.Fatalf("block ls listed %d blocks", got)
	}
	zoomed := func() string {
		var w struct {
			Zoomed string `json:"zoomed_block_id"`
		}
		if err := json.Unmarshal([]byte(runCLI(t, 0, "window", "inspect", "-s", "Work", "--json")), &w); err != nil {
			t.Fatal(err)
		}
		return w.Zoomed
	}
	runCLI(t, 0, "zoom", "-s", "Work", "Right", "--on")
	if zoomed() != right {
		t.Fatal("zoom --on did not zoom the named block")
	}
	runCLI(t, 0, "block", "zoom", "-s", "Work", "-b", "Right")
	if zoomed() != "" {
		t.Fatal("zoom without --on or --off did not toggle")
	}
	runCLI(t, 0, "swap", "-s", "Work", "Right", "Bottom")
	runCLI(t, 0, "move", "-s", "Work", "Right", "left", "Bottom", "--ratio", "30")

	// Invalid command lines exit 2 with the usage trailer.
	_, stderr := runFull(t, 2, "move", "-s", "Work", "Right", "diag", "Bottom")
	if !strings.HasPrefix(stderr, "Error: second-to-last argument must be a direction word") || !strings.Contains(stderr, "\nUsage:\n  openrex move [BLOCK] DIRECTION ANCHOR [flags]\n") {
		t.Fatalf("bad direction stderr %q", stderr)
	}
	runFull(t, 2, "move", "-s", "Work", "Right", "left", "Bottom", "--ratio", "100")
	runFull(t, 2, "zoom", "-s", "Work", "--on", "--off")
	runFull(t, 2, "session", "ls", "--json", "-q")
	if _, stderr = runFull(t, 3, "zoom", "Missing", "-s", "Work"); stderr != "Error: block target \"Missing\" not found\n" {
		t.Fatalf("missing target stderr %q", stderr)
	}

	// kill resolves every session before ending any of them.
	runFull(t, 3, "kill", "Work", "Nope")
	if out := runCLI(t, 0, "ls"); !strings.HasPrefix(out, "LABEL  ID\nWork   ") {
		t.Fatalf("kill ended a session despite a missing target: %q", out)
	}
	runCLI(t, 0, "kill", "Work")
	if out := runCLI(t, 0, "ls", "-q"); out != "" {
		t.Fatalf("session survived kill: %q", out)
	}
}
