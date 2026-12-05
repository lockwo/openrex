package server

import (
	"encoding/json"
	"runtime"
	"testing"

	"github.com/lockwo/openrex/internal/events"
)

// Like Rex, a session's initial blocks don't announce their processes as
// they start, which a client following every session would hear before
// any block_created: the first process_changed is the first description.
// A block added later announces just before its block_created.
func TestCreationProcessAnnouncements(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX commands")
	}
	s := New()
	t.Cleanup(func() { s.Close() })
	leaf := map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell", "options": map[string]any{"shell": "none", "login": false, "command": []string{"/bin/cat"}}}}
	generations := func(evs []events.Event, block string) []int {
		var out []int
		for _, e := range evs {
			if e.Kind == "terminal.process_changed" && e.Block == block {
				var p struct{ Generation int }
				if err := json.Unmarshal(e.Payload, &p); err != nil {
					t.Fatal(err)
				}
				out = append(out, p.Generation)
			}
		}
		return out
	}
	cursor := s.Events.Tail()
	var created struct {
		SessionID string                `json:"session_id"`
		Windows   []rexTestWindowResult `json:"initial_windows"`
	}
	rexTestCall(t, s, "session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": leaf}}}, &created)
	first := created.Windows[0].BlockIDs[0]
	if g := generations(awaitEvent(t, s, cursor, "terminal.process_changed", first), first); len(g) != 1 || g[0] != 2 {
		t.Fatalf("a new session's block reported generations %v first, want [2]", g)
	}

	for _, method := range []string{"session.new_window", "session.new_split", "session.new_layer"} {
		cursor = s.Events.Tail()
		p := map[string]any{"session_id": created.SessionID, "layout": leaf}
		switch method {
		case "session.new_split":
			p["direction"], p["side"] = "horizontal", "after"
		case "session.new_layer":
			p["bounds"] = []float64{0.1, 0.1, 0.5, 0.5}
		}
		var w rexTestWindowResult
		rexTestCall(t, s, method, p, &w)
		bid := w.BlockIDs[0]
		evs := awaitEvent(t, s, cursor, "block.created", bid)
		if g := generations(evs, bid); len(g) != 1 || g[0] != 1 {
			t.Fatalf("%s: before block_created the block reported generations %v, want [1]", method, g)
		}
	}
}
