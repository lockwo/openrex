package server

import (
	"context"
	"encoding/json"
	"testing"
)

func reverse(t *testing.T, s *Server, p any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if p == nil {
		raw = nil
	}
	v, err := s.RexCall(context.Background(), "test-client", "focus_history.reverse", raw)
	if err != nil {
		t.Fatalf("focus_history.reverse: %v", err)
	}
	raw, _ = json.Marshal(v)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func setupFocusSessions(t *testing.T, s *Server) (sid1, sid2 string, blocks map[string]string) {
	t.Helper()
	var created struct {
		ID string `json:"session_id"`
	}
	leaf2 := map[string]any{"label": "one", "initial_windows": []any{map[string]any{"layout": map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell", "options": map[string]any{"shell": "none", "command": shellScript("exit 0", "exit /b 0"), "exit": rexKeepOpen}}}}}}
	rexTestCall(t, s, "session.create", leaf2, &created)
	sid1 = created.ID
	leaf2["label"] = "two"
	rexTestCall(t, s, "session.create", leaf2, &created)
	sid2 = created.ID
	leaf := map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell", "options": map[string]any{"shell": "none", "command": shellScript("exit 0", "exit /b 0"), "exit": rexKeepOpen}}}
	var w rexTestWindowResult
	blocks = map[string]string{}
	var view struct {
		Windows []struct {
			ID      string `json:"window_id"`
			Focused string `json:"focused_block_id"`
		} `json:"windows"`
	}
	rexTestCall(t, s, "session.view", map[string]string{"session_id": sid1}, &view)
	blocks["a"] = view.Windows[0].Focused
	rexTestCall(t, s, "session.new_split", map[string]any{"session_id": sid1, "anchor_id": blocks["a"], "layout": leaf, "direction": "horizontal", "side": "after", "focus": false}, &w)
	blocks["x"] = w.BlockIDs[0]
	rexTestCall(t, s, "session.view", map[string]string{"session_id": sid2}, &view)
	blocks["q"] = view.Windows[0].Focused
	return sid1, sid2, blocks
}

func focus(t *testing.T, s *Server, sid, bid string) {
	t.Helper()
	rexTestCall(t, s, "session.focus_block", map[string]string{"session_id": sid, "block_id": bid}, nil)
}

func TestRexFocusHistory(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	if r := reverse(t, s, nil); r["reversed"] != false {
		t.Fatalf("nothing recorded yet: %v", r)
	}
	sid1, sid2, blocks := setupFocusSessions(t, s)
	a, x, q := blocks["a"], blocks["x"], blocks["q"]
	focus(t, s, sid1, a)
	focus(t, s, sid1, x)
	focus(t, s, sid2, q)
	// Stepping back skips where focus is now.
	r := reverse(t, s, nil)
	if r["reversed"] != true || r["block_id"] != x {
		t.Fatalf("first reverse: %v", r)
	}
	c1 := uint64(r["cursor"].(float64))
	// The reversed focus is recorded, so the next plain call skips it and
	// reaches the place that was newest before the first call.
	if r = reverse(t, s, nil); r["block_id"] != q || r["reversed"] != true {
		t.Fatalf("second reverse: %v", r)
	}
	// The cursor from the first call steps further back, past the re-recording.
	if r = reverse(t, s, map[string]any{"cursor": c1}); r["block_id"] != a {
		t.Fatalf("cursor reverse: %v", r)
	}
	c2 := uint64(r["cursor"].(float64))
	if c2 >= c1 {
		t.Fatalf("cursors %d then %d", c1, c2)
	}
	if r = reverse(t, s, map[string]any{"cursor": c2}); r["reversed"] != false {
		t.Fatalf("cursor at oldest: %v", r)
	}
	if r = reverse(t, s, map[string]any{"cursor": 1}); r["reversed"] != false {
		t.Fatalf("cursor 1: %v", r)
	}
	if r = reverse(t, s, map[string]any{"cursor": 100000}); r["block_id"] != q {
		t.Fatalf("stale cursor: %v", r)
	}
	// The current focus is reported with its session and window.
	if r["session_id"] != sid2 {
		t.Fatalf("session: %v", r)
	}
	wid, _ := r["window_id"].(string)
	if wid == "" {
		t.Fatalf("window: %v", r)
	}
}

func TestRexFocusHistoryFilters(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	sid1, sid2, blocks := setupFocusSessions(t, s)
	a, x, q := blocks["a"], blocks["x"], blocks["q"]
	focus(t, s, sid1, a)
	focus(t, s, sid2, q)
	focus(t, s, sid1, x)
	// Only go back to a block in this session.
	if r := reverse(t, s, map[string]any{"session_id": sid2}); r["block_id"] != q || r["session_id"] != sid2 {
		t.Fatalf("session filter: %v", r)
	}
	// session_id checks existence before attachment.
	if code, text := faultText(rexCallErr(t, s, "focus_history.reverse", map[string]any{"session_id": "session:00000000-0000-0000-0000-000000000001"})); code != 404 || text != "session session:00000000-0000-0000-0000-000000000001 not found" {
		t.Fatalf("missing filter session: %d %q", code, text)
	}
	// With an attach gate, a session the caller is not attached to conflicts.
	raw, _ := json.Marshal(map[string]any{"session_id": sid1})
	_, err := s.RexReverse(context.Background(), raw, func(string) bool { return false })
	if code, text := faultText(err); code != 409 || text != "stream is not attached to session "+sid1 {
		t.Fatalf("unattached filter: %d %q", code, text)
	}
	if _, err := s.RexReverse(context.Background(), raw, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	// not_session_id keeps entries out of that session.
	focus(t, s, sid2, q)
	r := reverse(t, s, map[string]any{"not_session_id": sid2})
	if r["session_id"] != sid1 {
		t.Fatalf("not_session_id: %v", r)
	}
	wid := r["window_id"].(string)
	// window_id and not_window_id work the same way on the recorded window.
	if r := reverse(t, s, map[string]any{"window_id": wid}); r["window_id"] != wid {
		t.Fatalf("window filter: %v", r)
	}
	if r := reverse(t, s, map[string]any{"not_window_id": wid, "window_id": wid}); r["reversed"] != false {
		t.Fatalf("contradictory filters: %v", r)
	}
	if r := reverse(t, s, map[string]any{"window_id": "window:00000000-0000-0000-0000-000000000001"}); r["reversed"] != false {
		t.Fatalf("unknown window: %v", r)
	}
	// A closed block is skipped, falling to the next older place.
	rexTestCall(t, s, "block.close", map[string]string{"session_id": sid1, "block_id": a}, nil)
	if r := reverse(t, s, nil); r["reversed"] != true && r["block_id"] == a {
		t.Fatalf("closed target: %v", r)
	}
}

func TestRexFocusHistoryRecording(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	sid1, sid2, blocks := setupFocusSessions(t, s)
	a, x, q := blocks["a"], blocks["x"], blocks["q"]
	focus(t, s, sid1, a)
	focus(t, s, sid1, x)
	// Any request the session answers records its focus place for the caller.
	rexTestCall(t, s, "session.view", map[string]string{"session_id": sid2}, nil)
	if r := reverse(t, s, nil); r["block_id"] != x {
		t.Fatalf("session.view did not record: %v", r)
	}
	// A failed one does not.
	focus(t, s, sid1, a)
	rexCallErr(t, s, "session.focus_block", map[string]string{"session_id": sid2, "block_id": "block:00000000-0000-0000-0000-000000000001"})
	if r := reverse(t, s, nil); r["block_id"] != x {
		t.Fatalf("failed call recorded: %v", r)
	}
	// session.list is not answered by a session.
	focus(t, s, sid1, a)
	rexTestCall(t, s, "session.list", nil, nil)
	if r := reverse(t, s, nil); r["block_id"] != x {
		t.Fatalf("session.list recorded: %v", r)
	}
	// A block focus over the terminal block API is not recorded either.
	focus(t, s, sid1, a)
	rexTestCall(t, s, "session.focus_block", map[string]string{"session_id": sid2, "block_id": q}, nil)
	if r := reverse(t, s, nil); r["block_id"] != a {
		t.Fatalf("last reverse: %v", r)
	}
}
