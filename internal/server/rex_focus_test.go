package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestRexPaneFocus(t *testing.T) {
	state := t.TempDir()
	s, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	var created struct {
		ID string `json:"session_id"`
	}
	rexTestCall(t, s, "session.create", nil, &created)
	sid := created.ID
	args := map[string]string{"session_id": sid}
	leaf := map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell", "options": map[string]any{"shell": "none", "command": shellScript("exit 0", "exit /b 0"), "exit": rexKeepOpen}}}
	var first, other rexTestWindowResult
	rexTestCall(t, s, "session.new_window", map[string]any{"session_id": sid, "layout": leaf}, &first)
	a := first.BlockIDs[0]
	split := func(anchor, direction string, ratio float64) string {
		t.Helper()
		var r rexTestWindowResult
		rexTestCall(t, s, "session.new_split", map[string]any{"session_id": sid, "anchor_id": anchor, "layout": leaf, "direction": direction, "side": "after", "ratio": ratio}, &r)
		return r.BlockIDs[0]
	}
	b := split(a, "horizontal", .5)
	c := split(b, "vertical", .5)
	d := split(a, "vertical", .25)
	rexTestCall(t, s, "session.new_window", map[string]any{"session_id": sid, "layout": leaf, "focus": false}, &other)
	z := other.BlockIDs[0]
	// The left column is A (.25 high), D. The right column is B (.5 high), C.
	// Layout order A,D,B,C is different from creation order A,B,C,D.
	active, focused, revision := first.WindowID, a, other.Revision
	check := func(method string, fields map[string]any, wantWindow, wantBlock string) {
		t.Helper()
		req := map[string]any{"session_id": sid}
		for k, v := range fields {
			req[k] = v
		}
		cursor := s.Events.Tail()
		var reply struct{ Revision int64 }
		rexTestCall(t, s, "session."+method, req, &reply)
		var wantEvents []string
		if active != wantWindow {
			wantEvents = append(wantEvents, "active_window.changed")
		}
		if active != wantWindow || focused != wantBlock {
			revision++
			wantEvents = append(wantEvents, "session.view_changed")
		}
		batch, _ := s.Events.Watch(cursor)
		var gotEvents []string
		for _, e := range batch.Events {
			switch e.Kind {
			case "active_window.changed", "session.view_changed":
				gotEvents = append(gotEvents, e.Kind)
			}
		}
		if !slices.Equal(gotEvents, wantEvents) {
			t.Fatalf("%s: events %v, want %v", method, gotEvents, wantEvents)
		}
		var view rexTestView
		rexTestCall(t, s, "session.view", args, &view)
		if reply.Revision != revision || view.Revision != revision || view.Active != wantWindow {
			t.Fatalf("%s: revision %d (view %d), want %d. Active window correct: %v", method, reply.Revision, view.Revision, revision, view.Active == wantWindow)
		}
		for _, w := range view.Windows {
			if w.ID == wantWindow && w.Focus != wantBlock {
				t.Fatalf("%s selected the wrong block", method)
			}
		}
		active, focused = wantWindow, wantBlock
	}
	w := first.WindowID
	check("focus_previous_pane", nil, w, a)
	check("focus_previous_pane", map[string]any{"wrap": true}, w, c)
	check("focus_next_pane", nil, w, c)
	check("focus_next_pane", map[string]any{"wrap": true}, w, a)
	check("focus_next_pane", map[string]any{"extra": "ignored"}, w, d)
	check("focus_direction", map[string]any{"direction": "right"}, w, c) // B and C are equidistant from D's origin. The later leaf wins.
	check("focus_direction", map[string]any{"direction": "up"}, w, b)
	check("focus_direction", map[string]any{"direction": "right"}, w, b)
	check("focus_direction", map[string]any{"direction": "right", "wrap": true}, w, a)
	check("focus_direction", map[string]any{"direction": "left", "wrap": true}, w, b)
	check("focus_direction", map[string]any{"direction": "down"}, w, c)
	check("focus_block", map[string]any{"block_id": z}, other.WindowID, z)
	check("focus_previous_pane", map[string]any{"wrap": true}, other.WindowID, z)
	check("focus_direction", map[string]any{"direction": "down", "wrap": true}, other.WindowID, z)
	check("focus_block", map[string]any{"block_id": c}, w, c) // Switch windows even when C is already focused there.
	check("focus_block", map[string]any{"block_id": "block:" + strings.ToUpper(strings.ReplaceAll(c[len("block:"):], "-", ""))}, w, c)
	check("focus_block", map[string]any{"block_id": z}, other.WindowID, z)
	check("focus_block", map[string]any{"block_id": d}, w, d) // Change window and pane in one revision.
	// A failed save must leave both the in-memory view and the saved focus
	// untouched. Renaming a snapshot over a directory fails on every platform.
	savedPath := s.path
	s.path = state
	raw, _ := json.Marshal(map[string]string{"session_id": sid, "block_id": z})
	_, err = s.RexCall(context.Background(), "test-client", "session.focus_block", raw)
	s.path = savedPath
	if err == nil {
		t.Fatal("focus succeeded without saving the view")
	}
	check("focus_block", map[string]any{"block_id": d}, w, d)
	s.Close()
	restored, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var v rexTestView
	rexTestCall(t, restored, "session.view", args, &v)
	if v.Active != w || v.Windows[0].Focus != d || v.Windows[1].Focus != z || v.Revision != revision {
		t.Fatal("restore lost the active window, window-local focus, or revision")
	}
}

func TestRexPaneFocusErrors(t *testing.T) {
	s := New()
	defer s.Close()
	var se struct {
		ID string `json:"session_id"`
	}
	rexTestCall(t, s, "session.create", nil, &se)
	for _, tc := range []struct {
		method string
		args   map[string]any
		code   int
	}{
		{"focus_block", map[string]any{"block_id": newID("block")}, 404},
		{"focus_block", map[string]any{"block_id": newID("window")}, 400},
		{"focus_block", map[string]any{"block_id": "block:bad"}, 400},
		{"focus_block", map[string]any{"block_id": nil}, 400},
		{"focus_block", map[string]any{"block_id": "block:00000000-0000-0000-0000-000000000000"}, 400},
		{"focus_next_pane", map[string]any{"wrap": nil}, 400},
		{"focus_previous_pane", map[string]any{"wrap": "true"}, 400},
		{"focus_direction", map[string]any{"direction": "below"}, 400},
		{"focus_direction", map[string]any{"direction": "up"}, 409},
		{"focus_next_pane", map[string]any{}, 409},
		{"focus_previous_pane", map[string]any{}, 409},
	} {
		tc.args["session_id"] = se.ID
		raw, _ := json.Marshal(tc.args)
		_, err := s.RexCall(context.Background(), "test-client", "session."+tc.method, raw)
		var f *fault
		if !errors.As(err, &f) || f.StatusCode() != tc.code {
			t.Fatalf("%s: %v, want status %d", tc.method, err, tc.code)
		}
	}
	raw, _ := json.Marshal(map[string]string{"session_id": newID("session")})
	var f *fault
	if _, err := s.RexCall(context.Background(), "test-client", "session.focus_next_pane", raw); !errors.As(err, &f) || f.StatusCode() != 404 {
		t.Fatalf("missing session: %v", err)
	}
}
