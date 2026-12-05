package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type rexTestWindowResult struct {
	WindowID string   `json:"window_id"`
	BlockIDs []string `json:"block_ids"`
	Revision int64    `json:"revision"`
}

type rexTestNode struct {
	Rect    [4]float64 `json:"rect"`
	BlockID string     `json:"block_id"`
	Split   *struct {
		ID            string  `json:"split_id"`
		Direction     string  `json:"direction"`
		Ratio         float64 `json:"ratio"`
		Before, After rexTestNode
	} `json:"split"`
}

type rexTestView struct {
	sessionHead
	Revision int64  `json:"revision"`
	Active   string `json:"active_window_id"`
	Windows  []struct {
		windowHead
		Focus       string `json:"focused_block_id"`
		Zoomed      string `json:"zoomed_block_id"`
		TiledZoomed string `json:"tiled_zoomed_block_id"`
		Layers      []struct {
			ID     string      `json:"layer_id"`
			Kind   string      `json:"kind"`
			Bounds [4]float64  `json:"bounds"`
			Layout rexTestNode `json:"layout"`
			Blocks []struct {
				ID    string `json:"block_id"`
				Host  string `json:"host_id"`
				Label string `json:"label"`
			} `json:"blocks"`
		} `json:"layers"`
	} `json:"windows"`
}

func rexTestCall(t *testing.T, s *Server, name string, p any, out any) {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if p == nil {
		raw = nil // Absent payload, as sent by the CLI for no-argument calls.
	}
	res, err := s.RexCall(context.Background(), "test-client", name, raw)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if out == nil {
		return
	}
	raw, err = json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("%s response: %v", name, err)
	}
}

func TestRexSplitFocusGeometryAndRename(t *testing.T) {
	state := t.TempDir()
	s, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	layout := map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell", "options": map[string]any{"shell": "none", "command": shellScript("exit 0", "exit /b 0"), "exit": rexKeepOpen}}}
	var created struct {
		SessionID string                `json:"session_id"`
		Windows   []rexTestWindowResult `json:"initial_windows"`
	}
	rexTestCall(t, s, "session.create", map[string]any{"label": "work", "initial_windows": []any{map[string]any{"window_label": "editor", "layout": layout}}}, &created)
	if len(created.Windows) != 1 || len(created.Windows[0].BlockIDs) != 1 {
		t.Fatalf("creation: %+v", created)
	}
	first := created.Windows[0]
	sid, wid, root := created.SessionID, first.WindowID, first.BlockIDs[0]
	var split struct {
		Anchor   string   `json:"anchor_id"`
		BlockIDs []string `json:"block_ids"`
		SplitIDs []string `json:"split_ids"`
		Revision int64    `json:"revision"`
	}
	rexTestCall(t, s, "session.new_split", map[string]any{"session_id": sid, "window_id": wid, "direction": "vertical", "side": "before", "ratio": 0.25, "layout": layout}, &split)
	if split.Anchor != root || len(split.BlockIDs) != 1 || len(split.SplitIDs) != 1 || split.Revision != first.Revision+1 {
		t.Fatalf("split: %+v", split)
	}
	var window rexTestWindowResult
	rexTestCall(t, s, "session.new_window", map[string]any{"session_id": sid, "layout": layout, "focus": false}, &window)
	var renamed struct {
		Revision int64 `json:"revision"`
	}
	relabel := map[string]any{"session_id": sid, "block_id": split.BlockIDs[0], "label": "  output  "}
	rexTestCall(t, s, "session.set_block_label", relabel, &renamed)
	if renamed.Revision != window.Revision+1 {
		t.Fatalf("rename revision: %d", renamed.Revision)
	}
	rexTestCall(t, s, "session.set_block_label", relabel, &renamed)
	var attached struct {
		ClientID string      `json:"client_id"`
		View     rexTestView `json:"view"`
	}
	p := map[string]string{"session_id": sid}
	rexTestCall(t, s, "session.attach", p, &attached)
	v := attached.View
	if attached.ClientID != "test-client" || v.ID != sid || v.Label != "work" || v.Active != wid || v.Revision != window.Revision+1 || len(v.Windows) != 2 {
		t.Fatalf("attach: %+v", attached)
	}
	w := v.Windows[0]
	if w.ID != wid || w.Focus != root || w.Label != "editor" || len(w.Layers) != 1 {
		t.Fatalf("window: %+v", w)
	}
	l := w.Layers[0]
	if l.Kind != "tiled" || l.ID == "" || l.Bounds != [4]float64{0, 0, 1, 1} || len(l.Blocks) != 2 || l.Blocks[0].ID != split.BlockIDs[0] || l.Blocks[0].Host != s.RexHostID || l.Blocks[0].Label != "output" {
		t.Fatalf("layer: %+v", l)
	}
	n := l.Layout.Split
	if n == nil || n.ID != split.SplitIDs[0] || n.Direction != "vertical" || n.Ratio != 0.25 || n.Before.BlockID != split.BlockIDs[0] || n.Before.Rect != [4]float64{0, 0, 1, .25} || n.After.BlockID != root || n.After.Rect != [4]float64{0, .25, 1, .75} {
		t.Fatalf("split geometry: %+v", n)
	}
	// Native HTTP mutations use the same split tree and revision counter.
	right, err := s.create("splits", launch{BlockID: root, Direction: "right", Argv: shellScript("exit 0", "exit /b 0"), Exit: keepOpen})
	if err != nil {
		t.Fatal(err)
	}
	resize := map[string]any{"session_id": sid, "before_block_id": split.BlockIDs[0], "after_block_id": right.Block, "direction": "horizontal", "ratio": .625}
	badResize, _ := json.Marshal(resize)
	if _, err := s.RexCall(context.Background(), "test-client", "session.resize_pane", badResize); err == nil {
		t.Fatal("resized a border in the wrong direction")
	}
	resize["direction"] = "vertical"
	var moved struct {
		Revision int64 `json:"revision"`
	}
	rexTestCall(t, s, "session.resize_pane", resize, &moved)
	if moved.Revision != v.Revision+2 {
		t.Fatalf("resize revision: %d", moved.Revision)
	}
	// Like Rex, a resize to the ratio the split already has changes nothing.
	rexTestCall(t, s, "session.resize_pane", resize, &moved)
	if moved.Revision != v.Revision+2 {
		t.Fatalf("same-ratio resize revision: %d", moved.Revision)
	}
	s.Close()
	restored, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var after rexTestView
	rexTestCall(t, restored, "session.view", p, &after)
	outer := after.Windows[0].Layers[0]
	if outer.ID != l.ID || outer.Layout.Split.ID != n.ID || outer.Layout.Split.After.Split == nil || outer.Layout.Split.After.Split.Before.BlockID != root || outer.Blocks[0].Label != "output" || after.Revision != v.Revision+2 {
		t.Fatalf("restore: %+v", after)
	}
	if outer.Layout.Split.Ratio != .625 || outer.Layout.Split.After.Split.After.Rect != [4]float64{.5, .625, .5, .375} {
		t.Fatalf("nested geometry did not follow restored border: %+v", outer.Layout)
	}
}

func TestRexRejectsBadLayoutsBeforePublication(t *testing.T) {
	s := New()
	defer s.Close()
	for _, tc := range []struct{ raw, want string }{
		{`[]`, "CreateSessionInput"},
		{`{"initial_windows":[{"layout":{"split":{}}}]}`, "initial_windows[0]: layout split before child is required"},
		{`{"initial_windows":[{},{}]}`, "initial_windows[0]: layout is required"},
		{`{"initial_windows":[{"layout":{"block":{"flavor":"other"}}}]}`, "other"},
		// A later window that can't start rolls back the earlier ones.
		{`{"initial_windows":[{"layout":{"block":{"flavor":"com.superlogical.onboarding.onboarding"}}},{"layout":{"block":{"flavor":"com.bogus.nope"}}}]}`, `initial_windows[1]: block flavor not found: "com.bogus.nope"`},
		{`{"initial_windows":[{"layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"size":{"cols":80}}}}}]}`, "columns must be between 1 and 65535"},
	} {
		_, err := s.RexCall(context.Background(), "test-client", "session.create", json.RawMessage(tc.raw))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want error mentioning %q", tc.raw, err, tc.want)
		}
	}
	var list struct {
		Sessions []sessionHead `json:"sessions"`
	}
	rexTestCall(t, s, "session.list", nil, &list)
	if list.Sessions == nil || len(list.Sessions) != 0 {
		t.Fatalf("partially published sessions: %+v", list)
	}
}

func TestRexCannotMutateAnotherSessionsBlock(t *testing.T) {
	s := New()
	defer s.Close()
	victim, err := s.create("sessions", launch{Argv: shellScript("exit 0", "exit /b 0"), Exit: keepOpen})
	if err != nil {
		t.Fatal(err)
	}
	var src rexSessionID
	rexTestCall(t, s, "session.create", nil, &src)
	layout := map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell"}}
	for method, p := range map[string]any{
		"session.new_split":        map[string]any{"session_id": src.SessionID, "anchor_id": victim.Block, "direction": "horizontal", "side": "after", "layout": layout},
		"session.set_block_label":  map[string]any{"session_id": src.SessionID, "block_id": victim.Block, "label": "unexpected"},
		"session.set_window_label": map[string]any{"session_id": src.SessionID, "window_id": victim.Window, "label": "unexpected"},
	} {
		raw, _ := json.Marshal(p)
		_, err := s.RexCall(context.Background(), "test-client", method, raw)
		if f, ok := err.(*fault); !ok || f.StatusCode() != 404 {
			t.Errorf("%s: want not found, got %v", method, err)
		}
	}
	rexTestCall(t, s, "session.destroy", src, nil)
	rexTestCall(t, s, "session.detach", src, nil)
	var list struct {
		Sessions []sessionHead `json:"sessions"`
	}
	rexTestCall(t, s, "session.list", nil, &list)
	if len(list.Sessions) != 1 || list.Sessions[0].ID != victim.Session {
		t.Fatalf("destroy affected wrong session: %+v", list)
	}
}
