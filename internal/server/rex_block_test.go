package server

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// blockTestSession returns a session with two windows: a tiled tree h0.5(A,
// v0.5(B, C)) and a second window with D. Labels A through D name the blocks.
func blockTestSession(t *testing.T, s *Server) (map[string]string, string) {
	t.Helper()
	a := makeTestWindow(t, s, "")
	d := makeTestWindow(t, s, a.Session)
	b, err := s.create("splits", launch{BlockID: a.Block, Direction: "right", Argv: shellScript("exit 0", "exit /b 0"), Exit: keepOpen})
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.create("splits", launch{BlockID: b.Block, Direction: "below", Argv: shellScript("exit 0", "exit /b 0"), Exit: keepOpen})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{"A": a.Block, "B": b.Block, "C": c.Block, "D": d.Block, "D-window": d.Window}
	for label, id := range names {
		if label == "D-window" {
			continue
		}
		windowTestCall(t, s, a.Session, "set_block_label", map[string]any{"block_id": id, "label": label})
	}
	return names, a.Session
}

// blockTestShape renders a window layout as nested labeled pairs, like
// h0.5(A,v0.5(B,C)), so tests compare structure, not generated IDs.
func blockTestShape(n rexTestNode, labels map[string]string) string {
	byID := make(map[string]string, len(labels))
	for label, id := range labels {
		byID[id] = label
	}
	var walk func(rexTestNode) string
	walk = func(n rexTestNode) string {
		if n.Split == nil {
			return byID[n.BlockID]
		}
		dir := "h"
		if n.Split.Direction == "vertical" {
			dir = "v"
		}
		return dir + json.Number(jsonValue(n.Split.Ratio)).String() + "(" + walk(n.Split.Before) + "," + walk(n.Split.After) + ")"
	}
	return walk(n)
}

func blockTestInt(t *testing.T, v any) int64 {
	t.Helper()
	n, ok := v.(float64)
	if !ok {
		t.Fatalf("revision %v is not a number", v)
	}
	return int64(n)
}

func jsonValue(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func blockTestWindows(t *testing.T, s *Server, sid string, labels map[string]string) []string {
	t.Helper()
	var views []struct {
		Layout rexTestNode `json:"layout"`
	}
	for _, w := range windowTestView(t, s, sid).Windows {
		views = append(views, struct {
			Layout rexTestNode `json:"layout"`
		}{w.Layers[0].Layout})
	}
	shapes := make([]string, len(views))
	for i, v := range views {
		shapes[i] = blockTestShape(v.Layout, labels)
	}
	return shapes
}

func blockTestZoom(t *testing.T, s *Server, sid, name string, p map[string]any) (string, bool, int64) {
	t.Helper()
	p["session_id"] = sid
	var r struct {
		BlockID  string `json:"block_id"`
		Zoomed   bool   `json:"zoomed"`
		Revision int64  `json:"revision"`
	}
	rexTestCall(t, s, "session."+name, p, &r)
	return r.BlockID, r.Zoomed, r.Revision
}

func blockTestFault(t *testing.T, s *Server, method string, p map[string]any, code int, text string) {
	t.Helper()
	raw, _ := json.Marshal(p)
	_, err := s.RexCall(t.Context(), "", method, raw)
	var f *fault
	if !errors.As(err, &f) || f.code != code || !strings.Contains(f.message, text) {
		t.Errorf("%s: got %v, want %d containing %q", method, err, code, text)
	}
}

func TestRexZoomBlock(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	names, sid := blockTestSession(t, s)
	a, b, c, d := names["A"], names["B"], names["C"], names["D"]
	w1, w2 := "", ""
	rev := windowTestView(t, s, sid).Revision
	{ // Naming a block focuses it (one revision) and zooms it (another).
		id, zoomed, r := blockTestZoom(t, s, sid, "zoom_block", map[string]any{"block_id": b})
		if id != b || !zoomed || r != rev+2 {
			t.Fatalf("zoom by id: %v %v %v", id, zoomed, r)
		}
		rev = r
		v := windowTestView(t, s, sid)
		if v.Active != v.Windows[0].ID || v.Windows[0].Focus != b || v.Windows[0].Zoomed != b || v.Windows[0].TiledZoomed != b {
			t.Fatalf("zoomed view: %+v", v.Windows[0])
		}
		w1, w2 = v.Windows[0].ID, v.Windows[1].ID
	}
	{ // zoom:true on an already zoomed block changes nothing.
		if _, zoomed, r := blockTestZoom(t, s, sid, "zoom_block", map[string]any{"block_id": b, "zoom": true}); !zoomed || r != rev {
			t.Fatalf("re-zoom: %v %v", zoomed, r)
		}
	}
	{ // A null zoom toggles.
		_, zoomed, r := blockTestZoom(t, s, sid, "zoom_block", map[string]any{"block_id": b, "zoom": nil})
		if zoomed || r != rev+1 {
			t.Fatalf("null zoom: %v %v", zoomed, r)
		}
		rev = r
	}
	{ // Moving focus ends the zoom.
		blockTestZoom(t, s, sid, "zoom_block", map[string]any{"block_id": c, "zoom": true})
		windowTestCall(t, s, sid, "focus_block", map[string]any{"block_id": a})
		v := windowTestView(t, s, sid)
		if v.Windows[0].Zoomed != "" || v.Windows[0].Focus != a {
			t.Fatalf("zoom survived focus change: %+v", v.Windows[0])
		}
		rev = v.Revision
	}
	{ // A window whose focus to zoom does not change the active window.
		id, zoomed, r := blockTestZoom(t, s, sid, "zoom_block", map[string]any{"window_id": w2})
		v := windowTestView(t, s, sid)
		if id != d || !zoomed || r != rev+1 || v.Active != w1 {
			t.Fatalf("zoom by window: %v %v %v active=%s", id, zoomed, r, v.Active)
		}
		rev = r
	}
	blockTestFault(t, s, "session.zoom_block", map[string]any{"session_id": sid, "block_id": a, "window_id": w2}, 400, "mutually exclusive")
	blockTestFault(t, s, "session.zoom_block", map[string]any{"session_id": sid, "block_id": "block:00000000-0000-7000-8000-000000000000"}, 404, "not found in any window")
	blockTestFault(t, s, "session.zoom_block", map[string]any{"session_id": sid, "block_id": "bogus"}, 400, `must start with "block:"`)
	blockTestFault(t, s, "session.zoom_block", map[string]any{"session_id": sid, "window_id": "window:00000000-0000-7000-8000-000000000000"}, 404, "not found")
	blockTestFault(t, s, "session.zoom_block", map[string]any{"session_id": "session:00000000-0000-7000-8000-000000000000"}, 404, "session")
	blockTestFault(t, s, "session.zoom_block", map[string]any{}, 400, "session_id is required")
	empty := makeTestWindow(t, s, "")
	windowTestCall(t, s, empty.Session, "close_window", nil)
	blockTestFault(t, s, "session.zoom_block", map[string]any{"session_id": empty.Session}, 409, "no windows")
	// A no-op zoom on the only block of a window still works.
}

func TestRexSwapBlocks(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	names, sid := blockTestSession(t, s)
	a, b, c, d := names["A"], names["B"], names["C"], names["D"]
	rev := windowTestView(t, s, sid).Revision
	splitIDs := func() map[string]bool {
		ids := map[string]bool{}
		var walk func(rexTestNode)
		walk = func(n rexTestNode) {
			if n.Split != nil {
				ids[n.Split.ID] = true
				walk(n.Split.Before)
				walk(n.Split.After)
			}
		}
		for _, w := range windowTestView(t, s, sid).Windows {
			walk(w.Layers[0].Layout)
		}
		return ids
	}
	before := splitIDs()
	call := func(x, y string) int64 {
		return windowTestCall(t, s, sid, "swap_blocks", map[string]any{"block_id": x, "other_block_id": y})
	}
	{ // Same window: focus follows the place, not the block.
		windowTestCall(t, s, sid, "focus_window", map[string]any{"window_id": names["D-window"]})
		rev++
		if r := call(a, c); r != rev+1 {
			t.Fatalf("swap revision: %d", r)
		}
		rev++
		v := windowTestView(t, s, sid)
		if v.Windows[0].Focus != a || v.Active != v.Windows[1].ID {
			t.Fatalf("swap moved focus in a non-active window: %+v", v)
		}
		if got := blockTestWindows(t, s, sid, names); got[0] != "h0.5(C,v0.5(B,A))" || got[1] != "D" {
			t.Fatalf("swap shapes: %v", got)
		}
	}
	{ // Focus in the active window follows its block, which activates the window it lands in.
		rev = windowTestCall(t, s, sid, "focus_block", map[string]any{"block_id": d})
		rev = windowTestCall(t, s, sid, "focus_block", map[string]any{"block_id": b})
		if r := call(d, b); r != rev+1 {
			t.Fatalf("cross-window swap revision: %d", r)
		}
		rev++
		v := windowTestView(t, s, sid)
		if v.Active != v.Windows[1].ID || v.Windows[0].Focus != d || v.Windows[1].Focus != b {
			t.Fatalf("cross-window focus: %+v", v)
		}
	}
	if after := splitIDs(); len(before) != len(after) {
		t.Fatalf("split IDs changed: %v -> %v", before, after)
	} else {
		for id := range before {
			if !after[id] {
				t.Fatalf("split ID lost: %s", id)
			}
		}
	}
	{ // A zoomed block swapped out of the layout's window loses its zoom.
		blockTestZoom(t, s, sid, "zoom_block", map[string]any{"block_id": d, "zoom": true})
		rev += 2
		call(d, b)
		rev++
		v := windowTestView(t, s, sid)
		if v.Windows[0].Zoomed != "" || v.Windows[1].Zoomed != "" {
			t.Fatalf("zoom survived window change: %+v", v)
		}
	}
	det := names["D"]
	windowTestCall(t, s, sid, "detach_block", map[string]any{"block_id": det})
	blockTestFault(t, s, "session.swap_blocks", map[string]any{"session_id": sid, "block_id": det, "other_block_id": a}, 404, "not found in any window")
	blockTestFault(t, s, "session.swap_blocks", map[string]any{"session_id": sid, "block_id": a, "other_block_id": a}, 400, "must differ")
	blockTestFault(t, s, "session.swap_blocks", map[string]any{"session_id": sid, "block_id": a}, 400, "other_block_id")
	blockTestFault(t, s, "session.swap_blocks", map[string]any{"session_id": sid, "block_id": a, "other_block_id": nil}, 400, "other_block_id is required")
	other := makeTestWindow(t, s, "")
	blockTestFault(t, s, "session.swap_blocks", map[string]any{"session_id": sid, "block_id": a, "other_block_id": other.Block}, 404, "not found in any window")
}

func TestRexDetachMoveAndListBlocks(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	names, sid := blockTestSession(t, s)
	a, b, c, d := names["A"], names["B"], names["C"], names["D"]
	rev := windowTestView(t, s, sid).Revision
	detach := func(id string) int64 {
		return windowTestCall(t, s, sid, "detach_block", map[string]any{"block_id": id})
	}
	move := func(p map[string]any) map[string]any {
		p["session_id"] = sid
		var r map[string]any
		rexTestCall(t, s, "session.move_block", p, &r)
		return r
	}
	{ // Focus falls back to the most recently focused block of the window.
		windowTestCall(t, s, sid, "focus_block", map[string]any{"block_id": b})
		windowTestCall(t, s, sid, "focus_block", map[string]any{"block_id": c})
		rev += 2
		if r := detach(c); r != rev+1 {
			t.Fatalf("detach revision: %d", r)
		}
		rev++
		v := windowTestView(t, s, sid)
		if v.Windows[0].Focus != b {
			t.Fatalf("detach focus fallback: %s", v.Windows[0].Focus)
		}
		if got := blockTestWindows(t, s, sid, names); got[0] != "h0.5(A,B)" || got[1] != "D" {
			t.Fatalf("detach shapes: %v", got)
		}
	}
	{ // Detaching twice is a no-op.
		if r := detach(c); r != rev {
			t.Fatalf("re-detach revision: %d", r)
		}
	}
	{ // The detached block is listed and resolvable, and still runs.
		var out struct {
			Blocks []rexBlockInfo `json:"blocks"`
		}
		rexTestCall(t, s, "session.list_blocks", rexSessionID{sid}, &out)
		if !slices.IsSortedFunc(out.Blocks, func(x, y rexBlockInfo) int { return strings.Compare(x.ID, y.ID) }) {
			t.Fatalf("blocks not sorted by id")
		}
		var found *rexBlockInfo
		for i := range out.Blocks {
			if out.Blocks[i].ID == c {
				found = &out.Blocks[i]
			}
		}
		if found == nil || found.Placement != "detached" || found.WindowID != "" || found.Creator != "com.superlogical.terminal" || found.Flavor != "com.superlogical.terminal.shell" || found.HostID == "" {
			t.Fatalf("detached listing: %+v", found)
		}
		var resolve struct {
			Results []struct {
				Status string     `json:"status"`
				Target *rexTarget `json:"target"`
			} `json:"results"`
		}
		rexTestCall(t, s, "target.resolve", map[string]any{"kinds": []string{"block"}, "queries": []string{c, "C"}}, &resolve)
		for _, r := range resolve.Results {
			if r.Status != "resolved" || r.Target == nil || r.Target.BlockID != c || r.Target.WindowID != "" {
				t.Fatalf("detached resolve: %+v", r)
			}
		}
		var desc struct {
			Block rexBlockInfo `json:"block"`
		}
		rexTestCall(t, s, "session.describe_block", map[string]any{"session_id": sid, "block_id": c}, &desc)
		if desc.Block.Placement != "detached" || desc.Block.WindowID != "" {
			t.Fatalf("detached describe: %+v", desc.Block)
		}
	}
	{ // Placing a detached block takes no focus and removes no split.
		r := move(map[string]any{"block_id": c, "anchor_block_id": d, "direction": "vertical", "side": "before", "ratio": 0.25})
		if r["removed_split_id"] != nil || r["created_split_id"] == "" || blockTestInt(t, r["revision"]) != rev+1 {
			t.Fatalf("place detached: %v", r)
		}
		rev++
		v := windowTestView(t, s, sid)
		if v.Windows[1].Focus != d || v.Active != v.Windows[0].ID {
			t.Fatalf("place moved focus: %+v", v)
		}
		if got := blockTestWindows(t, s, sid, names); got[1] != "v0.25(C,D)" {
			t.Fatalf("place shape: %v", got)
		}
	}
	{ // A focused block keeps focus and makes its window active, even in-window.
		windowTestCall(t, s, sid, "focus_block", map[string]any{"block_id": d})
		windowTestCall(t, s, sid, "focus_block", map[string]any{"block_id": b})
		rev += 2
		r := move(map[string]any{"block_id": d, "anchor_block_id": c, "side": "before"})
		if r["removed_split_id"] == nil {
			t.Fatalf("move should dissolve a split: %v", r)
		}
		rev++
		v := windowTestView(t, s, sid)
		if v.Active != v.Windows[1].ID || v.Windows[1].Focus != d {
			t.Fatalf("in-window focused move: %+v", v)
		}
		if got := blockTestWindows(t, s, sid, names); got[1] != "h0.5(D,C)" {
			t.Fatalf("move shape: %v", got)
		}
	}
	{ // Moving the last block of a window closes it; events follow.
		move(map[string]any{"block_id": d, "anchor_block_id": b, "direction": "vertical"})
		rev++
		since := s.Events.Tail()
		r := move(map[string]any{"block_id": c, "anchor_block_id": a, "direction": "vertical"})
		rev++
		if r["removed_split_id"] != nil {
			t.Fatalf("closing move reported a removed split: %v", r)
		}
		v := windowTestView(t, s, sid)
		if len(v.Windows) != 1 {
			t.Fatalf("window should have closed: %+v", v)
		}
		batch, _ := s.Events.Watch(since)
		kinds := []string{}
		for _, e := range batch.Events {
			kinds = append(kinds, e.Kind)
		}
		if !slices.Contains(kinds, "window.deleted") || !slices.Contains(kinds, "session.view_changed") {
			t.Fatalf("events: %v", kinds)
		}
	}
	{ // Errors.
		blockTestFault(t, s, "session.move_block", map[string]any{"session_id": sid, "block_id": a, "anchor_block_id": a}, 400, "must differ")
		blockTestFault(t, s, "session.move_block", map[string]any{"session_id": sid, "block_id": a, "anchor_block_id": b, "ratio": 1.0}, 400, "greater than 0 and less than 1")
		blockTestFault(t, s, "session.move_block", map[string]any{"session_id": sid, "block_id": a, "anchor_block_id": b, "ratio": nil}, 400, "want \"number\"")
		blockTestFault(t, s, "session.move_block", map[string]any{"session_id": sid, "block_id": a, "anchor_block_id": b, "side": "left"}, 400, `unknown side "left"`)
		blockTestFault(t, s, "session.move_block", map[string]any{"session_id": sid, "block_id": a, "anchor_block_id": b, "direction": "diagonal"}, 400, `unknown split direction "diagonal"`)
		blockTestFault(t, s, "session.move_block", map[string]any{"session_id": sid, "block_id": a, "anchor_block_id": b, "direction": nil}, 400, "horizontal vertical")
		move(map[string]any{"block_id": a, "anchor_block_id": b, "x": 1}) // unknown keys tolerated
		rev++
	}
}

func TestRexNewBlock(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	id := makeTestWindow(t, s, "")
	rev := windowTestView(t, s, id.Session).Revision
	newBlock := func(p map[string]any) map[string]any {
		p["session_id"] = id.Session
		var r map[string]any
		rexTestCall(t, s, "session.new_block", p, &r)
		return r
	}
	{ // Creating a detached block doesn't change the revision.
		r := newBlock(map[string]any{"flavor": "com.superlogical.terminal.shell", "label": "logs", "options": map[string]any{"shell": "none", "command": shellScript("sleep 100", "timeout /t 100")}})
		if blockTestInt(t, r["revision"]) != rev {
			t.Fatalf("new_block revision: %v", r)
		}
		bid := r["block_id"].(string)
		if s.live[bid] == nil {
			t.Fatalf("block not running")
		}
	}
	{ // Default label comes from the flavor; empty/blank labels fall back too.
		r := newBlock(map[string]any{"flavor": "com.superlogical.terminal.shell", "label": "  "})
		var out struct {
			Blocks []rexBlockInfo `json:"blocks"`
		}
		rexTestCall(t, s, "session.list_blocks", rexSessionID{id.Session}, &out)
		for _, b := range out.Blocks {
			if b.ID == r["block_id"].(string) && b.Label != "shell" {
				t.Fatalf("blank label kept: %q", b.Label)
			}
		}
	}
	{ // Idempotency: the same key replays the earlier response.
		p := map[string]any{"flavor": "com.superlogical.terminal.shell", "idempotency_key": "k1"}
		first := newBlock(p)
		p["label"] = "other"
		again := newBlock(p)
		if first["block_id"] != again["block_id"] {
			t.Fatalf("idempotent replay created another block")
		}
		var out struct {
			Blocks []rexBlockInfo `json:"blocks"`
		}
		rexTestCall(t, s, "session.list_blocks", rexSessionID{id.Session}, &out)
		n := 0
		for _, b := range out.Blocks {
			if b.ID == first["block_id"].(string) {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("idempotent block listed %d times", n)
		}
	}
	{ // Unknown options keys are passed through; unknown flavors are not found.
		newBlock(map[string]any{"flavor": "com.superlogical.terminal.shell", "options": map[string]any{"bogus": 1}})
		blockTestFault(t, s, "session.new_block", map[string]any{"session_id": id.Session, "flavor": "com.superlogical.terminal.nope"}, 404, "block flavor not found")
		blockTestFault(t, s, "session.new_block", map[string]any{"session_id": id.Session, "flavor": "bad flavor!"}, 400, "invalid block flavor")
		blockTestFault(t, s, "session.new_block", map[string]any{"session_id": id.Session, "flavor": ""}, 400, "flavor is required")
		blockTestFault(t, s, "session.new_block", map[string]any{"session_id": id.Session}, 400, "flavor")
		blockTestFault(t, s, "session.new_block", map[string]any{"session_id": id.Session, "flavor": "com.superlogical.terminal.shell", "idempotency_key": strings.Repeat("k", 129)}, 400, "limit is 128")
	}
	{ // Closing a detached block leaves the revision alone.
		var out struct {
			Blocks []rexBlockInfo `json:"blocks"`
		}
		rexTestCall(t, s, "session.list_blocks", rexSessionID{id.Session}, &out)
		for _, b := range out.Blocks {
			if b.Placement != "detached" {
				continue
			}
			var closed struct {
				Revision int64 `json:"revision"`
			}
			rexTestCall(t, s, "block.close", map[string]any{"session_id": id.Session, "block_id": b.ID}, &closed)
			if closed.Revision != windowTestView(t, s, id.Session).Revision {
				t.Fatalf("detached close changed revision: %d", closed.Revision)
			}
		}
	}
}

func TestRexBlockLayoutPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	names, sid := blockTestSession(t, s)
	windowTestCall(t, s, sid, "detach_block", map[string]any{"block_id": names["C"]})
	newBlock := map[string]any{"session_id": sid, "flavor": "com.superlogical.terminal.shell", "label": "det"}
	rexTestCall(t, s, "session.new_block", newBlock, nil)
	blockTestZoom(t, s, sid, "zoom_block", map[string]any{"block_id": names["B"]})
	v := windowTestView(t, s, sid)
	zoomed, focus := v.Windows[0].Zoomed, v.Windows[0].Focus
	if zoomed == "" || focus == "" {
		t.Fatalf("missing zoom or focus: %+v", v.Windows[0])
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	v = windowTestView(t, r, sid)
	if v.Windows[0].Zoomed != zoomed || v.Windows[0].Focus != focus {
		t.Fatalf("zoom or focus lost across restart: %+v", v.Windows[0])
	}
	var out struct {
		Blocks []rexBlockInfo `json:"blocks"`
	}
	rexTestCall(t, r, "session.list_blocks", rexSessionID{sid}, &out)
	detached := 0
	for _, b := range out.Blocks {
		if b.Placement == "detached" {
			detached++
			if r.live[b.ID] == nil {
				t.Fatalf("detached block %s not running after restart", b.ID)
			}
		}
	}
	if detached != 2 {
		t.Fatalf("detached blocks after restart: %d", detached)
	}
	if got := blockTestWindows(t, r, sid, names); got[0] != "h0.5(A,B)" {
		t.Fatalf("layout after restart: %v", got)
	}
}
