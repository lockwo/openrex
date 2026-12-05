package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

type layerTestView struct {
	Revision int64 `json:"revision"`
	Windows  []struct {
		Focus     string `json:"focused_block_id"`
		Zoomed    string `json:"zoomed_block_id"`
		TiledZoom string `json:"tiled_zoomed_block_id"`
		Layers    []struct {
			ID     string       `json:"layer_id"`
			Kind   string       `json:"kind"`
			Bounds [4]float64   `json:"bounds"`
			State  string       `json:"state"`
			Layout *rexTestNode `json:"layout"`
			Blocks []struct {
				ID string `json:"block_id"`
			} `json:"blocks"`
		} `json:"layers"`
	} `json:"windows"`
}

// layerTest names blocks by label so a window reads as text: focus, both
// zooms, then each layer as kind, bounds, state and labeled split tree.
type layerTest struct {
	t      *testing.T
	s      *Server
	sid    string
	labels map[string]string
}

func newLayerTest(t *testing.T, s *Server) *layerTest {
	names, sid := blockTestSession(t, s)
	return &layerTest{t, s, sid, names}
}

func (lt *layerTest) view() layerTestView {
	lt.t.Helper()
	var v layerTestView
	rexTestCall(lt.t, lt.s, "session.view", rexSessionID{lt.sid}, &v)
	return v
}

func (lt *layerTest) name(id string) string {
	for label, b := range lt.labels {
		if b == id {
			return label
		}
	}
	return id
}

func (lt *layerTest) shape() string {
	lt.t.Helper()
	w := lt.view().Windows[0]
	parts := []string{"f=" + lt.name(w.Focus), "z=" + lt.name(w.Zoomed), "tz=" + lt.name(w.TiledZoom)}
	for _, l := range w.Layers {
		tree := "-"
		if l.Layout != nil {
			tree = blockTestShape(*l.Layout, lt.labels)
		}
		state := l.State
		if state == "" {
			state = "normal"
		}
		parts = append(parts, fmt.Sprintf("%s%v:%s:%s", l.Kind, l.Bounds, state, tree))
	}
	return strings.Join(parts, " ")
}

func (lt *layerTest) layerOf(label string) string {
	lt.t.Helper()
	for _, l := range lt.view().Windows[0].Layers {
		for _, b := range l.Blocks {
			if b.ID == lt.labels[label] {
				return l.ID
			}
		}
	}
	lt.t.Fatalf("no layer holds %s", label)
	return ""
}

func (lt *layerTest) call(method string, p map[string]any) int64 {
	lt.t.Helper()
	return windowTestCall(lt.t, lt.s, lt.sid, method, p)
}

func (lt *layerTest) want(want string) {
	lt.t.Helper()
	if got := lt.shape(); got != want {
		lt.t.Fatalf("view:\n got %s\nwant %s", got, want)
	}
}

func layerTestLeaf(label string, options map[string]any) map[string]any {
	if options == nil {
		options = map[string]any{"shell": "none", "command": shellScript("exec cat", "more"), "exit": rexKeepOpen}
	}
	return map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell", "label": label, "options": options}}
}

// newLayer creates a layer and labels its blocks in layout order.
func (lt *layerTest) newLayer(bounds any, layout map[string]any, focus bool, labels ...string) string {
	lt.t.Helper()
	var out struct {
		LayerID  string   `json:"layer_id"`
		BlockIDs []string `json:"block_ids"`
	}
	rexTestCall(lt.t, lt.s, "session.new_layer", map[string]any{"session_id": lt.sid, "bounds": bounds, "layout": layout, "focus": focus}, &out)
	if len(out.BlockIDs) != len(labels) {
		lt.t.Fatalf("new_layer started %d blocks, want %d", len(out.BlockIDs), len(labels))
	}
	for i, id := range out.BlockIDs {
		lt.labels[labels[i]] = id
	}
	return out.LayerID
}

func TestRexFloatingLayers(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	lt := newLayerTest(t, s)
	lt.call("focus_block", map[string]any{"block_id": lt.labels["A"]})
	tiled := "tiled[0 0 1 1]:normal:h0.5(A,v0.5(B,C))"
	lt.want("f=A z= tz= " + tiled)

	// A split layout's rectangles are fractions of the window inside the
	// layer's bounds. Without focus, focus stays put.
	split := map[string]any{"split": map[string]any{"direction": "vertical", "ratio": 0.3, "before": layerTestLeaf("F", nil), "after": layerTestLeaf("G", nil)}}
	fg := lt.newLayer([]float64{0.5, 0.5, 0.4, 0.4}, split, false, "F", "G")
	lt.want("f=A z= tz= " + tiled + " floating[0.5 0.5 0.4 0.4]:normal:v0.3(F,G)")
	before := lt.view().Windows[0].Layers[1].Layout.Split.Before.Rect
	if before != [4]float64{0.5, 0.5, 0.4, 0.4 * 0.3} {
		t.Fatalf("before rect %v", before)
	}
	h := lt.newLayer(map[string]any{"x": 0.1, "y": 0.1, "w": 0.3, "h": 0.3}, layerTestLeaf("H", nil), true, "H")
	lt.want("f=H z= tz= " + tiled + " floating[0.5 0.5 0.4 0.4]:normal:v0.3(F,G) floating[0.1 0.1 0.3 0.3]:normal:H")

	// Order changes only when the layer moves, and never touch focus.
	rev := lt.view().Revision
	if got := lt.call("raise_layer", map[string]any{"layer_id": h}); got != rev {
		t.Fatalf("raising the front layer changed the revision: %d -> %d", rev, got)
	}
	lt.call("lower_layer", map[string]any{"layer_id": h})
	lt.want("f=H z= tz= " + tiled + " floating[0.1 0.1 0.3 0.3]:normal:H floating[0.5 0.5 0.4 0.4]:normal:v0.3(F,G)")
	lt.call("raise_layer", map[string]any{"layer_id": h, "relative_layer_id": fg})
	lt.call("resize_layer", map[string]any{"layer_id": h, "bounds": []float64{0, 0, 0.5, 0.5}})
	lt.want("f=H z= tz= " + tiled + " floating[0.5 0.5 0.4 0.4]:normal:v0.3(F,G) floating[0 0 0.5 0.5]:normal:H")

	// Pane order runs through the tiled layout, then each layer back to
	// front, skipping minimized layers.
	lt.call("focus_block", map[string]any{"block_id": lt.labels["G"]})
	lt.call("set_layer_state", map[string]any{"layer_id": fg, "state": "minimized"})
	lt.want("f=H z= tz= " + tiled + " floating[0.5 0.5 0.4 0.4]:minimized:v0.3(F,G) floating[0 0 0.5 0.5]:normal:H")
	lt.call("focus_next_pane", map[string]any{"wrap": true})
	lt.want("f=A z= tz= " + tiled + " floating[0.5 0.5 0.4 0.4]:minimized:v0.3(F,G) floating[0 0 0.5 0.5]:normal:H")
	lt.call("focus_previous_pane", map[string]any{"wrap": true})
	lt.want("f=H z= tz= " + tiled + " floating[0.5 0.5 0.4 0.4]:minimized:v0.3(F,G) floating[0 0 0.5 0.5]:normal:H")

	// Focusing the layer raises it, restores it and returns to the block
	// last focused in it.
	lt.call("set_layer_state", map[string]any{"layer_id": fg, "state": "normal", "focus": true})
	lt.want("f=G z= tz= " + tiled + " floating[0 0 0.5 0.5]:normal:H floating[0.5 0.5 0.4 0.4]:normal:v0.3(F,G)")

	// Directional focus covers floating panes by where they appear.
	lt.call("focus_direction", map[string]any{"direction": "up"})
	lt.want("f=F z= tz= " + tiled + " floating[0 0 0.5 0.5]:normal:H floating[0.5 0.5 0.4 0.4]:normal:v0.3(F,G)")

	// Closing the focused layer returns focus to the block used before.
	lt.call("focus_block", map[string]any{"block_id": lt.labels["H"]})
	lt.call("focus_block", map[string]any{"block_id": lt.labels["F"]})
	lt.call("close_layer", map[string]any{"layer_id": fg})
	lt.want("f=H z= tz= " + tiled + " floating[0 0 0.5 0.5]:normal:H")
	if s.live[lt.labels["F"]] != nil || s.live[lt.labels["G"]] != nil {
		t.Fatal("closed layer's blocks still running")
	}

	for _, c := range []struct {
		method string
		p      map[string]any
		code   int
		text   string
	}{
		{"session.close_layer", map[string]any{"layer_id": lt.layerTiled()}, 400, "cannot close tiled layer"},
		{"session.raise_layer", map[string]any{"layer_id": h, "relative_layer_id": h}, 400, "relative_layer_id must identify a different layer"},
		{"session.lower_layer", map[string]any{"layer_id": h, "relative_layer_id": lt.layerTiled()}, 400, "is a tiled layer, not a floating layer"},
		{"session.resize_layer", map[string]any{"layer_id": h, "bounds": []float64{0.5, 0.5, 0.6, 0.1}}, 400, "contained within the unit square"},
		{"session.set_layer_state", map[string]any{"layer_id": h, "state": "minimized", "focus": true}, 400, "focus needs state to be 'normal'"},
		{"session.set_layer_state", map[string]any{"layer_id": lt.layerTiled(), "state": "minimized"}, 400, "cannot change tiled layer state"},
		{"session.float_block", map[string]any{"block_id": lt.labels["H"], "bounds": []float64{0, 0, 1, 1}}, 400, "is already in floating layer"},
		{"session.close_layer", map[string]any{"layer_id": "layer:00000000-0000-7000-8000-000000000001"}, 404, "not found"},
	} {
		c.p["session_id"] = lt.sid
		blockTestFault(t, s, c.method, c.p, c.code, c.text)
	}
}

func (lt *layerTest) layerTiled() string {
	lt.t.Helper()
	return lt.view().Windows[0].Layers[0].ID
}

func TestRexLayerZoomsAndFloating(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	lt := newLayerTest(t, s)
	lt.call("focus_block", map[string]any{"block_id": lt.labels["A"]})
	lt.call("zoom_block", map[string]any{"zoom": true})
	lt.newLayer([]float64{0.1, 0.1, 0.3, 0.3}, layerTestLeaf("F", nil), true, "F")
	tiled := "tiled[0 0 1 1]:normal:h0.5(A,v0.5(B,C))"
	// The tiled zoom stays behind a floating layer that takes focus.
	lt.want("f=F z= tz=A " + tiled + " floating[0.1 0.1 0.3 0.3]:normal:F")
	lt.call("zoom_block", map[string]any{})
	lt.want("f=F z=F tz=A " + tiled + " floating[0.1 0.1 0.3 0.3]:normal:F")
	// Returning to the zoomed tiled block ends the floating zoom only.
	lt.call("focus_block", map[string]any{"block_id": lt.labels["A"]})
	lt.want("f=A z=A tz=A " + tiled + " floating[0.1 0.1 0.3 0.3]:normal:F")
	// Floating the zoomed block ends its zoom; focus stays on it.
	lt.call("float_block", map[string]any{"block_id": lt.labels["A"], "bounds": []float64{0.5, 0, 0.5, 0.5}})
	lt.want("f=A z= tz= tiled[0 0 1 1]:normal:v0.5(B,C) floating[0.1 0.1 0.3 0.3]:normal:F floating[0.5 0 0.5 0.5]:normal:A")
	// A floating zoom follows its block into another floating layer.
	lt.call("zoom_block", map[string]any{})
	lt.call("swap_blocks", map[string]any{"block_id": lt.labels["A"], "other_block_id": lt.labels["F"]})
	lt.want("f=A z=A tz= tiled[0 0 1 1]:normal:v0.5(B,C) floating[0.1 0.1 0.3 0.3]:normal:A floating[0.5 0 0.5 0.5]:normal:F")
	// Moving the last floating block into the tiled layout removes its
	// layer, and the floating zoom ends.
	lt.call("move_block", map[string]any{"block_id": lt.labels["A"], "anchor_block_id": lt.labels["B"]})
	lt.want("f=A z= tz= tiled[0 0 1 1]:normal:v0.5(h0.5(B,A),C) floating[0.5 0 0.5 0.5]:normal:F")
	// The tiled layout can empty while a layer keeps the window open.
	for _, b := range []string{"A", "B", "C"} {
		lt.call("detach_block", map[string]any{"block_id": lt.labels[b]})
	}
	lt.want("f=F z= tz= tiled[0 0 1 1]:normal:- floating[0.5 0 0.5 0.5]:normal:F")
	blockTestFault(t, s, "session.set_layer_state", map[string]any{"session_id": lt.sid, "layer_id": lt.layerOf("F"), "state": "minimized"}, 400, "last visible panes")
	// Closing the window's last layer closes the window.
	lt.call("close_layer", map[string]any{"layer_id": lt.layerOf("F")})
	if n := len(lt.view().Windows); n != 1 {
		t.Fatalf("windows after closing the last layer: %d", n)
	}
}

func TestRexLayerBlockExitClosesItsLayer(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	lt := newLayerTest(t, s)
	lt.call("focus_block", map[string]any{"block_id": lt.labels["B"]})
	exits := map[string]any{"shell": "none", "command": shellScript("IFS= read -r x", "set /p x="), "exit": map[string]any{"quick_exit_threshold_ms": 0}}
	lt.newLayer([]float64{0.2, 0.2, 0.5, 0.5}, layerTestLeaf("E", exits), true, "E")
	cursor := s.Events.Tail()
	term, err := s.get(lt.labels["E"], false)
	if err != nil {
		t.Fatal(err)
	}
	if err := term.send(line("done")); err != nil {
		t.Fatal(err)
	}
	awaitEvent(t, s, cursor, "block.deleted", lt.labels["E"])
	deadline := time.Now().Add(5 * time.Second)
	for len(lt.view().Windows[0].Layers) != 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	lt.want("f=B z= tz= tiled[0 0 1 1]:normal:h0.5(A,v0.5(B,C))")
}

func TestRexLayersSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	lt := newLayerTest(t, s)
	lt.call("focus_block", map[string]any{"block_id": lt.labels["A"]})
	lt.call("zoom_block", map[string]any{"zoom": true})
	split := map[string]any{"split": map[string]any{"before": layerTestLeaf("F", nil), "after": layerTestLeaf("G", nil)}}
	lt.newLayer([]float64{0.1, 0.2, 0.3, 0.4}, split, true, "F", "G")
	lt.call("zoom_block", map[string]any{})
	q := lt.newLayer([]float64{0.5, 0.5, 0.3, 0.3}, layerTestLeaf("Q", nil), false, "Q")
	lt.call("set_layer_state", map[string]any{"layer_id": q, "state": "minimized"})
	lt.call("lower_layer", map[string]any{"layer_id": q})
	want := lt.shape()
	ids, _ := json.Marshal(lt.view().Windows[0].Layers)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	lt.s = r
	lt.want(want)
	if got, _ := json.Marshal(lt.view().Windows[0].Layers); string(got) != string(ids) {
		t.Fatalf("layers changed across restart:\n got %s\nwant %s", got, ids)
	}
	for _, label := range []string{"F", "G", "Q"} {
		if r.live[lt.labels[label]] == nil {
			t.Fatalf("floating block %s not running after restart", label)
		}
	}
}
