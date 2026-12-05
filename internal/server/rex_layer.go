package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/lockwo/openrex/internal/apitypes"
)

// A floating layer sits over its window's tiled layout. Its layout's
// rectangles are fractions of the window, inside Bounds.
type layer struct {
	ID        string  `json:"layer_id"`
	Bounds    rexRect `json:"bounds"`
	Minimized bool    `json:"minimized,omitempty"`
	Layout    *pane   `json:"layout"`
}

// valid reports a finite rectangle of positive size inside the unit square.
func (r rexRect) valid() bool {
	for _, v := range r {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
	}
	return r[0] >= 0 && r[1] >= 0 && r[2] > 0 && r[3] > 0 && r[0]+r[2] <= 1 && r[1]+r[3] <= 1
}

// in maps a rectangle of a layer's unit square into the window, through
// the layer's frame.
func (r rexRect) in(frame rexRect) rexRect {
	return rexRect{frame[0] + r[0]*frame[2], frame[1] + r[1]*frame[3], r[2] * frame[2], r[3] * frame[3]}
}

func (p *pane) has(id string) bool {
	if p == nil || id == "" {
		return false
	}
	if p.BlockID != "" {
		return p.BlockID == id
	}
	return p.First.has(id) || p.Second.has(id)
}

func (p *pane) count() int {
	switch {
	case p == nil:
		return 0
	case p.BlockID != "":
		return 1
	}
	return p.First.count() + p.Second.count()
}

// The tiled layer's ID derives from its window's, so it survives the
// layout emptying and needs no saved state.
func (w *window) tiledLayerID() string {
	return "layer:" + strings.TrimPrefix(w.ID, "window:")
}

// layerOf reports the floating layer holding a block: -1 for the tiled
// layout and -2 for a block the window doesn't hold.
func (w *window) layerOf(id string) int {
	if w.Layout.has(id) {
		return -1
	}
	for i, l := range w.Layers {
		if l.Layout.has(id) {
			return i
		}
	}
	return -2
}

// layout returns the tiled layout for -1, or floating layer li's.
func (w *window) layout(li int) *pane {
	if li < 0 {
		return w.Layout
	}
	return w.Layers[li].Layout
}

// setLayout replaces a layout of a branched window without touching the
// published tree's layers.
func (w *window) setLayout(li int, p *pane) {
	if li < 0 {
		w.Layout = p
		return
	}
	w.Layers = slices.Clone(w.Layers)
	w.Layers[li].Layout = p
}

// replaceLeaf replaces a leaf in whichever layer holds it.
func (w *window) replaceLeaf(id string, next *pane) {
	li := w.layerOf(id)
	w.setLayout(li, w.layout(li).replace(id, next))
}

func (w *window) swapLeaves(a, b string) {
	if w.Layout != nil {
		w.Layout = w.Layout.swapLeaves(a, b)
	}
	w.Layers = slices.Clone(w.Layers)
	for i := range w.Layers {
		w.Layers[i].Layout = w.Layers[i].Layout.swapLeaves(a, b)
	}
}

// visitPanes visits every pane on screen in layout order, with its
// rectangle in the window: the tiled layout, then each floating layer that
// isn't minimized, from back to front.
func (w *window) visitPanes(visit func(string, rexRect) bool) {
	unit := rexRect{0, 0, 1, 1}
	if w.Layout != nil && !w.Layout.visitRects(unit, visit) {
		return
	}
	for _, l := range w.Layers {
		if !l.Minimized && !l.Layout.visitRects(unit, func(id string, r rexRect) bool { return visit(id, r.in(l.Bounds)) }) {
			return
		}
	}
}

func (w *window) visibleBlocks() []string {
	ids := make([]string, 0, len(w.Blocks))
	w.visitPanes(func(id string, _ rexRect) bool {
		ids = append(ids, id)
		return true
	})
	return ids
}

// fixZoom ends the zooms a change left without their block: a tiled zoom
// needs its block in the tiled layout, with focus on it or in a floating
// layer, and a floating zoom needs focus in a floating layer.
func (w *window) fixZoom() {
	f := w.focusedBlock()
	if w.TiledZoom != "" && (!w.Layout.has(w.TiledZoom) || f != w.TiledZoom && w.layerOf(f) < 0) {
		w.TiledZoom = ""
	}
	if w.FloatZoom && w.layerOf(f) < 0 {
		w.FloatZoom = false
	}
}

// zoomedBlock is the focused block if it fills the window.
func (w *window) zoomedBlock() string {
	f := w.focusedBlock()
	if f != "" && (w.FloatZoom || f == w.TiledZoom) {
		return f
	}
	return ""
}

// findLayer reports the window and layer of a layer ID, the layer as -1
// for a tiled layout. The window is -1 when no layer matches.
func (se *session) findLayer(id string) (int, int) {
	for j := range se.Windows {
		w := &se.Windows[j]
		if w.tiledLayerID() == id {
			return j, -1
		}
		for li, l := range w.Layers {
			if l.ID == id {
				return j, li
			}
		}
	}
	return -1, -2
}

func noLayer(id string) error {
	return &fault{404, "layer " + id + " not found"}
}

// layerID and the other reference types decode an ID argument the way
// revision 31 does: a string with the kind's prefix and a UUID. A nil UUID
// or null leaves it empty.
type layerID string
type blockRef string
type windowRef string

func decodeRef(kind string, b []byte) (string, error) {
	if string(bytes.TrimSpace(b)) == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return "", err
	}
	if !strings.HasPrefix(s, kind+":") {
		return "", fmt.Errorf("%s ID must start with %q: %q", kind, kind+":", s)
	}
	return rexOptionalFocusID(kind, s)
}

func (r *layerID) UnmarshalJSON(b []byte) error {
	s, err := decodeRef("layer", b)
	*r = layerID(s)
	return err
}

func (r *blockRef) UnmarshalJSON(b []byte) error {
	s, err := decodeRef("block", b)
	*r = blockRef(s)
	return err
}

func (r *windowRef) UnmarshalJSON(b []byte) error {
	s, err := decodeRef("window", b)
	*r = windowRef(s)
	return err
}

// rexBounds decodes a rectangle sent as [x, y, w, h] or as {x, y, w, h}.
type rexBounds rexRect

func (r *rexBounds) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case string(b) == "null":
		return nil
	case len(b) > 0 && b[0] == '{':
		var o struct {
			X float64 `json:"x"`
			Y float64 `json:"y"`
			W float64 `json:"w"`
			H float64 `json:"h"`
		}
		if err := json.Unmarshal(b, &o); err != nil {
			return err
		}
		*r = rexBounds{o.X, o.Y, o.W, o.H}
		return nil
	}
	var a []float64
	if err := json.Unmarshal(b, &a); err != nil {
		return fmt.Errorf("rectangle must be [x, y, w, h]: %w", err)
	}
	if len(a) != 4 {
		return fmt.Errorf("rectangle must be [x, y, w, h], got %d numbers", len(a))
	}
	copy(r[:], a)
	return nil
}

// rexBoundsSchema reports what the schema rejects after decoding: null, a
// null coordinate, or an object without all four coordinates.
func rexBoundsSchema(raw json.RawMessage) error {
	bad := &fault{400, "validating input: validating root: validating /properties/bounds: anyOf: did not validate against any of [<anonymous schema> <anonymous schema>]"}
	raw = bytes.TrimSpace(raw)
	if string(raw) == "null" {
		return bad
	}
	if raw[0] == '[' {
		var a []json.RawMessage
		if json.Unmarshal(raw, &a) == nil && slices.ContainsFunc(a, func(v json.RawMessage) bool { return string(bytes.TrimSpace(v)) == "null" }) {
			return bad
		}
		return nil
	}
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) == nil {
		for _, k := range []string{"x", "y", "w", "h"} {
			if v, ok := o[k]; !ok || string(bytes.TrimSpace(v)) == "null" {
				return bad
			}
		}
	}
	return nil
}

func rexCheckBounds(r rexBounds) error {
	if !rexRect(r).valid() {
		return &fault{400, "input: validating: bounds must be a finite normalized rectangle with positive size contained within the unit square"}
	}
	return nil
}

// Revision 31's decoder names its own types in decoding errors.
var rexLayerTypeNames = strings.NewReplacer("server.LayoutReq", "session.LayoutReq", "server.Label", "apitypes.Label")

// rexNullField rejects an explicit null for an optional typed key.
func rexNullField(keys map[string]json.RawMessage, key, want string) error {
	if v, ok := keys[key]; ok && string(bytes.TrimSpace(v)) == "null" {
		return &fault{400, fmt.Sprintf(`validating input: validating root: validating /properties/%s: type: <invalid reflect.Value> has type "null", want %q`, key, want)}
	}
	return nil
}

func rexRequired(key, id string) error {
	if id == "" {
		return &fault{400, "input: validating: " + key + " is required"}
	}
	return nil
}

// rexLayerTarget finds a layer of the caller's session for a mutation. The
// caller holds the topology lock.
func (s *Server) rexLayerTarget(sessionID, id string) (int, int, int, error) {
	i, err := s.blockSession(sessionID)
	if err != nil {
		return -1, -1, -2, err
	}
	j, li := s.tree.Sessions[i].findLayer(id)
	if j < 0 {
		return -1, -1, -2, noLayer(id)
	}
	return i, j, li, nil
}

// publishLayer saves a branched session whose view changed.
func (s *Server) publishLayer(next layout, i int, oldActive string) (any, error) {
	se := &next.Sessions[i]
	se.Revision++
	if err := s.publishBlocks(next, i, oldActive, nil); err != nil {
		return nil, err
	}
	return map[string]int64{"revision": se.Revision}, nil
}

func (s *Server) rexCloseLayer(raw json.RawMessage) (any, error) {
	var p struct {
		SessionID string  `json:"session_id"`
		LayerID   layerID `json:"layer_id"`
	}
	if _, err := rexSessionArgs("session.close_layer", raw, &p); err != nil {
		return nil, err
	}
	id := string(p.LayerID)
	if err := rexRequired("layer_id", id); err != nil {
		return nil, err
	}
	s.mu.Lock()
	i, j, li, err := s.rexLayerTarget(p.SessionID, id)
	if err == nil && li < 0 {
		err = &fault{400, "cannot close tiled layer " + id}
	}
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	next := s.tree.branch(i, j)
	se := &next.Sessions[i]
	oldActive := se.activeWindowID()
	w := &se.Windows[j]
	wid := w.ID
	var gone []string
	w.Layers[li].Layout.leaves("", func(id, _ string) { gone = append(gone, id) })
	var closed *window
	if len(gone) == len(w.Blocks) {
		// The layer held the window's last blocks.
		cw, _ := se.takeWindow(j, true)
		closed = &cw
	} else {
		focused := slices.Contains(gone, w.focusedBlock())
		w.Layers = slices.Delete(slices.Clone(w.Layers), li, li+1)
		w.relayout()
		w.History = slices.DeleteFunc(slices.Clone(w.History), func(b string) bool { return !w.contains(b) })
		// Focus returns to the block focused before, in its own layer.
		if focused {
			target := w.Blocks[0].ID
			if len(w.History) > 0 {
				target = w.History[0]
			} else if v := w.visibleBlocks(); len(v) > 0 {
				target = v[0]
			}
			w.setFocus(target)
		}
		w.fixZoom()
		se.Revision++
	}
	if err := s.save(next); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.tree = next
	// A window the layer emptied goes first, with the active window it
	// passed on, then the layer's blocks, then the view.
	if closed != nil {
		s.Events.Emit("window.deleted", se.ID, "", map[string]string{"window_id": closed.ID})
	}
	if se.activeWindowID() != oldActive {
		se.ActiveWindow = se.activeWindowID()
		s.emitActiveWindowChanged(se)
	}
	terms := make([]*terminal, 0, len(gone))
	for _, b := range gone {
		if t := s.endBlockLocked(b); t != nil {
			terms = append(terms, t)
		}
		s.Events.Emit("block.deleted", se.ID, b, ids{se.ID, wid, b})
	}
	s.emitViewChanged(se)
	s.retirements.Add(1)
	revision := se.Revision
	s.mu.Unlock()
	s.retireRemoved(terms)
	return map[string]int64{"revision": revision}, nil
}

func (s *Server) rexRaiseLayer(name string, raw json.RawMessage) (any, error) {
	var p struct {
		SessionID string   `json:"session_id"`
		LayerID   layerID  `json:"layer_id"`
		Relative  *layerID `json:"relative_layer_id"`
	}
	keys, err := rexSessionArgs(name, raw, &p)
	if err != nil {
		return nil, err
	}
	id := string(p.LayerID)
	if err := rexRequired("layer_id", id); err != nil {
		return nil, err
	}
	rel := ""
	if p.Relative != nil {
		rel = string(*p.Relative)
		if rel == "" && string(bytes.TrimSpace(keys["relative_layer_id"])) != "null" {
			return nil, &fault{400, "input: validating: relative_layer_id must identify a layer when provided"}
		}
	}
	if rel == id {
		return nil, &fault{400, "input: validating: relative_layer_id must identify a different layer"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, j, li, err := s.rexLayerTarget(p.SessionID, id)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	rj, rli := -1, -2
	if rel != "" {
		if rj, rli = se.findLayer(rel); rj < 0 {
			return nil, noLayer(rel)
		}
	}
	switch {
	case li < 0:
		return nil, &fault{400, "cannot raise or lower tiled layer " + id}
	case rel != "" && rj != j:
		return nil, &fault{400, "relative layer " + rel + " is not in the same window as layer " + id}
	case rel != "" && rli < 0:
		return nil, &fault{400, "relative layer " + rel + " is a tiled layer, not a floating layer"}
	}
	raise := name == "session.raise_layer"
	order := slices.Clone(se.Windows[j].Layers)
	moved := order[li]
	order = slices.Delete(order, li, li+1)
	at := 0
	switch {
	case rel != "":
		at = slices.IndexFunc(order, func(l layer) bool { return l.ID == rel })
		if raise {
			at++
		}
	case raise:
		at = len(order)
	}
	order = slices.Insert(order, at, moved)
	if at == li {
		return map[string]int64{"revision": se.Revision}, nil
	}
	next := s.tree.branch(i, j)
	w := &next.Sessions[i].Windows[j]
	w.Layers = order
	w.relayout()
	return s.publishLayer(next, i, se.activeWindowID())
}

func (s *Server) rexResizeLayer(raw json.RawMessage) (any, error) {
	var p struct {
		SessionID string    `json:"session_id"`
		LayerID   layerID   `json:"layer_id"`
		Bounds    rexBounds `json:"bounds"`
	}
	keys, err := rexSessionArgs("session.resize_layer", raw, &p)
	if err != nil {
		return nil, err
	}
	if err := rexBoundsSchema(keys["bounds"]); err != nil {
		return nil, err
	}
	id := string(p.LayerID)
	if err := rexRequired("layer_id", id); err != nil {
		return nil, err
	}
	if err := rexCheckBounds(p.Bounds); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, j, li, err := s.rexLayerTarget(p.SessionID, id)
	if err != nil {
		return nil, err
	}
	if li < 0 {
		return nil, &fault{400, "cannot resize tiled layer " + id}
	}
	se := &s.tree.Sessions[i]
	if se.Windows[j].Layers[li].Bounds == rexRect(p.Bounds) {
		return map[string]int64{"revision": se.Revision}, nil
	}
	next := s.tree.branch(i, j)
	w := &next.Sessions[i].Windows[j]
	w.Layers = slices.Clone(w.Layers)
	w.Layers[li].Bounds = rexRect(p.Bounds)
	return s.publishLayer(next, i, se.activeWindowID())
}

// SetLayerStateInput names session.set_layer_state's arguments in decoding
// errors.
type SetLayerStateInput struct {
	SessionID string              `json:"session_id"`
	LayerID   layerID             `json:"layer_id"`
	State     apitypes.LayerState `json:"state"`
	Focus     bool                `json:"focus"`
}

func (s *Server) rexSetLayerState(raw json.RawMessage) (any, error) {
	var p SetLayerStateInput
	if _, err := rexSessionArgs("session.set_layer_state", raw, &p); err != nil {
		return nil, err
	}
	id := string(p.LayerID)
	if err := rexRequired("layer_id", id); err != nil {
		return nil, err
	}
	minimize := p.State == "minimized"
	switch {
	case !minimize && p.State != "normal":
		return nil, &fault{400, "input: validating: state must be 'normal' or 'minimized'"}
	case minimize && p.Focus:
		return nil, &fault{400, "input: validating: focus needs state to be 'normal'"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, j, li, err := s.rexLayerTarget(p.SessionID, id)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	oldActive := se.activeWindowID()
	cur := &se.Windows[j]
	if li < 0 && minimize {
		return nil, &fault{400, "cannot change tiled layer state " + id}
	}
	if p.Focus && cur.layout(li) == nil {
		return nil, &fault{400, "cannot focus layer " + id + ": it has no blocks"}
	}
	next := s.tree.branch(i, j)
	se = &next.Sessions[i]
	w := &se.Windows[j]
	before, _ := json.Marshal(w)
	switch {
	case p.Focus:
		// Raise the layer, focus the block last focused in it and make
		// its window active, all in one revision.
		if li >= 0 {
			l := w.Layers[li]
			l.Minimized = false
			w.Layers = append(slices.Delete(slices.Clone(w.Layers), li, li+1), l)
			li = len(w.Layers) - 1
			w.relayout()
		}
		root := w.layout(li)
		target := root.edge(true)
		if k := slices.IndexFunc(w.History, root.has); k >= 0 {
			target = w.History[k]
		}
		se.ActiveWindow = w.ID
		w.setFocus(target)
		w.fixZoom()
	case li < 0:
	case minimize && !w.Layers[li].Minimized:
		root := w.Layers[li].Layout
		w.Layers = slices.Clone(w.Layers)
		w.Layers[li].Minimized = true
		visible := w.visibleBlocks()
		if len(visible) == 0 {
			return nil, &fault{400, "cannot minimize layer " + id + ": it has the window's last visible panes"}
		}
		// Focus moves to the block used before, or else the first pane
		// still on screen.
		if root.has(w.focusedBlock()) {
			target := visible[0]
			if k := slices.IndexFunc(w.History, func(b string) bool { return slices.Contains(visible, b) }); k >= 0 {
				target = w.History[k]
			}
			w.setFocus(target)
			w.fixZoom()
		}
	case !minimize && w.Layers[li].Minimized:
		w.Layers = slices.Clone(w.Layers)
		w.Layers[li].Minimized = false
	}
	if after, _ := json.Marshal(w); bytes.Equal(before, after) && se.ActiveWindow == oldActive {
		return map[string]int64{"revision": se.Revision}, nil
	}
	return s.publishLayer(next, i, oldActive)
}

func (s *Server) rexFloatBlock(raw json.RawMessage) (any, error) {
	var p struct {
		SessionID string    `json:"session_id"`
		BlockID   blockRef  `json:"block_id"`
		Bounds    rexBounds `json:"bounds"`
	}
	keys, err := rexSessionArgs("session.float_block", raw, &p)
	if err != nil {
		return nil, err
	}
	if err := rexBoundsSchema(keys["bounds"]); err != nil {
		return nil, err
	}
	bid := string(p.BlockID)
	if err := rexRequired("block_id", bid); err != nil {
		return nil, err
	}
	if err := rexCheckBounds(p.Bounds); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.blockSession(p.SessionID)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	j := se.placedWindow(bid)
	if j < 0 {
		return nil, notPlaced(bid)
	}
	if li := se.Windows[j].layerOf(bid); li >= 0 {
		return nil, &fault{400, "block " + bid + " is already in floating layer " + se.Windows[j].Layers[li].ID}
	}
	oldActive := se.activeWindowID()
	next := s.tree.branch(i, j)
	w := &next.Sessions[i].Windows[j]
	// Focus stays on the block. A tiled zoom of it ends, since it left the
	// tiled layout.
	w.Layout, _ = w.Layout.remove(bid)
	nl := layer{ID: newID("layer"), Bounds: rexRect(p.Bounds), Layout: &pane{BlockID: bid}}
	w.Layers = append(slices.Clip(w.Layers), nl)
	w.relayout()
	w.fixZoom()
	out, err := s.publishLayer(next, i, oldActive)
	if err != nil {
		return nil, err
	}
	return map[string]any{"layer_id": nl.ID, "revision": out.(map[string]int64)["revision"]}, nil
}
