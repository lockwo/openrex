package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/apitypes"
)

// rexText is a string argument decoded through its own UnmarshalJSON, so a
// wrong JSON type reports "Go value of type string", as Rex's ID and enum
// types do.
type rexText string

func (t *rexText) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*t = rexText(s)
	return nil
}

// rexArgID canonicalizes an optional ID argument. Nil stays empty.
func rexArgID(kind string, id *rexText) (string, error) {
	if id == nil {
		return "", nil
	}
	v := string(*id)
	if !strings.HasPrefix(v, kind+":") {
		return "", &fault{400, fmt.Sprintf("decoding input: %s ID must start with %q: %q", kind, kind+":", v)}
	}
	return rexOptionalFocusID(kind, v)
}

// rexRequiredID is rexArgID for a key that must be present and not null.
func rexRequiredID(kind, key string, id *rexText) (string, error) {
	v, err := rexArgID(kind, id)
	if err == nil && v == "" {
		err = &fault{400, "input: validating: " + key + " is required"}
	}
	return v, err
}

func notPlaced(id string) error {
	return &fault{404, "block " + id + " not found in any window"}
}

type missingSession string

func (e missingSession) Error() string { return "session " + string(e) + " not found" }
func (e missingSession) Unwrap() error { return noSession }

// The caller holds the topology lock through validation and publication.
func (s *Server) blockSession(id string) (int, error) {
	if s.closed {
		return -1, unavailable
	}
	id, err := rexFocusID("session", id)
	if err != nil {
		return -1, err
	}
	i := s.tree.findSession(id)
	if i < 0 {
		return -1, missingSession(id)
	}
	return i, nil
}

func (w *window) contains(id string) bool {
	return slices.ContainsFunc(w.Blocks, func(b block) bool { return b.ID == id })
}

// setFocus is the only way to change a window's focused block. Focusing a
// different block ends a floating zoom, and a tiled zoom unless focus stays
// on it or leaves the tiled layout. A minimized layer that takes focus
// returns to normal. Focus leads the history.
func (w *window) setFocus(id string) {
	if w.focusedBlock() != id {
		w.FloatZoom = false
		if id != w.TiledZoom && w.Layout.has(id) {
			w.TiledZoom = ""
		}
	}
	if li := w.layerOf(id); li >= 0 && w.Layers[li].Minimized {
		w.Layers = slices.Clone(w.Layers)
		w.Layers[li].Minimized = false
	}
	w.Focus = id
	if len(w.History) > 0 && w.History[0] == id {
		return
	}
	h := make([]string, 1, len(w.History)+1)
	h[0] = id
	for _, b := range w.History {
		if b != id {
			h = append(h, b)
		}
	}
	w.History = h
}

func (p *pane) edge(first bool) string {
	for p.BlockID == "" {
		if first {
			p = p.First
		} else {
			p = p.Second
		}
	}
	return p.BlockID
}

// remove returns the tree without the leaf and the split dissolved by it.
func (p *pane) remove(id string) (rest *pane, split string) {
	if p.BlockID != "" {
		if p.BlockID == id {
			return nil, ""
		}
		return p, ""
	}
	if r, s := p.First.remove(id); r != p.First {
		if r == nil {
			return p.Second, p.SplitID
		}
		q := *p
		q.First = r
		return &q, s
	}
	if r, s := p.Second.remove(id); r != p.Second {
		if r == nil {
			return p.First, p.SplitID
		}
		q := *p
		q.Second = r
		return &q, s
	}
	return p, ""
}

// previousOrNext follows Rex's Layered.PreviousOrNext: the previous visible
// leaf in layout order, then the next. Only if neither exists does it try
// the same order including minimized layers.
func (w *window) previousOrNext(id string) string {
	at := slices.IndexFunc(w.Blocks, func(b block) bool { return b.ID == id })
	for _, hidden := range []bool{false, true} {
		for _, step := range []int{-1, 1} {
			for i := at + step; i >= 0 && i < len(w.Blocks); i += step {
				b := w.Blocks[i].ID
				li := w.layerOf(b)
				if hidden || li < 0 || !w.Layers[li].Minimized {
					return b
				}
			}
		}
	}
	return ""
}

func (p *pane) swapLeaves(a, b string) *pane {
	if p.BlockID != "" {
		switch p.BlockID {
		case a:
			return &pane{BlockID: b}
		case b:
			return &pane{BlockID: a}
		}
		return p
	}
	first, second := p.First.swapLeaves(a, b), p.Second.swapLeaves(a, b)
	if first == p.First && second == p.Second {
		return p
	}
	q := *p
	q.First, q.Second = first, second
	return &q
}

// A leaf's Direction is that of the deepest split whose second part starts
// with it. The first leaf of the window is the root.
func (p *pane) leaves(direction string, visit func(id, direction string)) {
	if p.BlockID != "" {
		visit(p.BlockID, direction)
		return
	}
	p.First.leaves(direction, visit)
	p.Second.leaves(p.Direction, visit)
}

// relayout rebuilds Blocks from the tiled layout and the floating layers.
// extra holds records of blocks that just joined the window.
func (w *window) relayout(extra ...block) {
	byID := make(map[string]block, len(w.Blocks)+len(extra))
	for _, b := range w.Blocks {
		byID[b.ID] = b
	}
	for _, b := range extra {
		byID[b.ID] = b
	}
	blocks := make([]block, 0, len(w.Blocks)+len(extra))
	visit := func(id, direction string) {
		b := byID[id]
		b.Direction = direction
		blocks = append(blocks, b)
	}
	if w.Layout != nil {
		w.Layout.leaves("root", visit)
	}
	for _, l := range w.Layers {
		l.Layout.leaves("root", visit)
	}
	w.Blocks = blocks
}

// placedWindow reports the window holding a block, or -1.
func (se *session) placedWindow(id string) int {
	return slices.IndexFunc(se.Windows, func(w window) bool { return w.contains(id) })
}

func (se *session) detachedIndex(id string) int {
	return slices.IndexFunc(se.Detached, func(b block) bool { return b.ID == id })
}

// blockSession reports the session holding a placed or detached block.
func (l layout) blockSession(id string) int {
	return slices.IndexFunc(l.Sessions, func(se session) bool {
		return se.placedWindow(id) >= 0 || se.detachedIndex(id) >= 0
	})
}

type dropFocus int

const (
	keepFocus     dropFocus = iota // the block rejoins the same window at once
	neighborFocus                  // the block's neighbor takes focus
	recentFocus                    // the window's most recently focused block takes focus
)

// takeBlock removes a placed block from window j of a branched session. It
// returns the split the removal dissolved and, if the block was the
// window's last, the closed window. The active window moves as closeActive
// says. A floating layer that
// loses its last block closes. A tiled layout that does stays empty while
// floating layers remain.
func (se *session) takeBlock(j int, id string, focus dropFocus) (string, *window) {
	w := &se.Windows[j]
	if len(w.Blocks) == 1 {
		gone := *w
		se.ActiveWindow = se.activeWindowID()
		se.Windows = slices.Delete(se.Windows, j, j+1)
		if se.ActiveWindow == gone.ID {
			se.closeActive(j)
		}
		return "", &gone
	}
	focused := w.focusedBlock() == id
	li := w.layerOf(id)
	var rest *pane
	var split string
	neighbor := ""
	if focused && focus != keepFocus {
		neighbor = w.previousOrNext(id)
	}
	if li < 0 {
		rest, split = w.Layout.remove(id)
		w.Layout = rest
	} else {
		rest, split = w.Layers[li].Layout.remove(id)
		w.Layers = slices.Clone(w.Layers)
		if rest == nil {
			w.Layers = slices.Delete(w.Layers, li, li+1)
			// Removing a whole floating layer restores the window's
			// focus history, unlike removing a pane within a layer.
			if focus == neighborFocus {
				focus = recentFocus
			}
		} else {
			w.Layers[li].Layout = rest
		}
	}
	w.relayout()
	if focus == keepFocus {
		return split, nil
	}
	w.History = slices.DeleteFunc(slices.Clone(w.History), func(b string) bool { return b == id || !w.contains(b) })
	if focused {
		next := neighbor
		if (focus == recentFocus || next == "") && len(w.History) > 0 {
			next = w.History[0]
		} else if next == "" {
			next = w.Blocks[0].ID
		}
		w.setFocus(next)
	}
	w.fixZoom()
	return split, nil
}

// publishBlocks saves a branched layout, then announces the change.
func (s *Server) publishBlocks(next layout, i int, oldActive string, closed *window) error {
	if err := s.save(next); err != nil {
		return err
	}
	s.tree = next
	se := &next.Sessions[i]
	if closed != nil {
		s.Events.Emit("window.deleted", se.ID, "", map[string]string{"window_id": closed.ID})
	}
	if se.activeWindowID() != oldActive {
		se.ActiveWindow = se.activeWindowID()
		s.emitActiveWindowChanged(se)
	}
	s.emitViewChanged(se)
	return nil
}

// ZoomBlockInput names session.zoom_block's input in decoding errors.
type ZoomBlockInput struct {
	BlockID  apitypes.BlockID  `json:"block_id"`
	WindowID apitypes.WindowID `json:"window_id"`
	Zoom     *bool             `json:"zoom"`
}

func (s *Server) rexZoomBlock(raw json.RawMessage) (any, error) {
	sid, _, err := rexNetapiSession("session.zoom_block", raw)
	if err != nil {
		return nil, err
	}
	var p ZoomBlockInput
	if err := rexInputDecode(raw, &p); err != nil {
		return nil, err
	}
	bid, wid := p.BlockID.String(), p.WindowID.String()
	if bid != "" && wid != "" {
		return nil, &fault{400, "block_id and window_id are mutually exclusive"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.blockSession(sid)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	oldActive := se.activeWindowID()
	j := se.activeWindow()
	switch {
	case bid != "":
		if j = se.placedWindow(bid); j < 0 {
			return nil, notPlaced(bid)
		}
	case wid != "":
		if j = se.windowIndex(wid); j < 0 {
			return nil, &fault{404, "window " + wid + " not found"}
		}
	case j < 0:
		return nil, noWindows
	}
	next := s.tree.branch(i, -1)
	se = &next.Sessions[i]
	w := &se.Windows[j]
	revision := se.Revision
	// Naming a block focuses it first, as session.focus_block does, in a
	// revision and announcement of its own.
	if bid != "" && (w.ID != oldActive || w.focusedBlock() != bid) {
		se.ActiveWindow = w.ID
		w.setFocus(bid)
		se.Revision++
		if err := s.publishBlocks(next, i, oldActive, nil); err != nil {
			return nil, err
		}
		oldActive, revision = se.ActiveWindow, se.Revision
		next = s.tree.branch(i, -1)
		se = &next.Sessions[i]
		w = &se.Windows[j]
	}
	bid = w.focusedBlock()
	// The tiled layout and the floating layers each have a zoom.
	tiled := w.Layout.has(bid)
	zoomed := w.FloatZoom
	if tiled {
		zoomed = w.TiledZoom == bid
	}
	zoom := !zoomed
	if p.Zoom != nil {
		zoom = *p.Zoom
	}
	if zoom != zoomed {
		switch {
		case !tiled:
			w.FloatZoom = zoom
		case zoom:
			w.TiledZoom = bid
		default:
			w.TiledZoom = ""
		}
		se.Revision++
	}
	if se.Revision != revision {
		if err := s.publishBlocks(next, i, oldActive, nil); err != nil {
			return nil, err
		}
	}
	return struct {
		BlockID  string `json:"block_id"`
		Zoomed   bool   `json:"zoomed"`
		Revision int64  `json:"revision"`
	}{bid, zoom, se.Revision}, nil
}

func (s *Server) rexSwapBlocks(raw json.RawMessage) (any, error) {
	var p struct {
		SessionID string   `json:"session_id"`
		BlockID   *rexText `json:"block_id"`
		Other     *rexText `json:"other_block_id"`
	}
	if _, err := rexSessionArgs("session.swap_blocks", raw, &p); err != nil {
		return nil, err
	}
	a, err := rexRequiredID("block", "block_id", p.BlockID)
	if err != nil {
		return nil, err
	}
	b, err := rexRequiredID("block", "other_block_id", p.Other)
	if err != nil {
		return nil, err
	}
	if a == b {
		return nil, &fault{400, "input: validating: block_id and other_block_id must differ"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.blockSession(p.SessionID)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	ja, jb := se.placedWindow(a), se.placedWindow(b)
	if ja < 0 {
		return nil, notPlaced(a)
	}
	if jb < 0 {
		return nil, notPlaced(b)
	}
	oldActive := se.activeWindowID()
	next := s.tree.branch(i, -1)
	se = &next.Sessions[i]
	// Each window keeps focus on the same place, whichever block lands
	// there, except that focus in the active window follows its block.
	follow := ""
	if j := se.activeWindow(); j >= 0 {
		if f := se.Windows[j].focusedBlock(); f == a || f == b {
			follow = f
		}
	}
	other := func(id string) string {
		switch id {
		case a:
			return b
		case b:
			return a
		}
		return id
	}
	touched := []int{ja}
	wa := &se.Windows[ja]
	focus := []string{other(wa.focusedBlock())}
	if ja == jb {
		wa.swapLeaves(a, b)
		wa.relayout()
		// The focus history remembers places too.
		wa.History = slices.Clone(wa.History)
		for k, id := range wa.History {
			wa.History[k] = other(id)
		}
	} else {
		wb := &se.Windows[jb]
		touched, focus = append(touched, jb), append(focus, other(wb.focusedBlock()))
		ra, rb := wa.Blocks[slices.IndexFunc(wa.Blocks, func(x block) bool { return x.ID == a })], wb.Blocks[slices.IndexFunc(wb.Blocks, func(x block) bool { return x.ID == b })]
		wa.swapLeaves(a, b)
		wb.swapLeaves(a, b)
		wa.relayout(rb)
		wb.relayout(ra)
		wa.History = slices.DeleteFunc(slices.Clone(wa.History), func(x string) bool { return x == a })
		wb.History = slices.DeleteFunc(slices.Clone(wb.History), func(x string) bool { return x == b })
	}
	// A zoom follows its block while the block stays where that zoom
	// applies.
	for n, j := range touched {
		w := &se.Windows[j]
		if follow != "" && w.contains(follow) {
			focus[n] = follow
			se.ActiveWindow = w.ID
		}
		w.setFocus(focus[n])
		w.fixZoom()
	}
	se.Revision++
	if err := s.publishBlocks(next, i, oldActive, nil); err != nil {
		return nil, err
	}
	return map[string]int64{"revision": se.Revision}, nil
}

func (s *Server) rexDetachBlock(raw json.RawMessage) (any, error) {
	var p struct {
		SessionID string   `json:"session_id"`
		BlockID   *rexText `json:"block_id"`
	}
	if _, err := rexSessionArgs("session.detach_block", raw, &p); err != nil {
		return nil, err
	}
	bid, err := rexRequiredID("block", "block_id", p.BlockID)
	if err != nil {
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
		if se.detachedIndex(bid) < 0 {
			return nil, &fault{404, "block not found: " + bid}
		}
		return map[string]int64{"revision": se.Revision}, nil
	}
	oldActive := se.activeWindowID()
	next := s.tree.branch(i, -1)
	se = &next.Sessions[i]
	w := &se.Windows[j]
	rec := w.Blocks[slices.IndexFunc(w.Blocks, func(b block) bool { return b.ID == bid })]
	rec.Direction = ""
	old := w.History
	_, closed := se.takeBlock(j, bid, recentFocus)
	if closed == nil {
		// Rex's focus history keeps a detached block, which counts again
		// once the block is back in the window.
		w = &se.Windows[j]
		f := w.focusedBlock()
		w.History = append([]string{f}, slices.DeleteFunc(slices.Clone(old), func(x string) bool { return x == f })...)
	}
	se.Detached = append(slices.Clip(se.Detached), rec)
	se.Revision++
	if err := s.publishBlocks(next, i, oldActive, closed); err != nil {
		return nil, err
	}
	return map[string]int64{"revision": se.Revision}, nil
}

// MoveBlockInput names session.move_block's arguments in decoding errors.
type MoveBlockInput struct {
	SessionID string   `json:"session_id"`
	BlockID   *rexText `json:"block_id"`
	Anchor    *rexText `json:"anchor_block_id"`
	Direction *rexText `json:"direction"`
	Side      *rexText `json:"side"`
	Ratio     *float64 `json:"ratio"`
}

func (s *Server) rexMoveBlock(raw json.RawMessage) (any, error) {
	var p MoveBlockInput
	keys, err := rexSessionArgs("session.move_block", raw, &p)
	if err != nil {
		return nil, err
	}
	for _, k := range []struct{ key, want string }{{"direction", "enum: <invalid reflect.Value> does not equal any of: [horizontal vertical]"}, {"side", "enum: <invalid reflect.Value> does not equal any of: [before after]"}, {"ratio", `type: <invalid reflect.Value> has type "null", want "number"`}} {
		if v, ok := keys[k.key]; ok && string(bytes.TrimSpace(v)) == "null" {
			return nil, &fault{400, "validating input: validating root: validating /properties/" + k.key + ": " + k.want}
		}
	}
	bid, err := rexArgID("block", p.BlockID)
	if err != nil {
		return nil, err
	}
	anchor, err := rexArgID("block", p.Anchor)
	if err != nil {
		return nil, err
	}
	direction := "right"
	if p.Direction != nil {
		switch *p.Direction {
		case "horizontal":
		case "vertical":
			direction = "below"
		default:
			return nil, &fault{400, fmt.Sprintf("decoding input: unknown split direction %q", *p.Direction)}
		}
	}
	before := false
	if p.Side != nil {
		switch *p.Side {
		case "before":
			before = true
		case "after":
		default:
			return nil, &fault{400, fmt.Sprintf("decoding input: unknown side %q", *p.Side)}
		}
	}
	switch {
	case bid == "":
		return nil, &fault{400, "input: validating: block_id is required"}
	case anchor == "":
		return nil, &fault{400, "input: validating: anchor_block_id is required"}
	case bid == anchor:
		return nil, &fault{400, "input: validating: block_id and anchor_block_id must differ"}
	}
	// Revision 31 treats a zero ratio as omitted.
	var ratio float64
	if p.Ratio != nil {
		if ratio = *p.Ratio; ratio < 0 || ratio >= 1 {
			return nil, &fault{400, "input: validating: split ratio must be greater than 0 and less than 1"}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.blockSession(p.SessionID)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	// Rex looks for the anchor before the block it moves.
	ja := se.placedWindow(anchor)
	if ja < 0 {
		return nil, notPlaced(anchor)
	}
	jb, kb := se.placedWindow(bid), se.detachedIndex(bid)
	if jb < 0 && kb < 0 {
		return nil, notPlaced(bid)
	}
	if jb != ja {
		if err := s.paneLimitLocked(&se.Windows[ja]); err != nil {
			return nil, err
		}
	}
	oldActive := se.activeWindowID()
	anchorWindow := se.Windows[ja].ID
	next := s.tree.branch(i, -1)
	se = &next.Sessions[i]
	var rec block
	var removed string
	var closed *window
	focused := false
	if jb < 0 {
		rec = se.Detached[kb]
		se.Detached = slices.Delete(slices.Clone(se.Detached), kb, kb+1)
	} else {
		w := &se.Windows[jb]
		rec = w.Blocks[slices.IndexFunc(w.Blocks, func(b block) bool { return b.ID == bid })]
		focused = w.focusedBlock() == bid
		mode := neighborFocus
		if jb == ja {
			mode = keepFocus
		}
		removed, closed = se.takeBlock(jb, bid, mode)
	}
	w := &se.Windows[se.windowIndex(anchorWindow)]
	split := newID("split")
	first, second := &pane{BlockID: anchor}, &pane{BlockID: bid}
	if before {
		first, second = second, first
	}
	w.replaceLeaf(anchor, &pane{SplitID: split, Direction: direction, Ratio: ratio, First: first, Second: second})
	w.relayout(rec)
	// A focused block keeps focus and makes its window active, even
	// within the same window. A zoom follows it while it stays where that
	// zoom applies.
	if focused {
		se.ActiveWindow = w.ID
		w.setFocus(bid)
	}
	w.fixZoom()
	se.Revision++
	if err := s.publishBlocks(next, i, oldActive, closed); err != nil {
		return nil, err
	}
	out := map[string]any{"created_split_id": split, "revision": se.Revision}
	if removed != "" {
		out["removed_split_id"] = removed
	}
	return out, nil
}

var rexFlavor = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)

// Revision 31 keeps successful idempotent responses for a short time.
const rexIdempotencyTTL = 10 * time.Minute

type rexIdempotent struct {
	result  any
	expires time.Time
}

// NewBlockInput names session.new_block's input in decoding errors.
type NewBlockInput struct {
	SessionID string          `json:"session_id"`
	Flavor    string          `json:"flavor"`
	Options   json.RawMessage `json:"options"`
	Label     apitypes.Label  `json:"label"`
	Key       string          `json:"idempotency_key"`
}

func (s *Server) rexNewBlock(caller string, raw json.RawMessage) (any, error) {
	var p NewBlockInput
	if _, err := rexSessionArgs("session.new_block", raw, &p); err != nil {
		return nil, err
	}
	if len(p.Key) > 128 {
		return nil, &fault{400, fmt.Sprintf("netapi: decoding args for \"session.new_block\": idempotency_key is %d bytes, and the limit is 128", len(p.Key))}
	}
	switch {
	case p.Flavor == "":
		return nil, &fault{400, "input: validating: invalid block flavor: flavor is required"}
	case !rexFlavor.MatchString(p.Flavor):
		return nil, &fault{400, fmt.Sprintf("input: validating: invalid block flavor: %q", p.Flavor)}
	case p.Flavor != "com.superlogical.terminal.shell":
		return nil, &fault{404, fmt.Sprintf("block flavor not found: %q", p.Flavor)}
	}
	label, problem := rexLabelProblem(string(p.Label))
	if problem != "" {
		return nil, rexInvalid(problem)
	}
	// The creator receives options unchanged and ignores keys it doesn't know.
	l, err := shellLaunch(label, p.Options)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.idempotentLocked("session.new_block", p.Key); ok {
		return v, nil
	}
	i, err := s.blockSession(p.SessionID)
	if err != nil {
		return nil, err
	}
	if err := s.blockLimitLocked(); err != nil {
		return nil, err
	}
	cwd := terminalDir(l.CWD)
	next := s.tree.branch(i, -1)
	se := &next.Sessions[i]
	id := ids{Session: se.ID, Block: newID("block")}
	t, err := spawnLaunch(id, l, cwd, s.resumer())
	if err != nil {
		return nil, creatorError(err)
	}
	se.Detached = append(slices.Clip(se.Detached), l.record(block{ID: id.Block, Label: l.BlockLabel, CWD: cwd}))
	if err := s.save(next); err != nil {
		t.supervise(nil)
		t.kill()
		<-t.done
		return nil, fmt.Errorf("saving layout: %w", err)
	}
	s.tree, s.live[id.Block] = next, t
	s.announceProcess(id.Session, id.Block, t)
	s.Events.Emit("block.created", id.Session, id.Block, id)
	s.claimCreatedLocked(id.Session, id.Block, caller)
	s.supervise(id, t, l.Exit.policy(l.viaLogin || len(l.Argv) == 0))
	result := map[string]any{"block_id": id.Block, "revision": se.Revision}
	s.rememberLocked("session.new_block", p.Key, result)
	return result, nil
}

type rexBlockInfo struct {
	ID        string `json:"block_id"`
	Label     string `json:"label"`
	Creator   string `json:"creator_name"`
	Flavor    string `json:"flavor"`
	HostID    string `json:"host_id"`
	Placement string `json:"placement"`
	WindowID  string `json:"window_id,omitempty"`
	Owner     string `json:"owner,omitempty"`
}

func (s *Server) rexBlockInfo(b block, window, owner string) rexBlockInfo {
	placement := "placed"
	if window == "" {
		placement = "detached"
	}
	return rexBlockInfo{b.ID, b.Label, b.creator(), b.flavor(), s.RexHostID, placement, window, owner}
}

func (s *Server) rexListBlocks(raw json.RawMessage) (any, error) {
	sid, _, err := rexNetapiSession("session.list_blocks", raw)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	i, err := s.blockSession(sid)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	blocks := make([]rexBlockInfo, 0, len(se.Detached))
	for _, w := range se.Windows {
		for _, b := range w.Blocks {
			blocks = append(blocks, s.rexBlockInfo(b, w.ID, s.blockOwnerLocked(b.ID)))
		}
	}
	for _, b := range se.Detached {
		blocks = append(blocks, s.rexBlockInfo(b, "", s.blockOwnerLocked(b.ID)))
	}
	slices.SortFunc(blocks, func(a, b rexBlockInfo) int { return strings.Compare(a.ID, b.ID) })
	return map[string][]rexBlockInfo{"blocks": blocks}, nil
}
