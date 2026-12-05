package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lockwo/openrex/internal/apitypes"
)

// Rex creates blocks from layouts: session.create's initial windows,
// session.new_window, session.new_split and session.new_layer. It checks
// the whole request, then starts each block in layout order. A block that
// fails to start closes the ones already started, which the session's
// clients see come and go; the layout changes once every block runs.

// LayoutReq is a node of a layout: one new block, or a split of two
// nodes. Rex's decoder names its types in errors, as package session.
type LayoutReq struct {
	Block *BlockCreateReq `json:"block"`
	Split *LayoutSplitReq `json:"split"`
}

// BlockCreateReq is a new block of a layout.
type BlockCreateReq struct {
	Flavor  string          `json:"flavor"`
	Label   apitypes.Label  `json:"label"`
	Options json.RawMessage `json:"options"`
}

// LayoutSplitReq splits a layout node in two.
type LayoutSplitReq struct {
	Direction splitDirection `json:"direction"`
	Ratio     float64        `json:"ratio"`
	Before    *LayoutReq     `json:"before"`
	After     *LayoutReq     `json:"after"`
}

var rexLayoutTypeNames = strings.NewReplacer("server.LayoutReq", "session.LayoutReq", "server.BlockCreateReq", "session.BlockCreateReq", "server.LayoutSplitReq", "session.LayoutSplitReq")

// rexLayoutNames spells the layout types in a decoding error as Rex does.
func rexLayoutNames(err error) error {
	var f *fault
	if errors.As(err, &f) {
		return &fault{f.code, rexLayoutTypeNames.Replace(f.message)}
	}
	return err
}

// splitDirection holds a split's internal direction, right unless vertical.
type splitDirection string

func (d *splitDirection) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	switch s {
	case "horizontal":
		*d = "right"
	case "vertical":
		*d = "below"
	default:
		return fmt.Errorf("unknown split direction %q", s)
	}
	return nil
}

// splitSide reports whether new blocks go before their anchor.
type splitSide bool

func (s *splitSide) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch v {
	case "before":
		*s = true
	case "after":
		*s = false
	default:
		return fmt.Errorf("unknown side %q", v)
	}
	return nil
}

// anchorRef is a block or split ID that new_split places beside.
type anchorRef string

func (r *anchorRef) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*r = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	kind, _, _ := strings.Cut(s, ":")
	if kind != "block" && kind != "split" {
		return fmt.Errorf("anchor ID must start with \"block:\" or \"split:\": %q", s)
	}
	v, err := rexOptionalFocusID(kind, s)
	*r = anchorRef(v)
	return err
}

// rexLabelProblem trims a label and says what Rex finds wrong with it, if
// anything.
func rexLabelProblem(label string) (string, string) {
	label = strings.TrimSpace(label)
	if utf8.RuneCountInString(label) > 128 {
		return label, "label must be at most 128 characters"
	}
	if i := strings.IndexFunc(label, unicode.IsControl); i >= 0 {
		r, _ := utf8.DecodeRuneInString(label[i:])
		return label, fmt.Sprintf("label contains control character U+%04X", r)
	}
	return label, ""
}

func rexInvalid(problem string) error {
	return &fault{400, "input: validating: " + problem}
}

// check validates a layout tree before anything starts, returning what is
// wrong with it. Problems name the path to the node at fault.
func (l *LayoutReq) check(path string) string {
	if (l.Block == nil) == (l.Split == nil) {
		return path + "layout must contain exactly one of block or split"
	}
	if b := l.Block; b != nil {
		switch {
		case b.Flavor == "":
			return path + "invalid block flavor: flavor is required"
		case !rexFlavor.MatchString(b.Flavor):
			return path + fmt.Sprintf("invalid block flavor: %q", b.Flavor)
		}
		if _, problem := rexLabelProblem(string(b.Label)); problem != "" {
			return path + problem
		}
		return ""
	}
	sp := l.Split
	// Revision 31 treats a zero ratio as omitted.
	if sp.Ratio < 0 || sp.Ratio >= 1 {
		return path + "split ratio must be greater than 0 and less than 1"
	}
	if sp.Before == nil {
		return path + "layout split before child is required"
	}
	if sp.After == nil {
		return path + "layout split after child is required"
	}
	if problem := sp.Before.check(path + "layout split before: "); problem != "" {
		return problem
	}
	return sp.After.check(path + "layout split after: ")
}

// leaves visits the tree's blocks in layout order: before ahead of after.
func (l *LayoutReq) leaves(visit func(*BlockCreateReq) error) error {
	if l.Block != nil {
		return visit(l.Block)
	}
	if err := l.Split.Before.leaves(visit); err != nil {
		return err
	}
	return l.Split.After.leaves(visit)
}

// tree builds the pane tree, taking block IDs in layout order.
func (l *LayoutReq) tree(ids *[]string) *pane {
	if l.Block != nil {
		p := &pane{BlockID: (*ids)[0]}
		*ids = (*ids)[1:]
		return p
	}
	sp := l.Split
	direction := string(sp.Direction)
	if direction == "" {
		direction = "right"
	}
	return &pane{SplitID: newID("split"), Direction: direction, Ratio: sp.Ratio, First: sp.Before.tree(ids), Second: sp.After.tree(ids)}
}

// splitIDs lists the tree's splits, each ahead of its parts.
func (p *pane) splitIDs(out []string) []string {
	if p.BlockID != "" {
		return out
	}
	out = append(out, p.SplitID)
	return p.Second.splitIDs(p.First.splitIDs(out))
}

// node finds the block or split with this ID.
func (p *pane) node(id string) *pane {
	if p == nil {
		return nil
	}
	if p.nodeID() == id {
		return p
	}
	if p.BlockID != "" {
		return nil
	}
	if n := p.First.node(id); n != nil {
		return n
	}
	return p.Second.node(id)
}

// nodeLayer reports the layer holding a block or split: -1 for the tiled
// layout, -2 for none.
func (w *window) nodeLayer(id string) int {
	if w.Layout.findNode(id) {
		return -1
	}
	for li, l := range w.Layers {
		if l.Layout.findNode(id) {
			return li
		}
	}
	return -2
}

// rexStarted is a block a layout started, not yet in the tree.
type rexStarted struct {
	rec    block
	term   *terminal
	policy exitPolicy
	aux    *auxBlock
}

func startedIDs(started []rexStarted) []string {
	out := make([]string, len(started))
	for n, b := range started {
		out[n] = b.rec.ID
	}
	return out
}

// rexStartLayout starts a layout's blocks in layout order for window wid
// of session sid, adding each to started. The caller holds s.mu.
func (s *Server) rexStartLayout(sid, wid string, l *LayoutReq, started *[]rexStarted) error {
	return l.leaves(func(b *BlockCreateReq) error {
		label := strings.TrimSpace(string(b.Label))
		id := newID("block")
		switch {
		case b.Flavor == shellFlavor:
			l, err := shellLaunch(label, b.Options)
			if err != nil {
				return err
			}
			cwd := terminalDir(l.CWD)
			t, err := spawnLaunch(ids{sid, wid, id}, l, cwd, s.resumer())
			if err != nil {
				return creatorError(err)
			}
			*started = append(*started, rexStarted{rec: l.record(block{ID: id, Label: l.BlockLabel, CWD: cwd}), term: t, policy: l.Exit.policy(l.viaLogin || len(l.Argv) == 0)})
		case s.auxFlavor(b.Flavor):
			a, err := s.startAuxLocked(sid, id, b.Flavor, b.Options)
			if err != nil {
				return wrapCreate(b.Flavor, err)
			}
			if label == "" {
				label = b.Flavor[strings.LastIndex(b.Flavor, ".")+1:]
			}
			*started = append(*started, rexStarted{rec: auxRecord(id, label, b.Flavor, b.Options), aux: a})
		default:
			return &fault{404, fmt.Sprintf("block flavor not found: %q", b.Flavor)}
		}
		return nil
	})
}

// rexAbortLocked closes the blocks a failed creation started. With
// announce, the session's clients saw each block start and now close.
func (s *Server) rexAbortLocked(sid, wid, caller string, started []rexStarted, announce bool) {
	if announce {
		for _, b := range started {
			if b.term != nil {
				s.announceProcess(sid, b.rec.ID, b.term)
			}
			s.Events.Emit("block.created", sid, b.rec.ID, ids{sid, wid, b.rec.ID})
			s.claimCreatedLocked(sid, b.rec.ID, caller)
		}
	}
	for _, b := range started {
		s.forgetOwnerLocked(b.rec.ID)
		if b.term != nil {
			b.term.supervise(nil)
			b.term.kill()
			<-b.term.done
		} else {
			s.dropAuxLocked(b.rec.ID)
		}
		if announce {
			s.Events.Emit("block.deleted", sid, b.rec.ID, ids{sid, wid, b.rec.ID})
		}
	}
}

// rexAdoptLocked announces started blocks that joined the published tree,
// owned by an attached creator.
func (s *Server) rexAdoptLocked(sid, wid, caller string, started []rexStarted) {
	for _, b := range started {
		s.rexLiveLocked(sid, b)
		s.Events.Emit("block.created", sid, b.rec.ID, ids{sid, wid, b.rec.ID})
		s.claimCreatedLocked(sid, b.rec.ID, caller)
	}
}

// rexLiveLocked makes a started terminal live and reports its process.
func (s *Server) rexLiveLocked(sid string, b rexStarted) {
	if b.term != nil {
		s.live[b.rec.ID] = b.term
		s.announceProcess(sid, b.rec.ID, b.term)
	}
}

// rexRunLocked sets adopted blocks going once their creation is announced.
func (s *Server) rexRunLocked(sid, wid string, started []rexStarted) {
	for _, b := range started {
		if b.term != nil {
			s.supervise(ids{sid, wid, b.rec.ID}, b.term, b.policy)
		} else {
			s.auxCreatedLocked(b.aux)
		}
	}
}

// rexLayoutWindow builds a new window holding a started layout, focused on
// its first block.
func rexLayoutWindow(wid, label string, l *LayoutReq, started []rexStarted) window {
	blockIDs := startedIDs(started)
	rest := slices.Clone(blockIDs)
	w := window{windowHead: windowHead{wid, label}, Layout: l.tree(&rest)}
	recs := make([]block, len(started))
	for n, b := range started {
		recs[n] = b.rec
	}
	w.relayout(recs...)
	w.setFocus(blockIDs[0])
	return w
}

// rexWindowResult describes a created window, its keys in Rex's order.
func rexWindowResult(wid string, blockIDs []string, revision int64) any {
	return struct {
		WindowID string   `json:"window_id"`
		BlockIDs []string `json:"block_ids"`
		Revision int64    `json:"revision"`
	}{wid, blockIDs, revision}
}

// idempotentLocked finds the kept result of an earlier request with the
// same method and key. Expired results go first.
func (s *Server) idempotentLocked(method, key string) (any, bool) {
	now := time.Now()
	for k, v := range s.idempotent {
		if now.After(v.expires) {
			delete(s.idempotent, k)
		}
	}
	if key == "" {
		return nil, false
	}
	v, ok := s.idempotent[method+"\x00"+key]
	return v.result, ok
}

// rememberLocked keeps a successful result for requests that repeat key.
func (s *Server) rememberLocked(method, key string, result any) {
	if key == "" {
		return
	}
	if s.idempotent == nil {
		s.idempotent = make(map[string]rexIdempotent)
	}
	s.idempotent[method+"\x00"+key] = rexIdempotent{result, time.Now().Add(rexIdempotencyTTL)}
}

// CreateSessionInput names session.create's input in decoding errors.
type CreateSessionInput struct {
	Label          apitypes.Label              `json:"label"`
	InitialWindows []SessionInitialWindowInput `json:"initial_windows"`
	IdempotencyKey *string                     `json:"idempotency_key"`
}

// SessionInitialWindowInput is one of session.create's initial windows.
type SessionInitialWindowInput struct {
	WindowLabel apitypes.Label `json:"window_label"`
	Layout      *LayoutReq     `json:"layout"`
}

func (s *Server) rexCreate(caller string, raw json.RawMessage) (any, error) {
	const method = "session.create"
	key, err := rexNetapiKey(method, raw)
	if err != nil {
		return nil, err
	}
	var p CreateSessionInput
	if err := rexNetapiStruct(method, raw, &p); err != nil {
		return nil, rexLayoutNames(err)
	}
	// Rex checks every layout, then every window label, then the
	// session's label; each window's blocks start after that.
	for n, w := range p.InitialWindows {
		problem := "layout is required"
		if w.Layout != nil {
			problem = w.Layout.check("")
		}
		if problem != "" {
			return nil, &fault{400, fmt.Sprintf("initial_windows[%d]: %s", n, problem)}
		}
	}
	labels := make([]string, len(p.InitialWindows))
	for n, w := range p.InitialWindows {
		var problem string
		if labels[n], problem = rexLabelProblem(string(w.WindowLabel)); problem != "" {
			return nil, &codedFault{500, "internal", fmt.Sprintf("initial_windows[%d]: %s", n, problem)}
		}
	}
	label, problem := rexLabelProblem(string(p.Label))
	if problem != "" {
		return nil, &fault{400, "session setup: " + problem}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, unavailable
	}
	if v, ok := s.idempotentLocked(method, key); ok {
		return v, nil
	}
	if err := s.sessionLimitLocked(); err != nil {
		return nil, err
	}
	if len(p.InitialWindows) > 0 {
		if err := s.blockLimitLocked(); err != nil {
			return nil, err
		}
	}
	sid := newID("session")
	defaultLabel := s.defaultSessionLabel(sid)
	if label == "" {
		label = defaultLabel
	}
	se := session{sessionHead: sessionHead{sid, label}, Seq: s.nextSessionSeq(), DefaultLabel: defaultLabel, Windows: []window{}}
	started := make([][]rexStarted, len(p.InitialWindows))
	for n, w := range p.InitialWindows {
		wid := newID("window")
		if err := s.rexStartLayout(sid, wid, w.Layout, &started[n]); err != nil {
			// The session never appears: no client saw its blocks.
			for _, st := range started {
				s.rexAbortLocked(sid, "", "", st, false)
			}
			var cf *codedFault
			if errors.As(err, &cf) {
				return nil, &codedFault{cf.status, cf.code, fmt.Sprintf("initial_windows[%d]: %s", n, cf.message)}
			}
			return nil, &fault{statusOf(err), fmt.Sprintf("initial_windows[%d]: %s", n, err.Error())}
		}
		if labels[n] == "" {
			labels[n] = rexDefaultLabel("Window", wid)
		}
		se.Windows = append(se.Windows, rexLayoutWindow(wid, labels[n], w.Layout, started[n]))
		// Rex adds the windows one at a time, the last one active.
		se.ActiveWindow = wid
		se.Revision++
	}
	next := s.tree.branch(-1, -1)
	next.Sessions = append(next.Sessions, se)
	if err := s.save(next); err != nil {
		for _, st := range started {
			s.rexAbortLocked(sid, "", "", st, false)
		}
		return nil, fmt.Errorf("saving layout: %w", err)
	}
	s.tree = next
	// Rex announces the session alone: its initial windows and blocks are
	// part of it, and no client hears them created, even one following
	// every session. Nor does it announce their processes as they start:
	// a client following every session would hear of a block it never saw
	// created. Each block's first description is its first process_changed.
	s.Events.Emit("session.created", sid, "", se.sessionHead)
	windows := make([]any, len(se.Windows))
	for n, w := range se.Windows {
		for _, b := range started[n] {
			if b.term != nil {
				s.live[b.rec.ID] = b.term
				if caller != "" {
					b.term.desireCreatedSize(caller)
				}
			}
		}
		windows[n] = rexWindowResult(w.ID, startedIDs(started[n]), int64(n+1))
	}
	for n, w := range se.Windows {
		s.rexRunLocked(sid, w.ID, started[n])
	}
	var result any = map[string]string{"session_id": sid}
	if len(windows) > 0 {
		result = struct {
			SessionID string `json:"session_id"`
			Windows   []any  `json:"initial_windows"`
		}{sid, windows}
	}
	s.rememberLocked(method, key, result)
	return result, nil
}

// statusOf is an error's HTTP status, 400 unless it carries one.
func statusOf(err error) int {
	var coded interface{ StatusCode() int }
	if errors.As(err, &coded) {
		return coded.StatusCode()
	}
	return 400
}

// rexDecodeLayoutInput runs the input phase of a method that takes a
// layout.
func rexDecodeLayoutInput(raw json.RawMessage, dst any) error {
	return rexLayoutNames(rexInputDecode(raw, dst))
}

// NewWindowInput names session.new_window's input in decoding errors.
type NewWindowInput struct {
	SessionID      string         `json:"session_id"`
	WindowLabel    apitypes.Label `json:"window_label"`
	Layout         *LayoutReq     `json:"layout"`
	Focus          *bool          `json:"focus"`
	IdempotencyKey *string        `json:"idempotency_key"`
}

func (s *Server) rexNewWindow(caller string, raw json.RawMessage) (any, error) {
	const method = "session.new_window"
	sid, keys, key, err := rexNetapiSessionKeyed(method, raw)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.blockSession(sid)
	if err != nil {
		return nil, err
	}
	var p NewWindowInput
	if err := rexDecodeLayoutInput(raw, &p); err != nil {
		return nil, err
	}
	if err := rexSchema(keys, nil, map[string]string{"window_label": "string"}); err != nil {
		return nil, err
	}
	if p.Layout == nil {
		return nil, rexInputRequired("layout")
	}
	problem := p.Layout.check("")
	label, labelProblem := rexLabelProblem(string(p.WindowLabel))
	if problem == "" {
		problem = labelProblem
	}
	if problem != "" {
		return nil, rexInvalid(problem)
	}
	if v, ok := s.idempotentLocked(method, key); ok {
		return v, nil
	}
	se := &s.tree.Sessions[i]
	if err := s.windowLimitLocked(se, false); err != nil {
		return nil, err
	}
	if err := s.blockLimitLocked(); err != nil {
		return nil, err
	}
	wid := newID("window")
	var started []rexStarted
	if err := s.rexStartLayout(se.ID, wid, p.Layout, &started); err != nil {
		s.rexAbortLocked(se.ID, wid, caller, started, true)
		return nil, err
	}
	oldActive := se.activeWindowID()
	next := s.tree.branch(i, -1)
	se = &next.Sessions[i]
	if label == "" {
		label = rexDefaultLabel("Window", wid)
	}
	se.Windows = append(slices.Clip(se.Windows), rexLayoutWindow(wid, label, p.Layout, started))
	if p.Focus == nil || *p.Focus || oldActive == "" {
		se.ActiveWindow = wid
	} else {
		se.ActiveWindow = oldActive
	}
	se.Revision++
	if err := s.save(next); err != nil {
		s.rexAbortLocked(se.ID, wid, caller, started, true)
		return nil, fmt.Errorf("saving layout: %w", err)
	}
	s.tree = next
	s.rexAdoptLocked(se.ID, wid, caller, started)
	s.Events.Emit("window.created", se.ID, "", windowHead{wid, label})
	if se.ActiveWindow != oldActive {
		s.emitActiveWindowChanged(se)
	}
	s.emitViewChanged(se)
	s.rexRunLocked(se.ID, wid, started)
	result := rexWindowResult(wid, startedIDs(started), se.Revision)
	s.rememberLocked(method, key, result)
	return result, nil
}

// NewSplitInput names session.new_split's input in decoding errors.
type NewSplitInput struct {
	SessionID      string         `json:"session_id"`
	AnchorID       anchorRef      `json:"anchor_id"`
	WindowID       windowRef      `json:"window_id"`
	Direction      splitDirection `json:"direction"`
	Side           splitSide      `json:"side"`
	Ratio          float64        `json:"ratio"`
	Focus          bool           `json:"focus"`
	Layout         *LayoutReq     `json:"layout"`
	IdempotencyKey *string        `json:"idempotency_key"`
}

func (s *Server) rexNewSplit(caller string, raw json.RawMessage) (any, error) {
	const method = "session.new_split"
	sid, keys, key, err := rexNetapiSessionKeyed(method, raw)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.blockSession(sid)
	if err != nil {
		return nil, err
	}
	var p NewSplitInput
	if err := rexDecodeLayoutInput(raw, &p); err != nil {
		return nil, err
	}
	// The schema reports nulls, in its properties' order, before a missing
	// property.
	for _, k := range []struct{ key, want string }{{"ratio", "number"}, {"focus", "boolean"}} {
		if err := rexSchema(keys, nil, map[string]string{k.key: k.want}); err != nil {
			return nil, err
		}
	}
	if err := rexSchema(keys, []string{"direction", "side", "layout"}, nil); err != nil {
		return nil, err
	}
	// Revision 31 treats a zero ratio as omitted.
	switch {
	case p.Ratio < 0 || p.Ratio >= 1:
		return nil, rexInvalid("split ratio must be greater than 0 and less than 1")
	case p.AnchorID != "" && p.WindowID != "":
		return nil, rexInvalid("anchor_id and window_id are mutually exclusive")
	case p.Layout == nil:
		return nil, rexInputRequired("layout")
	}
	if problem := p.Layout.check(""); problem != "" {
		return nil, rexInvalid(problem)
	}
	if v, ok := s.idempotentLocked(method, key); ok {
		return v, nil
	}
	se := &s.tree.Sessions[i]
	anchor := string(p.AnchorID)
	j := -1
	switch {
	case strings.HasPrefix(anchor, "split:"):
		if j = slices.IndexFunc(se.Windows, func(w window) bool { return w.nodeLayer(anchor) > -2 }); j < 0 {
			return nil, &fault{404, "split " + anchor + " not found"}
		}
	case anchor != "":
		if j = se.placedWindow(anchor); j < 0 {
			return nil, notPlaced(anchor)
		}
	case p.WindowID != "":
		if j = se.windowIndex(string(p.WindowID)); j < 0 {
			return nil, &fault{404, "window " + string(p.WindowID) + " not found"}
		}
		anchor = se.Windows[j].focusedBlock()
	default:
		if j = se.activeWindow(); j < 0 {
			return nil, noWindows
		}
		anchor = se.Windows[j].focusedBlock()
	}
	if err := s.blockLimitLocked(); err != nil {
		return nil, err
	}
	if err := s.paneLimitLocked(&se.Windows[j]); err != nil {
		return nil, err
	}
	wid := se.Windows[j].ID
	var started []rexStarted
	if err := s.rexStartLayout(se.ID, wid, p.Layout, &started); err != nil {
		s.rexAbortLocked(se.ID, wid, caller, started, true)
		return nil, err
	}
	oldActive := se.activeWindowID()
	next := s.tree.branch(i, j)
	se = &next.Sessions[i]
	w := &se.Windows[j]
	blockIDs := startedIDs(started)
	rest := slices.Clone(blockIDs)
	li := w.nodeLayer(anchor)
	root := w.layout(li)
	direction := string(p.Direction)
	outer := &pane{SplitID: newID("split"), Direction: direction, Ratio: p.Ratio, First: root.node(anchor), Second: p.Layout.tree(&rest)}
	if p.Side {
		outer.First, outer.Second = outer.Second, outer.First
	}
	w.setLayout(li, root.replaceNode(anchor, outer))
	recs := make([]block, len(started))
	for n, b := range started {
		recs[n] = b.rec
	}
	w.relayout(recs...)
	if p.Focus {
		se.ActiveWindow = w.ID
		w.setFocus(blockIDs[0])
	}
	w.fixZoom()
	se.Revision++
	if err := s.save(next); err != nil {
		s.rexAbortLocked(se.ID, wid, caller, started, true)
		return nil, fmt.Errorf("saving layout: %w", err)
	}
	s.tree = next
	s.rexAdoptLocked(se.ID, wid, caller, started)
	if se.activeWindowID() != oldActive {
		s.emitActiveWindowChanged(se)
	}
	s.emitViewChanged(se)
	s.rexRunLocked(se.ID, wid, started)
	splits := []string{outer.SplitID}
	if p.Side {
		splits = outer.First.splitIDs(splits)
	} else {
		splits = outer.Second.splitIDs(splits)
	}
	result := struct {
		Anchor   string   `json:"anchor_id"`
		BlockIDs []string `json:"block_ids"`
		SplitIDs []string `json:"split_ids"`
		Revision int64    `json:"revision"`
	}{anchor, blockIDs, splits, se.Revision}
	s.rememberLocked(method, key, result)
	return result, nil
}

// NewLayerInput names session.new_layer's input in decoding errors.
type NewLayerInput struct {
	SessionID      string     `json:"session_id"`
	WindowID       windowRef  `json:"window_id"`
	Bounds         rexBounds  `json:"bounds"`
	Layout         *LayoutReq `json:"layout"`
	Focus          bool       `json:"focus"`
	IdempotencyKey *string    `json:"idempotency_key"`
}

func (s *Server) rexNewLayer(caller string, raw json.RawMessage) (any, error) {
	const method = "session.new_layer"
	sid, keys, key, err := rexNetapiSessionKeyed(method, raw)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.blockSession(sid)
	if err != nil {
		return nil, err
	}
	var p NewLayerInput
	if err := rexDecodeLayoutInput(raw, &p); err != nil {
		return nil, err
	}
	if _, ok := keys["bounds"]; ok {
		if err := rexBoundsSchema(keys["bounds"]); err != nil {
			return nil, err
		}
	}
	if err := rexNullField(keys, "focus", "boolean"); err != nil {
		return nil, err
	}
	if err := rexSchema(keys, []string{"bounds", "layout"}, nil); err != nil {
		return nil, err
	}
	if err := rexCheckBounds(p.Bounds); err != nil {
		return nil, err
	}
	if p.Layout == nil {
		return nil, rexInputRequired("layout")
	}
	if problem := p.Layout.check(""); problem != "" {
		return nil, rexInvalid(problem)
	}
	if v, ok := s.idempotentLocked(method, key); ok {
		return v, nil
	}
	se := &s.tree.Sessions[i]
	// Rex starts the blocks before it resolves the window. A window that
	// can't take the layer closes them again.
	var place error
	j := se.activeWindow()
	if p.WindowID != "" {
		if j = se.windowIndex(string(p.WindowID)); j < 0 {
			place = &fault{404, "window " + string(p.WindowID) + " not found"}
		}
	} else if j < 0 {
		place = noWindows
	}
	wid := ""
	if place == nil {
		wid = se.Windows[j].ID
	}
	var started []rexStarted
	if err := s.rexStartLayout(se.ID, wid, p.Layout, &started); err != nil {
		s.rexAbortLocked(se.ID, wid, caller, started, true)
		return nil, err
	}
	if place != nil {
		s.rexAbortLocked(se.ID, wid, caller, started, true)
		return nil, place
	}
	oldActive := se.activeWindowID()
	next := s.tree.branch(i, j)
	se = &next.Sessions[i]
	w := &se.Windows[j]
	blockIDs := startedIDs(started)
	rest := slices.Clone(blockIDs)
	nl := layer{ID: newID("layer"), Bounds: rexRect(p.Bounds), Layout: p.Layout.tree(&rest)}
	w.Layers = append(slices.Clip(w.Layers), nl)
	recs := make([]block, len(started))
	for n, b := range started {
		recs[n] = b.rec
	}
	w.relayout(recs...)
	if p.Focus {
		se.ActiveWindow = w.ID
		w.setFocus(blockIDs[0])
		w.fixZoom()
	}
	se.Revision++
	if err := s.save(next); err != nil {
		s.rexAbortLocked(se.ID, wid, caller, started, true)
		return nil, fmt.Errorf("saving layout: %w", err)
	}
	s.tree = next
	s.rexAdoptLocked(se.ID, wid, caller, started)
	if se.activeWindowID() != oldActive {
		s.emitActiveWindowChanged(se)
	}
	s.emitViewChanged(se)
	s.rexRunLocked(se.ID, wid, started)
	result := struct {
		LayerID  string   `json:"layer_id"`
		BlockIDs []string `json:"block_ids"`
		Revision int64    `json:"revision"`
	}{nl.ID, blockIDs, se.Revision}
	s.rememberLocked(method, key, result)
	return result, nil
}
