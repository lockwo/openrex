package server

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"

	"github.com/lockwo/openrex/internal/apitypes"
)

// A person's close can be undone for a while: block.close,
// session.close_window and session.destroy with undoable keep what they
// close running, out of sight, for the client that closed it. Each client
// has one history of closes for the whole server; client.undo_close reopens
// the newest that is still held. Held blocks never reach the saved layout,
// so a restart frees them.

// undoHold is how long a close stays undoable.
const undoHold = 60 * time.Second

type holdKind int

const (
	holdBlock   holdKind = iota // A block out of a window that stays open.
	holdWindow                  // A window and every block in it.
	holdSession                 // A whole session, hidden.
)

type closeHold struct {
	client, session string
	kind            holdKind
	terms           map[string]*terminal
	timer           *time.Timer
	// holdBlock: the block and its place. anchor is the node that shared
	// the block's split, a block or split ID, in window windowID. A block
	// that was alone in a floating layer keeps that layer instead, and one
	// alone in the tiled layout has neither.
	blk                block
	windowID, anchor   string
	splitID, direction string
	ratio              float64
	first              bool
	layer              *layer
	// holdWindow: the window; holdSession: the session. index is its place.
	win   window
	sess  session
	index int
}

// undoState is guarded by Server.mu.
type undoState struct {
	stacks map[string][]*closeHold // Per client, oldest first.
	held   map[string]*closeHold   // By block ID.
	hold   time.Duration           // Zero means undoHold; tests shorten it.
	// Per client, the sessions its undo brought back. Like Rex, the client
	// isn't attached to them, but its closes there can still be undone.
	restored map[string]map[string]bool
}

// holdsClosesLocked reports whether caller's undoable closes of blocks and
// windows in session sid are held for undo.
func (s *Server) holdsClosesLocked(caller, sid string) bool {
	return s.attachedLocked(caller, sid) || s.undo.restored[caller][sid]
}

// forgetRestoredLocked drops session sid, which is gone, from every
// client's restored sessions.
func (s *Server) forgetRestoredLocked(sid string) {
	for _, m := range s.undo.restored {
		delete(m, sid)
	}
}

func (s *Server) pushHoldLocked(h *closeHold) {
	if s.undo.stacks == nil {
		s.undo.stacks = make(map[string][]*closeHold)
		s.undo.held = make(map[string]*closeHold)
	}
	s.undo.stacks[h.client] = append(s.undo.stacks[h.client], h)
	for id, t := range h.terms {
		s.undo.held[id] = h
		// A non-terminal block's entry is nil. Out of the tree, it is out
		// of reach until it comes back.
		if t != nil {
			t.mu.Lock()
			t.changeSession("") // Ends its data streams and silences its events.
			if h.kind != holdSession {
				t.owner = ""
			}
			t.mu.Unlock()
		}
		// A hidden session keeps its owners: they come back with it.
		if h.kind != holdSession {
			s.forgetOwnerLocked(id)
		}
	}
	hold := s.undo.hold
	if hold == 0 {
		hold = undoHold
	}
	h.timer = time.AfterFunc(hold, func() {
		s.mu.Lock()
		freed := s.freeHoldsLocked(func(x *closeHold) bool { return x == h })
		s.mu.Unlock()
		s.retireHeld(freed)
	})
}

// dropHoldLocked takes a hold out of its client's history.
func (s *Server) dropHoldLocked(h *closeHold) {
	stack := s.undo.stacks[h.client]
	if k := slices.Index(stack, h); k >= 0 {
		stack = slices.Delete(stack, k, k+1)
	}
	if len(stack) == 0 {
		delete(s.undo.stacks, h.client)
	} else {
		s.undo.stacks[h.client] = stack
	}
	for id := range h.terms {
		if s.undo.held[id] == h {
			delete(s.undo.held, id)
		}
	}
	if h.timer != nil {
		h.timer.Stop()
	}
}

// freeHoldsLocked closes the holds that match for good. A held block or
// window announces its blocks' close now; a hidden session closes
// silently, along with its client's holds inside it. The returned
// terminals await retireHeld.
func (s *Server) freeHoldsLocked(match func(*closeHold) bool) []*terminal {
	return s.freeHoldsInLocked(match, "")
}

// freeHoldsInLocked is freeHoldsLocked for holds that may sit in gone, a
// session just destroyed: like Rex, its held blocks and windows announce
// their blocks' close too.
func (s *Server) freeHoldsInLocked(match func(*closeHold) bool, gone string) []*terminal {
	var picked []*closeHold
	for _, stack := range s.undo.stacks {
		for _, h := range stack {
			if match(h) {
				picked = append(picked, h)
			}
		}
	}
	for _, h := range picked {
		if h.kind != holdSession {
			continue
		}
		for _, x := range s.undo.stacks[h.client] {
			if x.session == h.session && x.kind != holdSession && !slices.Contains(picked, x) {
				picked = append(picked, x)
			}
		}
	}
	var terms []*terminal
	for _, h := range picked {
		s.dropHoldLocked(h)
		visible := h.kind != holdSession && (h.session == gone || s.tree.findSession(h.session) >= 0)
		for _, id := range h.blockIDs() {
			if t := h.terms[id]; t != nil {
				terms = append(terms, t)
			} else {
				s.dropAuxLocked(id)
			}
			if visible {
				s.Events.Emit("block.deleted", h.session, id, ids{h.session, h.windowOf(id), id})
			}
		}
	}
	if len(terms) == 0 || s.closed {
		return nil // Close retires whatever is still held.
	}
	s.retirements.Add(1)
	return terms
}

// blockIDs lists the held blocks, by ID but for a window's.
func (h *closeHold) blockIDs() []string {
	list := make([]string, 0, len(h.terms))
	if h.kind == holdWindow {
		// Rex frees and claims a window's blocks in layout order.
		for _, b := range h.win.Blocks {
			if _, ok := h.terms[b.ID]; ok {
				list = append(list, b.ID)
			}
		}
		if len(list) == len(h.terms) {
			return list
		}
		list = list[:0]
	}
	for id := range h.terms {
		list = append(list, id)
	}
	slices.Sort(list)
	return list
}

func (h *closeHold) terminals() []*terminal {
	list := make([]*terminal, 0, len(h.terms))
	for _, t := range h.terms {
		if t != nil {
			list = append(list, t)
		}
	}
	return list
}

func (h *closeHold) windowOf(id string) string {
	if h.kind == holdWindow {
		return h.win.ID
	}
	return h.windowID
}

// retireHeld ends the programs of freed holds without holding the lock.
func (s *Server) retireHeld(terms []*terminal) {
	if len(terms) > 0 {
		go s.retireRemoved(terms)
	}
}

// heldExitedLocked frees a held block whose program exited and closed it.
// It reports whether the block was held.
func (s *Server) heldExitedLocked(id string, t *terminal) ([]*terminal, bool) {
	h := s.undo.held[id]
	if h == nil || h.terms[id] != t {
		return nil, false
	}
	if len(h.terms) == 1 {
		return s.freeHoldsLocked(func(x *closeHold) bool { return x == h }), true
	}
	// A held window or session loses the block and keeps the rest.
	delete(h.terms, id)
	delete(s.undo.held, id)
	drop := func(w *window) bool {
		if !w.contains(id) {
			return false
		}
		w.Blocks = slices.Clone(w.Blocks)
		w.History = slices.Clone(w.History)
		w.Layers = slices.Clone(w.Layers)
		one := session{Windows: []window{*w}}
		_, closed := one.takeBlock(0, id, recentFocus)
		if closed == nil {
			*w = one.Windows[0]
		}
		return closed != nil
	}
	switch h.kind {
	case holdWindow:
		drop(&h.win)
		if s.tree.findSession(h.session) >= 0 {
			s.Events.Emit("block.deleted", h.session, id, ids{h.session, h.win.ID, id})
		}
	case holdSession:
		h.sess.Windows = slices.Clone(h.sess.Windows)
		for j := range h.sess.Windows {
			if drop(&h.sess.Windows[j]) {
				h.sess.Windows = slices.Delete(h.sess.Windows, j, j+1)
				break
			}
		}
		h.sess.Detached = slices.DeleteFunc(slices.Clone(h.sess.Detached), func(b block) bool { return b.ID == id })
	}
	s.retirements.Add(1)
	return []*terminal{t}, true
}

// parentOf finds the split that directly holds a leaf, and whether the leaf
// is its first part.
func (p *pane) parentOf(id string) (*pane, bool) {
	if p == nil || p.BlockID != "" {
		return nil, false
	}
	if p.First.BlockID == id {
		return p, true
	}
	if p.Second.BlockID == id {
		return p, false
	}
	if q, first := p.First.parentOf(id); q != nil {
		return q, first
	}
	return p.Second.parentOf(id)
}

func (p *pane) nodeID() string {
	if p.BlockID != "" {
		return p.BlockID
	}
	return p.SplitID
}

// findNode reports whether the tree holds a block or split with this ID.
func (p *pane) findNode(id string) bool {
	if p == nil {
		return false
	}
	return p.nodeID() == id || p.BlockID == "" && (p.First.findNode(id) || p.Second.findNode(id))
}

// replaceNode swaps the block or split with this ID for next, copying the
// path to it.
func (p *pane) replaceNode(id string, next *pane) *pane {
	if p.nodeID() == id {
		return next
	}
	if p.BlockID != "" {
		return p
	}
	q := *p
	q.First, q.Second = p.First.replaceNode(id, next), p.Second.replaceNode(id, next)
	return &q
}

// holdBlockLocked closes a placed block undoably: the block leaves window j
// of session i but keeps running. A window's last block takes the window
// with it, and comes back as that window.
func (s *Server) holdBlockLocked(caller string, i, j int, id string) (int64, error) {
	old := &s.tree.Sessions[i]
	w := &old.Windows[j]
	h := &closeHold{client: caller, session: old.ID, terms: map[string]*terminal{id: s.live[id]}}
	if len(w.Blocks) == 1 {
		h.kind, h.win, h.index = holdWindow, *w, j
	} else {
		h.kind, h.windowID = holdBlock, w.ID
		h.blk = w.Blocks[slices.IndexFunc(w.Blocks, func(b block) bool { return b.ID == id })]
		root := w.Layout
		if li := w.layerOf(id); li >= 0 {
			root = w.Layers[li].Layout
			if root.BlockID == id {
				l := w.Layers[li]
				h.layer, h.index = &l, li
			}
		}
		if p, first := root.parentOf(id); p != nil {
			sibling := p.Second
			if !first {
				sibling = p.First
			}
			h.anchor, h.splitID, h.direction, h.ratio, h.first = sibling.nodeID(), p.SplitID, p.Direction, p.Ratio, first
		}
	}
	next := s.tree.branch(i, j)
	se := &next.Sessions[i]
	oldActive := se.activeWindowID()
	_, closed := se.takeBlock(j, id, recentFocus)
	se.Revision++
	if err := s.publishBlocks(next, i, oldActive, closed); err != nil {
		return 0, err
	}
	delete(s.live, id)
	s.pushHoldLocked(h)
	return se.Revision, nil
}

// holdWindowLocked closes window j of session i undoably.
func (s *Server) holdWindowLocked(caller string, i, j int) (int64, error) {
	next := s.tree.branch(i, -1)
	se := &next.Sessions[i]
	w, changed := se.takeWindow(j, true)
	if err := s.save(next); err != nil {
		return 0, err
	}
	s.tree = next
	h := &closeHold{client: caller, session: se.ID, kind: holdWindow, win: w, index: j, terms: make(map[string]*terminal, len(w.Blocks))}
	for _, b := range w.Blocks {
		h.terms[b.ID] = s.live[b.ID]
		delete(s.live, b.ID)
	}
	s.Events.Emit("window.deleted", se.ID, "", map[string]string{"window_id": w.ID})
	if changed {
		s.emitActiveWindowChanged(se)
	}
	s.emitViewChanged(se)
	s.pushHoldLocked(h)
	return se.Revision, nil
}

// holdSessionLocked destroys session i undoably. Every client is detached
// from it: attached lists them, as allClients does. Like Rex, each in turn
// passes its blocks on and is announced leaving before the session goes.
// The caller's closes in it stay undoable; other clients' are freed.
func (s *Server) holdSessionLocked(caller string, i int, attached []map[string]any) ([]*terminal, error) {
	sid := s.tree.Sessions[i].ID
	freed := s.freeHoldsLocked(func(h *closeHold) bool { return h.session == sid && h.client != caller })
	for _, c := range attached {
		if id, ok := c["client_id"].(string); ok {
			s.releaseClientLocked(id, sid, "disconnect")
		}
		s.announceDetached(sid, c)
	}
	next := s.tree.branch(-1, -1)
	se := next.Sessions[i]
	next.Sessions = slices.Delete(next.Sessions, i, i+1)
	if err := s.save(next); err != nil {
		return freed, err
	}
	s.tree = next
	h := &closeHold{client: caller, session: sid, kind: holdSession, sess: se, index: i, terms: make(map[string]*terminal)}
	for _, id := range se.blockIDs() {
		h.terms[id] = s.live[id]
		delete(s.live, id)
	}
	s.forgetSessionClientsLocked(sid)
	s.Events.Emit("session.deleted", sid, "", map[string]string{"session_id": sid})
	s.pushHoldLocked(h)
	return freed, nil
}

type rexUndoResult struct {
	SessionID string `json:"session_id"`
	WindowID  string `json:"window_id,omitempty"`
	BlockID   string `json:"block_id,omitempty"`
}

var nothingToUndo = &fault{404, "nothing to undo"}

// rexUndoClose answers client.undo_close.
func (s *Server) rexUndoClose(caller string, raw json.RawMessage) (any, error) {
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	var keys map[string]json.RawMessage
	err := json.Unmarshal(raw, &apitypes.ClientUndoCloseInput{})
	if err == nil {
		err = json.Unmarshal(raw, &keys)
	}
	if err != nil {
		return nil, &fault{400, "client undo close request: decoding client.undo_close input: " + err.Error()}
	}
	if _, ok := keys["client_id"]; ok {
		return nil, &fault{400, `client undo close request: decoding client.undo_close input: "client_id" is not accepted: the request always acts as the calling client`}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, unavailable
	}
	var res rexUndoResult
	for {
		stack := s.undo.stacks[caller]
		if caller == "" || len(stack) == 0 {
			err = nothingToUndo
			break
		}
		h := stack[len(stack)-1]
		s.dropHoldLocked(h)
		if res, err = s.restoreLocked(h); err != errGone {
			break
		}
		// Its session is gone for good: nothing of it can come back.
		if !s.closed {
			s.retirements.Add(1)
			s.retireHeld(h.terminals())
		}
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	s.RecordRexFocus(res.SessionID)
	return res, nil
}

var errGone = &fault{404, "nothing to undo"}

// restoreLocked brings a hold back. The hold is already out of the history.
func (s *Server) restoreLocked(h *closeHold) (rexUndoResult, error) {
	if h.kind == holdSession {
		return s.restoreSessionLocked(h)
	}
	i := s.tree.findSession(h.session)
	if i < 0 {
		return rexUndoResult{}, errGone
	}
	next := s.tree.branch(i, -1)
	se := &next.Sessions[i]
	oldActive := se.activeWindowID()
	var w *window
	created := false
	switch h.kind {
	case holdWindow:
		k := min(h.index, len(se.Windows))
		se.Windows = slices.Insert(se.Windows, k, h.win)
		w, created = &se.Windows[k], true
	case holdBlock:
		if j := se.windowIndex(h.windowID); j >= 0 {
			w = &se.Windows[j]
			if !w.restoreBlock(h) {
				w = nil
			}
		}
		if w == nil {
			// The block's place is gone: it comes back in a window of its own.
			b := h.blk
			b.Direction = "root"
			id := newID("window")
			se.Windows = append(se.Windows, window{windowHead: windowHead{id, rexDefaultLabel("Window", id)}, Blocks: []block{b}, Layout: &pane{BlockID: b.ID}})
			w, created = &se.Windows[len(se.Windows)-1], true
		}
		w.setFocus(h.blk.ID)
	}
	se.ActiveWindow = w.ID
	se.Revision++
	if err := s.save(next); err != nil {
		return rexUndoResult{}, err
	}
	s.tree = next
	for id, t := range h.terms {
		if t == nil {
			continue
		}
		t.mu.Lock()
		t.changeSession(se.ID)
		t.mu.Unlock()
		s.live[id] = t
	}
	if created {
		s.Events.Emit("window.created", se.ID, "", w.windowHead)
	}
	if oldActive != se.ActiveWindow {
		s.emitActiveWindowChanged(se)
	}
	s.emitViewChanged(se)
	if s.attachedLocked(h.client, se.ID) {
		var changes []ownerChange
		for _, id := range h.blockIDs() {
			s.claimLocked(id, h.client, true, "take", &changes)
		}
		s.publishOwnersLocked(se.ID, changes)
	}
	return rexUndoResult{se.ID, w.ID, w.focusedBlock()}, nil
}

// restoreBlock puts a held block back beside its old neighbor, or as the
// only block of the layout it had to itself. It reports false when that
// place is gone.
func (w *window) restoreBlock(h *closeHold) bool {
	leaf := &pane{BlockID: h.blk.ID}
	switch {
	case h.layer != nil:
		l := *h.layer
		w.Layers = slices.Insert(slices.Clone(w.Layers), min(h.index, len(w.Layers)), l)
	case h.anchor == "":
		if w.Layout != nil {
			return false
		}
		w.Layout = leaf
	default:
		split := func(anchor *pane) *pane {
			p := &pane{SplitID: h.splitID, Direction: h.direction, Ratio: h.ratio, First: anchor, Second: leaf}
			if h.first {
				p.First, p.Second = leaf, anchor
			}
			return p
		}
		wrap := func(root *pane) *pane {
			var anchor *pane
			var find func(*pane)
			find = func(p *pane) {
				if p == nil || anchor != nil {
					return
				}
				if p.nodeID() == h.anchor {
					anchor = p
				} else if p.BlockID == "" {
					find(p.First)
					find(p.Second)
				}
			}
			find(root)
			if anchor == nil {
				return nil
			}
			return root.replaceNode(h.anchor, split(anchor))
		}
		if p := wrap(w.Layout); p != nil {
			w.Layout = p
		} else {
			found := false
			for k := range w.Layers {
				if p := wrap(w.Layers[k].Layout); p != nil {
					w.Layers = slices.Clone(w.Layers)
					w.Layers[k].Layout = p
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	w.Blocks = slices.Clone(w.Blocks)
	w.relayout(h.blk)
	w.fixZoom()
	return true
}

// restoreSessionLocked brings a hidden session back at its place, as it
// was. No client is attached to it and its blocks have no owner.
func (s *Server) restoreSessionLocked(h *closeHold) (rexUndoResult, error) {
	next := s.tree.branch(-1, -1)
	k := min(h.index, len(next.Sessions))
	next.Sessions = slices.Insert(next.Sessions, k, h.sess)
	if err := s.save(next); err != nil {
		return rexUndoResult{}, err
	}
	s.tree = next
	if s.undo.restored == nil {
		s.undo.restored = make(map[string]map[string]bool)
	}
	if s.undo.restored[h.client] == nil {
		s.undo.restored[h.client] = make(map[string]bool)
	}
	s.undo.restored[h.client][h.sess.ID] = true
	se := &next.Sessions[k]
	for id, t := range h.terms {
		if t == nil {
			continue
		}
		t.mu.Lock()
		t.changeSession(se.ID)
		t.mu.Unlock()
		s.live[id] = t
	}
	s.Events.Emit("session.created", se.ID, "", se.sessionHead)
	if k+1 < len(next.Sessions) {
		s.Events.Emit("session.moved", "", "", sessionMoved{se.ID, next.Sessions[k+1].ID})
	}
	res := rexUndoResult{SessionID: se.ID}
	if j := se.activeWindow(); j >= 0 {
		res.WindowID, res.BlockID = se.Windows[j].ID, se.Windows[j].focusedBlock()
	}
	return res, nil
}

// releaseAllHoldsLocked empties every client's history for shutdown and
// returns the held terminals.
func (s *Server) releaseAllHoldsLocked() []*terminal {
	var terms []*terminal
	for _, stack := range s.undo.stacks {
		for _, h := range stack {
			if h.timer != nil {
				h.timer.Stop()
			}
			terms = append(terms, h.terminals()...)
		}
	}
	s.undo = undoState{}
	return terms
}

// DestroySessionInput names session.destroy's input in decoding errors.
type DestroySessionInput struct {
	SessionID apitypes.SessionID `json:"session_id"`
	Undoable  bool               `json:"undoable"`
}

// rexDestroy answers session.destroy. An undoable destroy by a client
// attached to a session with a window hides the session instead.
func (s *Server) rexDestroy(caller string, raw json.RawMessage) (any, error) {
	var in DestroySessionInput
	if err := rexNetapiStruct("session.destroy", raw, &in); err != nil {
		return nil, err
	}
	p := struct {
		SessionID string
		Undoable  bool
	}{rexShownID("session", in.SessionID.String()), in.Undoable}
	if err := s.SessionExists(p.SessionID); err != nil {
		return nil, err
	}
	// Rex detaches the session's clients before it closes anything.
	attached := s.allClients(ClientQuery{Session: p.SessionID, Attached: true})
	if p.Undoable {
		s.mu.Lock()
		if i := s.tree.findSession(p.SessionID); !s.closed && i >= 0 && len(s.tree.Sessions[i].Windows) > 0 && s.attachedLocked(caller, p.SessionID) {
			freed, err := s.holdSessionLocked(caller, i, attached)
			s.mu.Unlock()
			s.retireHeld(freed)
			if err != nil {
				return nil, err
			}
			return struct{}{}, nil
		}
		s.mu.Unlock()
	}
	for _, c := range attached {
		s.announceDetached(p.SessionID, c)
	}
	return struct{}{}, s.remove("sessions", p.SessionID)
}

// announceDetached announces that client c, as allClients lists it, left
// destroyed session sid. The connections don't announce it again when they
// learn the session is gone.
func (s *Server) announceDetached(sid string, c map[string]any) {
	s.Events.Emit("client.disconnected", sid, "", map[string]any{"client_id": c["client_id"], "principal": c["principal"]})
}
