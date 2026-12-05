package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/lockwo/openrex/internal/apitypes"
)

var noWindow = &fault{404, "window not found"}

// noWindowID names the window that isn't there, as Rex does.
func noWindowID(wid string) error { return &fault{404, "window " + wid + " not found"} }

var noWindows = &fault{409, "session has no windows"}

type rexWindowRef struct {
	rexSessionID
	WindowID string `json:"window_id"`
}

func optionalWindowID(id *string) (string, error) {
	if id == nil {
		return "", nil
	}
	if *id == "" {
		return "", &fault{400, "empty window ID"}
	}
	return rexOptionalFocusID("window", *id)
}

// The caller holds the topology lock through validation and publication.
func (s *Server) windowSession(id string) (int, error) {
	if s.closed {
		return -1, unavailable
	}
	id, err := rexFocusID("session", id)
	if err != nil {
		return -1, err
	}
	i := s.tree.findSession(id)
	if i < 0 {
		return -1, fmt.Errorf("%s: %w", id, noSession)
	}
	return i, nil
}

func (se *session) activeWindowID() string {
	if i := se.activeWindow(); i >= 0 {
		return se.Windows[i].ID
	}
	return ""
}

func (s *Server) emitActiveWindowChanged(se *session) {
	s.Events.Emit("active_window.changed", se.ID, "", struct {
		Window string `json:"window_id,omitempty"`
	}{se.ActiveWindow})
}

// windowFocus orders windows by when the focus history last recorded a
// block in them, and in which session. Window IDs are unique, so one record
// serves every server. Each server sweeps out the marks of its windows that
// are gone for good, in no session and no undo hold, once the record has
// doubled since its last sweep; nothing brings those windows back.
var windowFocus = struct {
	sync.Mutex
	seq  uint64
	at   map[string]focusMark
	kept int // marks left after the last sweep
}{at: map[string]focusMark{}}

type focusMark struct {
	seq     uint64
	session string
	server  string // the InstanceID of the server that recorded it
}

// recordWindowFocus marks window wid of session sid as the most recently
// focused. The caller holds s.mu.
func (s *Server) recordWindowFocus(sid, wid string) {
	windowFocus.Lock()
	defer windowFocus.Unlock()
	windowFocus.seq++
	windowFocus.at[wid] = focusMark{windowFocus.seq, sid, s.InstanceID}
	if len(windowFocus.at) <= 2*windowFocus.kept+64 {
		return
	}
	live := map[string]bool{}
	for _, se := range s.tree.Sessions {
		for _, w := range se.Windows {
			live[w.ID] = true
		}
	}
	for _, stack := range s.undo.stacks {
		for _, h := range stack {
			live[h.win.ID] = true
			for _, w := range h.sess.Windows {
				live[w.ID] = true
			}
		}
	}
	for id, m := range windowFocus.at {
		if m.server == s.InstanceID && !live[id] {
			delete(windowFocus.at, id)
		}
	}
	windowFocus.kept = len(windowFocus.at)
}

// closeActive picks the window that becomes active after the active window
// at index j closed: like Rex, the window of the newest focus history entry
// still in the session, or else the closed window's successor, or its
// predecessor at the end. It runs after the closed window left se.Windows.
func (se *session) closeActive(j int) {
	se.ActiveWindow = ""
	var best uint64
	windowFocus.Lock()
	for _, w := range se.Windows {
		// A history entry names the session it was recorded in: a window
		// focused before it moved in doesn't count.
		if m := windowFocus.at[w.ID]; m.session == se.ID && m.seq > best {
			best, se.ActiveWindow = m.seq, w.ID
		}
	}
	windowFocus.Unlock()
	if n := len(se.Windows); se.ActiveWindow == "" && n != 0 {
		se.ActiveWindow = se.Windows[min(j, n-1)].ID
	}
}

func (s *Server) rexFocusWindow(raw json.RawMessage) (any, error) {
	sid, keys, err := rexNetapiSession("session.focus_window", raw)
	if err != nil {
		return nil, err
	}
	wid, err := rexInputStringID(keys, "window_id", "window")
	if err != nil {
		return nil, err
	}
	if err := rexSchema(keys, []string{"window_id"}, nil); err != nil {
		return nil, err
	}
	if wid == "" {
		return nil, rexInputRequired("window_id")
	}
	return s.focusWindow(sid, wid, 0, false)
}

func (s *Server) rexFocusNextWindow(raw json.RawMessage) (any, error) {
	return s.stepWindow("session.focus_next_window", raw, 1)
}

func (s *Server) rexFocusPreviousWindow(raw json.RawMessage) (any, error) {
	return s.stepWindow("session.focus_previous_window", raw, -1)
}

func (s *Server) stepWindow(method string, raw json.RawMessage, step int) (any, error) {
	sid, keys, err := rexNetapiSession(method, raw)
	if err != nil {
		return nil, err
	}
	var wrap bool
	if step > 0 {
		var p FocusNextWindowInput
		if err := rexInputDecode(raw, &p); err != nil {
			return nil, err
		}
		wrap = p.Wrap
	} else {
		var p FocusPreviousWindowInput
		if err := rexInputDecode(raw, &p); err != nil {
			return nil, err
		}
		wrap = p.Wrap
	}
	if err := rexSchema(keys, nil, map[string]string{"wrap": "boolean"}); err != nil {
		return nil, err
	}
	return s.focusWindow(sid, "", step, wrap)
}

func (s *Server) focusWindow(sid, wid string, step int, wrap bool) (any, error) {
	return s.rexChangeFocus(sid, func(se *session, current int) (int, string, error) {
		j := current
		switch {
		case wid != "":
			j = se.windowIndex(wid)
			if j < 0 {
				return -1, "", noWindowID(wid)
			}
		case current < 0:
			return -1, "", noWindows
		default:
			n := len(se.Windows)
			if next := current + step; next >= 0 && next < n {
				j = next
			} else if wrap {
				j = (next + n) % n
			}
		}
		return j, se.Windows[j].focusedBlock(), nil
	})
}

func (se *session) beforeWindow(id string) (int, error) {
	if id == "" {
		return len(se.Windows), nil
	}
	if i := se.windowIndex(id); i >= 0 {
		return i, nil
	}
	return -1, &fault{404, "before window " + id + " not found"}
}

func (s *Server) rexMoveWindow(raw json.RawMessage) (any, error) {
	var p struct {
		SessionID string   `json:"session_id"`
		WindowID  *rexText `json:"window_id"`
		Before    *rexText `json:"before_window_id"`
	}
	if _, err := rexSessionArgs("session.move_window", raw, &p); err != nil {
		return nil, err
	}
	wid, err := rexRequiredID("window", "window_id", p.WindowID)
	if err != nil {
		return nil, err
	}
	before, err := rexArgID("window", p.Before)
	if err != nil {
		return nil, err
	}
	if before == wid {
		return nil, &fault{400, "input: validating: before_window_id must identify a different window"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.windowSession(p.SessionID)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	j := se.windowIndex(wid)
	if j < 0 {
		return nil, noWindowID(wid)
	}
	pos, err := se.beforeWindow(before)
	if err != nil {
		return nil, err
	}
	if pos > j {
		pos--
	}
	if pos != j {
		next := s.tree.branch(i, -1)
		se = &next.Sessions[i]
		se.ActiveWindow = se.activeWindowID()
		ws := se.Windows
		w := ws[j]
		if pos < j {
			copy(ws[pos+1:j+1], ws[pos:j])
		} else {
			copy(ws[j:pos], ws[j+1:pos+1])
		}
		ws[pos] = w
		se.Revision++
		if err := s.save(next); err != nil {
			return nil, err
		}
		s.tree = next
		s.emitViewChanged(se)
	}
	return map[string]int64{"revision": se.Revision}, nil
}

// takeWindow removes window j. When it was active, closing picks the next
// active window as closeActive does; moving it to another session picks
// its successor, or its predecessor at the end.
func (se *session) takeWindow(j int, closing bool) (window, bool) {
	se.ActiveWindow = se.activeWindowID()
	w := se.Windows[j]
	se.Windows = slices.Delete(se.Windows, j, j+1)
	changed := se.ActiveWindow == w.ID
	if changed && closing {
		se.closeActive(j)
	} else if changed {
		se.ActiveWindow = ""
		if n := len(se.Windows); n != 0 {
			se.ActiveWindow = se.Windows[min(j, n-1)].ID
		}
	}
	se.Revision++
	return w, changed
}

func (s *Server) emitWindowRemoval(se *session, w window, changed bool) {
	s.Events.Emit("window.deleted", se.ID, "", map[string]string{"window_id": w.ID})
	if changed {
		s.emitActiveWindowChanged(se)
	}
	s.emitViewChanged(se)
	for _, b := range w.Blocks {
		s.Events.Emit("block.deleted", se.ID, b.ID, ids{se.ID, w.ID, b.ID})
	}
}

// CloseWindowInput names session.close_window's arguments in decoding
// errors.
type CloseWindowInput struct {
	SessionID string   `json:"session_id"`
	WindowID  *rexText `json:"window_id"`
	Undoable  bool     `json:"undoable"`
}

func (s *Server) rexCloseWindow(caller string, raw json.RawMessage) (any, error) {
	var p CloseWindowInput
	if _, err := rexSessionArgs("session.close_window", raw, &p); err != nil {
		return nil, err
	}
	wid, err := rexArgID("window", p.WindowID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if p.Undoable {
		// The window's blocks keep running, out of sight, until the caller
		// undoes the close or the hold runs out.
		if i, j, err := s.closingWindow(p.SessionID, wid); err == nil && s.holdsClosesLocked(caller, s.tree.Sessions[i].ID) {
			revision, err := s.holdWindowLocked(caller, i, j)
			s.mu.Unlock()
			if err != nil {
				return nil, err
			}
			return map[string]int64{"revision": revision}, nil
		}
	}
	terms, revision, err := s.unpublishWindow(p.SessionID, wid)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	s.retireRemoved(terms)
	return map[string]int64{"revision": revision}, nil
}

// The caller holds t.mu. Feeds belong to the session that opened them, but
// the terminal process and its history belong to the block.
func (t *terminal) changeSession(id string) {
	t.sessionID = id
	clear(t.data.feeds)
	clear(t.data.desired)
	t.wake()
	// The agent socket leads to the agent of the session it moved to.
	if id != "" && t.agentBlock != "" {
		attachTerminalAgent(t.agentBlock, id)
	}
}

// closingWindow finds the window a close names, or the active one. The
// caller holds the topology lock.
func (s *Server) closingWindow(sid, wid string) (int, int, error) {
	i, err := s.windowSession(sid)
	if err != nil {
		return -1, -1, err
	}
	se := &s.tree.Sessions[i]
	j := se.activeWindow()
	if wid != "" {
		j = se.windowIndex(wid)
		if j < 0 {
			return -1, -1, &fault{404, "window " + wid + " not found"}
		}
	} else if j < 0 {
		return -1, -1, noWindows
	}
	return i, j, nil
}

func (s *Server) unpublishWindow(sid, wid string) ([]*terminal, int64, error) {
	i, j, err := s.closingWindow(sid, wid)
	if err != nil {
		return nil, 0, err
	}
	next := s.tree.branch(i, -1)
	se := &next.Sessions[i]
	w, changed := se.takeWindow(j, true)
	if err := s.save(next); err != nil {
		return nil, 0, err
	}
	s.tree = next
	terms := make([]*terminal, 0, len(w.Blocks))
	for _, b := range w.Blocks {
		s.forgetOwnerLocked(b.ID)
		if t := s.endBlockLocked(b.ID); t != nil {
			terms = append(terms, t)
		}
	}
	s.emitWindowRemoval(se, w, changed)
	s.retirements.Add(1)
	return terms, se.Revision, nil
}

// TransferWindowInput names session.transfer_window's input in decoding
// errors.
type TransferWindowInput struct {
	SessionID      apitypes.SessionID `json:"session_id"`
	WindowID       apitypes.WindowID  `json:"window_id"`
	ToSessionID    apitypes.SessionID `json:"to_session_id"`
	BeforeWindowID *apitypes.WindowID `json:"before_window_id"`
	Focus          *bool              `json:"focus"`
}

func (s *Server) rexTransferWindow(caller string, raw json.RawMessage) (any, error) {
	var in TransferWindowInput
	if err := rexNetapiStruct("session.transfer_window", raw, &in); err != nil {
		return nil, err
	}
	p := struct{ SessionID, To string }{in.SessionID.String(), in.ToSessionID.String()}
	wid, before := in.WindowID.String(), ""
	if in.BeforeWindowID != nil {
		before = in.BeforeWindowID.String()
	}
	switch {
	case p.SessionID == "":
		return nil, &fault{400, "session_id is required"}
	case wid == "":
		return nil, &fault{400, "window_id is required"}
	case p.To == "":
		return nil, &fault{400, "to_session_id is required"}
	case p.To == p.SessionID:
		// Rex compares the sessions before it looks either up.
		return nil, &fault{400, "to_session_id must identify a different session; use session.move_window to reorder windows within a session"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.windowSession(p.SessionID)
	if errors.Is(err, noSession) {
		// Rex names a missing source session as it names a missing
		// destination.
		return nil, &sessionError{"session " + p.SessionID + " not found"}
	}
	if err != nil {
		return nil, err
	}
	d := s.tree.findSession(p.To)
	if d < 0 {
		return nil, &sessionError{"session " + p.To + " not found"}
	}
	src, dst := &s.tree.Sessions[i], &s.tree.Sessions[d]
	j := src.windowIndex(wid)
	if j < 0 {
		return nil, noWindowID(wid)
	}
	pos, err := dst.beforeWindow(before)
	if err != nil {
		return nil, err
	}
	if err := s.windowLimitLocked(dst, true); err != nil {
		return nil, err
	}
	next := s.tree.branch(i, -1)
	src, dst = &next.Sessions[i], &next.Sessions[d]
	w, srcChanged := src.takeWindow(j, false)
	dst.ActiveWindow = dst.activeWindowID()
	dstChanged := in.Focus != nil && *in.Focus || dst.ActiveWindow == ""
	if dstChanged {
		dst.ActiveWindow = w.ID
	}
	ws := make([]window, len(dst.Windows)+1)
	copy(ws, dst.Windows[:pos])
	ws[pos] = w
	copy(ws[pos+1:], dst.Windows[pos:])
	dst.Windows = ws
	dst.Revision++
	if err := s.save(next); err != nil {
		return nil, err
	}
	// The blocks leave their owners behind. A caller attached to the
	// destination becomes their owner, as if it had created them.
	claims := make(map[string][]ownerChange, len(w.Blocks))
	for _, b := range w.Blocks {
		s.forgetOwnerLocked(b.ID)
		if s.attachedLocked(caller, dst.ID) {
			var c []ownerChange
			s.claimLocked(b.ID, caller, true, "create", &c)
			claims[b.ID] = c
		}
	}
	// Each terminal reports its processes again in its new session, as the
	// next generation, just before its block_created, as Rex does.
	type sample struct {
		key  string
		view processView
	}
	samples := make(map[string]sample, len(w.Blocks))
	for _, b := range w.Blocks {
		if t := s.live[b.ID]; t != nil {
			_, key := t.foregroundKey()
			samples[b.ID] = sample{key, t.processes()}
		}
	}
	// PTY events run under the terminal lock. Hold those locks across the
	// handoff so neither session gets PTY events outside its block lifetime.
	for _, b := range w.Blocks {
		t := s.live[b.ID]
		if t == nil {
			if a := s.aux.blocks[b.ID]; a != nil {
				a.session = dst.ID
			}
			continue
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		t.changeSession(dst.ID)
	}
	s.tree = next
	s.emitWindowRemoval(src, w, srcChanged)
	for _, b := range w.Blocks {
		if p, ok := samples[b.ID]; ok {
			s.live[b.ID].reportProcessLocked(p.key, p.view)
		}
		s.Events.Emit("block.created", dst.ID, b.ID, ids{dst.ID, w.ID, b.ID})
		for _, c := range claims[b.ID] {
			s.Events.Emit("block.owner_changed", dst.ID, b.ID, c)
		}
	}
	s.Events.Emit("window.created", dst.ID, "", w.windowHead)
	if dstChanged {
		s.emitActiveWindowChanged(dst)
	}
	s.emitViewChanged(dst)
	return map[string]int64{"revision": src.Revision, "to_revision": dst.Revision}, nil
}
