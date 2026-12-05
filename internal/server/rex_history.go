package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/apitypes"
)

// The focus history answers focus_history.reverse. Every caller who can reach
// the server holds the owner's credential (the local socket admits only the
// server's own uid, and HTTP carries the owner's bearer token), so the
// reference's per-principal histories collapse to one owner history here.
const rexOwnerPrincipal = "owner"

type focusEntry struct {
	seq             uint64
	session, window string
	block           string
}

type focusLog struct {
	seq     uint64
	entries []focusEntry
}

// push moves the entry for block to the newest place, updating where it is.
// The history keeps at most 64 blocks, oldest first.
func (l *focusLog) push(place focusEntry) {
	for i, e := range l.entries {
		if e.block == place.block {
			if i == len(l.entries)-1 {
				l.entries[i].session, l.entries[i].window = place.session, place.window
				return
			}
			l.entries = append(l.entries[:i], l.entries[i+1:]...)
			break
		}
	}
	l.seq++
	place.seq = l.seq
	l.entries = append(l.entries, place)
	if len(l.entries) > 64 {
		l.entries = append(l.entries[:0], l.entries[1:]...)
	}
}

// The caller holds the topology lock and has published the new focus.
func (s *Server) recordFocusLocked(se *session) {
	j := se.activeWindow()
	if j < 0 {
		return
	}
	bid := se.Windows[j].focusedBlock()
	if bid == "" {
		return
	}
	s.historyMu.Lock()
	defer s.historyMu.Unlock()
	l := s.focusHistory[rexOwnerPrincipal]
	if l == nil {
		l = &focusLog{}
		s.focusHistory[rexOwnerPrincipal] = l
	}
	l.push(focusEntry{session: se.ID, window: se.Windows[j].ID, block: bid})
	s.recordWindowFocus(se.ID, se.Windows[j].ID)
}

// RecordRexFocus records the session's focused block for the calling
// principal, as the revision-31 server does after every request the session
// itself answers. The native control handler calls it for
// session.list_clients, the only session-answered method dispatched outside
// RexCall.
func (s *Server) RecordRexFocus(sessionID string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := s.tree.findSession(sessionID)
	if i < 0 {
		return
	}
	s.recordFocusLocked(&s.tree.Sessions[i])
}

// The session answers these methods itself (session.help's list, plus
// block.close and session.help itself) and the revision-31 server records the
// session's focus after each succeeds.
func rexSessionAnswered(name string) bool {
	return sessionMethods[name] || name == "block.close" || name == "session.help"
}

// The revision-31 decoders treat a null payload as an absent one.
func rexDecodeNull(raw json.RawMessage, dst any) error {
	if string(bytes.TrimSpace(raw)) == "null" {
		raw = nil
	}
	return rexDecodeFocus(raw, dst)
}

type rexReverseFilter struct {
	session, notSession, window, notWindow string
}

func (e focusEntry) passes(f rexReverseFilter) bool {
	return (f.session == "" || e.session == f.session) &&
		(f.notSession == "" || e.session != f.notSession) &&
		(f.window == "" || e.window == f.window) &&
		(f.notWindow == "" || e.window != f.notWindow)
}

// RexCall runs a Rex method and then records the calling principal's focus
// place, which the revision-31 server updates after every request the session
// answers itself, not only the ones that move focus.
func (s *Server) RexCall(ctx context.Context, clientID, name string, raw json.RawMessage) (any, error) {
	result, err := s.rexCall(ctx, clientID, name, raw)
	if err == nil && rexSessionAnswered(name) {
		var p struct {
			Session string `json:"session_id"`
		}
		if json.Unmarshal(raw, &p) == nil && p.Session != "" {
			s.RecordRexFocus(p.Session)
		}
	}
	return result, err
}

// rexHTTPStop answers server.stop over the bearer-authenticated HTTP RPC,
// for the owner over loopback only. Sessions and every client except the
// caller count against if_idle, with the native handler's wording.
func (s *Server) rexHTTPStop(raw json.RawMessage, caller string) (any, error) {
	var p struct {
		IfIdle bool `json:"if_idle"`
	}
	if err := rexDecodeNull(raw, &p); err != nil {
		return nil, err
	}
	s.mu.RLock()
	hook := s.stopHook
	closed := s.closed
	n := len(s.tree.Sessions)
	s.mu.RUnlock()
	if hook == nil {
		return nil, &fault{501, "the server has no process of its own"}
	}
	if closed {
		return nil, unavailable
	}
	// Like Rex, a client waiting to resume is no other connection.
	other := s.otherClients(caller, false)
	var parts []string
	if n > 0 {
		parts = append(parts, fmt.Sprintf("%d session%s", n, pluralS(n)))
	}
	if other > 0 {
		parts = append(parts, fmt.Sprintf("%d other client connection%s", other, pluralS(other)))
	}
	if p.IfIdle && len(parts) > 0 {
		return nil, &fault{409, "the server has " + strings.Join(parts, " and ")}
	}
	time.AfterFunc(100*time.Millisecond, func() {
		s.RequestShutdown()
		hook()
	})
	return struct{}{}, nil
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// RexReverse answers focus_history.reverse. The native control handler passes
// the caller's attachment; a nil attached gate (the stateless HTTP RPC) does
// not limit session filters.
func (s *Server) RexReverse(ctx context.Context, raw json.RawMessage, attached func(string) bool) (any, error) {
	return s.rexReverse(raw, attached)
}

func (s *Server) rexReverse(raw json.RawMessage, attached func(string) bool) (any, error) {
	var p apitypes.FocusHistoryReverseInput
	if err := rexNetapiStruct("focus_history.reverse", raw, &p); err != nil {
		return nil, err
	}
	filter := rexReverseFilter{p.SessionID.String(), p.NotSessionID.String(), p.WindowID.String(), p.NotWindowID.String()}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, unavailable
	}
	if filter.session != "" {
		if s.tree.findSession(filter.session) < 0 {
			return nil, &sessionError{"session " + filter.session + " not found"}
		}
		if attached != nil && !attached(filter.session) {
			return nil, &fault{409, "stream is not attached to session " + filter.session}
		}
	}
	s.historyMu.Lock()
	defer s.historyMu.Unlock()
	l := s.focusHistory[rexOwnerPrincipal]
	if l == nil || len(l.entries) < 2 {
		return map[string]bool{"reversed": false}, nil
	}
	var cursor uint64
	if p.Cursor != nil {
		cursor = *p.Cursor
	}
	for i := len(l.entries) - 2; i >= 0; i-- {
		e := l.entries[i]
		if (cursor != 0 && e.seq >= cursor) || !e.passes(filter) {
			continue
		}
		// The recorded place, not the current one, decides: a block that has
		// since moved out of the recorded session or out of every window is
		// skipped, and focus goes to the next older place.
		si := s.tree.findSession(e.session)
		if si < 0 {
			continue
		}
		wi := -1
		for j, w := range s.tree.Sessions[si].Windows {
			for _, b := range w.Blocks {
				if b.ID == e.block {
					wi = j
					break
				}
			}
			if wi >= 0 {
				break
			}
		}
		if wi < 0 {
			continue
		}
		active := s.tree.Sessions[si].activeWindow()
		if wi != active || s.tree.Sessions[si].Windows[wi].focusedBlock() != e.block {
			next := s.tree.branch(si, -1)
			se := &next.Sessions[si]
			se.ActiveWindow = se.Windows[wi].ID
			se.Windows[wi].setFocus(e.block)
			se.Revision++
			if err := s.save(next); err != nil {
				return nil, err
			}
			s.tree = next
			if wi != active {
				s.emitActiveWindowChanged(se)
			}
			s.emitViewChanged(se)
		}
		windowID := s.tree.Sessions[si].Windows[wi].ID
		l.push(focusEntry{session: e.session, window: windowID, block: e.block})
		return struct {
			Reversed  bool   `json:"reversed"`
			Cursor    uint64 `json:"cursor"`
			SessionID string `json:"session_id"`
			WindowID  string `json:"window_id"`
			BlockID   string `json:"block_id"`
		}{true, e.seq, e.session, windowID, e.block}, nil
	}
	return map[string]bool{"reversed": false}, nil
}
