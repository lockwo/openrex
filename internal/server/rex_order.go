package server

import (
	_ "embed"
	"encoding/json"
	"slices"

	"github.com/lockwo/openrex/internal/apitypes"
)

// rexSessionHelpDoc is session.help's http and methods members as the
// revision-31 server writes them: the methods a session answers, described
// for a session (help.all describes them for the server). No data ticket
// can belong to a session, so http has no data path.
//
// go run ./tools/rexgen reference -rex /path/to/rex regenerates it.
//
//go:embed rex_session_help.json
var rexSessionHelpDoc []byte

var rexSessionHelpParts = func() (parts struct {
	HTTP    json.RawMessage `json:"http"`
	Methods json.RawMessage `json:"methods"`
}) {
	if err := json.Unmarshal(rexSessionHelpDoc, &parts); err != nil {
		panic(err)
	}
	return parts
}()

// MoveSessionInput names session.move's input in decoding errors.
type MoveSessionInput struct {
	SessionID       apitypes.SessionID  `json:"session_id"`
	BeforeSessionID *apitypes.SessionID `json:"before_session_id"`
}

func (s *Server) rexMove(raw json.RawMessage) (any, error) {
	var p MoveSessionInput
	if err := rexNetapiStruct("session.move", raw, &p); err != nil {
		return nil, err
	}
	sid := rexShownID("session", p.SessionID.String())
	var before *string
	if p.BeforeSessionID != nil && p.BeforeSessionID.String() != "" {
		id := p.BeforeSessionID.String()
		before = &id
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, unavailable
	}
	i := s.tree.findSession(sid)
	if i < 0 {
		return nil, &sessionError{"session " + sid + " not found"}
	}
	j := len(s.tree.Sessions)
	if before != nil {
		if *before == sid {
			return nil, &fault{400, "before_session_id must identify a different session"}
		}
		if j = s.tree.findSession(*before); j < 0 {
			return nil, &sessionError{"before session " + *before + " not found"}
		}
	}
	// A move to where the session already is (before the session that follows
	// it, or to the end from last place) changes nothing.
	if before == nil && i == len(s.tree.Sessions)-1 || before != nil && i+1 == j {
		return struct{}{}, nil
	}
	next := s.tree.branch(-1, -1)
	moved := next.Sessions[i]
	next.Sessions = slices.Delete(next.Sessions, i, i+1)
	if j > i {
		j--
	}
	next.Sessions = slices.Insert(next.Sessions, j, moved)
	if err := s.save(next); err != nil {
		return nil, err
	}
	s.tree = next
	data := sessionMoved{SessionID: sid}
	if before != nil {
		data.BeforeSessionID = *before
	}
	s.Events.Emit("session.moved", "", "", data)
	return struct{}{}, nil
}

// sessionMoved is session_moved's payload, in Rex's field order.
type sessionMoved struct {
	SessionID       string `json:"session_id"`
	BeforeSessionID string `json:"before_session_id,omitempty"`
}

// rexSessionHelp describes the methods a session answers itself and the
// block types it can hold.
func (s *Server) rexSessionHelp(raw json.RawMessage) (any, error) {
	sid, _, err := rexNetapiSession("session.help", raw)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, unavailable
	}
	if s.tree.findSession(sid) < 0 {
		return nil, &sessionError{"session " + sid + " not found"}
	}
	return struct {
		HTTP       json.RawMessage `json:"http"`
		Methods    json.RawMessage `json:"methods"`
		BlockTypes any             `json:"block_types"`
	}{rexSessionHelpParts.HTTP, rexSessionHelpParts.Methods, blockTypes()}, nil
}

// The methods a session answers, in the order help.all lists them. Only the
// subset the server implements is offered; session.help is not on its own
// list.
var sessionMethods = map[string]bool{
	"block_creator.list":            true,
	"session.view":                  true,
	"session.list_blocks":           true,
	"session.describe_block":        true,
	"session.new_block":             true,
	"session.detach_block":          true,
	"session.list_clients":          true,
	"session.own_block":             true,
	"session.disown_block":          true,
	"session.set_label":             true,
	"session.set_window_label":      true,
	"session.set_block_label":       true,
	"session.new_window":            true,
	"session.resize_pane":           true,
	"session.close_window":          true,
	"session.move_window":           true,
	"session.new_split":             true,
	"session.focus_block":           true,
	"session.zoom_block":            true,
	"session.move_block":            true,
	"session.swap_blocks":           true,
	"session.focus_direction":       true,
	"session.focus_next_pane":       true,
	"session.focus_previous_pane":   true,
	"session.focus_next_window":     true,
	"session.focus_previous_window": true,
	"session.focus_window":          true,
	"block.method":                  true,
}
