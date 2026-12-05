package rexcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/server"
)

type conflict string

func (e conflict) Error() string   { return string(e) }
func (e conflict) StatusCode() int { return 409 }
func (h *Handler) controlCall(ctx context.Context, id string, f frame, attached map[string]uint64, global bool) (any, error) {
	// client.perform only passes session_id on to the client it asks.
	if f.Method != "session.attach" && f.Method != "session.detach" && f.Method != "client.list" && f.Method != "client.perform" {
		var p struct {
			Session string `json:"session_id"`
		}
		// client.action for a session on another server checks nothing here.
		var remote struct {
			Server string `json:"server"`
		}
		if f.Method == "client.action" && json.Unmarshal(f.Payload, &remote) == nil && remote.Server != "" {
			return h.call(ctx, id, f)
		}
		// A connection that follows every session gets session.transfer_window's
		// own checks first: Rex compares its two sessions before looking
		// either up.
		followsAll := global && f.Method == "session.transfer_window"
		if json.Unmarshal(f.Payload, &p) == nil && strings.HasPrefix(p.Session, "session:") && !followsAll {
			// The revision-31 server reports a missing session before it
			// checks attachment or the rest of the input, with the same
			// message the method itself would raise, also to a connection
			// that follows every session.
			if err := h.api.SessionExists(p.Session); err != nil {
				return nil, err
			}
			if _, ok := attached[p.Session]; !ok && !global {
				return nil, conflict("stream is not attached to session " + p.Session)
			}
		}
	}
	return h.call(ctx, id, f)
}

type dataFilter struct {
	Creator  string `json:"creator_name"`
	Ref      string `json:"data_ref_id"`
	Protocol string `json:"subprotocol,omitempty"`
}
type dataTarget struct {
	Session  string `json:"session_id"`
	Block    string `json:"block_id"`
	Ref      string `json:"data_ref_id"`
	Protocol string `json:"subprotocol,omitempty"`
}
type ticketReply struct {
	Ticket  string `json:"ticket"`
	Expires int    `json:"expires_in_ms"`
}
type bootstrapTicket struct {
	dataTarget
	ticketReply
}

func validScope(s string) bool { return s == "all" || s == "session" }

// A data reference is an opaque block-local name, not a path or HTTP token.
func validRef(s string) bool { return len(s) > 0 && len(s) <= 256 }
func validProtocol(s string) bool {
	if len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
			return false
		}
	}
	return true
}
func (h *Handler) connectData(id string, attached map[string]uint64, raw json.RawMessage) (any, error) {
	var in apitypes.DataConnectInput
	if err := server.RexNetapiDecode("data.connect", raw, &in); err != nil {
		return nil, err
	}
	p := dataTarget{in.SessionID.String(), in.BlockID.String(), string(in.DataRefID), in.Subprotocol}
	// A missing ID names the nil UUID, as in Rex's not-found errors.
	const nilUUID = "00000000-0000-0000-0000-000000000000"
	session := p.Session
	if session == "" {
		session = "session:" + nilUUID
	}
	if err := h.api.SessionExists(session); err != nil {
		return nil, err
	}
	if _, ok := attached[p.Session]; !ok {
		return nil, conflict("data.connect requires explicit attachment")
	}
	block := p.Block
	if block == "" {
		block = "block:" + nilUUID
	}
	if err := h.api.CheckDataBlock(p.Session, block); err != nil {
		var coded interface{ StatusCode() int }
		if errors.As(err, &coded) && coded.StatusCode() == 404 {
			return nil, statusError{404, "block not found: " + block}
		}
		return nil, err
	}
	if p.Ref == "" {
		return nil, errors.New("invalid data reference: reference is empty")
	}
	if !validRef(p.Ref) || !validProtocol(p.Protocol) {
		return nil, errors.New("invalid data target")
	}
	return h.data.issue(id, p, principalKey(h.peers.principal(id)))
}

// bootstrapResult is session.bootstrap's result, its keys in Rex's order.
type bootstrapResult struct {
	ClientID         string               `json:"client_id"`
	ServerStatus     any                  `json:"server_status"`
	AttachAll        obj                  `json:"attach_all"`
	SelectedSession  *server.RexAttached  `json:"selected_session"`
	AttachedSessions []server.RexAttached `json:"attached_sessions,omitempty"`
	DataTickets      []bootstrapTicket    `json:"data_tickets,omitempty"`
}

func (h *Handler) bootstrap(ctx context.Context, id string, f frame, attach func(string)) (any, string, error) {
	badScope := errors.New(`session.attach_all request: event_scope must be "all" or "session"`)
	if f.Method == "session.attach_all" {
		var p apitypes.SessionAttachAllInput
		if err := server.RexNetapiDecode(f.Method, f.Payload, &p); err != nil {
			return nil, "", err
		}
		scope := string(p.EventScope)
		if !validScope(scope) {
			return nil, "", badScope
		}
		result, err := h.api.RexCall(ctx, id, "session.list", nil)
		return result, scope, err
	}
	var in apitypes.SessionBootstrapInput
	if err := server.RexNetapiDecode(f.Method, f.Payload, &in); err != nil {
		return nil, "", err
	}
	p := struct {
		Scope     string
		Preferred string
		IDs       *[]string
		Filters   []dataFilter
	}{Scope: string(in.EventScope), Preferred: in.PreferredSessionID.String()}
	if in.AttachSessionIDs != nil {
		ids := make([]string, len(*in.AttachSessionIDs))
		for i, v := range *in.AttachSessionIDs {
			ids[i] = v.String()
		}
		p.IDs = &ids
	}
	for _, t := range in.DataTickets {
		p.Filters = append(p.Filters, dataFilter{t.CreatorName, t.DataRefID, t.Subprotocol})
	}
	if !validScope(p.Scope) {
		return nil, "", badScope
	}
	if len(p.Filters) > 8 {
		return nil, "", errors.New("invalid event_scope or too many data ticket filters")
	}
	filters := p.Filters[:0]
	seen := make(map[dataFilter]bool, len(p.Filters))
	for _, v := range p.Filters {
		if v.Creator == "" || !validRef(v.Ref) || !validProtocol(v.Protocol) {
			return nil, "", errors.New("invalid data_tickets filter")
		}
		if !seen[v] {
			filters = append(filters, v)
			seen[v] = true
		}
	}
	sessions, views, err := h.api.BootstrapViews(p.Preferred, p.IDs)
	if err != nil {
		return nil, "", err
	}
	status, err := h.call(ctx, id, frame{Method: "server.status"})
	if err != nil {
		return nil, "", err
	}
	res := &bootstrapResult{ClientID: id, ServerStatus: status, AttachAll: obj{"sessions": sessions}}
	if len(views) > 0 && p.IDs != nil {
		res.AttachedSessions = views
	} else if len(views) > 0 {
		res.SelectedSession = &views[0]
	}
	var tickets []bootstrapTicket
	for _, v := range views {
		sid := v.Session.ID
		attach(sid)
		for _, bid := range v.Visible {
			for _, c := range filters {
				if c.Creator != "com.superlogical.terminal" {
					continue
				}
				target := dataTarget{sid, bid, c.Ref, c.Protocol}
				token, err := h.data.issue(id, target, principalKey(h.peers.principal(id)))
				if err != nil {
					return nil, "", err
				}
				tickets = append(tickets, bootstrapTicket{target, token})
			}
		}
	}
	if len(tickets) > 0 {
		res.DataTickets = tickets
	}
	return res, p.Scope, nil
}
