package rexcontrol

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/events"
	"github.com/lockwo/openrex/internal/server"
)

type clientInfo struct {
	Kind     string `json:"kind,omitempty"`
	Platform string `json:"platform,omitempty"`
	Name     string `json:"name,omitempty"`
	Version  string `json:"version,omitempty"`
	Label    string `json:"label,omitempty"`
}

// rexPrincipal is the identity a client connected as, in Rex's key order.
type rexPrincipal struct {
	Kind       string `json:"kind"`
	Transport  string `json:"transport"`
	Display    string `json:"display"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	UID        uint32 `json:"uid,omitempty"`
	GID        uint32 `json:"gid,omitempty"`
	PID        int    `json:"pid,omitempty"`
	SID        string `json:"sid,omitempty"`
	LoginName  string `json:"login_name,omitempty"`
	Node       string `json:"node,omitempty"`
}

// peerPrincipal is rexPrincipal for a peer, whose uid and gid Rex always
// names, root's 0 among them.
type peerPrincipal struct {
	Kind       string `json:"kind"`
	Transport  string `json:"transport"`
	Display    string `json:"display"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	UID        uint32 `json:"uid"`
	GID        uint32 `json:"gid"`
	PID        int    `json:"pid,omitempty"`
	SID        string `json:"sid,omitempty"`
	LoginName  string `json:"login_name,omitempty"`
	Node       string `json:"node,omitempty"`
}

func (p rexPrincipal) MarshalJSON() ([]byte, error) {
	type plain rexPrincipal
	if p.Kind == "peer" {
		return json.Marshal(peerPrincipal(p))
	}
	return json.Marshal(plain(p))
}

type peer struct {
	info      clientInfo
	principal any
	connected time.Time
	sessions  map[string]time.Time
	// The order of the attachments in sessions, which can share a time.
	attachOrder map[string]uint64
	lostAt      time.Time
	// revision is the API revision the client's connection uses.
	revision int
}
type peers struct {
	mu     sync.Mutex
	live   map[string]*peer
	seq    uint64 // counts attachments
	events *events.Log
}

func (p *peers) join(id string, info clientInfo, principal any, rev int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.live == nil {
		p.live = make(map[string]*peer)
	}
	v := &peer{info: info, principal: principal, revision: rev, connected: time.Now().UTC(), sessions: make(map[string]time.Time), attachOrder: make(map[string]uint64)}
	p.live[id] = v
	p.events.Emit("client.joined", "", "", obj{"client": peerView(id, v, true)})
}
func (p *peers) leave(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.live[id]
	if v == nil {
		return
	}
	for sid := range v.sessions {
		p.events.Emit("client.disconnected", sid, "", obj{"client_id": id, "principal": v.principal})
	}
	delete(p.live, id)
	p.events.Emit("client.left", "", "", obj{"client_id": id})
}
func (p *peers) allowsData(id, sid string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.live[id]
	if v == nil || (!v.lostAt.IsZero() && time.Since(v.lostAt) >= streamTTL) {
		return false
	}
	_, ok := v.sessions[sid]
	return ok
}

// connectedLocked reports control clients connected now except the given
// one. Like Rex, it leaves out a client whose connection was lost while it
// waits to resume: server.stop --if-idle counts only live connections. The
// caller holds p.mu.
func (p *peers) connectedLocked(except string) int {
	n := 0
	for id, v := range p.live {
		if id != except && v.lostAt.IsZero() {
			n++
		}
	}
	return n
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// attachedTo reports whether client id is attached to the session.
func (p *peers) attachedTo(id, session string) (time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.live[id]
	if v == nil {
		return time.Time{}, false
	}
	when, ok := v.sessions[session]
	return when, ok
}

// completion lists connected clients the way target.complete offers them:
// labels keep their case, and where names the program and its version.
func (p *peers) completion() []server.RexPeer {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := make([]server.RexPeer, 0, len(p.live))
	for id, v := range p.live {
		where := v.info.Name
		if v.info.Version != "" {
			where = strings.TrimSpace(where + " " + v.info.Version)
		}
		list = append(list, server.RexPeer{ID: id, Label: v.info.Label, Where: where})
	}
	return list
}

// forget drops a destroyed session from a client's attachments. The server
// announced the client leaving it when it destroyed the session.
func (p *peers) forget(id, session string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v := p.live[id]; v != nil {
		delete(v.sessions, session)
	}
}

// sessionsByAttach lists the sessions a client is attached to, the
// earliest attachment first.
func (p *peers) sessionsByAttach(id string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.live[id]
	if v == nil {
		return nil
	}
	list := make([]string, 0, len(v.sessions))
	for sid := range v.sessions {
		list = append(list, sid)
	}
	slices.SortFunc(list, func(a, b string) int { return cmp.Compare(v.attachOrder[a], v.attachOrder[b]) })
	return list
}

func (p *peers) attachment(id, session string, attached bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.live[id]
	_, ok := v.sessions[session]
	if ok == attached {
		return
	}
	if attached {
		when := time.Now().UTC()
		v.sessions[session] = when
		p.seq++
		v.attachOrder[session] = p.seq
		p.events.Emit("client.connected", session, "", server.ClientConnected{ClientID: id, Principal: v.principal, ConnectedAt: when})
	} else {
		delete(v.sessions, session)
		p.events.Emit("client.disconnected", session, "", obj{"client_id": id, "principal": v.principal})
	}
}
func localPrincipal() any {
	p := rexPrincipal{Kind: "peer", Transport: localTransport, Display: fmt.Sprintf("uid %d", os.Geteuid())}
	if runtime.GOOS == "windows" {
		p.Kind = "windows_peer"
		if u, err := user.Current(); err == nil {
			p.Display = u.Username
			p.SID = u.Uid
		}
	} else {
		p.UID = uint32(os.Geteuid())
		p.GID = uint32(os.Getegid())
		p.PID = os.Getpid()
	}
	return p
}

// statusError is an error with an HTTP status, as classify reads it.
type statusError struct {
	status int
	msg    string
}

func (e statusError) Error() string   { return e.msg }
func (e statusError) StatusCode() int { return e.status }

// list answers client.list and session.list_clients with the control
// clients that match, and the query that selected them.
func (p *peers) list(method string, raw json.RawMessage) ([]obj, server.ClientQuery, error) {
	var q server.ClientQuery
	if method == "session.list_clients" {
		sid, err := server.RexSessionArg(method, raw)
		if err != nil {
			return nil, q, err
		}
		q = server.ClientQuery{Session: sid, Attached: true}
	} else {
		var in apitypes.ClientListInput
		if err := server.RexNetapiDecode(method, raw, &in); err != nil {
			return nil, q, err
		}
		q.Session = in.SessionID.String()
		if in.Kinds != nil {
			q.Kinds = make([]string, len(in.Kinds))
			for i, k := range in.Kinds {
				q.Kinds[i] = string(k)
			}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.viewsLocked(q), q, nil
}

// inspect answers client.inspect for a control client.
func (p *peers) inspect(raw json.RawMessage) (server.ClientJSON, error) {
	var in apitypes.ClientInspectInput
	if err := server.RexNetapiDecode("client.inspect", raw, &in); err != nil {
		return nil, err
	}
	id := in.ClientID.String()
	if id == "" {
		return nil, statusError{400, "decoding client.inspect input: client_id is required"}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.live[id]
	if v == nil {
		return nil, statusError{404, "client " + id + " not found"}
	}
	return peerView(id, v, true), nil
}

// setLabel answers client.set_label, which always names the caller.
func (p *peers) setLabel(self string, raw json.RawMessage) (obj, error) {
	bad := func(msg string) error { return statusError{400, "client set label request: " + msg} }
	var in apitypes.ClientSetLabelInput
	var keys map[string]json.RawMessage
	if raw = bytes.TrimSpace(raw); len(raw) > 0 && string(raw) != "null" {
		err := json.Unmarshal(raw, &in)
		if err == nil {
			err = json.Unmarshal(raw, &keys)
		}
		if err != nil {
			return nil, bad("decoding client.set_label input: " + err.Error())
		}
	}
	if _, ok := keys["client_id"]; ok {
		return nil, bad(`decoding client.set_label input: "client_id" is not accepted: the request always acts as the calling client`)
	}
	if len(in.Label) > 64 {
		return nil, bad("label must be at most 64 bytes")
	}
	if i := strings.IndexFunc(in.Label, unicode.IsControl); i >= 0 {
		r, _ := utf8.DecodeRuneInString(in.Label[i:])
		return nil, bad(fmt.Sprintf("label contains control character %U", r))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.live[self]
	if v == nil {
		return nil, statusError{404, "client " + self + " not found"}
	}
	v.info.Label = in.Label
	p.events.Emit("client.changed", "", "", obj{"client": peerView(self, v, true)})
	return obj{}, nil
}

// views lists connected control clients for the HTTP surface.
func (p *peers) views(q server.ClientQuery) []obj {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.viewsLocked(q)
}

// count counts control clients, with lost those waiting to resume.
func (p *peers) count(lost bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if lost {
		return len(p.live)
	}
	return p.connectedLocked("")
}

// The caller holds p.mu.
func (p *peers) viewsLocked(q server.ClientQuery) []obj {
	clients := make([]obj, 0, len(p.live))
	for id, v := range p.live {
		when, ok := v.sessions[q.Session]
		if q.Session != "" && !ok || len(q.Kinds) > 0 && !slices.Contains(q.Kinds, v.info.Kind) || v.revision < q.MinRevision {
			continue
		}
		view := peerView(id, v, !q.Attached)
		if q.Attached {
			view["connected_at"] = when
		}
		clients = append(clients, view)
	}
	return clients
}
func peerView(id string, v *peer, includeSessions bool) server.ClientJSON {
	result := server.ClientJSON{"client_id": id, "info": v.info, "connected_at": v.connected, "connection_state": "connected", "principal": v.principal}
	if !v.lostAt.IsZero() {
		result["connection_state"] = "lost"
		result["connection_lost_at"] = v.lostAt
	}
	// Like Rex's, a client attached to no session lists no session_ids.
	if includeSessions && len(v.sessions) > 0 {
		ids := make([]string, 0, len(v.sessions))
		for id := range v.sessions {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		result["session_ids"] = ids
	}
	return result
}

// principal is the identity that client id connected as.
func (p *peers) principal(id string) any {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v := p.live[id]; v != nil && v.principal != nil {
		return v.principal
	}
	return localPrincipal()
}

// local reports whether client id is this machine's account, connected
// through its socket or pipe.
func (p *peers) local(id string) bool {
	switch v := p.principal(id).(type) {
	case rexPrincipal:
		return v.Kind == "peer" || v.Kind == "windows_peer"
	case obj:
		k, _ := v["kind"].(string)
		return k == "peer" || k == "windows_peer"
	}
	return false
}
