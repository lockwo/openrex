package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lockwo/openrex/internal/pairing"
)

// HTTP has no connection that outlives a request, so a client names itself
// on each request with these headers. A client with a session header is
// attached to that session, the way a Rex client attaches over its control
// connection. A client stays listed while one of its requests is in flight
// and, unless it is a one-shot CLI invocation, for presenceLinger after the
// last one. The browser's event long poll keeps an open tab present.
const (
	ClientHeader     = "OpenRex-Client"      // client:<id>
	ClientInfoHeader = "OpenRex-Client-Info" // JSON: kind, platform, name, version
	SessionHeader    = "OpenRex-Session"
	presenceLinger   = 25 * time.Second
)

type ClientInfo struct {
	Kind     string `json:"kind,omitempty"`
	Platform string `json:"platform,omitempty"`
	Name     string `json:"name,omitempty"`
	Version  string `json:"version,omitempty"`
}

type httpClient struct {
	info      ClientInfo
	connected time.Time
	session   string
	attached  time.Time
	inflight  int
	expiry    *time.Timer
	leaving   bool           // Said goodbye while a request was in flight.
	principal map[string]any // The credential its first request presented.
	// joined orders clients whose connected_at is equal, which Windows'
	// coarse clock makes common.
	joined uint64
}

type presence struct {
	mu      sync.Mutex
	clients map[string]*httpClient
	joins   uint64
	// Client IDs that said goodbye. A request that was already on its way
	// when the goodbye arrived must not list the client again.
	departed map[string]time.Time
}

const departedFor = 2 * time.Minute

// httpPrincipal identifies an HTTP client by the credential it presented: a
// paired browser's key (with --browser-pairing), or else the server's
// bearer token, which Rex has no kind for. A token admits any caller that
// holds it with full access, so it shows as Rex shows a caller on a TCP
// listener started --allow-anonymous.
func httpPrincipal(r *http.Request) map[string]any {
	if d, ok := pairing.DeviceFrom(r.Context()); ok {
		return map[string]any{"kind": "paired_device", "transport": "pairing", "display": d.Display()}
	}
	return map[string]any{"kind": "anonymous", "transport": "tcp", "display": "anonymous", "remote_addr": r.RemoteAddr}
}

func validClientID(id string) bool {
	rest, ok := strings.CutPrefix(id, "client:")
	return ok && len(rest) >= 8 && len(rest) <= 64 && strings.IndexFunc(rest, func(r rune) bool {
		return !(r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) < 0
}

func clientText(s string) bool {
	return utf8.RuneCountInString(s) <= 64 && strings.IndexFunc(s, unicode.IsControl) < 0
}

// presenceHeaders reads the client headers. A request without them is
// anonymous and not listed.
func presenceHeaders(r *http.Request) (id string, info ClientInfo, session string, err error) {
	id = r.Header.Get(ClientHeader)
	if id == "" {
		return "", info, "", nil
	}
	bad := &fault{400, "invalid " + ClientHeader + " headers"}
	if !validClientID(id) {
		return "", info, "", bad
	}
	if raw := r.Header.Get(ClientInfoHeader); raw != "" {
		if len(raw) > 512 || json.Unmarshal([]byte(raw), &info) != nil {
			return "", info, "", bad
		}
		for _, s := range []string{info.Kind, info.Platform, info.Name, info.Version} {
			if !clientText(s) {
				return "", info, "", bad
			}
		}
	}
	session = r.Header.Get(SessionHeader)
	if session != "" && (!strings.HasPrefix(session, "session:") || !clientText(session)) {
		return "", info, "", bad
	}
	return id, info, session, nil
}

type httpClientKey struct{}

// httpCaller names the HTTP client that made the request, if it said.
func httpCaller(ctx context.Context) string {
	id, _ := ctx.Value(httpClientKey{}).(string)
	return id
}

// enterClient registers the request's client until the returned func runs.
// The returned request carries the client's ID for httpCaller.
func (s *Server) enterClient(r *http.Request) (*http.Request, func(), error) {
	id, info, session, err := presenceHeaders(r)
	if err != nil || id == "" {
		return r, func() {}, err
	}
	if session != "" && s.SessionExists(session) != nil {
		session = "" // A closed session is not an attachment.
	}
	p := &s.presence
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.clients == nil {
		p.clients = make(map[string]*httpClient)
	}
	now := time.Now().UTC()
	if at, gone := p.departed[id]; gone && now.Sub(at) < departedFor {
		return r, func() {}, nil
	}
	c := p.clients[id]
	if c == nil {
		p.joins++
		c = &httpClient{info: info, connected: now, principal: httpPrincipal(r), joined: p.joins}
		p.clients[id] = c
		s.Events.Emit("client.joined", "", "", map[string]any{"client": ClientJSON(c.view(id, true))})
	}
	if c.expiry != nil {
		c.expiry.Stop()
		c.expiry = nil
	}
	if c.session != session {
		if c.session != "" {
			s.ClientDetached(id, c.session)
			s.Events.Emit("client.disconnected", c.session, "", map[string]any{"client_id": id, "principal": c.principal})
		}
		c.session, c.attached = session, now
		if session != "" {
			s.ClientAttached(id, session)
			s.Events.Emit("client.connected", session, "", ClientConnected{id, c.principal, now})
		}
	}
	c.inflight++
	return r.WithContext(context.WithValue(r.Context(), httpClientKey{}, id)), func() { s.leaveClient(id, c) }, nil
}

// WithClient tracks presence for a handler served outside ServeHTTP, such as
// the event long poll that keeps an idle workspace listed.
func (s *Server) WithClient(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, leave, err := s.enterClient(r)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		defer leave()
		h.ServeHTTP(w, r)
	})
}

func (s *Server) leaveClient(id string, c *httpClient) {
	p := &s.presence
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.inflight--; c.inflight > 0 || p.clients[id] != c {
		return
	}
	if c.info.Kind == "cli" || c.leaving {
		s.dropClientLocked(id, c)
		return
	}
	c.expiry = time.AfterFunc(presenceLinger, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.clients[id] == c && c.inflight == 0 {
			s.dropClientLocked(id, c)
		}
	})
}

// ForgetClient removes a client that announced it is leaving, such as a
// closing browser tab. One with requests in flight goes when they end, and
// later requests under its ID are served without listing it.
func (s *Server) ForgetClient(id string) {
	p := &s.presence
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now().UTC()
	if p.departed == nil {
		p.departed = make(map[string]time.Time)
	}
	for old, at := range p.departed {
		if now.Sub(at) >= departedFor {
			delete(p.departed, old)
		}
	}
	p.departed[id] = now
	c := p.clients[id]
	switch {
	case c == nil:
	case c.inflight > 0:
		c.leaving = true
	default:
		if c.expiry != nil {
			c.expiry.Stop()
		}
		s.dropClientLocked(id, c)
	}
}

// The caller holds p.mu.
func (s *Server) dropClientLocked(id string, c *httpClient) {
	delete(s.presence.clients, id)
	s.ClientLeft(id)
	if c.session != "" {
		s.Events.Emit("client.disconnected", c.session, "", map[string]any{"client_id": id, "principal": c.principal})
	}
	s.Events.Emit("client.left", "", "", map[string]any{"client_id": id})
}

func (c *httpClient) view(id string, includeSessions bool) map[string]any {
	v := map[string]any{"client_id": id, "info": c.info, "connected_at": c.connected, "connection_state": "connected", "principal": c.principal}
	// A client attached to no session leaves session_ids out, as in Rex.
	if includeSessions && c.session != "" {
		v["session_ids"] = []string{c.session}
	}
	return v
}

// ClientQuery selects clients. With Attached, it lists clients attached to
// Session as session.list_clients does: connected_at is the attachment time
// and session_ids is omitted. Otherwise it filters as client.list does.
type ClientQuery struct {
	Session  string
	Kinds    []string
	Attached bool
	// MinRevision leaves out control clients whose connection uses an
	// older API revision.
	MinRevision int
}

// HTTPClients lists the HTTP clients that match q.
func (s *Server) HTTPClients(q ClientQuery) []map[string]any {
	p := &s.presence
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []map[string]any
	ids := make([]string, 0, len(p.clients))
	for id := range p.clients {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int { return cmp.Compare(p.clients[a].joined, p.clients[b].joined) })
	for _, id := range ids {
		c := p.clients[id]
		if q.Session != "" && c.session != q.Session || len(q.Kinds) > 0 && !slices.Contains(q.Kinds, c.info.Kind) {
			continue
		}
		v := c.view(id, !q.Attached)
		if q.Attached {
			v["connected_at"] = c.attached
		}
		out = append(out, v)
	}
	return out
}

// HTTPClientCount counts listed HTTP clients other than except.
func (s *Server) HTTPClientCount(except string) int {
	p := &s.presence
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.clients) - boolCount(p.clients[except] != nil)
}

func boolCount(b bool) int {
	if b {
		return 1
	}
	return 0
}

// SortClients orders client views by connected_at, as Rex lists them.
func SortClients(clients []map[string]any) {
	sort.SliceStable(clients, func(i, j int) bool {
		a, _ := clients[i]["connected_at"].(time.Time)
		b, _ := clients[j]["connected_at"].(time.Time)
		return a.Before(b)
	})
}

// Rex writes a client view's members in this order, and a session's
// attached clients with the principal first.
var (
	clientOrder   = []string{"client_id", "info", "principal", "connected_at", "connection_state", "connection_lost_at", "session_ids"}
	attachedOrder = []string{"client_id", "principal", "info", "connected_at", "connection_state", "connection_lost_at"}
)

func marshalOrdered(buf *bytes.Buffer, view map[string]any, order []string) error {
	buf.WriteByte('{')
	n := 0
	for _, k := range order {
		v, ok := view[k]
		if !ok {
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if n > 0 {
			buf.WriteByte(',')
		}
		n++
		buf.WriteByte('"')
		buf.WriteString(k)
		buf.WriteString(`":`)
		buf.Write(b)
	}
	buf.WriteByte('}')
	return nil
}

// ClientJSON is a client view that marshals in Rex's member order, as
// client.list, client.inspect and the client events show it.
type ClientJSON map[string]any

// MarshalJSON writes the view in Rex's member order.
func (c ClientJSON) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	err := marshalOrdered(&buf, c, clientOrder)
	return buf.Bytes(), err
}

// ClientList is a client listing's result. Attached lists a session's
// clients, as session.list_clients does.
type ClientList struct {
	Clients  []map[string]any
	Attached bool
}

// MarshalJSON writes {"clients":[...]} with each view in Rex's member order.
func (l ClientList) MarshalJSON() ([]byte, error) {
	order := clientOrder
	if l.Attached {
		order = attachedOrder
	}
	var buf bytes.Buffer
	buf.WriteString(`{"clients":[`)
	for i, c := range l.Clients {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := marshalOrdered(&buf, c, order); err != nil {
			return nil, err
		}
	}
	buf.WriteString("]}")
	return buf.Bytes(), nil
}

// ClientConnected is client_connected's payload, in Rex's member order.
type ClientConnected struct {
	ClientID    string    `json:"client_id"`
	Principal   any       `json:"principal"`
	ConnectedAt time.Time `json:"connected_at"`
}

// RexSessionArg runs the netapi phase of a session method the control
// handler answers itself, returning the canonical session ID.
func RexSessionArg(method string, raw json.RawMessage) (string, error) {
	sid, _, err := rexNetapiSession(method, raw)
	return sid, err
}

// ControlClients lets the native control handler contribute its connected
// clients to the HTTP listings and to the HTTP server.stop idle check.
// count counts them, with lost those whose connection was lost while they
// wait to resume.
func (s *Server) ControlClients(list func(ClientQuery) []map[string]any, count func(lost bool) int) {
	s.mu.Lock()
	s.controlClients, s.controlCount = list, count
	s.mu.Unlock()
}

// otherClients counts connected clients of either transport except the
// HTTP client named except, with lost control clients waiting to resume.
func (s *Server) otherClients(except string, lost bool) int {
	s.mu.RLock()
	count := s.controlCount
	s.mu.RUnlock()
	n := s.HTTPClientCount(except)
	if count != nil {
		n += count(lost)
	}
	return n
}

// clientPrincipal is how client id authenticated, as client listings show
// it, or nil when it is not connected.
func (s *Server) clientPrincipal(id string) any {
	if id == "" {
		return nil
	}
	for _, c := range s.allClients(ClientQuery{}) {
		if c["client_id"] == id {
			return c["principal"]
		}
	}
	return nil
}

func (s *Server) allClients(q ClientQuery) []map[string]any {
	s.mu.RLock()
	list := s.controlClients
	s.mu.RUnlock()
	clients := s.HTTPClients(q)
	if list != nil {
		clients = append(clients, list(q)...)
	}
	if clients == nil {
		clients = []map[string]any{}
	}
	SortClients(clients)
	return clients
}

// httpClientCall answers the client listings over HTTP RPC.
func (s *Server) httpClientCall(method string, raw json.RawMessage) (any, error) {
	var q struct {
		Session string   `json:"session_id"`
		Kinds   []string `json:"kinds"`
	}
	if err := rexDecodeNull(raw, &q); err != nil {
		return nil, err
	}
	query := ClientQuery{Session: q.Session, Kinds: q.Kinds}
	if method == "session.list_clients" {
		if q.Session == "" {
			return nil, &fault{400, "session_id is required"}
		}
		query = ClientQuery{Session: q.Session, Attached: true}
	}
	if q.Session != "" {
		if err := s.SessionExists(q.Session); err != nil {
			return nil, err
		}
	}
	return ClientList{Clients: s.allClients(query), Attached: query.Attached}, nil
}

// httpClientInspect answers client.inspect over HTTP RPC: one client of
// either transport and the actions it declared in its latest client.keymap.
func (s *Server) httpClientInspect(raw json.RawMessage) (any, error) {
	var q struct {
		ID string `json:"client_id"`
	}
	if err := rexDecodeNull(raw, &q); err != nil {
		return nil, err
	}
	if q.ID == "" {
		return nil, &fault{400, "client_id is required"}
	}
	for _, c := range s.allClients(ClientQuery{}) {
		if c["client_id"] == q.ID {
			v := map[string]any{"client": ClientJSON(c)}
			if actions := s.RexActions(q.ID); len(actions) > 0 {
				v["actions"] = actions
			}
			return v, nil
		}
	}
	return nil, &fault{404, "client " + q.ID + " not found"}
}

// HTTPPrincipal identifies the caller of an HTTP request, as client
// listings show it.
func HTTPPrincipal(r *http.Request) map[string]any { return httpPrincipal(r) }
