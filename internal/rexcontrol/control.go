// Package rexcontrol serves the control API, at every revision Rex 1.0.1
// speaks (see internal/apihistory), on a
// separate OS-protected listener. Never mount this handler on an IP listener.
package rexcontrol

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/lockwo/openrex/internal/apihistory"
	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/events"
	"github.com/lockwo/openrex/internal/server"
)

const protocol = "rex.control.v1"
const frameLimit = 1 << 20

type obj = map[string]any

type Handler struct {
	ctx                context.Context
	api                *server.Server
	instance, endpoint string
	started            time.Time
	peers              peers
	data               dataHub
	lost               reconnects
	stopping           atomic.Bool
	// stopCaller is the client that asked the server to stop, and
	// stopOnce runs Stop once, when it leaves or stopLinger has passed.
	stopCaller atomic.Value
	stopOnce   sync.Once
	// open counts the control WebSockets open now, from the upgrade on,
	// whether or not they have said hello.
	open atomic.Int64
	// pingInterval and pingTimeout replace Rex's control keepalive timers
	// when set, for tests.
	pingInterval, pingTimeout time.Duration
	// Stop is called by server.stop, after the caller's reply has gone out.
	Stop func()
	// Listeners lists every listener for server.status, the primary first.
	// Without it, the status names the listener given to New.
	Listeners []obj
	// ExitEmpty reports the server's --exit-empty.
	ExitEmpty bool
	// Origins are the --websocket-origin-pattern patterns: a browser at a
	// matching origin may open WebSockets.
	Origins []string
}

func New(ctx context.Context, s *server.Server, l net.Listener) *Handler {
	endpoint := ""
	if l != nil {
		endpoint = l.Addr().String()
	}
	h := &Handler{ctx: ctx, api: s, peers: peers{events: &s.Events}, instance: s.InstanceID, endpoint: endpoint, started: time.Now().UTC()}
	s.ControlClients(h.peers.views, h.peers.count)
	s.UseDataTickets(func(client, session, block, ref, protocol string) (string, int, error) {
		r, err := h.data.issue(client, dataTarget{Session: session, Block: block, Ref: ref, Protocol: protocol}, principalKey(h.peers.principal(client)))
		return r.Ticket, r.Expires, err
	})
	return h
}

// Admit names the caller of a request that a listener accepted, or refuses
// the request.
type Admit func(r *http.Request) (any, error)

type admitKey struct{}
type connKey struct{}

// Serve answers native clients on l until the handler's context ends,
// naming each caller with admit.
func (h *Handler) Serve(l net.Listener, admit Admit) error {
	srv := &http.Server{
		Handler:           h.Admitted(admit),
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
		ConnContext: ConnContext,
	}
	stop := context.AfterFunc(h.ctx, func() { srv.Close() })
	defer stop()
	return srv.Serve(l)
}

// Admitted answers native clients whose requests reach it from a server
// of the caller's own, naming each caller with admit.
func (h *Handler) Admitted(admit Admit) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), admitKey{}, admit)))
	})
}

// ConnContext keeps a connection in its requests' context, for PeerAdmit,
// as an http.Server's ConnContext.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

// PeerAdmit names the account at the other end of a socket or pipe.
func PeerAdmit(r *http.Request) (any, error) {
	if c, ok := r.Context().Value(connKey{}).(interface{ principal() any }); ok {
		return c.principal(), nil
	}
	return localPrincipal(), nil
}

// AnonymousAdmit lets every caller in, unidentified.
func AnonymousAdmit(r *http.Request) (any, error) {
	return rexPrincipal{Kind: "anonymous", Transport: "tcp", Display: "anonymous", RemoteAddr: r.RemoteAddr}, nil
}

// Connections counts the control WebSockets open now, including those
// that have yet to say hello: each keeps a server started with
// --exit-empty running, as Rex's do.
func (h *Handler) Connections() int { return int(h.open.Load()) }

var errLocalOnly = errors.New("local control socket required")

// admit names the caller of r: the account of a local socket, or whoever
// the listener's rule names.
func (h *Handler) admit(r *http.Request) (any, error) {
	if a, ok := r.Context().Value(admitKey{}).(Admit); ok {
		return a(r)
	}
	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if local == nil || (local.Network() != "unix" && local.Network() != "pipe") || local.String() != h.endpoint {
		return nil, errLocalOnly
	}
	return PeerAdmit(r)
}

// originAllowed reports whether a browser at origin may connect: the page
// must come from the host it connects to, or match an origin pattern.
func (h *Handler) originAllowed(r *http.Request, origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) && r.Context().Value(admitKey{}) != nil {
		return true
	}
	for _, p := range h.Origins {
		if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(u.Host)); ok {
			return true
		}
		if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(u.Scheme+"://"+u.Host)); ok {
			return true
		}
	}
	return false
}
func uuid(b []byte) string {
	b[6] = (b[6] & 15) | 0x40
	b[8] = (b[8] & 63) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func newUUID() string { var b [16]byte; _, _ = rand.Read(b[:]); return uuid(b[:]) }

type frame struct {
	Type        string          `json:"type"`
	ID          string          `json:"id"`
	Method      string          `json:"method"`
	Payload     json.RawMessage `json:"payload"`
	Revision    uint32          `json:"api_revision"`
	MinRevision uint32          `json:"api_min_revision"`
	Reconnect   string          `json:"reconnect_token"`
	Client      clientInfo      `json:"client"`
	Stopping    bool            `json:"stopping"`
}

// responseFrame is a control response, in Rex's member order.
type responseFrame struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Seq     uint64 `json:"seq"`
	Payload any    `json:"payload,omitempty"`
	Error   any    `json:"error,omitempty"`
}

// eventFrameOut is a control event frame, in Rex's member order.
type eventFrameOut struct {
	Type    string `json:"type"`
	Seq     uint64 `json:"seq"`
	Payload any    `json:"payload"`
}

type wireError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Status  int    `json:"status"`
}

func classify(err error) wireError {
	status := 400
	var coded interface{ StatusCode() int }
	if errors.As(err, &coded) {
		status = coded.StatusCode()
	}
	code := "bad_request"
	var named interface{ Code() string }
	if errors.As(err, &named) {
		return wireError{named.Code(), err.Error(), status}
	}
	switch {
	case errors.Is(err, server.ErrRexMethod):
		status, code = 404, "method_not_found"
	case server.IsMissingSession(err):
		code = "session_not_found"
	case status == 404:
		code = "not_found"
	case status == 409:
		code = "conflict"
	case status == 413:
		code = "too_large"
	case status == 501:
		code = "not_supported"
	case status >= 500:
		code = "internal_error"
	}
	return wireError{code, err.Error(), status}
}
func read(ctx context.Context, c *websocket.Conn) (frame, error) {
	var f frame
	typ, b, err := c.Read(ctx)
	if err != nil {
		return f, err
	}
	if typ != websocket.MessageText {
		return f, errors.New("control frames must be JSON text")
	}
	err = json.Unmarshal(b, &f)
	return f, err
}

// readHello reads a hello as Rex does. A member of the wrong type, such as
// an api_revision that is negative, fractional, a string or above 2^32-1,
// counts as missing. A message that isn't one JSON object whose type is
// hello is a protocol error.
func readHello(ctx context.Context, c *websocket.Conn) (frame, error) {
	var f frame
	typ, b, err := c.Read(ctx)
	if err != nil {
		return f, err
	}
	if typ != websocket.MessageText {
		return f, errors.New("control frames must be JSON text")
	}
	var typeErr *json.UnmarshalTypeError
	if err = json.Unmarshal(b, &f); err != nil && !errors.As(err, &typeErr) || f.Type != "hello" {
		_ = c.Close(websocket.StatusProtocolError, "protocol error")
		return f, errProtocol
	}
	return f, nil
}

var errProtocol = errors.New("protocol error")

// welcomeFrame is the welcome, in Rex's member order.
type welcomeFrame struct {
	Type              string        `json:"type"`
	Protocol          string        `json:"protocol"`
	Limits            welcomeLimits `json:"limits"`
	Client            welcomeClient `json:"client"`
	APIRevision       int           `json:"api_revision,omitempty"`
	APIServerRevision int           `json:"api_server_revision,omitempty"`
	APIMinRevision    int           `json:"api_min_revision,omitempty"`
}
type welcomeLimits struct {
	MaxMessageBytes int `json:"max_message_bytes"`
}
type welcomeClient struct {
	ID             string `json:"id"`
	ReconnectToken string `json:"reconnect_token"`
	Resumed        bool   `json:"resumed,omitempty"`
}

func send(ctx context.Context, c *websocket.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > frameLimit {
		r, ok := v.(responseFrame)
		if !ok {
			return errors.New("control event exceeds message limit")
		}
		b, err = json.Marshal(responseFrame{Type: "response", ID: r.ID, Seq: r.Seq, Error: wireError{"too_large", "response exceeds the control frame limit", 413}})
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return c.Write(ctx, websocket.MessageText, b)
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	principal, err := h.admit(r)
	if err != nil {
		if errors.Is(err, ErrUnclassified) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(obj{"error": err.Error()})
			return
		}
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if r.URL.Path == "/api/data" && viaGateway(r) && r.Method == http.MethodGet && r.Header.Get("Upgrade") == "" {
		h.serveDownloadHTTP(w, r)
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && !h.originAllowed(r, origin) {
		http.Error(w, "native clients only", 403)
		return
	}
	if r.URL.Path == "/api/data" {
		h.serveData(w, r, principal)
		return
	}
	if r.URL.Path == "/llms.txt" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = io.WriteString(w, server.RexLLMSText())
		return
	}
	if r.URL.Path == "/llms.html" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, server.RexLLMSHTML())
		return
	}
	if r.URL.Path == "/api/help" && r.Method == "GET" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(server.RexHelpDocument())
		return
	}
	if r.URL.Path != "/api/control" {
		http.NotFound(w, r)
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}, OriginPatterns: h.Origins})
	if err != nil {
		return
	}
	h.open.Add(1)
	defer h.open.Add(-1)
	defer c.CloseNow()
	if c.Subprotocol() != protocol {
		_ = c.Close(websocket.StatusProtocolError, "rex.control.v1 required")
		return
	}
	c.SetReadLimit(512)
	ctx, cancel := context.WithCancel(h.ctx)
	// A request that ends, as a paired device's does when it is removed,
	// ends its control connection.
	defer context.AfterFunc(r.Context(), cancel)()
	defer cancel()
	helloCtx, done := context.WithTimeout(ctx, 5*time.Second)
	hello, err := readHello(helloCtx, c)
	done()
	if err != nil {
		return
	}
	rev, err := apihistory.Negotiate(hello.Revision, hello.MinRevision)
	if err != nil {
		_ = c.Close(websocket.StatusPolicyViolation, err.Error())
		return
	}
	// A server stopping for server.stop admits no new control client: the
	// socket still accepts, but the upgrade never completes.
	if h.stopping.Load() {
		_ = c.Close(websocket.StatusNormalClosure, "server is stopping")
		return
	}
	c.SetReadLimit(frameLimit)
	id, attached, allScope, resumed := h.openClient(hello, principal, rev)
	// As on Rex, a server stops as soon as the client that stopped it
	// leaves.
	defer func() {
		if h.stopping.Load() && h.stopCaller.Load() == id {
			h.stopNow()
		}
	}()
	key := newSecret().text()
	var dropped atomic.Bool
	defer func() {
		if dropped.Load() && h.ctx.Err() == nil && (len(attached) > 0 || allScope != "") && h.retainClient(key, id, attached, allScope) {
			return
		}
		h.leave(id)
	}()
	if err = send(ctx, c, welcomeFrame{Type: "welcome", Protocol: protocol, Limits: welcomeLimits{frameLimit}, Client: welcomeClient{id, key, resumed}, APIRevision: rev, APIServerRevision: apihistory.Current(), APIMinRevision: apihistory.Min()}); err != nil {
		if resumed {
			key = hello.Reconnect
			dropped.Store(true)
		}
		return
	}
	// The reader is the sole reader. The event loop below is the sole
	// producer of frames, which the outbox writes in order: a response's
	// seq is exactly the last event delivered to this peer before it.
	requests := make(chan frame)
	// received counts the messages read, for the keepalive.
	var received atomic.Uint64
	go func() {
		defer close(requests)
		defer cancel()
		for {
			f, err := read(ctx, c)
			if err != nil {
				var netErr *net.OpError
				if ctx.Err() == nil && websocket.CloseStatus(err) == -1 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &netErr)) {
					dropped.Store(true)
				}
				return
			}
			received.Add(1)
			select {
			case requests <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	out := newOutbox()
	written := make(chan struct{})
	go func() {
		defer close(written)
		out.run(ctx, c, cancel)
	}()
	defer func() {
		cancel()
		c.CloseNow()
		<-written
	}()
	// Like Rex, the server pings a client that has its welcome, and keeps
	// one that stopped answering as it keeps a client whose connection
	// dropped.
	go func() {
		if h.pingControl(ctx, c, &received) {
			dropped.Store(true)
			_ = c.Close(websocket.StatusGoingAway, "keepalive timeout")
			cancel()
		}
	}()
	var allSince uint64
	// Sessions this connection was attached to when they were destroyed,
	// and those that came back from an undo.
	hidden, watching := map[string]bool{}, map[string]uint64{}
	sub := h.api.Events.Subscribe()
	defer sub.Close()
	var seq uint64
	// client.perform and client.action wait on other clients, so they run
	// beside the event loop. Requests behind one wait their turn, except
	// client.reply, which the waiting request may need.
	asyncDone := make(chan responseFrame, 1)
	// lastOrdered is the ID of the last request that runs in order, which
	// client.action reports as ordered_after.
	lastOrdered := ""
	busy := false
	var queued []frame
	handle := func(f frame) bool {
		since := h.api.Events.Tail()
		var result any
		var err error
		// An older client's request is named and upgraded as Rex's API
		// history says, and its response downgraded the same way.
		name := f.Method
		if rev < apihistory.Current() {
			name = h.api.RexRequestName(f.Method, f.Payload)
			if at, ok := apihistory.Since(name); ok && at > rev {
				return out.response(responseFrame{Type: "response", ID: f.ID, Seq: seq, Error: revisionTooLow(f.Method, at, rev)}) == nil
			}
			payload, err := apihistory.Upgrade(rev, name, f.Payload)
			if err != nil {
				return out.response(responseFrame{Type: "response", ID: f.ID, Seq: seq, Error: wireError{"bad_request", err.Error(), 400}}) == nil
			}
			f.Payload = payload
		}
		switch f.Method {
		case "session.bootstrap", "session.attach_all":
			var scope string
			result, scope, err = h.bootstrap(ctx, id, f, func(sid string) {
				attached[sid] = since
				h.api.ClientAttached(id, sid)
				h.peers.attachment(id, sid, true)
			})
			if err == nil {
				allScope, allSince = scope, since
			}
		case "data.connect":
			result, err = h.connectData(id, attached, f.Payload)
		case "client.perform", "client.action":
			busy = true
			snapshot, global := maps.Clone(attached), allScope != ""
			after := ""
			if f.Method == "client.action" {
				after, lastOrdered = lastOrdered, f.ID
			}
			go func() {
				result, err := h.controlCall(ctx, id, f, snapshot, global)
				if r, ok := result.(*server.ActionResult); ok && err == nil {
					r.OrderedAfter = after
				}
				res := responseFrame{Type: "response", ID: f.ID}
				if err != nil {
					res.Error = classify(err)
				} else {
					res.Payload = downgradePayload(rev, name, result)
				}
				asyncDone <- res
			}()
			return true
		default:
			if ordered(f.Method) {
				lastOrdered = f.ID
			}
			result, err = h.controlCall(ctx, id, f, attached, allScope != "")
		}
		res := responseFrame{Type: "response", ID: f.ID, Seq: seq}
		if err != nil {
			res.Error = classify(err)
		} else {
			res.Payload = downgradePayload(rev, name, result)
			if f.Method == "session.attach" || f.Method == "session.detach" {
				var p struct {
					Session string `json:"session_id"`
				}
				_ = json.Unmarshal(f.Payload, &p)
				if f.Method == "session.attach" {
					h.api.ClientAttached(id, p.Session)
				} else {
					h.api.ClientDetached(id, p.Session)
				}
				h.peers.attachment(id, p.Session, f.Method == "session.attach")
				if f.Method == "session.attach" {
					attached[p.Session] = since
				} else {
					delete(attached, p.Session)
					h.revokeData(id, p.Session, false)
				}
			}
		}
		return out.response(res) == nil
	}
	for {
		for _, event := range sub.Take() {
			if event.Kind == "session.created" && hidden[event.Session] {
				// An undone destroy brings the session back. Like Rex, its
				// events reach this connection again, though it stays
				// detached.
				delete(hidden, event.Session)
				watching[event.Session] = event.Seq
			}
			start, ok := attached[event.Session]
			watched, seen := watching[event.Session]
			explicit := ok && event.Seq > start || seen && event.Seq > watched
			global := allScope != "" && event.Seq > allSince && (allScope == "all" || !strings.HasPrefix(event.Kind, "terminal.") && (event.Session != "" || !strings.HasPrefix(event.Kind, "client.")))
			// Every connected client hears that the host list changed, that
			// the configuration file was reloaded, and requests made of it.
			global = global || event.Kind == "hosts.changed" || event.Kind == "config.keymap_changed"
			if event.Kind == "client.request" {
				var target struct {
					Target string `json:"target"`
				}
				_ = json.Unmarshal(event.Payload, &target)
				explicit, global = target.Target == id, false
			}
			if (!explicit && !global) || event.Kind == "session.created" && !global {
				continue
			}
			if event.Kind == "terminal.clipboard_written" {
				event.Payload = h.api.RexClipboardEvent(event.Session, event.Block, event.Payload)
			}
			payload := eventFrame(event)
			if payload == nil {
				continue
			}
			if event.Kind == "session.deleted" && (ok || seen) {
				delete(attached, event.Session)
				delete(watching, event.Session)
				h.api.ClientDetached(id, event.Session)
				// The server announced the session's clients leaving.
				h.peers.forget(id, event.Session)
				h.revokeData(id, event.Session, true)
				hidden[event.Session] = true
			}
			// An older client never receives an event added after its
			// revision, and gets the others in its revision's shapes.
			if payload = downgradeEvent(rev, payload); payload == nil {
				continue
			}
			seq++
			if err := out.event(seq, payload); err != nil {
				if errors.Is(err, errEventBacklog) {
					_ = c.Close(websocket.StatusPolicyViolation, "event backlog exceeded")
				}
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-sub.Wake():
			continue
		case res := <-asyncDone:
			// A client.perform or client.action finished. Requests that
			// arrived behind it run now, in order.
			busy = false
			res.Seq = seq
			if out.response(res) != nil {
				return
			}
			for !busy && len(queued) > 0 {
				f := queued[0]
				queued = queued[1:]
				if !handle(f) {
					return
				}
			}
		case f, ok := <-requests:
			if !ok {
				return
			}
			if f.Type != "request" || f.ID == "" || f.Method == "" {
				_ = c.Close(websocket.StatusProtocolError, "invalid control request")
				return
			}
			// A reply runs at once: the request waiting for it holds the line.
			if busy && f.Method != "client.reply" {
				queued = append(queued, f)
				continue
			}
			if !handle(f) {
				return
			}
		}
	}
}

// localMethods are the methods answered only on the server's own socket.
var localMethods = map[string]bool{
	"server.apple.grant_file_access": true, "server.apple.privacy_status": true, "server.config_reload": true,
	"server.pairing.close": true, "server.pairing.confirm": true, "server.pairing.open": true, "server.pairing.reject": true, "server.pairing.remove": true,
	"server.stop": true, "server.tailscale.disable": true, "server.tailscale.enable": true, "server.tailscale.login": true, "server.tailscale.logout": true, "server.tailscale.rename": true,
}

// localOnly refuses a local method to a caller elsewhere.
type localOnly string

func (e localOnly) Error() string {
	return fmt.Sprintf("method %q requires the local Unix socket", string(e))
}
func (localOnly) StatusCode() int { return 403 }
func (localOnly) Code() string    { return "internal" }

func (h *Handler) call(ctx context.Context, id string, f frame) (any, error) {
	if localMethods[f.Method] && !h.peers.local(id) && !viaLoginServer(h.peers.principal(id)) {
		return nil, localOnly(f.Method)
	}
	switch f.Method {
	case "help.all":
		return server.RexHelpAll(f.Payload)
	case "session.list_clients", "client.list":
		clients, q, err := h.peers.list(f.Method, f.Payload)
		if err != nil {
			return nil, err
		}
		if q.Attached {
			h.api.RecordRexFocus(q.Session)
		}
		clients = append(clients, h.api.HTTPClients(q)...)
		server.SortClients(clients)
		return server.ClientList{Clients: clients, Attached: q.Attached}, nil
	case "client.inspect":
		client, err := h.peers.inspect(f.Payload)
		if err != nil {
			return nil, err
		}
		// The actions the client declared in its latest client.keymap.
		out := struct {
			Client  server.ClientJSON `json:"client"`
			Actions any               `json:"actions,omitempty"`
		}{Client: client}
		if actions := h.api.RexActions(client["client_id"].(string)); len(actions) > 0 {
			out.Actions = actions
		}
		return out, nil
	case "client.set_label":
		return h.peers.setLabel(id, f.Payload)
	case "server.stop":
		return h.stopServer(id, f.Payload)
	case "target.complete":
		ctx = server.WithRexPeers(ctx, h.peers.completion())
		return h.api.RexCall(server.WithDataClient(ctx, id), id, f.Method, f.Payload)
	case "focus_history.reverse":
		return h.api.RexReverse(server.WithDataClient(ctx, id), f.Payload, func(sid string) bool {
			_, ok := h.peers.attachedTo(id, sid)
			return ok
		})
	case "server.status":
		if err := server.RexNetapiDecode(f.Method, f.Payload, &apitypes.ServerStatusInput{}); err != nil {
			return nil, err
		}
		return h.serverStatus(ctx, id), nil
	case "server.whoami":
		if err := server.RexNetapiDecode(f.Method, f.Payload, &apitypes.ServerWhoamiInput{}); err != nil {
			return nil, err
		}
		return h.whoami(id), nil
	default:
		return h.api.RexCall(server.WithDataClient(ctx, id), id, f.Method, f.Payload)
	}
}

// serverStatusResult is server.status's result, its keys in Rex's order.
type serverStatusResult struct {
	PID          int              `json:"pid"`
	InstanceID   string           `json:"instance_id"`
	HostID       string           `json:"host_id,omitempty"`
	StartedAt    any              `json:"started_at"`
	ExitEmpty    bool             `json:"exit_empty"`
	SessionCount int              `json:"session_count"`
	Tailscale    any              `json:"tailscale"`
	Pairing      any              `json:"pairing,omitempty"`
	APIRevision  int              `json:"api_revision"`
	Config       any              `json:"config"`
	Listeners    []listenerStatus `json:"listeners"`
}

// listenerStatus is one listener in server.status, its keys in Rex's order.
type listenerStatus struct {
	Endpoint  any `json:"endpoint"`
	Addresses any `json:"addresses"`
	Transport any `json:"transport"`
	Admission any `json:"admission"`
	Primary   any `json:"primary"`
}

func (h *Handler) serverStatus(ctx context.Context, id string) serverStatusResult {
	listeners := h.Listeners
	if listeners == nil {
		listeners = []obj{{"endpoint": endpoint.SocketURL(h.endpoint), "addresses": []string{h.endpoint}, "transport": localTransport, "admission": "peer_credentials", "primary": true}}
	}
	st := serverStatusResult{PID: os.Getpid(), InstanceID: h.instance, HostID: h.api.RexHostID, StartedAt: h.started, ExitEmpty: h.ExitEmpty, SessionCount: h.api.SessionCount(), Tailscale: h.api.TailscaleStatus(ctx), APIRevision: apihistory.Current(), Config: h.api.ConfigStatus()}
	for _, l := range listeners {
		st.Listeners = append(st.Listeners, listenerStatus{l["endpoint"], l["addresses"], l["transport"], l["admission"], l["primary"]})
	}
	// Only the owner's socket sees pairing, and never the link.
	if p := h.api.PairingStatus(); p != nil && h.peers.local(id) {
		st.Pairing = p
	}
	return st
}

// whoami answers server.whoami: the caller's principal and, on the owner's
// own socket or for a device paired with the server, the account name.
func (h *Handler) whoami(id string) any {
	res := struct {
		Principal any    `json:"principal"`
		Account   string `json:"account,omitempty"`
	}{Principal: h.peers.principal(id)}
	if h.peers.local(id) || viaLoginServer(res.Principal) || pairedDevice(res.Principal) {
		if u, err := user.Current(); err == nil {
			res.Account = u.Username
		}
	}
	return res
}

// viaLoginServer reports a principal that the login server forwarded, which
// acts as this server's account whoever the caller is, as on Rex.
func viaLoginServer(p any) bool {
	m, ok := p.(obj)
	if !ok {
		return false
	}
	path, _ := m["path"].([]any)
	return slices.Contains(path, any("login-server"))
}

// PairedDevice is the principal of a device that came in through the
// pairing tunnel under the name display.
func PairedDevice(display string) any {
	return rexPrincipal{Kind: "paired_device", Transport: "pairing", Display: display}
}

// pairedDevice reports a device that came in through the pairing tunnel,
// which acts as this server's account, as on Rex.
func pairedDevice(p any) bool {
	r, ok := p.(rexPrincipal)
	return ok && r.Kind == "paired_device"
}

// stopServer answers server.stop. Stop runs after stopLinger, so the reply
// goes out and open connections keep being answered until then.
func (h *Handler) stopServer(caller string, raw json.RawMessage) (any, error) {
	if h.Stop == nil {
		return nil, errors.New("the server has no process of its own")
	}
	var p apitypes.ServerStopInput
	if err := server.RexNetapiDecode("server.stop", raw, &p); err != nil {
		return nil, err
	}
	// A server already stopping answers another stop at once, as Rex does.
	if h.stopping.Load() {
		return obj{}, nil
	}
	h.peers.mu.Lock()
	other := h.peers.connectedLocked(caller)
	h.peers.mu.Unlock()
	other += h.api.HTTPClientCount("")
	var parts []string
	if n := h.api.SessionCount(); n != 0 {
		parts = append(parts, fmt.Sprintf("%d session%s", n, plural(n)))
	}
	if other != 0 {
		parts = append(parts, fmt.Sprintf("%d other client connection%s", other, plural(other)))
	}
	if p.IfIdle && len(parts) > 0 {
		return nil, conflict("the server has " + strings.Join(parts, " and "))
	}
	h.stopCaller.Store(caller)
	h.stopping.Store(true)
	// Rex keeps answering the connections it has until the caller leaves,
	// for a second at most, then exits.
	time.AfterFunc(stopLinger, h.stopNow)
	return obj{}, nil
}

// stopNow stops the server, once.
func (h *Handler) stopNow() { h.stopOnce.Do(h.Stop) }

// stopLinger is how long at most a stopping server keeps serving its
// connections.
const stopLinger = time.Second

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// serverEvent keeps Rex's member order, type before payload.
type serverEvent struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// blockEvent is a block's event inside a session event, in Rex's member
// order.
type blockEvent struct {
	BlockID string `json:"block_id"`
	Creator string `json:"creator_name"`
	Name    string `json:"name"`
	Payload any    `json:"payload"`
}

// sessionEvent wraps a session's event inside the session_event payload,
// in Rex's member order.
type sessionEvent struct {
	Session string      `json:"session_id"`
	Event   serverEvent `json:"event"`
}

func eventFrame(e events.Event) any {
	var name string
	var data any
	switch e.Kind {
	case "client.joined", "client.left", "client.changed":
		return serverEvent{strings.Replace(e.Kind, ".", "_", 1), e.Payload}
	case "client.connected", "client.disconnected", "client.connection_changed":
		name = strings.Replace(e.Kind, ".", "_", 1)
		data = e.Payload
	case "session.created":
		b, _ := json.Marshal(obj{"session": e.Payload})
		return serverEvent{"session_created", b}
	case "session.moved":
		return serverEvent{"session_moved", e.Payload}
	case "config.keymap_changed":
		return serverEvent{"keymap_changed", e.Payload}
	case "client.performed":
		return serverEvent{"client_performed", e.Payload}
	case "client.request":
		var req struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(e.Payload, &req) != nil {
			return nil
		}
		return serverEvent{req.Type, req.Payload}
	case "hosts.changed":
		return serverEvent{"hosts_changed", e.Payload}
	case "tailscale.status_changed":
		return serverEvent{"tailscale_status_changed", e.Payload}
	case "session.deleted":
		return serverEvent{"session_destroyed", e.Payload}
	case "tunnel.connection_requested":
		name = "block_event"
		data = blockEvent{e.Block, "com.superlogical.tunnel", "connection_requested", e.Payload}
	case "onboarding.step_changed":
		name = "block_event"
		data = blockEvent{e.Block, "com.superlogical.onboarding", "step_changed", e.Payload}
	case "terminal.child_exited", "terminal.title_changed", "terminal.program_status_changed", "terminal.clipboard_written",
		"terminal.bell", "terminal.pwd_changed", "terminal.desktop_notification", "terminal.progress_report",
		"terminal.program_status_removed", "terminal.size_changed", "terminal.process_changed", "terminal.ports_changed", "terminal.program_resume_changed",
		"terminal.selection_copied", "terminal.url_clicked":
		name = "block_event"
		var payload any = e.Payload
		if e.Kind == "terminal.bell" {
			payload = struct{}{}
		}
		if e.Kind == "terminal.child_exited" {
			var exit struct {
				Code  int    `json:"process_exit_code"`
				Error string `json:"error"`
			}
			if err := json.Unmarshal(e.Payload, &exit); err != nil {
				return nil
			}
			// Rex sends exit_code before error.
			payload = struct {
				Code  int    `json:"exit_code"`
				Error string `json:"error,omitempty"`
			}{exit.Code, exit.Error}
		}
		data = blockEvent{e.Block, "com.superlogical.terminal", strings.TrimPrefix(e.Kind, "terminal."), payload}
	case "block.created":
		name = "block_created"
		data = obj{"block_id": e.Block}
	case "block.deleted":
		name = "block_closed"
		data = obj{"block_id": e.Block}
	case "block.owner_changed":
		name = "block_owner_changed"
		data = e.Payload
	case "window.created", "window.deleted":
		if e.Kind == "window.created" {
			name = "window_created"
		} else {
			name = "window_closed"
		}
		data = e.Payload
	case "session.view_changed", "session.label_changed", "window.label_changed", "active_window.changed":
		name = strings.Replace(e.Kind, ".", "_", 1)
		data = e.Payload
	default:
		return nil
	}
	b, err := json.Marshal(data)
	if err != nil {
		return nil
	}
	inner, err := json.Marshal(sessionEvent{e.Session, serverEvent{name, b}})
	if err != nil {
		return nil
	}
	return serverEvent{"session_event", inner}
}

// ordered reports the methods a connection runs one at a time, in order:
// keys, actions, block events, and those that change focus or the layout.
func ordered(method string) bool {
	switch method {
	case "client.key", "client.action", "block.event", "block.close", "session.swap_blocks", "session.zoom_block",
		"session.float_block", "session.detach_block", "session.raise_layer", "session.lower_layer", "session.set_layer_state",
		"session.transfer_window", "session.destroy", "session.own_block", "session.disown_block":
		return true
	case "session.new_block":
		return false
	}
	for _, p := range []string{"session.focus_", "session.new_", "session.close_", "session.move_", "session.resize_"} {
		if strings.HasPrefix(method, p) {
			return true
		}
	}
	return false
}

// InUseError is a listener's endpoint that another server answers on.
type InUseError struct{ Endpoint string }

func (e *InUseError) Error() string { return "server endpoint is already in use at " + e.Endpoint }
