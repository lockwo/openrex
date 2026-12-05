//go:build darwin || linux || freebsd

package rexcontrol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/lockwo/openrex/internal/server"
)

type lifecycleServer struct {
	t    *testing.T
	ctx  context.Context
	s    *server.Server
	h    *Handler
	path string
}

func startLifecycle(t *testing.T, setup func(*Handler)) *lifecycleServer {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s")
	ln, err := ListenLocal(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	s := server.New()
	t.Cleanup(func() { s.Close() })
	h := New(ctx, s, ln)
	if setup != nil {
		setup(h)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return &lifecycleServer{t, ctx, s, h, path}
}

type lifecycleClient struct {
	*websocket.Conn
	id, token string
	resumed   bool
}

func (l *lifecycleServer) connect(token string) *lifecycleClient {
	t := l.t
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", l.path)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	c, _, err := websocket.Dial(l.ctx, "ws://rex/api/control", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{protocol}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	c.SetReadLimit(4 << 20)
	hello := obj{"type": "hello", "api_revision": 31, "client": obj{"kind": "app", "platform": "other", "name": "test", "version": "1"}}
	if token != "" {
		hello["reconnect_token"] = token
	}
	if err := wsjson.Write(l.ctx, c, hello); err != nil {
		t.Fatal(err)
	}
	var w struct {
		Client struct {
			ID      string `json:"id"`
			Token   string `json:"reconnect_token"`
			Resumed bool   `json:"resumed"`
		} `json:"client"`
	}
	if err := wsjson.Read(l.ctx, c, &w); err != nil {
		t.Fatal(err)
	}
	return &lifecycleClient{c, w.Client.ID, w.Client.Token, w.Client.Resumed}
}

func (c *lifecycleClient) request(ctx context.Context, id, method string, p obj) error {
	return wsjson.Write(ctx, c.Conn, obj{"type": "request", "id": id, "method": method, "payload": p})
}

// call sends a request and reads until its response, skipping events.
func (c *lifecycleClient) call(t *testing.T, ctx context.Context, method string, p obj) json.RawMessage {
	t.Helper()
	if err := c.request(ctx, "call", method, p); err != nil {
		t.Fatal(err)
	}
	for {
		var m struct {
			Type    string
			ID      string
			Payload json.RawMessage
		}
		if err := wsjson.Read(ctx, c.Conn, &m); err != nil {
			t.Fatal(err)
		}
		if m.Type == "response" && m.ID == "call" {
			return m.Payload
		}
	}
}

// A client that falls behind keeps every event until its backlog passes
// 8 MiB, as on Rex, however many events that is.
func TestControlEventsWaitForSlowClient(t *testing.T) {
	l := startLifecycle(t, nil)
	c := l.connect("")
	c.call(t, l.ctx, "session.attach_all", obj{"event_scope": "all"})
	const n = 3000
	for i := range n {
		l.s.Events.Emit("hosts.changed", "", "", obj{"n": i, "pad": strings.Repeat("x", 200)})
	}
	// The client reads nothing for a while, as a busy one may.
	time.Sleep(time.Second)
	ctx, cancel := context.WithTimeout(l.ctx, 20*time.Second)
	defer cancel()
	for want := 1; want <= n; want++ {
		var m struct {
			Type    string
			Seq     int
			Payload struct {
				Payload struct{ N int }
			}
		}
		if err := wsjson.Read(ctx, c.Conn, &m); err != nil {
			t.Fatalf("event %d: %v", want, err)
		}
		if m.Type != "event" || m.Seq != want || m.Payload.Payload.N != want-1 {
			t.Fatalf("got %+v, want event %d", m, want)
		}
	}
}

// A client whose queued events pass 8 MiB is closed with 1008 and event
// backlog exceeded, and leaves the server at once, as on Rex.
func TestControlEventBacklogExceeded(t *testing.T) {
	l := startLifecycle(t, nil)
	c := l.connect("")
	c.call(t, l.ctx, "session.attach_all", obj{"event_scope": "all"})
	pad := strings.Repeat("x", 64<<10)
	for i := range 400 {
		l.s.Events.Emit("hosts.changed", "", "", obj{"n": i, "pad": pad})
	}
	ctx, cancel := context.WithTimeout(l.ctx, 20*time.Second)
	defer cancel()
	for {
		_, _, err := c.Read(ctx)
		if err == nil {
			continue
		}
		var ce websocket.CloseError
		if !errors.As(err, &ce) || ce.Code != websocket.StatusPolicyViolation || ce.Reason != "event backlog exceeded" {
			t.Fatalf("got %v, want 1008 event backlog exceeded", err)
		}
		break
	}
	watcher := l.connect("")
	deadline := time.Now().Add(10 * time.Second)
	for {
		var list struct {
			Clients []struct {
				ID string `json:"client_id"`
			} `json:"clients"`
		}
		_ = json.Unmarshal(watcher.call(t, l.ctx, "client.list", obj{}), &list)
		gone := true
		for _, x := range list.Clients {
			gone = gone && x.ID != c.id
		}
		if gone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the client is still listed")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The token of a client that left this way resumes nothing.
	if again := l.connect(c.token); again.resumed {
		t.Fatal("a client closed for its backlog resumed")
	}
}

func TestOutboxBacklogLimit(t *testing.T) {
	o := newOutbox()
	if err := o.push(outFrame{b: []byte("x"), counted: eventBacklogLimit - 10}); err != nil {
		t.Fatal(err)
	}
	if err := o.push(outFrame{b: []byte("x"), counted: 10}); err != nil {
		t.Fatalf("exactly the limit: %v", err)
	}
	if err := o.response(responseFrame{Type: "response", ID: "1"}); err != nil {
		t.Fatalf("a response is not part of the backlog: %v", err)
	}
	if err := o.push(outFrame{b: []byte("x"), counted: 1}); !errors.Is(err, errEventBacklog) {
		t.Fatalf("past the limit: %v", err)
	}
}

// A client that stops answering pings is closed with 1001 and keepalive
// timeout after 3 of them, and the server keeps it for a resume.
func TestControlKeepaliveTimeout(t *testing.T) {
	l := startLifecycle(t, func(h *Handler) { h.pingInterval, h.pingTimeout = 100*time.Millisecond, 100*time.Millisecond })
	c := l.connect("")
	c.call(t, l.ctx, "session.attach_all", obj{"event_scope": "all"})
	// Pongs go out only while the client reads.
	time.Sleep(time.Second)
	ctx, cancel := context.WithTimeout(l.ctx, 10*time.Second)
	defer cancel()
	_, _, err := c.Read(ctx)
	var ce websocket.CloseError
	if !errors.As(err, &ce) || ce.Code != websocket.StatusGoingAway || ce.Reason != "keepalive timeout" {
		t.Fatalf("got %v, want 1001 keepalive timeout", err)
	}
	if again := l.connect(c.token); !again.resumed || again.id != c.id {
		t.Fatalf("resumed %v as %s, want %s", again.resumed, again.id, c.id)
	}
}

// A ping that goes unanswered while the client is sending doesn't count.
func TestControlKeepaliveBusyClient(t *testing.T) {
	l := startLifecycle(t, func(h *Handler) { h.pingInterval, h.pingTimeout = 100*time.Millisecond, 100*time.Millisecond })
	c := l.connect("")
	for i := range 40 {
		if err := c.request(l.ctx, "busy", "server.whoami", obj{}); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(l.ctx, 300*time.Millisecond)
	defer cancel()
	for n := range 40 {
		if _, _, err := c.Read(ctx); err != nil {
			t.Fatalf("response %d: %v", n, err)
		}
	}
}

// A data ticket and a RESUME token redeem only on a connection from the
// principal they were issued to, as on Rex: from another principal they
// get REJECT 0x01.
func TestDataTicketPrincipalBinding(t *testing.T) {
	l := startLifecycle(t, nil)
	// Callers the ticket was not issued to: an anonymous caller, and a
	// paired browser device, each served as Rex serves them.
	serve := func(h http.Handler) string {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "s")
		ln, err := ListenLocal(path)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h}
		go srv.Serve(ln)
		t.Cleanup(func() { srv.Close() })
		return path
	}
	anonPath := serve(l.h.Admitted(AnonymousAdmit))
	pairedPath := serve(l.h.Gateway(func(r *http.Request) (any, error) {
		return PairedDevice("a-phone"), nil
	}))

	c := l.connect("")
	var created struct {
		Session string `json:"session_id"`
	}
	decode := func(raw json.RawMessage, out any) {
		t.Helper()
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatal(err)
		}
	}
	newSession := obj{"initial_windows": []any{obj{"layout": obj{"block": obj{"flavor": "com.superlogical.terminal.shell", "options": obj{"shell": "none", "login": false, "command": []string{"/bin/cat"}}}}}}}
	decode(c.call(t, l.ctx, "session.create", newSession), &created)
	sid := created.Session
	c.call(t, l.ctx, "session.attach", obj{"session_id": sid})
	var blocks struct {
		Blocks []struct {
			ID string `json:"block_id"`
		} `json:"blocks"`
	}
	decode(c.call(t, l.ctx, "session.list_blocks", obj{"session_id": sid}), &blocks)
	target := obj{"session_id": sid, "block_id": blocks.Blocks[0].ID, "data_ref_id": "terminal", "subprotocol": terminalProtocol}
	ticket := func() []byte {
		t.Helper()
		var v struct {
			Ticket string `json:"ticket"`
		}
		decode(c.call(t, l.ctx, "data.connect", target), &v)
		b, err := base64.RawURLEncoding.DecodeString(v.Ticket)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// dial opens a data connection to the listener at path and sends a
	// handshake.
	dial := func(path string, first []byte) *websocket.Conn {
		t.Helper()
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", path)
		}}
		t.Cleanup(tr.CloseIdleConnections)
		d, _, err := websocket.Dial(l.ctx, "ws://rex/api/data", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{terminalProtocol}, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Write(l.ctx, websocket.MessageBinary, first); err != nil {
			t.Fatal(err)
		}
		return d
	}
	read := func(d *websocket.Conn) []byte {
		t.Helper()
		_, m, err := d.Read(l.ctx)
		if err != nil {
			t.Fatalf("no handshake answer: %v", err)
		}
		return m
	}
	// hello returns the first binary message: a WELCOME or a REJECT.
	hello := func(path string, first []byte) []byte {
		t.Helper()
		d := dial(path, first)
		defer d.CloseNow()
		return read(d)
	}
	welcome := func(m []byte) bool { return len(m) == 32 && m[0] == 0x81 }
	refused := func(m []byte) bool { return len(m) == 2 && m[0] == 0x82 && m[1] == 1 }

	if m := hello(anonPath, append([]byte{1}, ticket()...)); !refused(m) {
		t.Fatalf("anonymous HELLO: %v", m)
	}
	if m := hello(pairedPath, append([]byte{1}, ticket()...)); !refused(m) {
		t.Fatalf("paired-device HELLO: %v", m)
	}
	// A refused HELLO uses up its ticket: the owner gets a new one.
	if m := hello(l.path, append([]byte{1}, ticket()...)); !welcome(m) {
		t.Fatalf("owner HELLO: %v", m)
	}
	time.Sleep(300 * time.Millisecond)
	// The owner's stream takes its initial output, up to the end of the
	// resize, and goes away: a RESUME must count exactly what it got.
	d := dial(l.path, append([]byte{1}, ticket()...))
	w := read(d)
	if !welcome(w) {
		t.Fatalf("owner HELLO: %v", w)
	}
	var got []byte
	for !bytes.HasSuffix(got, []byte("\x1b\\")) {
		got = append(got, read(d)...)
	}
	d.CloseNow()
	resume := binary.LittleEndian.AppendUint64(append([]byte{2}, w[1:17]...), uint64(len(got)))
	time.Sleep(300 * time.Millisecond)
	if m := hello(anonPath, resume); !refused(m) {
		t.Fatalf("anonymous RESUME: %v", m)
	}
	if m := hello(pairedPath, resume); !refused(m) {
		t.Fatalf("paired-device RESUME: %v", m)
	}
	if m := hello(l.path, resume); !welcome(m) {
		t.Fatalf("owner RESUME: %v", m)
	}
}

// A principal's key is who it is, as Rex's Principal.Key: a peer's account
// whatever its process or transport, and one key for every anonymous caller.
func TestPrincipalKey(t *testing.T) {
	same := [][2]any{
		{rexPrincipal{Kind: "peer", Transport: "unix", Display: "uid 501", UID: 501, GID: 20}, rexPrincipal{Kind: "peer", Display: "uid 501", UID: 501, PID: 77}},
		{rexPrincipal{Kind: "anonymous", RemoteAddr: "10.0.0.1:1"}, rexPrincipal{Kind: "anonymous", RemoteAddr: "10.0.0.2:2"}},
		{rexPrincipal{Kind: "tailscale", LoginName: "a@b", Node: "x"}, rexPrincipal{Kind: "tailscale", LoginName: "a@b", Node: "y"}},
	}
	for _, p := range same {
		if principalKey(p[0]) != principalKey(p[1]) {
			t.Errorf("%+v and %+v have keys %q and %q", p[0], p[1], principalKey(p[0]), principalKey(p[1]))
		}
	}
	keys := map[string]bool{}
	for _, p := range []any{
		rexPrincipal{Kind: "peer", UID: 501}, rexPrincipal{Kind: "peer", UID: 0},
		rexPrincipal{Kind: "anonymous"}, rexPrincipal{Kind: "tailscale", LoginName: "a@b"},
		rexPrincipal{Kind: "tailscale", LoginName: "c@d"}, PairedDevice("a-phone"), PairedDevice("a-tablet"),
	} {
		k := principalKey(p)
		if keys[k] {
			t.Errorf("%+v shares key %q", p, k)
		}
		keys[k] = true
	}
}

// As on Rex, a client whose connection was lost is no other connection to
// server.stop --if-idle while it waits to resume, though it still keeps a
// --exit-empty server running.
func TestStopIfIdleSkipsLostClients(t *testing.T) {
	l := startLifecycle(t, func(h *Handler) { h.Stop = func() {} })
	a := l.connect("")
	a.call(t, l.ctx, "session.attach_all", obj{"event_scope": "all"})
	a.CloseNow()
	b := l.connect("")
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(string(b.call(t, l.ctx, "client.list", obj{})), "connection_lost_at") {
		if time.Now().After(deadline) {
			t.Fatal("the dropped client was never listed as lost")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := b.request(l.ctx, "stop", "server.stop", obj{"if_idle": true}); err != nil {
		t.Fatal(err)
	}
	if n := l.s.ClientCount(); n != 2 {
		t.Errorf("ClientCount %d, want 2 with the lost client", n)
	}
	for {
		var m struct {
			Type, ID string
			Error    *struct{ Message string }
		}
		if err := wsjson.Read(l.ctx, b.Conn, &m); err != nil {
			t.Fatal(err)
		}
		if m.Type == "response" && m.ID == "stop" {
			if m.Error != nil {
				t.Fatalf("server.stop --if-idle refused: %s", m.Error.Message)
			}
			return
		}
	}
}

// A stream whose session goes ends as its block's closing does, with 4000,
// as on Rex, even when the session's revocation reaches it first.
func TestStreamOfGoneSession(t *testing.T) {
	l := startLifecycle(t, nil)
	c := l.connect("")
	var created struct {
		Session string `json:"session_id"`
		Windows []struct {
			Blocks []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	raw := c.call(t, l.ctx, "session.create", obj{"initial_windows": []any{obj{"layout": obj{"block": obj{"flavor": "com.superlogical.terminal.shell", "options": obj{"shell": "none", "login": false, "command": []string{"/bin/cat"}}}}}}})
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	sid := created.Session
	c.call(t, l.ctx, "session.attach", obj{"session_id": sid})
	var v struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal(c.call(t, l.ctx, "data.connect", obj{"session_id": sid, "block_id": created.Windows[0].Blocks[0], "data_ref_id": "terminal", "subprotocol": terminalProtocol}), &v); err != nil {
		t.Fatal(err)
	}
	ticket, err := base64.RawURLEncoding.DecodeString(v.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", l.path)
	}}
	defer tr.CloseIdleConnections()
	d, _, err := websocket.Dial(l.ctx, "ws://rex/api/data", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{terminalProtocol}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		t.Fatal(err)
	}
	defer d.CloseNow()
	if err := d.Write(l.ctx, websocket.MessageBinary, append([]byte{1}, ticket...)); err != nil {
		t.Fatal(err)
	}
	if _, m, err := d.Read(l.ctx); err != nil || m[0] != 0x81 {
		t.Fatalf("HELLO: %v %v", m, err)
	}
	// The revocation the control loop makes as it sees session_deleted,
	// before the block's own end reaches the stream.
	l.h.revokeData(c.id, sid, true)
	ctx, cancel := context.WithTimeout(l.ctx, 10*time.Second)
	defer cancel()
	for {
		if _, _, err = d.Read(ctx); err != nil {
			break
		}
	}
	if s := websocket.CloseStatus(err); s != 4000 {
		t.Fatalf("stream ended with %v, want 4000 block closed", err)
	}
}
