//go:build darwin || linux || freebsd

package rexcontrol

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/lockwo/openrex/internal/server"
)

// A session-scoped call reports a missing session before it checks whether
// the connection is attached, with the revision-31 messages.
func TestControlCallAttachmentGate(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s")
	ln, err := ListenLocal(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s := server.New()
	defer s.Close()
	h := New(ctx, s, ln)
	srv := http.Server{Handler: h}
	go srv.Serve(ln)
	defer srv.Close()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path)
	}}
	defer tr.CloseIdleConnections()
	c, _, err := websocket.Dial(ctx, "ws://rex/api/control", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{protocol}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if err := wsjson.Write(ctx, c, obj{"type": "hello", "api_revision": 31}); err != nil {
		t.Fatal(err)
	}
	var welcome obj
	if err := wsjson.Read(ctx, c, &welcome); err != nil {
		t.Fatal(err)
	}
	rpc := func(method string, p obj) (obj, wireError) {
		if err := wsjson.Write(ctx, c, obj{"type": "request", "id": "1", "method": method, "payload": p}); err != nil {
			t.Fatal(err)
		}
		for {
			var m struct {
				Type    string
				Error   wireError
				Payload obj
			}
			if err := wsjson.Read(ctx, c, &m); err != nil {
				t.Fatal(err)
			}
			if m.Type == "response" {
				return m.Payload, m.Error
			}
		}
	}
	missing := "session:00000000-0000-0000-0000-000000000001"
	for _, method := range []string{"session.view", "session.focus_next_pane", "session.set_label", "session.help", "session.move", "focus_history.reverse"} {
		p := obj{"session_id": missing}
		if method == "session.set_label" {
			p["label"] = "x"
		}
		_, we := rpc(method, p)
		if we.Code != "session_not_found" || we.Status != 404 || we.Message != "session "+missing+" not found" {
			t.Errorf("%s missing session: %+v", method, we)
		}
	}
	v, we := rpc("session.create", obj{"label": "work"})
	if we.Code != "" {
		t.Fatal(we)
	}
	sid := v["session_id"].(string)
	for _, method := range []string{"session.view", "session.focus_next_pane", "session.help", "session.move"} {
		_, we := rpc(method, obj{"session_id": sid})
		if we.Code != "conflict" || we.Status != 409 || we.Message != "stream is not attached to session "+sid {
			t.Errorf("%s unattached: %+v", method, we)
		}
	}
	if _, we := rpc("focus_history.reverse", obj{"session_id": sid}); we.Code != "conflict" || we.Message != "stream is not attached to session "+sid {
		t.Errorf("reverse unattached: %+v", we)
	}
	// Attached callers reach the methods.
	if _, we := rpc("session.attach", obj{"session_id": sid}); we.Code != "" {
		t.Fatal(we)
	}
	if _, we := rpc("session.move", obj{"session_id": sid}); we.Code != "" {
		t.Errorf("move attached: %+v", we)
	}
}
