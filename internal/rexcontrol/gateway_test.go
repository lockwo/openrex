package rexcontrol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/lockwo/openrex/internal/server"
)

// A paired browser reaching the control stream through the HTTP gateway is
// a paired device there, refused the owner's methods, and its streams end
// when its request does, as when the owner removes the device.
func TestGatewayPairedDevice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s := server.New()
	defer s.Close()
	h := New(ctx, s, nil)
	var stopped atomic.Bool
	h.Stop = func() { stopped.Store(true) }
	// removals stands in for pairing.ServeDevice: each request's context
	// ends when the device is removed.
	removed, remove := context.WithCancel(ctx)
	defer remove()
	gw := h.Gateway(func(*http.Request) (any, error) { return PairedDevice("Phone"), nil })
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc, done := context.WithCancel(r.Context())
		defer done()
		stop := context.AfterFunc(removed, done)
		defer stop()
		gw.ServeHTTP(w, r.WithContext(rc))
	}))
	defer ts.Close()
	base := "ws" + strings.TrimPrefix(ts.URL, "http")

	c, _, err := websocket.Dial(ctx, base+"/api/control", &websocket.DialOptions{Subprotocols: []string{protocol}})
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
	rpc := func(method string) (obj, wireError) {
		if err := wsjson.Write(ctx, c, obj{"type": "request", "id": "1", "method": method, "payload": obj{}}); err != nil {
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
	who, we := rpc("server.whoami")
	if p, _ := who["principal"].(map[string]any); we.Code != "" || p["kind"] != "paired_device" {
		t.Errorf("whoami: %v %+v", who, we)
	}
	for _, m := range []string{"server.stop", "server.pairing.remove", "server.pairing.open", "server.config_reload"} {
		if _, we := rpc(m); we.Status != 403 {
			t.Errorf("%s by a paired device: %+v", m, we)
		}
	}
	if stopped.Load() {
		t.Fatal("a paired device stopped the server")
	}

	data, _, err := websocket.Dial(ctx, base+"/api/data", &websocket.DialOptions{Subprotocols: []string{"rex.data.v1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer data.CloseNow()

	remove()
	for name, conn := range map[string]*websocket.Conn{"control": c, "data": data} {
		rctx, done := context.WithTimeout(ctx, 5*time.Second)
		_, _, err := conn.Read(rctx)
		if err == nil || rctx.Err() != nil {
			t.Errorf("%s stream after the device was removed: %v", name, err)
		}
		done()
	}
}
