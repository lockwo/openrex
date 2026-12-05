//go:build darwin || linux || freebsd

package rexcontrol

import (
	"context"
	"encoding/json"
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

// Every connected client hears hosts_changed, attached or not, with type
// before payload as Rex sends it. A host list that a call leaves unchanged
// sends nothing, and an unsupported store reports not_supported.
func TestHostsChangedReachesEveryClient(t *testing.T) {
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
	srv := http.Server{Handler: New(ctx, s, ln)}
	go srv.Serve(ln)
	defer srv.Close()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path)
	}}
	defer tr.CloseIdleConnections()
	dial := func() *websocket.Conn {
		c, _, err := websocket.Dial(ctx, "ws://rex/api/control", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{protocol}})
		if err != nil {
			t.Fatal(err)
		}
		if err := wsjson.Write(ctx, c, obj{"type": "hello", "api_revision": 31}); err != nil {
			t.Fatal(err)
		}
		var welcome obj
		if err := wsjson.Read(ctx, c, &welcome); err != nil {
			t.Fatal(err)
		}
		return c
	}
	listener, caller := dial(), dial()
	defer listener.CloseNow()
	defer caller.CloseNow()
	rpc := func(method, payload string) (json.RawMessage, wireError) {
		if err := wsjson.Write(ctx, caller, obj{"type": "request", "id": "1", "method": method, "payload": json.RawMessage(payload)}); err != nil {
			t.Fatal(err)
		}
		for {
			var m struct {
				Type    string
				Error   wireError
				Payload json.RawMessage
			}
			if err := wsjson.Read(ctx, caller, &m); err != nil {
				t.Fatal(err)
			}
			if m.Type == "response" {
				return m.Payload, m.Error
			}
		}
	}
	if _, we := rpc("hosts.put", `{"host":{"label":"a","endpoints":["x"]}}`); we.Code != "not_supported" || we.Status != 501 {
		t.Fatalf("hosts without a state directory: %+v", we)
	}
	s.UseHostsDir(dir)
	const host = `{"host":{"id":"host:0199abcd-1234-7abc-8def-0123456789ab","label":"studio","endpoints":["studio.example"]}}`
	res, we := rpc("hosts.put", host)
	if we.Code != "" {
		t.Fatal(we)
	}
	var put struct{ Hash string }
	_ = json.Unmarshal(res, &put)
	rpc("hosts.put", host)
	rpc("hosts.remove", `{"id":"host:0199abcd-1234-7abc-8def-0123456789ab"}`)
	var frames []string
	for len(frames) < 2 {
		_, b, err := listener.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			Type    string
			Payload json.RawMessage
		}
		if json.Unmarshal(b, &m) == nil && m.Type == "event" {
			frames = append(frames, string(m.Payload))
		}
	}
	if want := `{"type":"hosts_changed","payload":{"hash":"` + put.Hash + `"}}`; frames[0] != want {
		t.Fatalf("first event %s, want %s", frames[0], want)
	}
	if !strings.Contains(frames[1], "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945") {
		t.Fatalf("second event %s should carry the empty list's hash", frames[1])
	}
}
