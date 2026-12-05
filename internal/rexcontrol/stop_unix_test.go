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

// As on Rex, a server that is asked to stop keeps answering until the
// caller leaves, then stops at once, and stops after stopLinger when the
// caller stays.
func TestStopWhenCallerLeaves(t *testing.T) {
	for _, leave := range []bool{true, false} {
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
		s := server.New()
		h := New(ctx, s, ln)
		stopped := make(chan time.Time, 2)
		h.Stop = func() { stopped <- time.Now() }
		srv := http.Server{Handler: h}
		go srv.Serve(ln)
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", path)
		}}
		c, _, err := websocket.Dial(ctx, "ws://rex/api/control", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{protocol}})
		if err != nil {
			t.Fatal(err)
		}
		var m obj
		if err := wsjson.Write(ctx, c, obj{"type": "hello", "api_revision": 31}); err != nil || wsjson.Read(ctx, c, &m) != nil {
			t.Fatal("hello", err)
		}
		if err := wsjson.Write(ctx, c, obj{"type": "request", "id": "1", "method": "server.stop", "payload": obj{}}); err != nil {
			t.Fatal(err)
		}
		if err := wsjson.Read(ctx, c, &m); err != nil || m["type"] != "response" || m["error"] != nil {
			t.Fatalf("stop reply %v, %v", m, err)
		}
		asked := time.Now()
		if leave {
			c.Close(websocket.StatusNormalClosure, "")
		}
		var at time.Time
		select {
		case at = <-stopped:
		case <-ctx.Done():
			t.Fatal("never stopped")
		}
		took := at.Sub(asked)
		if leave && took > stopLinger/2 || !leave && took < stopLinger*9/10 {
			t.Errorf("caller leaves %v: stopped after %v", leave, took)
		}
		c.CloseNow()
		time.Sleep(stopLinger + 100*time.Millisecond)
		if len(stopped) != 0 {
			t.Errorf("caller leaves %v: stopped twice", leave)
		}
		srv.Close()
		tr.CloseIdleConnections()
		s.Close()
		cancel()
	}
}
