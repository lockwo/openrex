//go:build darwin || linux || freebsd

package rexcontrol

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/lockwo/openrex/internal/server"
)

// As on Rex, an existing socket directory is used whatever its mode, and
// left as it was; a missing one is made private.
func TestListenKeepsExistingDirectory(t *testing.T) {
	// Unix socket paths have short, platform-specific limits.
	dir, err := os.MkdirTemp("/tmp", "orx-dir-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	shared := filepath.Join(dir, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil || os.Chmod(shared, 0o755) != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		dir  string
		want os.FileMode
	}{{shared, 0o755}, {filepath.Join(dir, "new", "rex"), 0o700}} {
		ln, err := ListenLocal(filepath.Join(c.dir, "control"))
		if err != nil {
			t.Fatalf("%s: %v", c.dir, err)
		}
		ln.Close()
		fi, err := os.Stat(c.dir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != c.want {
			t.Errorf("%s: mode %v, want %v", c.dir, fi.Mode().Perm(), c.want)
		}
	}
	if ln, err := ListenLocal("relative.sock"); err == nil {
		ln.Close()
		t.Fatal("accepted a relative address")
	}
}

func TestControlNegotiationAndIsolation(t *testing.T) {
	// Unix socket paths have short, platform-specific limits.
	dir, err := os.MkdirTemp("/tmp", "orx-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "api")
	ln, err := ListenLocal(path)
	if err != nil {
		t.Fatal(err)
	}
	s := server.New()
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := New(ctx, s, ln)
	srv := http.Server{Handler: h}
	go srv.Serve(ln)
	defer srv.Close()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	options := &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{protocol}}
	c, _, err := websocket.Dial(ctx, "ws://rex/api/control", options)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if err := wsjson.Write(ctx, c, obj{"type": "hello", "api_revision": 31}); err != nil {
		t.Fatal(err)
	}
	var welcome struct {
		Type, Protocol string
		Client         struct{ ID string }
	}
	if err := wsjson.Read(ctx, c, &welcome); err != nil || welcome.Protocol != protocol || welcome.Type != "welcome" || welcome.Client.ID == "" {
		t.Fatalf("welcome %+v: %v", welcome, err)
	}
	if err := wsjson.Write(ctx, c, obj{"type": "request", "id": "call", "method": "nonexistent"}); err != nil {
		t.Fatal(err)
	}
	var response struct {
		ID    string
		Error wireError
	}
	if err := wsjson.Read(ctx, c, &response); err != nil || response.ID != "call" || response.Error.Code != "method_not_found" {
		t.Fatalf("response %+v: %v", response, err)
	}
	options.HTTPHeader = http.Header{"Origin": []string{"https://example.com"}}
	bad, resp, err := websocket.Dial(ctx, "ws://rex/api/control", options)
	if err == nil {
		bad.CloseNow()
		t.Fatal("browser origin accepted")
	}
	if resp == nil || resp.StatusCode != 403 {
		t.Fatalf("browser rejection: %v %v", resp, err)
	}
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, httptest.NewRequest("GET", "http://localhost/api/control", nil))
	if recorder.Code != 403 {
		t.Fatal("control accessible off its owner socket", recorder.Code)
	}
}
