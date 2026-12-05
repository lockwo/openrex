package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestParseEndpoints(t *testing.T) {
	for _, tc := range []struct {
		raw, path, account, base string
		probing                  bool
	}{
		{raw: "/tmp/rex.sock", path: "/tmp/rex.sock", base: "http://rex"},
		{raw: "unix:///tmp/a/../rex.sock", path: "/tmp/rex.sock", base: "http://rex"},
		{raw: "http://127.0.0.1:7297", base: "http://127.0.0.1:7297"},
		{raw: "https://bob@box.example:7297/", base: "https://box.example:7297", account: "bob"},
		{raw: "http://box/sub/", base: "http://box/sub"},
		{raw: "bob@box:7297", account: "bob", base: "https://box:7297", probing: true},
		{raw: "studio", base: "https://studio", probing: true},
	} {
		s, err := Parse(tc.raw)
		if err != nil {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		if s.Path != filepath.FromSlash(tc.path) || s.Account != tc.account || s.Bases[0] != tc.base || s.Probing != tc.probing {
			t.Errorf("%s: path %q account %q bases %q probing %v", tc.raw, s.Path, s.Account, s.Bases, s.Probing)
		}
	}
	for raw, want := range map[string]string{
		"unix://bob@/tmp/rex.sock": `server endpoint "unix://bob@/tmp/rex.sock" must not include user information`,
		"unix://rel":               `Unix server endpoint "unix://rel" must not include a host`,
		"ftp://x":                  `unsupported server endpoint scheme "ftp"`,
		"tailnet://x:1":            `"tailnet://x:1" is a listen-only endpoint; a client cannot connect to it`,
		"ssh://-oProxyCommand=x":   "must name a host",
		"ssh://user:pw@box":        "invalid user",
	} {
		var usage *UsageError
		if _, err := Parse(raw); !errors.As(err, &usage) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
	}
}

// A login server learns the account from the rex.as subprotocol, and
// OpenRex's HTTP listener from the bearer credential. A hello without
// client information is how server status introduces itself.
func TestDialAsAccount(t *testing.T) {
	hellos := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Sec-Websocket-Protocol"); got != "rex.control.v1,rex.as.bob" {
			t.Errorf("subprotocols %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer credential" {
			t.Errorf("authorization %q", got)
		}
		if got := r.Header.Get("Sec-Websocket-Extensions"); !strings.HasPrefix(got, "permessage-deflate; client_no_context_takeover; server_no_context_takeover") {
			t.Errorf("extensions %q", got)
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"rex.control.v1"}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		_, b, err := c.Read(r.Context())
		if err != nil {
			return
		}
		hellos <- string(b)
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"welcome","client":{"id":"client:1","reconnect_token":"tok"}}`))
		_, b, err = c.Read(r.Context())
		if err != nil {
			return
		}
		var req struct{ ID string }
		_ = json.Unmarshal(b, &req)
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"response","id":"`+req.ID+`","payload":{"ok":true}}`))
		_, _, _ = c.Read(r.Context())
	}))
	defer srv.Close()
	s, err := Parse(strings.Replace(srv.URL, "http://", "http://bob@", 1))
	if err != nil {
		t.Fatal(err)
	}
	s.Token = "credential"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := s.Open(ctx, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := <-hellos; got != `{"type":"hello","api_revision":31}` {
		t.Fatalf("hello %s", got)
	}
	var res struct{ OK bool }
	if err := c.Call(ctx, "server.status", nil, &res); err != nil || !res.OK || c.ID != "client:1" || c.Token != "tok" {
		t.Fatalf("call: %v %+v", err, c)
	}
}

// A refused upgrade is worded as Rex's CLI words it: a 403 or a gateway
// failure on its own, anything else as the status after the endpoint, each
// with the server's message from its JSON error or its text.
func TestRefusedUpgrade(t *testing.T) {
	for _, tc := range []struct {
		code       int
		body, want string
	}{
		{403, `{"code":"account_not_listed","error":"anonymous callers are not in the account policy"}`, "server refused the connection: anonymous callers are not in the account policy"},
		{403, "plain refusal\n", "server refused the connection: plain refusal"},
		{400, `{"accounts":["alice","bob"],"error":"choose an account: alice, bob"}`, "connecting to Rex server URL: connecting to API control: server returned 400 Bad Request: choose an account: alice, bob"},
		{404, "", "connecting to Rex server URL: connecting to API control: server returned 404 Not Found"},
		{502, `{"code":"c"}`, `the login server or proxy at URL could not reach the Rex server behind it: {"code":"c"} (502 Bad Gateway)`},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte(tc.body))
		}))
		s, err := Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Open(context.Background(), nil, "")
		srv.Close()
		if got := strings.ReplaceAll(fmt.Sprint(err), srv.URL, "URL"); got != tc.want {
			t.Errorf("%d %s:\n got %s\nwant %s", tc.code, tc.body, got, tc.want)
		}
	}
}

// A probed endpoint's bases of one scheme are dialed together, as Rex's
// CLI dials them, yet the first base in order that answers wins, and a
// probe that fails lists every base in turn.
func TestProbeDialsTogetherInOrder(t *testing.T) {
	probe := func(answers ...bool) (*Server, error) {
		var arrived atomic.Int32
		all := make(chan struct{})
		s := &Server{Name: "box", Probing: true}
		for i, answer := range answers {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if int(arrived.Add(1)) == len(answers) {
					close(all)
				}
				select {
				case <-all:
				case <-time.After(5 * time.Second):
					t.Error("the bases were dialed one at a time")
				}
				if !answer {
					http.NotFound(w, r)
					return
				}
				if i == 0 {
					time.Sleep(100 * time.Millisecond) // a later base answers first
				}
				c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"rex.control.v1"}})
				if err != nil {
					return
				}
				defer c.CloseNow()
				_, _, _ = c.Read(context.Background())
			}))
			t.Cleanup(srv.Close)
			s.Bases = append(s.Bases, srv.URL)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ws, err := s.dialWS(ctx, "/api/control", "rex.control.v1")
		if ws != nil {
			ws.CloseNow()
		}
		return s, err
	}
	if s, err := probe(true, true, false); err != nil || s.base != s.Bases[0] {
		t.Errorf("answered at %q of %q: %v", s.base, s.Bases, err)
	}
	s, err := probe(false, false, false)
	var want []string
	for _, base := range s.Bases {
		want = append(want, "probing "+base+": connecting to API control: server returned 404 Not Found: 404 page not found")
	}
	if got := fmt.Sprint(err); got != "connecting to Rex server: "+strings.Join(want, "\n") {
		t.Errorf("got %s", got)
	}
}

func TestPayloadsInRexOrder(t *testing.T) {
	got, err := marshalOrdered(map[string]any{"method": "write", "args": map[string]string{"data": "x"}, "block_id": "b", "session_id": "s", "zz": 1, "aa": 2})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"session_id":"s","block_id":"b","method":"write","args":{"data":"x"},"aa":2,"zz":1}`; string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestSSHCommands(t *testing.T) {
	status := strings.Join(sshStatusArgs("/run/ssh/c0123abcd.0", "ssh://u@box:22", "openrex", "server", "status", "--json"), " ")
	if runtime.GOOS == "windows" {
		if status != "-T -o ControlMaster=no -o ControlPath=none -o ClearAllForwardings=yes -o ForwardAgent=no -o ServerAliveInterval=15 -o ServerAliveCountMax=5 -o BatchMode=yes -- ssh://u@box:22 openrex server status --json" {
			t.Errorf("status %s", status)
		}
	} else if status != `-T -o ControlMaster=auto -o ControlPath="/run/ssh/c0123abcd.0" -o ControlPersist=10 -o ClearAllForwardings=yes -o ForwardAgent=no -o ServerAliveInterval=15 -o ServerAliveCountMax=5 -o BatchMode=yes -- ssh://u@box:22 openrex server status --json` {
		t.Errorf("status %s", status)
	}
	forward := strings.Join(sshForwardArgs("/l.sock", "/r.sock", "ssh://box"), " ")
	if forward != "-N -T -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes -o StreamLocalBindMask=0177 -o ServerAliveInterval=15 -o ServerAliveCountMax=5 -o ControlMaster=no -o ControlPath=none -o BatchMode=yes -L /l.sock:/r.sock -- ssh://box" {
		t.Errorf("forward %s", forward)
	}
}
