package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"time"

	"github.com/coder/websocket"
)

// helloCases are hellos, valid and not, that probe how a server negotiates
// the API revision and refuses what it can't serve.
var helloCases = []string{
	`{"type":"hello"}`,
	`{"type":"hello","api_revision":0}`,
	`{"type":"hello","api_revision":1}`,
	`{"type":"hello","api_revision":24}`,
	`{"type":"hello","api_revision":31}`,
	`{"type":"hello","api_revision":32}`,
	`{"type":"hello","api_revision":4294967295}`,
	`{"type":"hello","api_revision":24,"api_min_revision":30}`,
	`{"type":"hello","api_revision":5,"api_min_revision":10}`,
	`{"type":"hello","api_revision":20,"api_min_revision":32}`,
	`{"type":"hello","api_revision":40,"api_min_revision":31}`,
	`{"type":"hello","api_revision":40,"api_min_revision":32}`,
	`{"type":"hello","api_revision":40,"api_min_revision":50}`,
	`{"type":"hello","api_revision":40,"api_min_revision":4294967295}`,
	`{"type":"hello","api_revision":40,"api_min_revision":4294967296}`,
	`{"type":"hello","api_revision":31,"api_min_revision":31}`,
	`{"type":"hello","api_revision":-1}`,
	`{"type":"hello","api_revision":"24"}`,
	`{"type":"hello","api_revision":1.5}`,
	`{"type":"hello","api_revision":24e0}`,
	`{"type":"hello","api_revision":null}`,
	`{"type":"hello","api_revision":true}`,
	`{"type":"hello","api_revision":4294967296}`,
	`{"type":"hello","api_revision":18446744073709551615}`,
	`{"type":"hello","api_min_revision":-3}`,
	`{"type":"hello","api_revision":24,"api_min_revision":"x"}`,
	`{"api_revision":"x","type":"hello"}`,
	`{"type":"hello","api_revision":"x","api_revision":25}`,
	`{"type":"hello","api_revision":24,"api_revision":25}`,
	`{"type":"hello","client":5,"api_revision":24}`,
	`{"type":"hello","api_revision":24,"reconnect_token":5}`,
	`{"type":"hello","api_revision":24,"bogus":1}`,
	`{"type":"hello","api_revision":24}  `,
	`{"type":"hello","api_revision":24}{}`,
	`{"api_revision":24}`,
	`{"type":"Hello","api_revision":24}`,
	`{"type":5,"api_revision":24}`,
	`{"type":"request"}`,
	`[]`,
	`nope`,
}

var welcomeIDs = regexp.MustCompile(`"id":"client:[^"]*","reconnect_token":"[^"]*"`)

// hello sends one raw hello and returns the server's first message, or how
// it closed the connection.
func hello(socket, msg string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
	ws, _, err := websocket.Dial(ctx, "ws://rex/api/control", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{"rex.control.v1"}})
	if err != nil {
		return "dial failed: " + err.Error()
	}
	defer ws.CloseNow()
	if err = ws.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
		return "write failed"
	}
	_, b, err := ws.Read(ctx)
	if err != nil {
		var ce websocket.CloseError
		if errors.As(err, &ce) {
			return fmt.Sprintf("close %d %q", ce.Code, ce.Reason)
		}
		return "closed without a close frame"
	}
	return welcomeIDs.ReplaceAllString(string(b), `"id":"$$client","reconnect_token":"$$token"`)
}

// handshakes sends every hello case to both servers and reports each
// difference. It returns how many there were.
func handshakes(sides []*side) int {
	diffs := 0
	for _, h := range helloCases {
		ref, ore := hello(sides[0].socket, h), hello(sides[1].socket, h)
		if ref != ore {
			diffs++
			fmt.Printf("=== hello %s\n--- reference\n%s\n--- openrex\n%s\n", h, ref, ore)
		}
	}
	return diffs
}
