// Command configapp is a scripted Rex app client for tests/compare-config.sh.
// It connects to a Rex control socket as an app, sends each REQUEST, and
// prints the responses and the prompt and call events it receives, one JSON
// line each, with frame sequence numbers left out. A REQUEST of the form
// await:ID sends nothing and holds the requests after it until the response
// to request ID has come. It answers client_prompt_requested with -prompt
// and client_call_requested with -call: a JSON result, "error:CODE" for an
// error, or "" to leave it unanswered.
//
//	configapp -socket PATH [-prompt RESULT] [-call RESULT] [-for DURATION] [REQUEST...]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coder/websocket"
)

func main() {
	socket := flag.String("socket", "", "Rex control socket")
	prompt := flag.String("prompt", "", "answer to client_prompt_requested")
	call := flag.String("call", "", "answer to client_call_requested")
	wait := flag.Duration("for", 5*time.Second, "how long to listen")
	ready := flag.String("ready", "", "file to create once the server has welcomed the app")
	flag.Parse()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", *socket)
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), *wait)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws://rex/api/control", &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{"rex.control.v1"}})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer c.CloseNow()
	send := func(s string) { _ = c.Write(ctx, websocket.MessageText, []byte(s)) }
	send(`{"type":"hello","api_revision":31,"client":{"kind":"app","name":"Config Test","version":"1","platform":"macos"}}`)
	if _, _, err := c.Read(ctx); err != nil {
		os.Exit(1)
	}
	if *ready != "" {
		if err := os.WriteFile(*ready, nil, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	// sendUntilAwait sends the requests up to the next await:ID and returns
	// that ID, or "" once every request has gone.
	pending := flag.Args()
	sendUntilAwait := func() string {
		for len(pending) > 0 {
			r := pending[0]
			pending = pending[1:]
			if id, ok := strings.CutPrefix(r, "await:"); ok {
				return id
			}
			send(r)
		}
		return ""
	}
	awaiting := sendUntilAwait()
	replies := 0
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			return
		}
		var f struct {
			Type    string          `json:"type"`
			ID      string          `json:"id"`
			Error   json.RawMessage `json:"error"`
			Payload json.RawMessage `json:"payload"`
		}
		_ = json.Unmarshal(b, &f)
		var ev struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		_ = json.Unmarshal(f.Payload, &ev)
		switch {
		case f.Type == "response" && strings.HasPrefix(f.ID, "reply-"):
			if f.Error != nil {
				fmt.Printf("reply error %s\n", f.Error)
			}
			continue
		case f.Type == "response":
			out := f.Payload
			if f.Error != nil {
				out = f.Error
			}
			fmt.Printf("response %s %s\n", f.ID, out)
			if awaiting != "" && f.ID == awaiting {
				awaiting = sendUntilAwait()
			}
			continue
		case f.Type != "event" || !strings.HasPrefix(ev.Type, "client_prompt") && ev.Type != "client_call_requested":
			continue
		}
		fmt.Printf("event %s %s\n", ev.Type, ev.Payload)
		answer := *prompt
		if ev.Type == "client_call_requested" {
			answer = *call
		} else if ev.Type != "client_prompt_requested" {
			continue
		}
		if answer == "" {
			continue
		}
		var p struct {
			CallID string `json:"call_id"`
		}
		_ = json.Unmarshal(ev.Payload, &p)
		replies++
		body := fmt.Sprintf(`"result":%s`, answer)
		if code, ok := strings.CutPrefix(answer, "error:"); ok {
			body = fmt.Sprintf(`"error":{"code":%q,"message":"declined"}`, code)
		}
		send(fmt.Sprintf(`{"type":"request","id":"reply-%d","method":"client.reply","payload":{"call_id":%q,%s}}`, replies, p.CallID, body))
	}
}
