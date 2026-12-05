package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type object = map[string]any

// helloRevision is the api_revision every audit connection says hello
// with.
var helloRevision = 31

type message struct {
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	Seq     uint64          `json:"seq"`
	Payload json.RawMessage `json:"payload"`
	Error   json.RawMessage `json:"error"`
	raw     json.RawMessage
}

type client struct {
	ws      *websocket.Conn
	id      string
	mu      sync.Mutex
	seq     int
	pending map[string]chan message
	events  []json.RawMessage
	done    chan struct{}
}

func connect(socket, label string) (*client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
	ws, _, err := websocket.Dial(ctx, "ws://rex/api/control", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{"rex.control.v1"}})
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(4 << 20)
	err = wsjson.Write(ctx, ws, object{"type": "hello", "api_revision": helloRevision, "client": object{"kind": "app", "platform": "web", "name": "audit", "version": "1", "label": label}})
	var welcome struct {
		Client struct {
			ID string `json:"id"`
		} `json:"client"`
	}
	if err == nil {
		err = wsjson.Read(ctx, ws, &welcome)
	}
	if err != nil {
		ws.CloseNow()
		return nil, err
	}
	c := &client{ws: ws, id: welcome.Client.ID, pending: map[string]chan message{}, done: make(chan struct{})}
	go c.read()
	return c, nil
}

func (c *client) read() {
	defer close(c.done)
	for {
		_, raw, err := c.ws.Read(context.Background())
		if err != nil {
			return
		}
		var m message
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		m.raw = raw
		c.mu.Lock()
		if m.Type == "response" {
			if ch := c.pending[m.ID]; ch != nil {
				ch <- m
				delete(c.pending, m.ID)
			}
		} else if m.Type == "event" {
			c.events = append(c.events, m.raw)
			var e struct {
				Type    string `json:"type"`
				Payload struct {
					CallID string `json:"call_id"`
				} `json:"payload"`
			}
			_ = json.Unmarshal(m.Payload, &e)
			if e.Type == "client_perform_requested" {
				go c.call("client.reply", object{"call_id": e.Payload.CallID, "result": nil})
			}
		}
		c.mu.Unlock()
	}
}

func (c *client) call(method string, payload any) message {
	c.mu.Lock()
	c.seq++
	// The number keeps IDs unique on the connection; the normalizer drops it,
	// since rebuilds reset it on one server and not the other.
	id := fmt.Sprintf("audit-%d-%s", c.seq, method)
	ch := make(chan message, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, c.ws, object{"type": "request", "id": id, "method": method, "payload": payload}); err != nil {
		return message{Error: json.RawMessage(`{"code":"audit_connection_closed"}`)}
	}
	select {
	case m := <-ch:
		return m
	case <-c.done:
		return message{Error: json.RawMessage(`{"code":"audit_connection_closed"}`)}
	case <-ctx.Done():
		return message{Error: json.RawMessage(`{"code":"audit_timeout"}`)}
	}
}
func (c *client) drain() []json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.events
	c.events = nil
	return e
}
func (c *client) close() {
	if c != nil {
		c.ws.Close(websocket.StatusNormalClosure, "")
	}
}
func (c *client) must(method string, payload any) object {
	m := c.call(method, payload)
	if len(m.Error) > 0 {
		panic(fmt.Sprintf("fixture %s: %s", method, m.Error))
	}
	var v object
	if err := json.Unmarshal(m.Payload, &v); err != nil {
		panic(fmt.Sprintf("fixture %s: malformed result", method))
	}
	return v
}
