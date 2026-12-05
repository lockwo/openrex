//go:build unix

package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type object = map[string]any

// via is how a client reaches the server: the Unix socket, as the native
// apps and the CLI do, or the token-authenticated HTTP listener, as the web
// client does.
type via int

const (
	viaSocket via = iota
	viaHTTP
)

func (v via) String() string {
	if v == viaHTTP {
		return "http"
	}
	return "socket"
}

// apiError is an error response's error.
type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *apiError) Error() string { return e.Code + ": " + e.Message }

// expected reports whether the error is one that concurrent work on the
// same sessions causes by itself: something another worker closed, moved
// or destroyed first, a limit, or a resume refused while its block printed,
// as Rex refuses it too (see resumeErr).
func expected(err error) bool {
	var e *apiError
	if !errors.As(err, &e) {
		return false
	}
	switch e.Code {
	case "not_found", "session_not_found", "conflict", "printing":
		return true
	}
	return false
}

// control is one control connection, speaking rex.control.v1. A reader
// goroutine takes every message as it arrives, so the server never queues
// events for it.
type control struct {
	h        *harness
	name     string
	ws       *websocket.Conn
	id       string // the client ID
	token    string // the reconnect token from the welcome
	resumed  bool
	mu       sync.Mutex
	next     int
	pending  map[string]chan response
	done     chan struct{}
	events   atomic.Int64
	closeErr error
	ending   atomic.Bool // set when this side closes or drops it
}

type response struct {
	Payload json.RawMessage `json:"payload"`
	Error   *apiError       `json:"error"`
}

// dialWS opens a WebSocket at path, with the subprotocol proto, through
// the socket or the HTTP listener.
func (h *harness) dialWS(ctx context.Context, v via, path, proto string) (*websocket.Conn, error) {
	opts := &websocket.DialOptions{Subprotocols: []string{proto}}
	url := "ws://rex" + path
	if v == viaHTTP {
		url = "ws://" + h.httpAddr + path
		opts.HTTPHeader = http.Header{"Authorization": {"Bearer " + h.token}}
	} else {
		opts.HTTPClient = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", h.socket)
		}}}
	}
	if proto != "rex.control.v1" {
		opts.CompressionMode = websocket.CompressionDisabled
	}
	ws, _, err := websocket.Dial(ctx, url, opts)
	return ws, err
}

// connect opens a control connection named name and sends a hello, with
// the reconnect token resume if it is set.
func (h *harness) connect(ctx context.Context, v via, name, resume string) (*control, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ws, err := h.dialWS(ctx, v, "/api/control", "rex.control.v1")
	if err != nil {
		return nil, fmt.Errorf("dial control over %s: %w", v, err)
	}
	ws.SetReadLimit(4 << 20)
	hello := object{"type": "hello", "api_revision": 31, "client": object{"kind": "app", "platform": "other", "name": name, "version": "soak"}}
	if resume != "" {
		hello["reconnect_token"] = resume
	}
	var welcome struct {
		Type   string `json:"type"`
		Client struct {
			ID      string `json:"id"`
			Token   string `json:"reconnect_token"`
			Resumed bool   `json:"resumed"`
		} `json:"client"`
	}
	if err = wsjson.Write(ctx, ws, hello); err == nil {
		err = wsjson.Read(ctx, ws, &welcome)
	}
	if err == nil && welcome.Type != "welcome" {
		err = fmt.Errorf("first message was %q, not a welcome", welcome.Type)
	}
	if err != nil {
		ws.CloseNow()
		return nil, fmt.Errorf("hello over %s: %w", v, err)
	}
	c := &control{h: h, name: name, ws: ws, id: welcome.Client.ID, token: welcome.Client.Token, resumed: welcome.Client.Resumed,
		pending: map[string]chan response{}, done: make(chan struct{})}
	go c.read()
	return c, nil
}

func (c *control) read() {
	defer close(c.done)
	for {
		_, raw, err := c.ws.Read(context.Background())
		if err != nil {
			c.mu.Lock()
			c.closeErr = err
			c.mu.Unlock()
			// Only this side ends connections in the soak: the server
			// ending one, such as for falling behind on events, is a
			// finding.
			if !c.ending.Load() && c.h.ctx.Err() == nil {
				c.h.check(c.name, "connection", fmt.Errorf("the server ended the connection: %w", err))
			}
			return
		}
		var m struct {
			Type string `json:"type"`
			ID   string `json:"id"`
			response
		}
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		switch m.Type {
		case "response":
			c.mu.Lock()
			ch := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- m.response
			}
		case "event":
			c.events.Add(1)
		}
	}
}

// call sends a request and waits up to 30 seconds for its response. Each
// call's time goes into the harness's latency record for the interval.
func (c *control) call(ctx context.Context, method string, payload any) (json.RawMessage, error) {
	c.mu.Lock()
	c.next++
	id := strconv.Itoa(c.next)
	ch := make(chan response, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	start := time.Now()
	msg := object{"type": "request", "id": id, "method": method}
	if payload != nil {
		msg["payload"] = payload
	}
	if err := wsjson.Write(ctx, c.ws, msg); err != nil {
		return nil, fmt.Errorf("%s: write: %w", method, err)
	}
	select {
	case r := <-ch:
		c.h.stats.call(method, time.Since(start))
		if r.Error != nil {
			return nil, r.Error
		}
		return r.Payload, nil
	case <-c.done:
		return nil, fmt.Errorf("%s: connection closed: %v", method, c.closeErr)
	case <-ctx.Done():
		if c.h.ctx.Err() == nil {
			c.h.stats.call(method, time.Since(start))
		}
		return nil, fmt.Errorf("%s: no response: %w", method, ctx.Err())
	}
}

// do calls a method and decodes its result into out, if out is set.
func (c *control) do(ctx context.Context, method string, payload, out any) error {
	raw, err := c.call(ctx, method, payload)
	if err == nil && out != nil {
		err = json.Unmarshal(raw, out)
	}
	return err
}

// close ends the client with a close frame, as a client that quits does.
func (c *control) close() {
	c.ending.Store(true)
	_ = c.ws.Close(websocket.StatusNormalClosure, "")
	<-c.done
}

// drop cuts the connection without a close frame, as a sleeping laptop or a
// lost network does. The server keeps the client for a minute.
func (c *control) drop() {
	c.ending.Store(true)
	_ = c.ws.CloseNow()
	<-c.done
}

// stream is one data connection carrying a block's output. A reader
// goroutine uses every message as it arrives and counts its bytes, so that
// the stream can resume after a drop with an exact count.
type stream struct {
	ws             *websocket.Conn
	proto          string
	session, block string
	token          [16]byte
	got            atomic.Int64
	last           atomic.Int64 // when the last message arrived, in Unix nanoseconds
	done           chan struct{}
	status         websocket.StatusCode // how the server ended the stream, or -1
	// dropped is when the connection was last cut, and busy whether a
	// message had arrived in the second before.
	dropped time.Time
	busy    bool
	refused bool // a RESUME was refused, which ends the stream
}

// resumable reports whether the stream is waiting for a resume: neither the
// server nor a refused RESUME ended it.
func (s *stream) resumable() bool { return !s.refused && s.status == -1 }

// openStream asks for a ticket to block's data and opens its data
// connection with a HELLO.
func (c *control) openStream(ctx context.Context, v via, session, block, ref, proto string) (*stream, error) {
	var t struct {
		Ticket string `json:"ticket"`
	}
	if err := c.do(ctx, "data.connect", object{"session_id": session, "block_id": block, "data_ref_id": ref, "subprotocol": proto}, &t); err != nil {
		return nil, err
	}
	ticket, err := base64.RawURLEncoding.DecodeString(t.Ticket)
	if err != nil || len(ticket) != 16 {
		return nil, fmt.Errorf("malformed ticket %q", t.Ticket)
	}
	s := &stream{proto: proto, session: session, block: block}
	return s, s.handshake(ctx, c.h, v, append([]byte{0x01}, ticket...))
}

// resume opens a new data connection, once the last one has ended, and
// continues the stream from the bytes it has already used.
func (s *stream) resume(ctx context.Context, h *harness, v via) error {
	msg := make([]byte, 25)
	msg[0] = 0x02
	copy(msg[1:], s.token[:])
	binary.LittleEndian.PutUint64(msg[17:], uint64(s.got.Load()))
	err := s.handshake(ctx, h, v, msg)
	var r errRejected
	s.refused = errors.As(err, &r)
	return err
}

// errRejected is a REJECT, with the server's reason.
type errRejected byte

func (e errRejected) Error() string {
	return fmt.Sprintf("data handshake rejected with reason %#x", byte(e))
}

func (s *stream) handshake(ctx context.Context, h *harness, v via, hello []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ws, err := h.dialWS(ctx, v, "/api/data", s.proto)
	if err != nil {
		return fmt.Errorf("dial data over %s: %w", v, err)
	}
	ws.SetReadLimit(1 << 20)
	if err = ws.Write(ctx, websocket.MessageBinary, hello); err != nil {
		ws.CloseNow()
		return err
	}
	_, msg, err := ws.Read(ctx)
	if err != nil {
		ws.CloseNow()
		return fmt.Errorf("data handshake: %w", err)
	}
	if len(msg) == 2 && msg[0] == 0x82 {
		ws.CloseNow()
		return errRejected(msg[1])
	}
	if len(msg) != 32 || msg[0] != 0x81 {
		ws.CloseNow()
		return fmt.Errorf("data handshake: unexpected %d-byte answer", len(msg))
	}
	copy(s.token[:], msg[1:17])
	s.ws, s.done, s.status = ws, make(chan struct{}), -1
	go s.read()
	return nil
}

func (s *stream) read() {
	defer close(s.done)
	for {
		_, msg, err := s.ws.Read(context.Background())
		if err != nil {
			s.status = websocket.CloseStatus(err)
			return
		}
		s.got.Add(int64(len(msg)))
		s.last.Store(time.Now().UnixNano())
	}
}

// open reports whether the stream's connection is still open.
func (s *stream) open() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// watch waits until d passes or the server ends the stream, and reports
// whether the stream is still open.
func (s *stream) watch(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.done:
		return false
	case <-t.C:
	case <-ctx.Done():
	}
	return true
}

// close ends the stream with status 1000, as a client that stops showing
// the block does.
func (s *stream) close() {
	_ = s.ws.Close(websocket.StatusNormalClosure, "")
	<-s.done
}

// drop cuts the data connection without a close frame. The server keeps
// the stream for a minute, waiting for a resume.
func (s *stream) drop() {
	_ = s.ws.CloseNow()
	<-s.done
	s.dropped = time.Now()
	s.busy = s.dropped.Sub(time.Unix(0, s.last.Load())) < time.Second
}
