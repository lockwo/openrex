package transport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sync"

	"github.com/coder/websocket"
)

// Revision is the rex.control.v1 API revision clients speak.
const Revision = 31

// ClientInfo describes a client in its hello, in Rex's member order.
type ClientInfo struct {
	Kind     string `json:"kind"`
	Platform string `json:"platform"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Label    string `json:"label,omitempty"`
}

// Platform is this machine's platform as clients report it.
func Platform() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

type hello struct {
	Type      string      `json:"type"`
	Client    *ClientInfo `json:"client,omitempty"`
	Revision  int         `json:"api_revision"`
	Reconnect string      `json:"reconnect_token,omitempty"`
}

type request struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Method  string `json:"method"`
	Payload any    `json:"payload,omitempty"`
}

// Control is a rex.control.v1 connection: an attached client that owns
// blocks, hears events and opens data streams.
type Control struct {
	ws  *websocket.Conn
	srv *Server
	// ID is the client ID the server gave this connection.
	ID string
	// Token resumes this client in a later connection's hello.
	Token string
	// Resumed is set when the server took this connection as the same
	// client as the one whose token it presented.
	Resumed bool
	// Events carries the payload of every event frame. A consumer that
	// falls behind loses events, not the connection.
	Events chan json.RawMessage
	// Done is closed once the connection has ended.
	Done chan struct{}

	mu      sync.Mutex
	seq     int
	pending map[string]chan reply
	err     error
}

type reply struct {
	Payload json.RawMessage `json:"payload"`
	Error   *WireError      `json:"error"`
}

// WireError is a failed control request, with the server's message.
type WireError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Status  int    `json:"status"`
	// ID is the request's ID.
	ID string `json:"-"`
}

func (e *WireError) Error() string { return e.Message }

// ErrClosed is a request on a connection that has ended.
var ErrClosed = errors.New("the connection to the server closed")

// Open connects a control client. info nil sends a hello without client
// information, as Rex's server status does. A reconnect token asks the
// server to resume that client.
func (s *Server) Open(ctx context.Context, info *ClientInfo, token string) (*Control, error) {
	ws, err := s.dialWS(ctx, "/api/control", "rex.control.v1")
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(1 << 22)
	if err := writeJSON(ctx, ws, hello{"hello", info, Revision, token}); err != nil {
		ws.CloseNow()
		return nil, &ConnectError{s.Name, fmt.Errorf("connecting to API control: %w", err)}
	}
	var welcome struct {
		Type   string `json:"type"`
		Client struct {
			ID      string `json:"id"`
			Token   string `json:"reconnect_token"`
			Resumed bool   `json:"resumed"`
		} `json:"client"`
	}
	_, b, err := ws.Read(ctx)
	if err == nil {
		err = json.Unmarshal(b, &welcome)
	}
	if err == nil && welcome.Type != "welcome" {
		err = fmt.Errorf("expected welcome, got %q", welcome.Type)
	}
	if err != nil {
		ws.CloseNow()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &ConnectError{s.Name, fmt.Errorf("reading API control welcome: %w", err)}
	}
	c := &Control{ws: ws, srv: s, ID: welcome.Client.ID, Token: welcome.Client.Token, Resumed: welcome.Client.Resumed,
		pending: map[string]chan reply{}, Events: make(chan json.RawMessage, 4096), Done: make(chan struct{})}
	go c.readLoop()
	return c, nil
}

// Lost says why the connection ended, as Rex's CLI reports it.
func (c *Control) Lost() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		return "reading API control: connection closed"
	}
	return "reading API control: reading control message: " + c.err.Error()
}

func writeJSON(ctx context.Context, ws *websocket.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return ws.Write(ctx, websocket.MessageText, b)
}

func (c *Control) readLoop() {
	defer close(c.Done)
	defer close(c.Events)
	for {
		_, b, err := c.ws.Read(context.Background())
		if err != nil {
			c.mu.Lock()
			c.err = err
			for id, ch := range c.pending {
				close(ch)
				delete(c.pending, id)
			}
			c.mu.Unlock()
			return
		}
		var f struct {
			Type    string          `json:"type"`
			ID      string          `json:"id"`
			Payload json.RawMessage `json:"payload"`
			Error   *WireError      `json:"error"`
		}
		if json.Unmarshal(b, &f) != nil {
			continue
		}
		switch f.Type {
		case "response":
			c.mu.Lock()
			ch := c.pending[f.ID]
			delete(c.pending, f.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- reply{f.Payload, f.Error}
			}
		case "event":
			select {
			case c.Events <- f.Payload:
			default:
			}
		}
	}
}

// Call sends one request and decodes its result. A failed request returns
// a *WireError. A nil payload is left out of the request.
func (c *Control) Call(ctx context.Context, method string, payload, result any) error {
	if payload != nil {
		raw, err := marshalOrdered(payload)
		if err != nil {
			return err
		}
		payload = raw
	}
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return ErrClosed
	}
	c.seq++
	id := fmt.Sprintf("control-%d", c.seq)
	ch := make(chan reply, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	if err := writeJSON(ctx, c.ws, request{"request", id, method, payload}); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrClosed
	}
	select {
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return ctx.Err()
	case rep, ok := <-ch:
		if !ok {
			return ErrClosed
		}
		if rep.Error != nil {
			rep.Error.ID = id
			return rep.Error
		}
		if result != nil {
			if raw, ok := result.(*json.RawMessage); ok {
				*raw = append((*raw)[:0], rep.Payload...)
				return nil
			}
			if err := json.Unmarshal(rep.Payload, result); err != nil {
				return fmt.Errorf("invalid server response: %w", err)
			}
		}
		return nil
	}
}

// Seq is the ID number of the last request sent.
func (c *Control) Seq() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seq
}

// Close ends the connection normally.
func (c *Control) Close() { _ = c.ws.Close(websocket.StatusNormalClosure, "") }

// Drop ends the connection without a closing handshake, as a process that
// exits does.
func (c *Control) Drop() { c.ws.CloseNow() }

// Help fetches the method catalog over plain HTTP, as Rex's api list does.
func (s *Server) Help(ctx context.Context) ([]byte, error) {
	if s.base == "" {
		c, err := s.Open(ctx, nil, "")
		if err != nil {
			return nil, err
		}
		c.Close()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", s.base+"/api/help", nil)
	if err != nil {
		return nil, err
	}
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	r, err := s.httpClient().Do(req)
	if err != nil {
		return nil, &ConnectError{s.Name, err}
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err == nil && r.StatusCode != http.StatusOK {
		err = fmt.Errorf("reading the API catalog: %s", r.Status)
	}
	return b, err
}

// ByteStream is the client end of a rex.data.bytes.v1 stream.
type ByteStream struct {
	ctx    context.Context
	c      *websocket.Conn
	rmu    sync.Mutex
	buf    []byte
	eof    bool
	wmu    sync.Mutex
	closed bool
	// Sent counts bytes as they go, for progress.
	Sent func(int)
}

// OpenBytes opens the data stream a ticket names.
func (c *Control) OpenBytes(ctx context.Context, ticket string) (*ByteStream, error) {
	key, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil || len(key) != 16 {
		return nil, errors.New("invalid server response: malformed data ticket")
	}
	ws, err := c.srv.dialWS(ctx, "/api/data", "rex.data.bytes.v1")
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(1 << 22)
	if err := ws.Write(ctx, websocket.MessageBinary, append([]byte{1}, key...)); err != nil {
		ws.CloseNow()
		return nil, fmt.Errorf("opening a data stream: %w", err)
	}
	_, b, err := ws.Read(ctx)
	if err != nil || len(b) < 1 || b[0] != 0x81 {
		ws.CloseNow()
		reason := "the server refused it"
		if len(b) >= 2 && b[0] == 0x82 {
			reason = fmt.Sprintf("the server refused it (reason %d)", b[1])
		}
		return nil, fmt.Errorf("opening a data stream: %s", reason)
	}
	return &ByteStream{ctx: ctx, c: ws}, nil
}

func (s *ByteStream) Read(p []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for len(s.buf) == 0 {
		if s.eof {
			return 0, io.EOF
		}
		typ, b, err := s.c.Read(s.ctx)
		if err != nil {
			return 0, err
		}
		if typ != websocket.MessageBinary {
			return 0, errors.New("data stream messages must be binary")
		}
		if len(b) == 0 {
			s.eof = true
			return 0, io.EOF
		}
		s.buf = b
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func (s *ByteStream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for off := 0; off < len(p); {
		k := min(len(p)-off, 64<<10)
		if err := s.c.Write(s.ctx, websocket.MessageBinary, p[off:off+k]); err != nil {
			return off, err
		}
		off += k
		if s.Sent != nil {
			s.Sent(k)
		}
	}
	return len(p), nil
}

// CloseWrite ends the stream's input.
func (s *ByteStream) CloseWrite() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.c.Write(s.ctx, websocket.MessageBinary, []byte{})
}

// Finish waits for the server to close the stream and returns its status:
// nil for 1000, or a *StreamEnd.
func (s *ByteStream) Finish() error {
	for {
		_, _, err := s.c.Read(s.ctx)
		if err == nil {
			continue
		}
		if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
			return nil
		}
		var ce websocket.CloseError
		if errors.As(err, &ce) {
			return &StreamEnd{int(ce.Code), ce.Reason}
		}
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		return &StreamEnd{-1, err.Error()}
	}
}

// Abort drops the stream.
func (s *ByteStream) Abort() { s.c.CloseNow() }

// DataError words a data stream's failure, a read's or the *StreamEnd
// Finish returns, as Rex's CLI does: the status the server closed it with,
// or -1 when it was lost without one.
func DataError(err error) error {
	code := -1
	var ce websocket.CloseError
	var end *StreamEnd
	switch {
	case errors.As(err, &ce):
		code = int(ce.Code)
	case errors.As(err, &end):
		code = end.Code
	}
	if code < 0 {
		return errors.New("API data connection closed: API data connection lost (status -1)")
	}
	return fmt.Errorf("API data connection closed: API data connection closed (status %d)", code)
}

// StreamEnd is how the server closed a data stream.
type StreamEnd struct {
	Code   int
	Reason string
}

func (e *StreamEnd) Error() string { return e.Reason }
