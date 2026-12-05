package rexcontrol

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/lockwo/openrex/internal/server"
)

// A rex.data.bytes.v1 stream carries raw bytes both ways in binary
// messages. Each side ends its direction with an empty message. The server
// closes with 1000 once the stream did its job, or with a status and reason
// that say why it did not.

type wsBytes struct {
	ctx  context.Context
	c    *websocket.Conn
	rmu  sync.Mutex
	buf  []byte
	eof  bool
	wmu  sync.Mutex
	done bool
}

func (w *wsBytes) Read(p []byte) (int, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	for len(w.buf) == 0 {
		if w.eof {
			return 0, io.EOF
		}
		typ, b, err := w.c.Read(w.ctx)
		if err != nil {
			return 0, err
		}
		if typ != websocket.MessageBinary {
			return 0, errors.New("data stream messages must be binary")
		}
		if len(b) == 0 {
			w.eof = true
			return 0, io.EOF
		}
		w.buf = b
	}
	n := copy(p, w.buf)
	w.buf = w.buf[n:]
	return n, nil
}

func (w *wsBytes) write(p []byte) error {
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	return w.c.Write(ctx, websocket.MessageBinary, p)
}

func (w *wsBytes) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.done {
		return 0, errors.New("data stream output already ended")
	}
	if err := w.write(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsBytes) CloseWrite() error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.done {
		return nil
	}
	w.done = true
	return w.write([]byte{})
}

func (h *Handler) serveBytes(ctx context.Context, c *websocket.Conn, s *dataStream) {
	c.SetReadLimit(1 << 20)
	conn := &wsBytes{ctx: ctx, c: c}
	err := h.api.ServeBytes(ctx, s.client, s.session, s.block, s.ref, conn)
	var sc *server.StreamClose
	switch {
	case err == nil:
		_ = c.Close(websocket.StatusNormalClosure, "")
	case errors.As(err, &sc):
		_ = c.Close(websocket.StatusCode(sc.Code), sc.Reason)
	default:
		_ = c.Close(websocket.StatusGoingAway, "data provider canceled")
	}
}

// httpBytes is the server end of a download carried as the body of an HTTP
// response. The client sends nothing, so its input has already ended.
type httpBytes struct {
	w     http.ResponseWriter
	wrote bool
}

func (b *httpBytes) Read([]byte) (int, error) { return 0, io.EOF }
func (b *httpBytes) Write(p []byte) (int, error) {
	b.wrote = true
	return b.w.Write(p)
}
func (b *httpBytes) CloseWrite() error { return nil }

// serveDownloadHTTP answers GET /api/data?ticket=T with the bytes of a
// download's stream, for a browser workspace: a browser cannot open a data
// WebSocket with a credential, but its fetch carries the bearer credential
// the gateway checked. The ticket is single-use and bound to the HTTP
// client it was issued to, as on the WebSocket.
func (h *Handler) serveDownloadHTTP(w http.ResponseWriter, r *http.Request) {
	key, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("ticket"))
	if err != nil || len(key) != len(secret{}) {
		http.Error(w, `{"error":"malformed data ticket"}`, http.StatusBadRequest)
		return
	}
	d := &h.data
	d.mu.Lock()
	g, ok := d.tickets[secret(key)]
	delete(d.tickets, secret(key))
	d.mu.Unlock()
	if !ok || !time.Now().Before(g.until) || g.Protocol != server.BytesProtocol || !strings.HasPrefix(g.Ref, "download:") || g.client != r.Header.Get("OpenRex-Client") {
		http.Error(w, `{"error":"data ticket not found"}`, http.StatusNotFound)
		return
	}
	if err := h.api.CheckDataBlock(g.Session, g.Block); err != nil {
		http.Error(w, `{"error":"block not found"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	conn := &httpBytes{w: w}
	if err := h.api.ServeBytes(r.Context(), g.client, g.Session, g.Block, g.Ref, conn); err != nil {
		if conn.wrote {
			// The status is sent: only a cut connection tells the client.
			panic(http.ErrAbortHandler)
		}
		http.Error(w, `{"error":"data provider failed"}`, http.StatusBadGateway)
	}
}

type gatewayKey struct{}

func viaGateway(r *http.Request) bool { return r.Context().Value(gatewayKey{}) != nil }

// Gateway serves the control and data WebSockets to callers the HTTP
// gateway has already authenticated, such as OpenRex's own CLI or a paired
// browser, naming each caller with admit.
func (h *Handler) Gateway(admit Admit) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(context.WithValue(r.Context(), gatewayKey{}, true), admitKey{}, admit)
		h.ServeHTTP(longLived{w}, r.WithContext(ctx))
	})
}

// longLived clears the HTTP server's request deadlines from a hijacked
// connection: a stream lasts as long as its peers want.
type longLived struct{ http.ResponseWriter }

func (w longLived) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		_ = c.SetDeadline(time.Time{})
	}
	return c, rw, err
}
