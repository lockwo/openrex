package rexcontrol

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/lockwo/openrex/internal/server"
)

const streamTTL = 60 * time.Second
const terminalProtocol = "rex.data.terminal.v1"

type secret [16]byte

func newSecret() (v secret)   { _, _ = rand.Read(v[:]); return }
func (s secret) text() string { return base64.RawURLEncoding.EncodeToString(s[:]) }

type grant struct {
	dataTarget
	client string
	// who names the client the ticket was issued to: a data connection
	// from anyone else redeems nothing.
	who   string
	until time.Time
}
type source struct{ client, session, block, ref string }
type dataHub struct {
	mu      sync.Mutex
	tickets map[secret]grant
	streams map[source]*dataStream
	tokens  map[secret]*dataStream
	// ended holds, until it expires, each token of a stream that ended. Rex
	// refuses a RESUME with one with 0x03, the stream isn't available, for
	// as long as a waiting stream is kept: 55 seconds after a stream ended,
	// its token still gets 0x03, and 62 seconds after, 0x01. Superseded and
	// unknown tokens get 0x01, and so does the token of a stream that
	// waited out its minute.
	ended map[secret]endedStream
}
type endedStream struct {
	until time.Time
	why   string // for the debug log of a REJECT
}
type dataStream struct {
	source
	// who names the principal the first HELLO's ticket was issued to: a
	// RESUME from anyone else redeems nothing.
	who string
	// closed says the stream's session went, which ends it as its block's
	// closing does.
	closed   atomic.Bool
	protocol string
	nonce    uint64
	ctx      context.Context
	stop     context.CancelFunc
	// Protected by dataHub.mu.
	key    secret
	link   *dataLink
	expiry *time.Timer
	until  time.Time
	// Exactly one transport owns the cursor. A RESUME cancels the previous
	// writer, waits until its in-flight write settles, then checks the offset.
	writer  sync.Mutex
	feed    *server.DataFeed
	pending []byte
	sent    uint64
}
type dataLink struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (h *dataHub) issue(id string, p dataTarget, who string) (ticketReply, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if h.tickets == nil {
		h.tickets = make(map[secret]grant)
	}
	if len(h.tickets) >= 4096 {
		for k, g := range h.tickets {
			if !now.Before(g.until) {
				delete(h.tickets, k)
			}
		}
		if len(h.tickets) >= 4096 {
			return ticketReply{}, conflict("too many outstanding data tickets")
		}
	}
	k := newSecret()
	h.tickets[k] = grant{p, id, who, now.Add(streamTTL)}
	return ticketReply{k.text(), int(streamTTL.Milliseconds())}, nil
}

// drop removes a stream. One that ended, rather than expired, leaves its
// token behind in ended, with why it ended. The hub lock is held.
func (h *dataHub) drop(s *dataStream, why string) {
	if h.streams[s.source] != s {
		return
	}
	delete(h.streams, s.source)
	delete(h.tokens, s.key)
	if why != "" {
		h.endToken(s.key, s.block, why)
	}
	if s.expiry != nil {
		s.expiry.Stop()
	}
	s.stop()
}

// endToken remembers a token of a stream of block that ended. The hub lock
// is held.
func (h *dataHub) endToken(k secret, block, why string) {
	now := time.Now()
	if h.ended == nil {
		h.ended = make(map[secret]endedStream)
	}
	if len(h.ended) >= 4096 {
		for k, e := range h.ended {
			if !now.Before(e.until) {
				delete(h.ended, k)
			}
		}
	}
	h.ended[k] = endedStream{now.Add(streamTTL), "the stream of " + block + " ended: " + why}
}

// revokeData ends client id's tickets and streams, of session sid or of
// every session. closed says the session went, which ends a stream as its
// block's closing does.
func (h *Handler) revokeData(id, sid string, closed bool) {
	d := &h.data
	d.mu.Lock()
	for k, g := range d.tickets {
		if g.client == id && (sid == "" || sid == g.Session) {
			delete(d.tickets, k)
		}
	}
	for key, s := range d.streams {
		if key.client == id && (sid == "" || sid == key.session) {
			s.closed.Store(closed)
			d.drop(s, "its client left the server or its session")
		}
	}
	d.mu.Unlock()
	h.api.ForgetDataClient(id, sid)
}

// beginData redeems a HELLO or a RESUME. A refusal comes with its REJECT
// reason and why, for the debug log.
func (h *Handler) beginData(hello []byte, proto, who string) (*dataStream, *dataLink, secret, byte, string) {
	d := &h.data
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(hello) < 17 {
		return nil, nil, secret{}, 5, "short HELLO"
	}
	key := secret(hello[1:17])
	var s *dataStream
	check := func(client, sid, bid string) (byte, string) {
		if !h.peers.allowsData(client, sid) {
			return 1, "the client is gone or not attached to the session"
		}
		err := h.api.CheckDataBlock(sid, bid)
		switch {
		case server.IsMissingSession(err):
			return 1, "the session is gone"
		case err != nil:
			return 3, "the block check failed: " + err.Error()
		default:
			return 0, ""
		}
	}
	switch hello[0] {
	case 1:
		g, ok := d.tickets[key]
		delete(d.tickets, key)
		if !ok || !time.Now().Before(g.until) {
			return nil, nil, secret{}, 1, "unknown, used or expired ticket"
		}
		if g.Protocol != "" && g.Protocol != proto {
			return nil, nil, secret{}, 7, "ticket for " + g.Protocol
		}
		if g.who != who {
			return nil, nil, secret{}, 1, "the ticket was issued to someone else"
		}
		if reason, why := check(g.client, g.Session, g.Block); reason != 0 {
			return nil, nil, secret{}, reason, why
		}
		src := source{g.client, g.Session, g.Block, g.Ref}
		if old := d.streams[src]; old != nil {
			// A connection that has begun to close, as one closed with
			// 1000 has once its close is answered, no longer holds it.
			if old.link != nil && old.link.ctx.Err() == nil {
				return nil, nil, secret{}, 2, "the source has a live connection"
			}
			d.drop(old, "a HELLO for its source replaced it")
		}
		if len(d.streams) >= 128 {
			return nil, nil, secret{}, 4, "128 streams are open"
		}
		if d.streams == nil {
			d.streams = make(map[source]*dataStream)
			d.tokens = make(map[secret]*dataStream)
		}
		ctx, cancel := context.WithCancel(h.ctx)
		s = &dataStream{source: src, protocol: proto, ctx: ctx, stop: cancel, who: g.who}
		for s.nonce == 0 {
			v := newSecret()
			s.nonce = binary.LittleEndian.Uint64(v[:])
		}
		d.streams[src] = s
		go func() {
			<-ctx.Done()
			s.writer.Lock()
			defer s.writer.Unlock()
			if s.feed != nil {
				s.feed.Close()
			}
			s.pending = nil
		}()
	case 2:
		if len(hello) < 25 {
			return nil, nil, secret{}, 5, "short RESUME"
		}
		s = d.tokens[key]
		if s == nil {
			if e, ok := d.ended[key]; ok && time.Now().Before(e.until) {
				return nil, nil, secret{}, 3, e.why
			}
			return nil, nil, secret{}, 1, "unknown, superseded or expired token"
		}
		if s.link == nil && !time.Now().Before(s.until) {
			d.drop(s, "")
			return nil, nil, secret{}, 1, "the stream of " + s.block + " waited out its minute"
		}
		if s.protocol != proto {
			d.drop(s, "a RESUME for another subprotocol")
			return nil, nil, secret{}, 7, "the stream of " + s.block + " is " + s.protocol
		}
		if s.who != who {
			return nil, nil, secret{}, 1, "the token was issued to someone else"
		}
		if reason, why := check(s.client, s.session, s.block); reason != 0 {
			d.drop(s, why)
			return nil, nil, secret{}, reason, "the stream of " + s.block + ": " + why
		}
		if s.link != nil {
			s.link.cancel()
		}
		if s.expiry != nil {
			s.expiry.Stop()
			s.expiry = nil
		}
		delete(d.tokens, s.key)
	default:
		return nil, nil, secret{}, 5, "unknown handshake type"
	}
	ctx, cancel := context.WithCancel(s.ctx)
	link := &dataLink{ctx, cancel}
	s.link = link
	s.key = newSecret()
	d.tokens[s.key] = s
	return s, link, s.key, 0, ""
}

// finish lets go of a connection. A stream that didn't end waits a minute
// for a resume; why says why one that did ended.
func (d *dataHub) finish(s *dataStream, l *dataLink, permanent bool, why string) {
	l.cancel()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.streams[s.source] != s || s.link != l {
		return
	}
	s.link = nil
	if permanent {
		d.drop(s, why)
		return
	}
	key := s.key
	s.until = time.Now().Add(streamTTL)
	s.expiry = time.AfterFunc(streamTTL, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if s.link == nil && s.key == key {
			d.drop(s, "")
		}
	})
}

// end ends a stream at once, before its connection has finished closing, so
// that a HELLO for the same source doesn't find it in the way. The tokens in
// also end with it: a refused RESUME's, so that sending it again gets 0x03
// too, as on Rex.
func (d *dataHub) end(s *dataStream, l *dataLink, why string, also ...secret) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, k := range also {
		d.endToken(k, s.block, why)
	}
	if d.streams[s.source] == s && s.link == l {
		s.link = nil
		d.drop(s, why)
	}
}
func dataWrite(ctx context.Context, c *websocket.Conn, b []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return c.Write(ctx, websocket.MessageBinary, b)
}

// reject refuses a handshake, logging why at debug level.
func reject(ctx context.Context, c *websocket.Conn, reason byte, why string, s *dataStream) {
	args := []any{"reason", fmt.Sprintf("%#02x", reason), "why", why}
	if s != nil {
		args = append(args, "client", s.client, "session", s.session, "block", s.block)
	}
	slog.Debug("data handshake rejected", args...)
	_ = dataWrite(ctx, c, []byte{0x82, reason})
	status := websocket.StatusPolicyViolation
	switch reason {
	case 5:
		status = websocket.StatusProtocolError
	case 4:
		status = websocket.StatusTryAgainLater
	case 6:
		status = websocket.StatusInternalError
	}
	_ = c.Close(status, "data handshake rejected")
}

// principalKey names a principal for data tickets and RESUME tokens, as
// Rex's Principal.Key does: one of these is redeemable only by a
// connection from the principal it was issued to. A peer is its account,
// whatever its process, and every anonymous caller is the same one.
func principalKey(p any) string {
	v, _ := p.(rexPrincipal)
	switch v.Kind {
	case "peer":
		return "peer:" + strconv.FormatUint(uint64(v.UID), 10)
	case "windows_peer":
		return "windows_peer:" + v.SID
	case "tailscale":
		return "tailscale:" + v.LoginName
	case "paired_device":
		return "paired_device:" + v.Display
	}
	return v.Kind
}

func (h *Handler) serveData(w http.ResponseWriter, r *http.Request, principal any) {
	// Echo the offered protocol, including an unsupported one: a bound ticket
	// must be consumed and rejected in the binary handshake before provider IO.
	var offered []string
	for _, line := range r.Header.Values("Sec-WebSocket-Protocol") {
		for value := range strings.SplitSeq(line, ",") {
			if v := strings.TrimSpace(value); v != "" && validProtocol(v) {
				offered = append(offered, v)
			}
		}
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: offered, CompressionMode: websocket.CompressionDisabled, OriginPatterns: h.Origins})
	if err != nil {
		return
	}
	defer c.CloseNow()
	// A request that ends, as a paired device's does when it is removed,
	// ends its data stream.
	defer context.AfterFunc(r.Context(), func() { _ = c.CloseNow() })()
	c.SetReadLimit(64 << 10)
	ctx, done := context.WithTimeout(h.ctx, 5*time.Second)
	kind, b, err := c.Read(ctx)
	done()
	if err != nil {
		return
	}
	if kind != websocket.MessageBinary {
		reject(h.ctx, c, 5, "a text handshake", nil)
		return
	}
	s, l, token, reason, why := h.beginData(b, c.Subprotocol(), principalKey(principal))
	if reason != 0 {
		reject(h.ctx, c, reason, why, nil)
		return
	}
	permanent := false
	why = "its client closed it"
	defer func() { h.data.finish(s, l, permanent, why) }()
	end := func(reason string, also ...secret) {
		permanent, why = true, reason
		h.data.end(s, l, why, also...)
	}
	s.writer.Lock()
	defer s.writer.Unlock()
	// A stream that loses its connection keeps what is waiting for it, up
	// to what Rex keeps for one that is away.
	defer func() {
		if !permanent && s.feed != nil && !s.feed.Away(len(s.pending)) {
			permanent, why = true, "more output waited than a stream keeps"
		}
	}()
	if l.ctx.Err() != nil {
		return
	}
	if b[0] == 2 {
		// Rex counts a byte as sent once its write completes, so a RESUME
		// must count exactly that. Bytes written to a connection that then
		// dropped before the client read them are gone, and Rex refuses
		// such a RESUME too, as it does one for a stream that more output
		// piled up for while it was away than it keeps.
		n := binary.LittleEndian.Uint64(b[17:25])
		reason, why := byte(0), ""
		switch {
		case s.feed != nil && !s.feed.Back():
			reason, why = 3, "more than 1 MiB waited while the stream was away, or it fell too far behind"
		case n < s.sent:
			reason, why = 3, fmt.Sprintf("the RESUME counted %d bytes, fewer than the %d sent", n, s.sent)
		case n > s.sent:
			reason, why = 5, fmt.Sprintf("the RESUME counted %d bytes, more than the %d sent", n, s.sent)
		}
		if reason != 0 {
			end("a RESUME was refused: "+why, secret(b[1:17]))
			reject(h.ctx, c, reason, why, s)
			return
		}
	}
	var welcome [32]byte
	welcome[0] = 0x81
	copy(welcome[1:17], token[:])
	binary.LittleEndian.PutUint32(welcome[20:], uint32(streamTTL.Milliseconds()))
	binary.LittleEndian.PutUint64(welcome[24:], s.nonce)
	if err := dataWrite(l.ctx, c, welcome[:]); err != nil {
		return
	}
	if s.protocol == server.BytesProtocol {
		permanent, why = true, "its bytes were sent"
		h.serveBytes(l.ctx, c, s)
		return
	}
	if s.ref != "terminal" || s.protocol != terminalProtocol {
		end("its block has no such data source")
		_ = c.Close(websocket.StatusPolicyViolation, "data provider unavailable")
		return
	}
	// Even an exited terminal remains readable until the block is closed.
	if s.feed == nil {
		s.feed, err = h.api.OpenDataFeed(s.session, s.block, s.nonce)
		if err != nil {
			end("its data feed failed to open: " + err.Error())
			_ = c.Close(websocket.StatusInternalError, "data provider failed")
			return
		}
	}
	readCtx, cancel := context.WithCancel(l.ctx)
	defer cancel()
	// moved counts messages each way, for the keepalive.
	var moved atomic.Uint64
	readEnd := make(chan error, 1)
	go func() {
		for {
			// A canceled Read would hard-close the socket before the writer
			// could deliver the lease's close status. CloseNow joins this reader.
			_, r, err := c.Reader(context.Background())
			if err == nil {
				_, err = io.Copy(io.Discard, r)
			}
			if err != nil {
				readEnd <- err
				// The connection no longer holds its stream: a HELLO
				// for the same source may replace it at once.
				l.cancel()
				return
			}
			moved.Add(1)
		}
	}()
	go keepAlive(readCtx, c, &moved)
	// A stream that falls further behind than Rex lets one ends at once,
	// even while a write to it is blocked.
	gone := s.feed.Gone()
	go func() {
		select {
		case <-gone:
			cancel()
		case <-readCtx.Done():
		}
	}()
	for readCtx.Err() == nil {
		if len(s.pending) == 0 {
			s.pending, err = s.feed.Next(readCtx)
			if err != nil {
				if readCtx.Err() != nil {
					break
				}
				end("its block's data ended: " + err.Error())
				switch {
				case errors.Is(err, server.ErrDataOverrun):
					_ = c.Close(websocket.StatusTryAgainLater, "data reconnect required")
				case errors.Is(err, server.ErrDataClosed):
					_ = c.Close(4000, "block closed")
				default:
					_ = c.Close(websocket.StatusInternalError, "data provider failed")
				}
				return
			}
		}
		// Like Rex, a write waits for as long as the client takes to read:
		// the keepalive and the terminal's limits end a stuck one.
		if c.Write(readCtx, websocket.MessageBinary, s.pending) != nil {
			break
		}
		moved.Add(1)
		s.sent += uint64(len(s.pending))
		s.pending = nil
	}
	select {
	case <-gone:
		end("it fell too far behind")
		_ = c.Close(websocket.StatusTryAgainLater, "data reconnect required")
		return
	default:
	}
	select {
	case err := <-readEnd:
		permanent = websocket.CloseStatus(err) == websocket.StatusNormalClosure
	default:
	}
	switch {
	case s.ctx.Err() != nil && s.closed.Load():
		// Its session went: Rex ends the stream as a closed block, however
		// the block's own end and the revocation race.
		_ = c.Close(4000, "block closed")
	case h.ctx.Err() != nil || s.ctx.Err() != nil:
		_ = c.Close(websocket.StatusGoingAway, "data provider canceled")
	}
}

// keepAlive pings a quiet data connection as Rex does: every 120 seconds,
// unless messages moved since the last look, with up to a minute for each
// answer. After 3 unanswered pings in a row it closes the connection with
// 1001 and keepalive timeout, which leaves the stream waiting for a resume.
func keepAlive(ctx context.Context, c *websocket.Conn, moved *atomic.Uint64) {
	interval, timeout := keepaliveTimers()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	last, missed := moved.Load(), 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if now := moved.Load(); now != last {
			last, missed = now, 0
			continue
		}
		p, done := context.WithTimeout(ctx, timeout)
		err := c.Ping(p)
		done()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			missed = 0
			continue
		}
		if missed++; missed == 3 {
			_ = c.Close(websocket.StatusGoingAway, "keepalive timeout")
			return
		}
	}
}
