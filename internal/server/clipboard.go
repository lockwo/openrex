package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/lockwo/openrex/internal/clipboard"
	rterminal "github.com/lockwo/openrex/internal/rextypes/terminal"
)

// Only the PTY read loop feeds the parser. Render/snapshot/scrollback paths
// can see the same bytes repeatedly, but must never create a new copy.
type programCopies struct {
	parser  clipboard.Parser
	cache   *clipboard.Cache
	next    time.Time
	pending string
	timer   *time.Timer
}

func (t *terminal) feedClipboard(p []byte) {
	if !t.data.closed {
		t.copies.parser.Feed(p, t.queueCopy)
	}
}

func (t *terminal) queueCopy(text string) {
	c := &t.copies
	if c.timer != nil {
		c.pending = text
		return
	}
	if delay := time.Until(c.next); delay > 0 {
		c.pending = text
		c.timer = time.AfterFunc(delay, func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.flushCopy()
		})
		return
	}
	t.publishCopy(text)
}

func (t *terminal) publishCopy(text string) {
	c := &t.copies
	if c.cache == nil {
		c.cache = new(clipboard.Cache)
	}
	e := c.cache.Store(text)
	c.next = time.Now().Add(100 * time.Millisecond)
	if t.emit != nil {
		t.emit("terminal.clipboard_written", e)
	}
}

func (t *terminal) flushCopy() {
	c := &t.copies
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.pending != "" && !t.data.closed {
		t.publishCopy(c.pending)
	}
	c.pending = ""
}

func (t *terminal) finishClipboard() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.copies.parser = clipboard.Parser{}
	t.flushCopy()
}

func (t *terminal) rexClipboardRead(raw json.RawMessage) (any, error) {
	var in rterminal.ClipboardReadReq
	if err := rexBlockArgs(terminalCreator, "clipboard_read", raw, &in); err != nil {
		return nil, err
	}
	if err := rexReadBounds(in.Offset, in.MaxBytes); err != nil {
		return nil, err
	}
	if in.ID > math.MaxInt64 {
		return nil, &fault{404, fmt.Sprintf("not found: clipboard write %d", in.ID)}
	}
	q := clipboard.Cursor{ID: int64(in.ID), Offset: in.Offset, MaxBytes: in.MaxBytes}
	t.mu.Lock()
	c := t.copies.cache
	t.mu.Unlock()
	page, err := c.Read(q)
	if errors.Is(err, clipboard.ErrNotFound) {
		if q.ID == 0 {
			return nil, &fault{404, "not found: no clipboard write is stored"}
		}
		return nil, &fault{404, fmt.Sprintf("not found: clipboard write %d", q.ID)}
	}
	if err != nil {
		return nil, &fault{400, err.Error()}
	}
	return page, nil
}

// RexClipboardEvent adds small, still-retained copies to live events. Keep
// plaintext out of the generic (cursor-replayable) event journal.
func (s *Server) RexClipboardEvent(session, block string, raw json.RawMessage) json.RawMessage {
	var e clipboard.Event
	if json.Unmarshal(raw, &e) != nil || e.ID == 0 {
		return raw
	}
	t, _, _, err := s.rexBlock(rexBlockRef{session, block}, false)
	if err != nil {
		return raw
	}
	t.mu.Lock()
	c := t.copies.cache
	t.mu.Unlock()
	e = c.Inline(e)
	if e.Text == "" {
		return raw
	}
	b, _ := json.Marshal(e)
	return b
}
