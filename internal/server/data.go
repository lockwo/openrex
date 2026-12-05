package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/lockwo/openrex/internal/buildinfo"
	rterminal "github.com/lockwo/openrex/internal/rextypes/terminal"
	"github.com/lockwo/openrex/internal/server/ghosttyvt"
)

// Each feed starts with a snapshot and then follows the shared PTY history by
// byte offset. Reads, resize, snapshots and exit markers observe one PTY lock.
var ErrDataOverrun = errors.New("terminal stream history expired")
var ErrDataClosed = errors.New("block closed")

// Like Rex's terminal, a feed keeps what its stream has not taken yet beyond
// the shared ring, so a slow reader is never cut off for being slow. Rex
// (blocks/terminal/internal/mux, New and fanoutLocked) drops a stream once
// more than 256 MiB waits for it. It stops reading the program once every
// connected stream has more than 6 MiB waiting, and reads again once one of
// them is down to 5 MiB: its mux pauses at 2 MiB of queue and resumes at
// 1 MiB, behind about 4 MiB that its data connection buffers, and a program
// writing to a Rex terminal whose only stream never reads blocks after
// exactly 6 MiB. A pause that lasts 192 seconds drops the streams that took
// nothing since it began. A stream whose connection is away keeps at most
// 1 MiB: Rex resumes one after 1,048,006 bytes of output and refuses one
// after 1,049,006 ("a terminal stream resume replays within 64 KiB of its
// 1 MiB limit").
const (
	feedBacklogLimit = 256 << 20
	feedPauseAt      = 6 << 20
	feedResumeAt     = 5 << 20
	feedAwayLimit    = 1 << 20
	feedStallTimeout = 192 * time.Second
)

type terminalData struct {
	vt           *ghosttyvt.Terminal
	err          error
	closed       bool
	feeds        map[*DataFeed]bool
	groundTimer  *time.Timer
	cellW, cellH int
	desired      map[string]requestedSize
	blobs        formatBlobs
	// paused stops the PTY reader; unpause is closed when it may go on.
	paused  bool
	unpause chan struct{}
}
type requestedSize struct {
	ClientID string    `json:"client_id"`
	Columns  int       `json:"columns"`
	Rows     int       `json:"rows"`
	Updated  time.Time `json:"updated_at"`
	// created marks the size a creator asked for, which Rex keeps after
	// the client leaves.
	created bool
}

// forgetDesired drops what a client that left asked for.
func (t *terminal) forgetDesired(id string) {
	t.mu.Lock()
	if !t.data.desired[id].created {
		delete(t.data.desired, id)
	}
	t.mu.Unlock()
}

func (d *terminalData) cell() (int, int) {
	if d.cellW == 0 {
		return 8, 16
	}
	return d.cellW, d.cellH
}
func (t *terminal) dataEnsure() error {
	d := &t.data
	if d.closed {
		return ErrDataClosed
	}
	if d.err != nil {
		return d.err
	}
	if d.vt != nil {
		return nil
	}
	d.vt, d.err = ghosttyvt.New(t.cols, t.rows)
	if d.err == nil {
		w, h := d.cell()
		d.err = d.vt.Resize(t.cols, t.rows, w, h)
	}
	// Rex's terminals cluster graphemes (mode 2027) from the start and
	// after a reset.
	if d.err == nil {
		d.err = d.vt.SetModeDefault(2027, false, true)
	}
	// The server answers the program's queries, as Rex's does, with
	// TERM_PROGRAM's name and version and the pane's TERM.
	if d.err == nil {
		d.err = d.vt.SetXtversion("rex " + buildinfo.Version())
	}
	if d.err == nil {
		d.err = d.vt.SetTerminfoName(paneTerm())
	}
	if d.err == nil {
		d.err = t.theme.apply(d.vt)
	}
	if d.err == nil {
		d.err = d.vt.Write(t.history.buf)
		d.vt.TakeReplies() // answered when they were new
	} // only before the ring's first eviction
	return d.err
}

// dataWrite applies the program's output to the server's screen, which
// answers its queries.
func (t *terminal) dataWrite(p []byte) {
	d := &t.data
	if d.closed || d.err != nil {
		return
	}
	if d.vt == nil && t.dataEnsure() != nil {
		return
	}
	if d.groundTimer != nil {
		n, ground, err := d.vt.Ground(p)
		if err != nil {
			d.err = err
			return
		}
		if ground {
			t.dataGround(t.history.end+int64(n), false)
		}
		p = p[n:]
	}
	d.err = d.vt.Write(p)
	t.queueReplies()
}

// queueReplies passes what the server's screen answered on to the
// program. The caller holds t.mu.
func (t *terminal) queueReplies() {
	if r := t.data.vt.TakeReplies(); len(r) > 0 {
		t.reply(r)
	}
}
func (t *terminal) dataClose() {
	t.data.closed = true
	if t.data.blobs.timer != nil {
		t.data.blobs.timer.Stop()
	}
	t.data.blobs = formatBlobs{}
	if t.data.groundTimer != nil {
		t.data.groundTimer.Stop()
		t.data.groundTimer = nil
	}
	if t.data.vt != nil {
		t.data.vt.Close()
		t.data.vt = nil
	}
	t.dataUnpause()
	t.wake()
}
func (t *terminal) resizeNotice() any {
	w, h := t.data.cell()
	return struct {
		Type  string  `json:"type"`
		Cols  int     `json:"cols"`
		Rows  int     `json:"rows"`
		W     int     `json:"cell_width_px"`
		H     int     `json:"cell_height_px"`
		Owner *string `json:"owner"`
	}{"resize", t.cols, t.rows, w, h, nil}
}
func (t *terminal) exitNotice() any {
	return struct {
		Type string `json:"type"`
		Exit int    `json:"exit_code"`
	}{"child_exited", t.processExit.Code}
}
func (t *terminal) dataNotice(v any, only *DataFeed) {
	d := &t.data
	if len(d.feeds) == 0 || d.err != nil || d.closed {
		return
	}
	at := t.history.end
	_, ground, err := d.vt.Ground(nil)
	if err != nil {
		d.err = err
		t.wake()
		return
	}
	if !ground {
		at = -1
		if d.groundTimer == nil {
			// The reference mux grants a partial escape a quarter second.
			// On timeout it sends CAN before its APC, also when the child
			// exited without ever completing the escape.
			var timer *time.Timer
			timer = time.AfterFunc(250*time.Millisecond, func() {
				t.mu.Lock()
				defer t.mu.Unlock()
				if d.groundTimer != timer {
					return
				}
				if d.err == nil {
					d.err = d.vt.Write([]byte{0x18})
				}
				t.dataGround(t.history.end, true)
				t.wake()
			})
			d.groundTimer = timer
		}
	}
	b, _ := json.Marshal(v)
	for f := range d.feeds {
		if only != nil && f != only {
			continue
		}
		if len(f.notices) >= 256 {
			t.endFeed(f)
			continue
		}
		f.notices = append(f.notices, dataNotice{at: at, json: b})
	}
	t.wake()
}

// Resolve delayed controls at a single byte boundary. A forced CAN is
// stream metadata, never inserted into the underlying PTY output history.
func (t *terminal) dataGround(at int64, forced bool) {
	d := &t.data
	d.groundTimer.Stop()
	d.groundTimer = nil
	for f := range d.feeds {
		i := len(f.notices)
		for i > 0 && f.notices[i-1].at < 0 {
			i--
			f.notices[i].at = at
		}
		if forced {
			if i == len(f.notices) {
				if len(f.notices) >= 256 {
					t.endFeed(f)
					continue
				}
				f.notices = append(f.notices, dataNotice{at: at})
			}
			f.notices[i].cancel = true
		}
	}
}

type dataNotice struct {
	at     int64
	json   []byte
	cancel bool
}
type DataFeed struct {
	t       *terminal
	nonce   string
	offset  int64
	snap    []byte
	notices []dataNotice
	overrun bool
	// held is the output from offset on that the ring dropped before the
	// stream took it, heldN its length.
	held  [][]byte
	heldN int64
	// away is set while the stream has no connection; unsent is what the
	// transport took but had not written when it went.
	away   bool
	unsent int64
	mark   int64 // offset when the reader paused
	gone   chan struct{}
}

// Gone is closed once the feed has ended for falling behind.
func (f *DataFeed) Gone() <-chan struct{} { return f.gone }

// Away tells the feed its stream lost its connection with unsent bytes taken
// but not written. It reports false if the feed has already ended, or ends
// now because more is waiting than a stream that is away keeps.
func (f *DataFeed) Away(unsent int) bool {
	t := f.t
	t.mu.Lock()
	defer t.mu.Unlock()
	f.away, f.unsent = true, int64(unsent)
	t.dataLimits()
	t.dataUnpause()
	return !f.overrun
}

// Back tells the feed its stream has a connection again. It reports false
// if the feed ended while the stream was away.
func (f *DataFeed) Back() bool {
	t := f.t
	t.mu.Lock()
	defer t.mu.Unlock()
	f.away, f.unsent = false, 0
	t.dataUnpause()
	return !f.overrun
}

// backlog is what the feed's stream has not taken yet. The caller holds
// t.mu.
func (f *DataFeed) backlog() int64 { return f.t.history.end - f.offset + f.unsent }

// endFeed ends a feed that fell too far behind. The caller holds t.mu.
func (t *terminal) endFeed(f *DataFeed) {
	if f.overrun {
		return
	}
	f.overrun = true
	f.held, f.heldN = nil, 0
	close(f.gone)
	t.dataUnpause()
}

// appendOutput adds program output to the history. Each feed first keeps
// the bytes the ring is about to drop before its stream took them. The
// caller holds t.mu.
func (t *terminal) appendOutput(p []byte) {
	h := &t.history
	start := h.end - int64(len(h.buf))
	keep := h.end + int64(len(p)) - historyLimit // the oldest byte left after p
	if keep > start {
		for f := range t.data.feeds {
			from := f.offset + f.heldN
			if f.overrun || from >= keep {
				continue
			}
			b := make([]byte, 0, keep-from)
			for at := from; at < min(keep, h.end); {
				chunk := h.read(at, nil).Data
				chunk = chunk[:min(int64(len(chunk)), min(keep, h.end)-at)]
				b = append(b, chunk...)
				at += int64(len(chunk))
			}
			if keep > h.end {
				b = append(b, p[max(from, h.end)-h.end:keep-h.end]...)
			}
			f.held = append(f.held, b)
			f.heldN += int64(len(b))
		}
	}
	h.append(p)
	t.dataLimits()
}

// dataLimits ends the feeds that have more waiting than Rex keeps. The
// caller holds t.mu.
func (t *terminal) dataLimits() {
	for f := range t.data.feeds {
		if b := f.backlog(); b > feedBacklogLimit || f.away && b > feedAwayLimit {
			t.endFeed(f)
		}
	}
}

// dataBehind reports whether the PTY reader should wait: every connected
// feed is far behind. The caller holds t.mu.
func (t *terminal) dataBehind() bool {
	d := &t.data
	live := false
	if !d.closed && !t.retiring {
		for f := range d.feeds {
			if f.overrun || f.away {
				continue
			}
			live = true
			if b := f.backlog(); b <= feedResumeAt || !d.paused && b <= feedPauseAt {
				live = false
				break
			}
		}
	}
	d.paused = live
	return live
}

// dataUnpause lets a waiting PTY reader look again. The caller holds t.mu.
func (t *terminal) dataUnpause() {
	if t.data.unpause != nil {
		close(t.data.unpause)
		t.data.unpause = nil
	}
}

// dataWait holds the PTY reader while every connected stream is far behind,
// and ends the streams that take nothing for the whole of a long pause. The
// caller holds t.mu.
func (t *terminal) dataWait() {
	var stall *time.Timer
	for t.dataBehind() {
		if stall == nil {
			for f := range t.data.feeds {
				f.mark = f.offset
			}
			stall = time.NewTimer(feedStallTimeout)
		}
		if t.data.unpause == nil {
			t.data.unpause = make(chan struct{})
		}
		wake := t.data.unpause
		t.mu.Unlock()
		stalled := false
		select {
		case <-wake:
		case <-stall.C:
			stalled = true
		}
		t.mu.Lock()
		if stalled {
			for f := range t.data.feeds {
				if !f.away && f.offset == f.mark {
					t.endFeed(f)
				}
			}
			t.wake()
			stall = nil
		}
	}
	if stall != nil {
		stall.Stop()
	}
}

func IsMissingSession(err error) bool { return errors.Is(err, noSession) }

func (s *Server) CheckDataBlock(sessionID, blockID string) error {
	s.mu.RLock()
	aux := s.auxLocked(sessionID, blockID) != nil
	s.mu.RUnlock()
	if aux {
		return nil
	}
	_, _, _, err := s.rexBlock(rexBlockRef{sessionID, blockID}, false)
	return err
}
func (s *Server) OpenDataFeed(sessionID, blockID string, nonce uint64) (*DataFeed, error) {
	t, _, _, err := s.rexBlock(rexBlockRef{sessionID, blockID}, false)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// The window may have transferred between the topology lookup and this
	// lock. Never attach a new feed through the session it left.
	if t.sessionID != sessionID {
		return nil, noBlock
	}
	if err := t.dataEnsure(); err != nil {
		return nil, err
	}
	snap, err := t.data.vt.Snapshot()
	if err != nil {
		return nil, err
	}
	f := &DataFeed{t: t, nonce: strconv.FormatUint(nonce, 10), offset: t.history.end, snap: snap, gone: make(chan struct{})}
	if t.data.feeds == nil {
		t.data.feeds = make(map[*DataFeed]bool)
	}
	t.data.feeds[f] = true
	// Rex describes the processes to every client that starts receiving.
	go t.processChanged(true)
	t.dataNotice(t.resizeNotice(), f)
	if t.exit != nil {
		t.dataNotice(t.exitNotice(), f)
	}
	return f, nil
}
func (f *DataFeed) Close() {
	t := f.t
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.data.feeds, f)
	f.snap = nil
	f.notices = nil
	f.held, f.heldN = nil, 0
	t.dataUnpause()
	t.wake()
}

// Next has one caller per stream. The transport retains the returned bytes
// until it has completed their WebSocket write, including across disconnects.
func (f *DataFeed) Next(ctx context.Context) ([]byte, error) {
	t := f.t
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		if t.data.closed || !t.data.feeds[f] {
			return nil, ErrDataClosed
		}
		if t.data.err != nil {
			return nil, t.data.err
		}
		if f.overrun {
			return nil, ErrDataOverrun
		}
		if len(f.snap) > 0 {
			n := min(len(f.snap), outputChunk)
			b := f.snap[:n]
			f.snap = f.snap[n:]
			if len(f.snap) == 0 {
				f.snap = nil
			}
			return b, nil
		}
		limit := t.history.end
		if len(f.notices) > 0 && f.notices[0].at >= 0 {
			v := f.notices[0]
			if v.at == f.offset {
				f.notices[0] = dataNotice{}
				f.notices = f.notices[1:]
				var b []byte
				if v.cancel {
					b = append(b, 0x18)
				}
				if len(v.json) == 0 {
					return b, nil
				}
				b = append(b, "\x1b_rex1;"...)
				b = append(b, f.nonce...)
				b = append(b, ';')
				b = append(b, v.json...)
				return append(b, 27, '\\'), nil
			}
			limit = min(limit, v.at)
		}
		if n := min(limit-f.offset, outputChunk); n > 0 {
			var b []byte
			if len(f.held) > 0 {
				// Like a history read, take up to a chunk at a time.
				b = make([]byte, 0, min(n, f.heldN))
				for len(b) < cap(b) {
					k := copy(b[len(b):cap(b)], f.held[0])
					b = b[:len(b)+k]
					if f.held[0] = f.held[0][k:]; len(f.held[0]) == 0 {
						f.held[0] = nil
						f.held = f.held[1:]
					}
				}
				f.heldN -= int64(len(b))
			} else {
				b = t.history.read(f.offset, nil).Data
				b = b[:min(int64(len(b)), n)]
			}
			f.offset += int64(len(b))
			t.dataUnpause()
			return b, nil
		}
		if t.changed == nil {
			t.changed = make(chan struct{})
		}
		wake := t.changed
		t.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
		}
		t.mu.Lock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
}

// RexAttached is a snapshot under the topology lock. All blocks present in
// the returned windows' tiled layouts are eligible for bootstrap tickets.
type RexAttached struct {
	Session sessionHead     `json:"session"`
	View    *rexSessionView `json:"view"`
	Visible []string        `json:"-"`
}

func (s *Server) BootstrapViews(preferred string, requested *[]string) ([]sessionHead, []RexAttached, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, nil, unavailable
	}
	sessions := make([]sessionHead, len(s.tree.Sessions))
	index := make(map[string]int, len(sessions))
	for i, se := range s.tree.Sessions {
		sessions[i] = se.sessionHead
		index[se.ID] = i
	}
	ids := []string{}
	if requested != nil {
		ids = *requested
	} else if len(sessions) > 0 {
		if _, ok := index[preferred]; !ok {
			preferred = sessions[0].ID
		}
		ids = []string{preferred}
	}
	views := []RexAttached{}
	for _, id := range ids {
		i, ok := index[id]
		if !ok {
			continue
		}
		delete(index, id)
		se := &s.tree.Sessions[i]
		v := RexAttached{Session: se.sessionHead, View: s.rexView(se)}
		for _, win := range se.Windows {
			for _, b := range win.Blocks {
				v.Visible = append(v.Visible, b.ID)
			}
		}
		views = append(views, v)
	}
	return sessions, views, nil
}

type dataClientKey struct{}

func WithDataClient(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, dataClientKey{}, id)
}
func (s *Server) ForgetDataClient(id, sessionID string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, se := range s.tree.Sessions {
		if sessionID != "" && se.ID != sessionID {
			continue
		}
		for _, w := range se.Windows {
			for _, b := range w.Blocks {
				if t := s.live[b.ID]; t != nil {
					t.forgetDesired(id)
				}
			}
		}
		for _, b := range se.Detached {
			if t := s.live[b.ID]; t != nil {
				t.forgetDesired(id)
			}
		}
	}
}

// desireCreatedSize records that the client that created the terminal
// with a starting size wants that size, as a resize from it would.
func (t *terminal) desireCreatedSize(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	z := t.createdSize
	if z.cols == 0 {
		return
	}
	t.createdSize = termSize{}
	if t.data.desired == nil {
		t.data.desired = map[string]requestedSize{}
	}
	t.data.desired[client] = requestedSize{client, z.cols, z.rows, time.Now().UTC(), true}
}
func (t *terminal) rexSize(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	if name == "size" {
		if err := rexBlockArgs(terminalCreator, name, raw, &rterminal.SizeReq{}); err != nil {
			return nil, err
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		w, h := t.data.cell()
		desired := make([]requestedSize, 0, len(t.data.desired))
		for _, v := range t.data.desired {
			desired = append(desired, v)
		}
		sort.Slice(desired, func(i, j int) bool { return desired[i].Updated.After(desired[j].Updated) })
		var owner any
		if t.owner != "" {
			owner = t.owner
		}
		return struct {
			Columns      int             `json:"columns"`
			Rows         int             `json:"rows"`
			CellWidthPx  int             `json:"cell_width_px"`
			CellHeightPx int             `json:"cell_height_px"`
			Owner        any             `json:"owner"`
			Desired      []requestedSize `json:"desired"`
		}{t.cols, t.rows, w, h, owner, desired}, nil
	}
	var in rterminal.ResizeReq
	if err := rexBlockArgs(terminalCreator, name, raw, &in); err != nil {
		return nil, err
	}
	switch {
	case in.Columns < 1 || in.Columns > 65535:
		return nil, &fault{400, "input: validating: columns must be between 1 and 65535"}
	case in.Rows < 1 || in.Rows > 65535:
		return nil, &fault{400, "input: validating: rows must be between 1 and 65535"}
	}
	var p struct {
		Cols, Rows int
		W, H       *int
	}
	p.Cols, p.Rows = int(in.Columns), int(in.Rows)
	if in.CellWidthPx != nil {
		w := int(*in.CellWidthPx)
		p.W = &w
	}
	if in.CellHeightPx != nil {
		h := int(*in.CellHeightPx)
		p.H = &h
	}
	if (p.W == nil) != (p.H == nil) || p.W != nil && (*p.W < 1 || *p.W > 65535 || *p.H < 1 || *p.H > 65535) {
		return nil, &fault{400, "invalid cell dimensions"}
	}
	id, _ := ctx.Value(dataClientKey{}).(string)
	caller := id
	if caller == "" {
		caller = httpCaller(ctx)
	}
	var principal any
	if t.principalOf != nil {
		principal = t.principalOf(caller)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	w, h := t.data.cell()
	if p.W != nil {
		w, h = *p.W, *p.H
	}
	// An owned block follows its owner. Another client's size waits until
	// that client owns the block.
	if t.owner == "" || t.owner == caller {
		if err := t.resizeLocked(p.Cols, p.Rows, w, h); err != nil {
			return nil, err
		}
		// Rex reports every applied resize, with who asked for it.
		if t.emit != nil {
			owner := t.owner
			if owner == "" {
				owner = caller
			}
			var o any
			if owner != "" {
				o = owner
			}
			t.emit("terminal.size_changed", struct {
				Cols  int `json:"columns"`
				Rows  int `json:"rows"`
				W     int `json:"cell_width_px"`
				H     int `json:"cell_height_px"`
				Owner any `json:"owner"`
				Who   any `json:"principal,omitempty"`
			}{p.Cols, p.Rows, w, h, o, principal})
		}
	}
	if id != "" {
		if t.data.desired == nil {
			t.data.desired = map[string]requestedSize{}
		}
		t.data.desired[id] = requestedSize{id, p.Cols, p.Rows, time.Now().UTC(), false}
	}
	return struct{}{}, nil
}
func (t *terminal) resizeLocked(cols, rows, w, h int) error {
	if cols < 1 || cols > 32767 || rows < 1 || rows > 32767 || int64(cols)*int64(rows) > 1<<20 {
		return &fault{400, "terminal dimensions exceed supported bounds"}
	}
	if t.retiring {
		return &fault{409, "terminal has exited"}
	}
	ow, oh := t.data.cell()
	if cols == t.cols && rows == t.rows && w == ow && h == oh {
		return nil
	}
	if err := t.dataEnsure(); err != nil {
		return fmt.Errorf("initializing terminal snapshot: %w", err)
	}
	if err := t.dev.Resize(cols, rows); err != nil {
		return err
	}
	t.cols, t.rows, t.data.cellW, t.data.cellH = cols, rows, w, h
	t.data.err = t.data.vt.Resize(cols, rows, w, h)
	t.queueReplies() // an in-band size report (mode 2048)
	if t.data.err != nil {
		t.wake()
		return t.data.err
	}
	t.dataNotice(t.resizeNotice(), nil)
	return nil
}
