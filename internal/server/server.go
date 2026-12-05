// Package server owns PTYs and their session layouts. The enclosing HTTP
// gateway authenticates requests; the handler must not be exposed unwrapped.
package server

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lockwo/openrex/internal/events"
	"github.com/lockwo/openrex/internal/hosts"
	"github.com/lockwo/openrex/internal/pairing"
	"github.com/lockwo/openrex/internal/resume"
	"github.com/lockwo/openrex/internal/status"
)

type Server struct {
	Events    events.Log
	RexHostID string // Set before serving, shared with the Rex status response.
	// InstanceID identifies this run of the server, as server.status reports it.
	InstanceID  string
	mu          sync.RWMutex
	tree        layout
	live        map[string]*terminal
	path        string
	resume      *resume.Store
	closed      bool
	shutdown    sync.Once
	retirements sync.WaitGroup
	idempotent  map[string]rexIdempotent // Guarded by mu.
	// Blocks closed by their program's exit, kept briefly so a REST reader
	// already following one still gets its last output and status. Guarded
	// by mu.
	exited       map[string]*terminal
	historyMu    sync.Mutex
	focusHistory map[string]*focusLog // Guarded by historyMu.
	stopHook     func()               // Guarded by mu.
	presence     presence
	// The native control handler's clients, guarded by mu.
	controlClients func(ClientQuery) []map[string]any
	controlCount   func(bool) int
	// The host list and the built-in Tailscale control, guarded by mu.
	hosts     *hosts.Store
	tailscale Tailscale
	// Device pairing and the executable that serves "__internal", guarded
	// by mu.
	pairing     *pairing.Controller
	internalExe string
	// Block owners and the clients that can own blocks, guarded by mu.
	own ownership
	// Closes that clients can still undo, guarded by mu.
	undo undoState
	// The configuration file and the client requests it serves.
	cfg configState
	// The fs and tunnel blocks, guarded by mu (rex_aux.go).
	aux auxState
	// What clients may create, guarded by mu.
	limits Limits
}

func New() *Server {
	paneTerm() // decided once, as the server starts
	return &Server{tree: layout{Version: 1, Sessions: []session{}}, live: make(map[string]*terminal), focusHistory: make(map[string]*focusLog), RexHostID: strings.TrimPrefix(newID("host"), "host:"), InstanceID: uuid.NewString(), limits: DefaultLimits}
}

// sessionError is a 404 named after the session it names, still recognized
// as session_not_found by the wire classifier.
type sessionError struct{ text string }

func (e *sessionError) Error() string   { return e.text }
func (e *sessionError) StatusCode() int { return 404 }
func (e *sessionError) Unwrap() error   { return noSession }

// SessionExists reports a missing session the way a session-scoped method
// does, so the native control handler can order existence before attachment.
func (s *Server) SessionExists(id string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.tree.findSession(id) < 0 {
		return &sessionError{"session " + id + " not found"}
	}
	return nil
}

// The caller holds the topology lock.
func (s *Server) nextSessionSeq() int64 {
	var max int64
	for _, se := range s.tree.Sessions {
		if se.Seq > max {
			max = se.Seq
		}
	}
	return max + 1
}

func (s *Server) supervise(id ids, t *terminal, policy exitPolicy) {
	t.sessionID = id.Session
	t.policy = policy
	t.ended = func() { s.closeExited(id.Block, t) }
	t.principalOf = s.clientPrincipal
	t.supervise(func(kind string, data any) {
		if t.sessionID != "" && !t.silenced.Load() {
			s.Events.Emit(kind, t.sessionID, id.Block, data)
		}
	})
}

// exitedRetention bounds how long a REST output reader can finish reading a
// block that its program's exit closed.
const exitedRetention = 10 * time.Second

// closeExited closes a block whose program exited, as block.close would. A
// block that was already removed, or a server shutting down, keeps its
// layout: shutdown must leave blocks to restore.
func (s *Server) closeExited(id string, t *terminal) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if freed, ok := s.heldExitedLocked(id, t); ok {
		s.mu.Unlock()
		s.retireHeld(freed)
		return
	}
	if s.live[id] != t {
		s.mu.Unlock()
		return
	}
	// Unlike block.close, Rex selects the previous visible pane in layout
	// order, then the next, rather than the most recently focused pane.
	removed, err := s.unpublish("blocks", id, neighborFocus)
	if err != nil {
		s.mu.Unlock()
		return
	}
	s.retirements.Add(1)
	if s.exited == nil {
		s.exited = make(map[string]*terminal)
	}
	s.exited[id] = t
	s.mu.Unlock()
	time.AfterFunc(exitedRetention, func() {
		s.mu.Lock()
		if s.exited[id] == t {
			delete(s.exited, id)
		}
		s.mu.Unlock()
	})
	s.retireRemoved(removed)
}

// StopHook is called by an HTTP server.stop, after the reply has gone out.
// The native control socket carries its own hook; without either one, stop
// answers not_supported.
func (s *Server) StopHook(stop func()) {
	s.mu.Lock()
	s.stopHook = stop
	s.mu.Unlock()
}

// RequestShutdown marks every mutation unavailable, ahead of the deferred
// Close that SIGTERM and server.stop share. Stale responses become
// "server is shutting down", matching a server that received SIGTERM.
func (s *Server) RequestShutdown() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

func (s *Server) Close() error {
	s.shutdown.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.recordDirsLocked(false)
		live := s.live
		s.live = nil
		held := s.releaseAllHoldsLocked()
		s.mu.Unlock()
		for _, t := range live {
			t.resume.Stop(true)
			t.kill()
		}
		// Held closes never reached the saved layout: nothing resumes them.
		for _, t := range held {
			t.resume.Stop(false)
			t.kill()
		}
		for _, t := range live {
			<-t.done
		}
		for _, t := range held {
			<-t.done
		}
		s.retirements.Wait()
		s.closeAuxAll()
	})
	return nil
}

// recordDirsLocked saves where each pane's foreground process is, so that a
// restore starts the pane there, as Rex's saved process_cwd does. busyOnly
// limits it to panes with output or input since the last look, the only
// panes Rex's periodic save looks at. The caller holds s.mu.
func (s *Server) recordDirsLocked(busyOnly bool) {
	if s.path == "" {
		return
	}
	var busy map[*terminal]bool
	if busyOnly {
		for _, t := range s.live {
			t.mu.Lock()
			if t.busy {
				t.busy = false
				if busy == nil {
					busy = make(map[*terminal]bool)
				}
				busy[t] = true
			}
			t.mu.Unlock()
		}
		if busy == nil {
			return
		}
	}
	next := s.tree.branch(-1, -1)
	changed := false
	move := func(blocks []block) []block {
		out := slices.Clone(blocks)
		for k := range out {
			if t := s.live[out[k].ID]; t != nil && (!busyOnly || busy[t]) {
				if dir := t.workingDir(); filepath.IsAbs(dir) && dir != out[k].CWD {
					out[k].CWD, changed = dir, true
				}
				// Rex restores a terminal at its last size; the default
				// size goes unsaved.
				t.mu.Lock()
				cols, rows := t.cols, t.rows
				t.mu.Unlock()
				if cols == 80 && rows == 24 {
					cols, rows = 0, 0
				}
				if cols != out[k].Columns || rows != out[k].Rows {
					out[k].Columns, out[k].Rows, changed = cols, rows, true
				}
			}
		}
		return out
	}
	for i := range next.Sessions {
		se := &next.Sessions[i]
		se.Windows = slices.Clone(se.Windows)
		for j := range se.Windows {
			se.Windows[j].Blocks = move(se.Windows[j].Blocks)
		}
		se.Detached = move(se.Detached)
	}
	if !changed {
		return
	}
	if err := s.save(next); err == nil {
		s.tree = next
	}
}

// dirSaveInterval is how often Rex saves the working directory of panes
// that had output or input since its last save.
const dirSaveInterval = time.Second

// recordDirsPeriodically keeps the saved directories current while the
// server runs, so a server that is killed restores panes where Rex would.
func (s *Server) recordDirsPeriodically() {
	tick := time.NewTicker(dirSaveInterval)
	defer tick.Stop()
	for range tick.C {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		s.recordDirsLocked(true)
		s.mu.Unlock()
	}
}

// resumeSnapshotInterval is how often Rex snapshots every block. Each
// terminal's saved program record becomes the one it would resume then, so a
// record that a restart already tried goes once nothing reported it again.
const resumeSnapshotInterval = 10 * time.Minute

// snapshotResumePeriodically saves the record of every terminal each
// resumeSnapshotInterval while the server runs.
func (s *Server) snapshotResumePeriodically() {
	tick := time.NewTicker(resumeSnapshotInterval)
	defer tick.Stop()
	for range tick.C {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		live := slices.Collect(maps.Values(s.live))
		s.mu.Unlock()
		for _, t := range live {
			t.resume.Snapshot()
		}
	}
}

type fault struct {
	code    int
	message string
}

func (e *fault) Error() string   { return e.message }
func (e *fault) StatusCode() int { return e.code }

var unavailable = &fault{503, "server is shutting down"}
var noBlock = &fault{404, "block not found"}
var noSession = &fault{404, "session not found"}

type launch struct {
	SessionID  string       `json:"session_id"`
	BlockID    string       `json:"block_id"`
	Direction  string       `json:"direction"`
	Label      string       `json:"label"`
	BlockLabel string       `json:"block_label"`
	Argv       []string     `json:"argv"`
	CWD        string       `json:"cwd"`
	Exit       *exitOptions `json:"exit,omitempty"`
	// viaLogin marks a direct command Rex would start through login(1). A
	// plain shell (no argv) is always one.
	viaLogin bool
	// program is the file Argv runs when Argv[0] only names it.
	program string
	// Shell is a shell to start, in place of the account's, when Argv is
	// empty.
	Shell string
	// Env overrides or clears (nil value) inherited environment variables.
	Env map[string]*string `json:"env,omitempty"`
	// size is the terminal's starting size.
	size termSize
	// theme is the terminal's starting theme, and themeErr why the
	// creator's theme can't be one, which Rex reports once the program
	// has started.
	theme    *terminalTheme
	themeErr error
	// input is typed into the terminal as its program starts.
	input string
	// restart is what a restored terminal starts.
	restart ShellOptions
}

// record is the saved block of a terminal the launch starts.
func (l launch) record(b block) block {
	b.Exit, b.Shell, b.Login, b.Env, b.Theme = l.Exit, l.restart.Shell, l.restart.Login, l.restart.vars, l.restart.Theme
	return b
}

func (s *Server) create(kind string, p launch) (ids, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createLocked(kind, p, placement{focus: true})
}

type placement struct {
	windowLabel string
	splitID     string
	ratio       float64
	before      bool
	focus       bool
	// owner is the creating client, which owns the block if it is attached
	// to the session.
	owner string
}

func (s *Server) createLocked(kind string, p launch, place placement) (ids, error) {
	if s.closed {
		return ids{}, unavailable
	}
	var id ids
	var next layout
	var i, j, k int
	dir := p.CWD
	blockLabel := p.BlockLabel
	direction := "root"
	switch kind {
	case "sessions":
		if err := s.sessionLimitLocked(); err != nil {
			return id, err
		}
		if err := s.blockLimitLocked(); err != nil {
			return id, err
		}
		next = s.tree.branch(-1, -1)
		id.Session, id.Window = newID("session"), newID("window")
		i = len(next.Sessions)
		// Rex names an unlabeled session "adjective-noun", and an unlabeled
		// window after the end of its ID, whichever client created it.
		defaultLabel := s.defaultSessionLabel(id.Session)
		label := p.Label
		if label == "" {
			label = defaultLabel
		}
		windowLabel := place.windowLabel
		if windowLabel == "" {
			windowLabel = rexDefaultLabel("Window", id.Window)
		}
		next.Sessions = append(next.Sessions, session{sessionHead: sessionHead{id.Session, label}, Seq: s.nextSessionSeq(), DefaultLabel: defaultLabel, Windows: []window{{windowHead: windowHead{id.Window, windowLabel}}}})
	case "windows":
		i = s.tree.findSession(p.SessionID)
		if i < 0 {
			return id, noSession
		}
		if err := s.windowLimitLocked(&s.tree.Sessions[i], false); err != nil {
			return id, err
		}
		if err := s.blockLimitLocked(); err != nil {
			return id, err
		}
		next = s.tree.branch(i, -1)
		sess := &next.Sessions[i]
		id.Session, id.Window = sess.ID, newID("window")
		j = len(sess.Windows)
		label := p.Label
		if label == "" {
			label = rexDefaultLabel("Window", id.Window)
		}
		sess.Windows = append(sess.Windows, window{windowHead: windowHead{id.Window, label}})
	case "splits":
		if p.Direction != "right" && p.Direction != "below" {
			return id, &fault{400, "direction must be right or below"}
		}
		i, j, k = s.tree.findBlock(p.BlockID)
		if i < 0 {
			return id, noBlock
		}
		if err := s.blockLimitLocked(); err != nil {
			return id, err
		}
		if err := s.paneLimitLocked(&s.tree.Sessions[i].Windows[j]); err != nil {
			return id, err
		}
		next = s.tree.branch(i, j)
		sess := next.Sessions[i]
		win := sess.Windows[j]
		id.Session, id.Window = sess.ID, win.ID
		if !place.before {
			k++
		}
		blockLabel, direction = p.Label, p.Direction
	default:
		return id, errors.New("unknown creation operation")
	}
	cwd := terminalDir(dir)
	if blockLabel == "" {
		blockLabel = "shell" // The Rex terminal creator's label, whatever it runs.
	}
	id.Block = newID("block")
	win := &next.Sessions[i].Windows[j]
	oldFocus := win.focusedBlock()
	newBlock := p.record(block{ID: id.Block, Label: blockLabel, Direction: direction, CWD: cwd})
	if place.before {
		newBlock.Direction = win.Blocks[k].Direction
		win.Blocks[k].Direction = direction
	}
	win.Blocks = slices.Insert(win.Blocks, k, newBlock)
	leaf := &pane{BlockID: id.Block}
	if kind == "splits" {
		if place.splitID == "" {
			place.splitID = newID("split")
		}
		first, second := &pane{BlockID: p.BlockID}, leaf
		if place.before {
			first, second = second, first
		}
		win.replaceLeaf(p.BlockID, &pane{SplitID: place.splitID, Ratio: place.ratio, Direction: direction, First: first, Second: second})
	} else {
		win.Layout = leaf
	}
	win.Focus = oldFocus
	if oldFocus == "" || place.focus {
		win.setFocus(id.Block)
	}
	se := &next.Sessions[i]
	oldActive := ""
	if kind != "sessions" {
		oldActive = s.tree.Sessions[i].activeWindowID()
	}
	if se.ActiveWindow == "" {
		se.ActiveWindow = se.Windows[0].ID
	}
	if place.focus {
		se.ActiveWindow = win.ID
	}
	se.Revision++
	t, err := spawnLaunch(id, p, cwd, s.resumer())
	if err != nil {
		return ids{}, creatorError(err)
	}
	if err := s.save(next); err != nil {
		t.supervise(nil)
		t.kill()
		<-t.done
		return ids{}, fmt.Errorf("saving layout: %w", err)
	}
	s.tree, s.live[id.Block] = next, t
	if kind == "sessions" {
		s.Events.Emit("session.created", id.Session, "", next.Sessions[i].sessionHead)
	}
	// Rex announces a new window after its first block and the block's owner.
	// A new session's events reach no one, so they keep creation order.
	if kind == "sessions" {
		s.Events.Emit("window.created", id.Session, "", win.windowHead)
	}
	s.announceProcess(id.Session, id.Block, t)
	s.Events.Emit("block.created", id.Session, id.Block, id)
	s.claimCreatedLocked(id.Session, id.Block, place.owner)
	if kind == "windows" {
		s.Events.Emit("window.created", id.Session, "", win.windowHead)
	}
	if oldActive != se.ActiveWindow {
		s.emitActiveWindowChanged(se)
	}
	s.emitViewChanged(se)
	s.supervise(id, t, p.Exit.policy(p.viaLogin || len(p.Argv) == 0))
	return id, nil
}

// remove detaches the subtree atomically. It reaps the processes before
// DELETE returns, without holding the topology lock across PTY shutdown.
func (s *Server) remove(kind, key string) error {
	s.mu.Lock()
	removed, err := s.unpublish(kind, key, recentFocus)
	if err == nil {
		s.retirements.Add(1)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.retireRemoved(removed)
	return nil
}

func (s *Server) retireRemoved(removed []*terminal) {
	defer s.retirements.Done()
	for _, t := range removed {
		t.resume.Stop(false)
		t.kill()
	}
	for _, t := range removed {
		<-t.done
	}
}

// endBlockLocked takes a block that left the tree out of service, with
// no event: a terminal stops sending its session's events and is returned
// for retireRemoved, and any other block ends at once.
func (s *Server) endBlockLocked(id string) *terminal {
	t := s.live[id]
	if t == nil {
		s.dropAuxLocked(id)
		return nil
	}
	t.mu.Lock()
	t.changeSession("")
	t.mu.Unlock()
	delete(s.live, id)
	return t
}

// unpublish removes a session, or a block with focus passing as focus says.
func (s *Server) unpublish(kind, key string, focus dropFocus) ([]*terminal, error) {
	if s.closed {
		return nil, unavailable
	}
	var next layout
	var i, j int
	var removed []ids
	var windows []string
	var dropSession, viewChanged, hadWindows bool
	oldActive := ""
	if kind == "sessions" {
		i = s.tree.findSession(key)
		if i < 0 {
			return nil, noSession
		}
		next = s.tree.branch(-1, -1)
		for _, w := range next.Sessions[i].Windows {
			for _, b := range w.Blocks {
				removed = append(removed, ids{key, w.ID, b.ID})
			}
			windows = append(windows, w.ID)
		}
		for _, b := range next.Sessions[i].Detached {
			removed = append(removed, ids{key, "", b.ID})
		}
		dropSession = true
	} else {
		i, j, _ = s.tree.findBlock(key)
		detached := -1
		if i < 0 {
			if i = s.tree.blockSession(key); i < 0 {
				return nil, noBlock
			}
			detached = s.tree.Sessions[i].detachedIndex(key)
		}
		next = s.tree.branch(i, -1)
		sess := &next.Sessions[i]
		oldActive = sess.activeWindowID()
		if detached >= 0 {
			// A detached block isn't part of the view or its revision.
			removed = []ids{{sess.ID, "", key}}
			sess.Detached = slices.Delete(slices.Clone(sess.Detached), detached, detached+1)
		} else {
			// Like Rex, a session outlives its last window.
			removed = []ids{{sess.ID, sess.Windows[j].ID, key}}
			if _, closed := sess.takeBlock(j, key, focus); closed != nil {
				windows = append(windows, closed.ID)
			}
			sess.Revision++
			viewChanged = true
		}
	}
	sid := next.Sessions[i].ID
	var revision int64
	if dropSession {
		// Rex closes the placed blocks one at a time, each a revision of
		// the view, and announces only the last.
		revision = next.Sessions[i].Revision + int64(len(removed)-len(next.Sessions[i].Detached))
		next.Sessions = slices.Delete(next.Sessions, i, i+1)
		// Rex closes a destroyed session's windows without announcing them.
		hadWindows = len(windows) > 0
		windows = nil
	}
	if err := s.save(next); err != nil {
		return nil, fmt.Errorf("saving layout: %w", err)
	}
	s.tree = next
	terms := make([]*terminal, 0, len(removed))
	for _, id := range removed {
		t := s.live[id.Block]
		delete(s.live, id.Block)
		s.forgetOwnerLocked(id.Block)
		if t != nil {
			// A closed block's program ends without an event.
			t.silenced.Store(true)
			terms = append(terms, t)
		} else {
			s.dropAuxLocked(id.Block)
		}
	}
	if dropSession && hadWindows {
		// The caller announced the session's clients leaving; then come
		// the emptied view and the closed blocks. A session without
		// windows has no view to empty.
		s.Events.Emit("session.view_changed", sid, "", map[string]int64{"revision": revision})
	}
	// Rex announces a closed block after the layout change it caused, and
	// a destroyed session after its blocks and windows.
	if !viewChanged {
		s.emitBlocksDeleted(sid, removed)
	}
	for _, id := range windows {
		s.Events.Emit("window.deleted", sid, "", map[string]string{"window_id": id})
	}
	if dropSession {
		// Destroying a session detaches every client, which frees the
		// closes they held in it.
		s.retireHeld(s.freeHoldsInLocked(func(h *closeHold) bool { return h.session == sid && h.kind != holdSession }, sid))
		s.forgetSessionClientsLocked(sid)
		s.Events.Emit("session.deleted", sid, "", map[string]string{"session_id": sid})
	} else if viewChanged {
		se := &next.Sessions[i]
		if se.activeWindowID() != oldActive {
			s.emitActiveWindowChanged(se)
		}
		s.emitViewChanged(se)
		s.emitBlocksDeleted(sid, removed)
	}
	return terms, nil
}

func (s *Server) emitBlocksDeleted(sid string, removed []ids) {
	for _, id := range removed {
		s.Events.Emit("block.deleted", sid, id.Block, id)
	}
}

type blockView struct {
	block
	StreamID      string         `json:"stream_id"`
	Cols          int            `json:"cols"`
	Rows          int            `json:"rows"`
	ExitCode      *int           `json:"exit_code"`
	Title         string         `json:"title,omitempty"`
	ProgramStatus *status.Record `json:"program_status,omitempty"`
}
type windowView struct {
	windowHead
	Blocks []blockView `json:"blocks"`
	Layout *pane       `json:"layout"`
	// Floating layers, back to front, drawn over the tiled layout.
	Layers    []layer `json:"layers,omitempty"`
	Focus     string  `json:"focused_block_id"`
	Zoomed    string  `json:"zoomed_block_id,omitempty"`
	TiledZoom string  `json:"tiled_zoomed_block_id,omitempty"`
}
type sessionView struct {
	sessionHead
	Windows      []windowView `json:"windows"`
	ActiveWindow string       `json:"active_window_id,omitempty"`
}
type listView struct {
	Sessions []sessionView `json:"sessions"`
}

func (s *Server) list() (listView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return listView{}, unavailable
	}
	out := listView{make([]sessionView, len(s.tree.Sessions))}
	for i, se := range s.tree.Sessions {
		sv := sessionView{sessionHead: se.sessionHead, Windows: make([]windowView, len(se.Windows))}
		if j := se.activeWindow(); j >= 0 {
			sv.ActiveWindow = se.Windows[j].ID
		}
		for j, w := range se.Windows {
			wv := windowView{windowHead: w.windowHead, Blocks: make([]blockView, len(w.Blocks)), Layout: w.Layout, Layers: w.Layers, Focus: w.focusedBlock(), TiledZoom: w.TiledZoom}
			wv.Zoomed = w.zoomedBlock()
			for k, b := range w.Blocks {
				t := s.live[b.ID]
				if t == nil {
					wv.Blocks[k] = blockView{block: b}
					continue
				}
				t.mu.Lock()
				wv.Blocks[k] = blockView{b, t.streamID, t.cols, t.rows, t.exit, t.titles.title, t.active}
				t.mu.Unlock()
			}
			sv.Windows[j] = wv
		}
		out.Sessions[i] = sv
	}
	return out, nil
}

// get finds a live block. With exited, it also finds a block its program's
// exit closed moments ago, for a reader that is finishing its output.
func (s *Server) get(id string, exited bool) (*terminal, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, unavailable
	}
	t := s.live[id]
	if t == nil && exited {
		t = s.exited[id]
	}
	if t == nil {
		return nil, noBlock
	}
	return t, nil
}

// terminalDir is where a new terminal starts, as Rex chooses: the directory
// asked for, a relative one against the server's own working directory and
// with no ~ expansion, when it exists; otherwise, and when none was asked
// for, the home directory. A split does not inherit its anchor's.
func terminalDir(dir string) string {
	if dir != "" {
		if abs, err := filepath.Abs(dir); err == nil {
			if st, err := os.Stat(abs); err == nil && st.IsDir() {
				return abs
			}
		}
	}
	return homeDir()
}
