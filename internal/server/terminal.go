package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"github.com/lockwo/openrex/internal/buildinfo"
	"github.com/lockwo/openrex/internal/procinfo"
	"github.com/lockwo/openrex/internal/resume"
	"github.com/lockwo/openrex/internal/status"
	"github.com/lockwo/openrex/internal/terminfo"
)

type ids struct {
	Session string `json:"session_id"`
	Window  string `json:"window_id"`
	Block   string `json:"block_id"`
}

// processExit keeps the OS result distinct from the shell-style status used
// by OpenRex's REST API (128 + signal on Unix).
type processExit struct {
	Code  int    `json:"exit_code"`
	Error string `json:"error,omitempty"`
}

// exitOptions is the Rex terminal's exit option object, shared by the Rex
// layout and the REST launch body. Left out, the terminal closes when its
// program exits, except after a quick failure.
type exitOptions struct {
	OnCompletion         *bool   `json:"on_completion,omitempty"`
	QuickExitThresholdMS *uint32 `json:"quick_exit_threshold_ms,omitempty"`
}

// exitPolicy decides whether a terminal block closes when its program exits.
type exitPolicy struct {
	keepOpen bool
	quick    time.Duration
	// Rex starts a plain shell, or a direct command without login:false,
	// through login(1). A quick exit there stays open even when it succeeds.
	holdQuickSuccess bool
}

func (o *exitOptions) policy(viaLogin bool) exitPolicy {
	p := exitPolicy{quick: 250 * time.Millisecond, holdQuickSuccess: viaLogin}
	if o != nil {
		p.keepOpen = o.OnCompletion != nil && !*o.OnCompletion
		if o.QuickExitThresholdMS != nil {
			p.quick = time.Duration(*o.QuickExitThresholdMS) * time.Millisecond
		}
	}
	return p
}

// closes reports whether a program that ran for ran, and failed or not,
// closes its block. A failure is a nonzero status or a signal.
func (p exitPolicy) closes(ran time.Duration, failed bool) bool {
	return !p.keepOpen && (ran > p.quick || !failed && !p.holdQuickSuccess)
}

type terminalCommand struct {
	Process *os.Process
	Dir     string
	Env     []string
}

type terminal struct {
	dev terminalDevice
	// silenced is set when the block is closed on request: its program's
	// end then sends no events, as in Rex.
	silenced       atomic.Bool
	cmd            terminalCommand
	reader, writer *os.File
	wakeWriter     chan struct{} // Tells writeLoop that queued holds bytes to send.
	done           chan struct{}
	streamID       string
	emit           func(string, any)
	sessionID      string // Current event and stream owner, protected by mu.
	agentBlock     string // The block whose agent socket this is, if it has one.
	resume         *resume.Pane
	started        time.Time
	policy         exitPolicy
	ended          func() // Closes the block. Set before supervise; nil keeps it.

	mu          sync.Mutex
	history     history
	data        terminalData
	copies      programCopies
	sel         mouseSelection
	tracker     status.Tracker
	active      *status.Record
	titles      titleParser
	exit        *int
	processExit processExit
	retiring    bool
	// principalOf names how a client authenticated. Call it without mu.
	principalOf func(string) any
	// busy records output or input since the periodic directory save last
	// looked at the terminal.
	busy bool
	// The looks at the terminal's processes and ports
	// (rex_terminal_watch.go, rex_terminal_ports.go).
	fg                foreground
	processKey        string
	processGeneration int
	portsKey          []byte
	portsAt           time.Time // when the look portsKey is from started
	portsListed       bool
	portProcs         map[int]procinfo.Process
	portHints         portHints
	progressThrottle  throttle
	// theme is the set_theme the screen uses, and themes what each client
	// last asked for, for when it owns the block.
	theme  *terminalTheme
	themes map[string]*terminalTheme
	// unfocused is whether the last focus event said the block lost focus.
	// A terminal starts focused.
	unfocused bool
	// createdSize is the size the creation asked for, until the creator
	// is recorded as wanting it.
	createdSize termSize
	// ports is when ports first saw each listening socket.
	ports map[portSeen]time.Time
	// queued is the input and the replies to the program's queries the
	// writer has yet to send, in order, and writeErr the write that stopped
	// it.
	queued   []byte
	writeErr error
	// owner is the block's owner client, whose size the terminal follows.
	owner   string
	changed chan struct{}
	// readForeground is the foreground process when the output being
	// parsed was read, and readName its name, taken with it when the
	// output may hold a report or else on the first report that needs it.
	readForeground int
	readName       string
	cols, rows     int

	// writesAfterEnd counts input written after the program ended: like
	// Rex, the first still goes into the terminal, later ones fail.
	writesAfterEnd int
}

func defaultShell() string {
	if runtime.GOOS == "windows" {
		if s := os.Getenv("ComSpec"); s != "" {
			return s
		}
		return "cmd.exe"
	}
	// Rex takes the account's shell from the user database, not $SHELL.
	if s := passwdShell(); s != "" {
		return s
	}
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "/bin/sh"
}

// paneTerm is the TERM every terminal is given. Rex decides it once, when
// the server starts, from the server's environment.
var paneTerm = sync.OnceValue(func() string {
	d := terminfo.Decide()
	guard := ""
	if d.Guard != nil {
		guard = d.Guard.State
	}
	slog.Info("terminal TERM decided", "term", d.Term, "reason", d.Reason, "mode", d.Mode, "ssh_guard", guard)
	return d.Term
})

// terminalVariables describe the terminal a server was started in, not a
// Rex terminal, so its children do not inherit them. terminalPrefixes do
// the same for whole families of variables.
var terminalVariables = map[string]bool{
	"TERMINFO": true, "TERMCAP": true, "TERM_PROGRAM": true, "TERM_PROGRAM_VERSION": true, "TERM_SESSION_ID": true,
	"LC_TERMINAL": true, "LC_TERMINAL_VERSION": true, "COLORFGBG": true, "VTE_VERSION": true, "WT_SESSION": true,
	"WT_PROFILE_ID": true, "TMUX": true, "TMUX_PANE": true, "STY": true, "WINDOWID": true, "XTERM_VERSION": true,
	"XTERM_SHELL": true, "XTERM_LOCALE": true, "ITERM_SESSION_ID": true, "ITERM_PROFILE": true, "TERMINATOR_UUID": true,
	"TILIX_ID": true,
}
var terminalPrefixes = []string{"GHOSTTY_", "KITTY_", "WEZTERM_", "ALACRITTY_", "KONSOLE_", "GNOME_TERMINAL_", "ZELLIJ"}

func terminalVariable(key string) bool {
	if terminalVariables[key] {
		return true
	}
	for _, p := range terminalPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// browserHelper reports whether terminals get BROWSER=openrex-open: as on
// Rex, only on Linux and the BSDs, only when openrex-open (a link to this
// binary) sits next to it, in the directory that terminals find first on
// PATH, and never when BROWSER is set, even to nothing, or REX_BROWSER=off.
var browserHelper = sync.OnceValue(func() bool {
	if _, set := os.LookupEnv("BROWSER"); set || runtime.GOOS == "darwin" || runtime.GOOS == "windows" || os.Getenv("REX_BROWSER") == "off" {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(filepath.Dir(exe), "openrex-open"))
	return err == nil
})

func environment(id ids, cwd, token string, extra map[string]*string) []string {
	// A detached block has no window: its window variables stay unset.
	vars := []string{"REX_SESSION=" + id.Session, "REX_BLOCK=" + id.Block, "OPENREX_SESSION_ID=" + id.Session, "OPENREX_BLOCK_ID=" + id.Block, "PWD=" + cwd,
		"TERM=" + paneTerm(), "COLORTERM=truecolor", "TERM_PROGRAM=rex", "TERM_PROGRAM_VERSION=" + buildinfo.Version()}
	if id.Window != "" {
		vars = append(vars, "REX_WINDOW="+id.Window, "OPENREX_WINDOW_ID="+id.Window)
	}
	if browserHelper() {
		vars = append(vars, "BROWSER=openrex-open")
	}
	env := os.Environ()
	out := env[:0]
	for _, v := range env {
		key, _, _ := strings.Cut(v, "=")
		match := key
		if runtime.GOOS == "windows" {
			match = strings.ToUpper(match)
		}
		// Enrollment credentials identify the daemon, not the program on
		// this PTY, and the HTTP listener's token is the owner's credential,
		// which the terminal's CLI does not need: it uses the socket. Nested
		// panes also need a fresh, pane-specific resume token.
		switch match {
		case "OSC7577_TOKEN", "TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_ID_TOKEN", "OPENREX_TOKEN":
			continue
		}
		if terminalVariable(match) {
			continue
		}
		replace := false
		for _, nv := range vars {
			nk, _, _ := strings.Cut(nv, "=")
			if key == nk || (runtime.GOOS == "windows" && strings.EqualFold(key, nk)) {
				replace = true
				break
			}
		}
		if !replace {
			out = append(out, v)
		}
	}
	if token != "" {
		out = append(out, "OSC7577_TOKEN="+token)
	}
	out = append(out, vars...)
	// PATH is the terminal's, with the server's directory found first.
	withPath := make(map[string]*string, len(extra)+1)
	for k, v := range extra {
		withPath[k] = v
	}
	withPath["PATH"] = nil
	if path, set := terminalPath(extra); set {
		withPath["PATH"] = &path
	}
	extra = withPath
	// A block's own variables apply last: they set, override or clear (a nil
	// value) anything inherited.
	names := make([]string, 0, len(extra))
	for k := range extra {
		names = append(names, k)
	}
	sort.Strings(names)
	keep := out[:0]
out:
	for _, v := range out {
		key, _, _ := strings.Cut(v, "=")
		for k := range extra {
			if key == k || runtime.GOOS == "windows" && strings.EqualFold(key, k) {
				continue out
			}
		}
		keep = append(keep, v)
	}
	out = keep
	for _, k := range names {
		if v := extra[k]; v != nil {
			out = append(out, k+"="+*v)
		}
	}
	return out
}

// termSize is a terminal's starting size. Zero columns start it at 80 by
// 24, and a zero cell size at Rex's 8 by 16 pixels.
type termSize struct{ cols, rows, cellW, cellH int }

// fits reports whether the server's screen can hold the size.
func (z termSize) fits() bool {
	return z.cols >= 1 && z.cols <= 32767 && z.rows >= 1 && z.rows <= 32767 && int64(z.cols)*int64(z.rows) <= 1<<20
}

// spawnLaunch starts a created terminal: its command, or else its shell,
// at the size it asks for, with its theme, typing its initial input.
func spawnLaunch(id ids, l launch, cwd string, rz resumer) (*terminal, error) {
	argv, program := l.Argv, l.program
	if len(argv) == 0 {
		argv, program = plainShell(l.Shell, "", nil)
	}
	t, err := spawn(id, argv, cwd, program, rz, l.Env, l.size)
	if err != nil {
		return nil, err
	}
	if l.themeErr != nil {
		t.supervise(nil)
		t.kill()
		<-t.done
		return nil, l.themeErr
	}
	t.mu.Lock()
	t.theme = l.theme
	if l.input != "" {
		t.reply([]byte(l.input))
	}
	t.createdSize = l.size
	t.mu.Unlock()
	return t, nil
}

func spawn(id ids, argv []string, cwd, program string, rz resumer, extra map[string]*string, size termSize) (*terminal, error) {
	if len(argv) == 0 {
		argv, program = plainShell("", "", nil)
	}
	if argv[0] == "" {
		return nil, errors.New("empty executable name")
	}
	name := program
	if name == "" {
		name = argv[0]
	}
	shown := name // as Rex reports a program that fails to start
	// Resolve the program before go-pty changes the working directory.
	if !filepath.IsAbs(name) && (strings.ContainsRune(name, filepath.Separator) || strings.Contains(name, "/")) {
		name = filepath.Join(cwd, name)
	} else if !filepath.IsAbs(name) {
		var err error
		path, _ := terminalPath(extra)
		if name, err = lookPath(name, path); err != nil {
			return nil, err
		}
		if name, err = filepath.Abs(name); err != nil {
			return nil, err
		}
	}
	cols, rows := 80, 24
	if size.cols > 0 {
		cols, rows = size.cols, size.rows
	}
	dev, reader, writer, err := newPTY(cols, rows)
	if err != nil {
		return nil, err
	}
	args := argv
	if program == "" && name != argv[0] {
		args = append([]string{name}, argv[1:]...)
	}
	var token string
	if rz.store != nil {
		token = resume.Token()
	}
	claimTerminalDirs()
	agent := terminalAgentPath(id.Block)
	env := withAgent(environment(id, cwd, token, extra), agent)
	child, err := startPTY(dev, name, args, cwd, env)
	if err != nil {
		closeDevice(dev, reader)
		return nil, startError(shown, err)
	}
	t := &terminal{dev: dev, cmd: terminalCommand{child, cwd, env}, reader: reader, writer: writer, cols: cols, rows: rows, wakeWriter: make(chan struct{}, 1), done: make(chan struct{}), streamID: newID("stream"), started: time.Now()}
	t.data.cellW, t.data.cellH = size.cellW, size.cellH
	t.resume = resume.Attach(rz.store, rz.rules, id.Block, token, cwd, child.Pid)
	serveTerminalAgent(agent, id.Block, id.Session, t)
	// The writer runs from the start, as Rex's does, so input queued for
	// the program reaches it before the program sets its terminal up.
	go t.writeLoop()
	return t, nil
}

func (t *terminal) supervise(emit func(string, any)) {
	t.emit = emit
	t.titles.emit = emit
	t.titles.owner = t.readOwner
	t.titles.progress = t.progress
	t.resume.OnChange(t.resumeChanged)
	go t.watch()
	readDone := make(chan struct{})
	go t.readLoop(readDone)
	go t.reap(readDone)
}

func (t *terminal) wake() {
	if t.changed != nil {
		close(t.changed)
		t.changed = nil
	}
}

func (t *terminal) statusChanged(before uint64) {
	if before == t.tracker.Revision() {
		return
	}
	if pid := foregroundPID(t.dev); pid > 0 {
		t.tracker.Stamp(before, pid, procinfo.Name(pid))
	}
	t.active = t.tracker.Active()
	changes := t.tracker.TakeChanges()
	if t.emit == nil {
		return
	}
	// Each report is sent with its whole record, in order with removals.
	for _, c := range changes {
		if c.Record == nil {
			ids := slices.Sorted(slices.Values(c.Removed))
			t.emit("terminal.program_status_removed", struct {
				IDs    []string `json:"ids"`
				Reason string   `json:"reason"`
			}{ids, c.Reason})
			continue
		}
		r := statusRecords([]status.Record{*c.Record})[0]
		r.EffectiveApp = c.Record.Effective
		t.emit("terminal.program_status_changed", struct {
			ID     string       `json:"id"`
			Reason string       `json:"reason"`
			Record statusRecord `json:"record"`
		}{c.Record.ID, c.Reason, r})
	}
}

func (t *terminal) readLoop(done chan struct{}) {
	defer close(done)
	defer t.finishClipboard()
	var buf [16384]byte
	for {
		// Like Rex, stop reading the program while every connected stream
		// is far behind.
		t.mu.Lock()
		t.dataWait()
		t.mu.Unlock()
		n, err := t.reader.Read(buf[:])
		if n > 0 {
			p := buf[:n]
			// As Rex does, a read's reports belong to the process in the
			// foreground when it was read, before the screen applies it:
			// a shell that printed and then started a program wrote them.
			// The name is read with the pid, while a program the shell
			// forked still carries the shell's name: read later, it could
			// name the program the child became.
			fg, name := foregroundPID(t.dev), ""
			if fg > 0 && bytes.IndexByte(p, ']') >= 0 {
				name = procinfo.Name(fg)
			}
			t.resume.Feed(p)
			t.mu.Lock()
			t.readForeground, t.readName = fg, name
			t.feedClipboard(p)
			t.dataWrite(p)
			t.appendOutput(p)
			t.titles.feed(p)
			before := t.tracker.Revision()
			t.tracker.Feed(p)
			t.statusChanged(before)
			// Rex looks at the foreground process after each burst of output.
			t.busy = true
			t.scheduleForegroundCheck()
			t.wake()
			t.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// writeBytes writes b to the program. A program that stops reading holds
// the writer, which looks now and then whether the program ended.
func (t *terminal) writeBytes(b []byte) error {
	for len(b) > 0 {
		_ = t.writer.SetWriteDeadline(time.Now().Add(time.Second))
		n, err := t.writer.Write(b)
		b = b[n:]
		if errors.Is(err, os.ErrDeadlineExceeded) {
			select {
			case <-t.done:
				return io.ErrClosedPipe
			default:
				continue
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// writeLoop sends the program what is queued for it, in order, as Rex's PTY
// writer does. It stops at the first write that fails, which send reports
// from then on.
func (t *terminal) writeLoop() {
	for {
		select {
		case <-t.done:
			return
		case <-t.wakeWriter:
		}
		t.mu.Lock()
		b := t.queued
		t.queued = nil
		t.mu.Unlock()
		if err := t.writeBytes(b); err != nil {
			t.mu.Lock()
			t.writeErr = err
			t.mu.Unlock()
			return
		}
	}
}

// reply sends b to the program, after what is already queued for it. The
// caller holds t.mu.
func (t *terminal) reply(b []byte) {
	t.queued = append(t.queued, b...)
	select {
	case t.wakeWriter <- struct{}{}:
	default:
	}
}

func (t *terminal) reap(readDone <-chan struct{}) {
	state, waitErr := t.cmd.Process.Wait()
	ran := time.Since(t.started)
	t.resume.Stop(false)
	result := processExit{Code: -1}
	code := -1
	if state != nil {
		code = state.ExitCode()
		result.Code = code
		if code != 0 {
			result.Error = state.String()
		}
		if ws, ok := state.Sys().(syscall.WaitStatus); code < 0 && ok && ws.Signaled() {
			code = 128 + int(ws.Signal())
		}
	}
	if waitErr != nil {
		result.Error = waitErr.Error()
	}
	t.mu.Lock()
	killed := t.retiring
	t.retiring = true
	t.dataUnpause() // the exited program's last output is read in full
	t.mu.Unlock()
	drainDevice(t, readDone, killed)
	t.mu.Lock()
	t.exit = &code
	t.processExit = result
	t.dataNotice(t.exitNotice(), nil)
	before := t.tracker.Revision()
	t.tracker.Drop("exit")
	t.statusChanged(before)
	if t.emit != nil {
		t.emit("terminal.child_exited", struct {
			Code        int    `json:"exit_code"`
			ProcessCode int    `json:"process_exit_code"`
			Error       string `json:"error,omitempty"`
		}{code, result.Code, result.Error})
	}
	t.wake()
	close(t.done)
	t.mu.Unlock()
	if t.ended != nil && t.policy.closes(ran, result.Error != "") {
		t.ended()
	}
}

func (t *terminal) kill() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dataClose()
	if !t.retiring {
		t.retiring = true
		killAttached(t.dev, t.cmd.Process)
	}
	// The block leaves service, and its agent socket with it.
	if t.agentBlock != "" {
		detachTerminalAgent(t.agentBlock)
	}
}

// send queues input for the program and returns at once, as Rex does: the
// writer sends it after the caller hears back. The error is that of an
// earlier write that failed, or io.ErrClosedPipe once the program ended.
func (t *terminal) send(b []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-t.done:
		return io.ErrClosedPipe
	default:
	}
	if t.writeErr != nil {
		return t.writeErr
	}
	t.busy = true
	t.scheduleForegroundCheck()
	t.reply(b)
	return nil
}

func (t *terminal) resize(cols, rows int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	w, h := t.data.cell()
	return t.resizeLocked(cols, rows, w, h)
}

func (t *terminal) output(ctx context.Context, offset int64, wait bool) (output, error) {
	t.mu.Lock()
	if wait && offset == t.history.end && t.exit == nil {
		if t.changed == nil {
			t.changed = make(chan struct{})
		}
		changed := t.changed
		t.mu.Unlock()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return output{}, ctx.Err()
		case <-timer.C:
		case <-changed:
		}
		t.mu.Lock()
	}
	defer t.mu.Unlock()
	out := t.history.read(offset, t.exit)
	out.StreamID = t.streamID
	if out.ExitCode != nil {
		pe := t.processExit
		out.Process = &pe
	}
	return out, nil
}

// Track terminal-reported display hints and input modes across read boundaries.
// The reported directory is untrusted text, never a path to use on the host.
type titleParser struct {
	mode           byte
	buf            []byte
	title, pwd     string
	bracketedPaste bool
	emit           func(string, any)
	owner          func() any // the foreground process, or nil
	progress       func(any)  // sends a progress report
	pwdOwner       any        // the process that reported pwd
	titleOwner     any        // the process that set the title
}

func (p *titleParser) feed(data []byte) {
	for len(data) > 0 {
		if p.mode == 0 {
			i := bytes.IndexAny(data, "\x07\x1b")
			if i < 0 {
				return
			}
			if data[i] == 7 {
				if p.emit != nil {
					p.emit("terminal.bell", nil)
				}
				data = data[i+1:]
				continue
			}
			p.mode = 1
			data = data[i+1:]
			continue
		}
		c := data[0]
		data = data[1:]
		if c == 0x18 || c == 0x1a {
			p.mode = 0
			continue
		}
		switch p.mode {
		case 1:
			switch c {
			case ']':
				p.mode = 2
				p.buf = p.buf[:0]
			case '[':
				p.mode = 4
				p.buf = p.buf[:0]
			case 'P', 'X', '^', '_': // Ignore DCS, SOS, PM and APC through ST.
				p.mode = 5
			case 'c': // RIS
				*p = titleParser{emit: p.emit, owner: p.owner, progress: p.progress}
			case 27:
			default:
				p.mode = 0
			}
		case 2:
			switch c {
			case 7:
				p.finish()
			case 27:
				p.mode = 3
			default:
				if len(p.buf) <= 1024 {
					p.buf = append(p.buf, c)
				}
			}
		case 3:
			if c == '\\' {
				p.finish()
			} else if c == ']' {
				p.mode = 2
				p.buf = p.buf[:0]
			} else {
				p.mode = 0
			}
		case 4:
			if c >= 0x40 && c <= 0x7e {
				if (c == 'h' || c == 'l') && len(p.buf) > 1 && p.buf[0] == '?' {
					for opt := range bytes.SplitSeq(p.buf[1:], []byte(";")) {
						if string(opt) == "2004" {
							p.bracketedPaste = c == 'h'
						}
					}
				}
				p.mode = 0
			} else if c == 27 {
				p.mode = 1
			} else if len(p.buf) < 128 {
				p.buf = append(p.buf, c)
			} else {
				p.mode = 0
			}
		case 5:
			if c == 27 {
				p.mode = 6
			}
		case 6:
			if c == '\\' {
				p.mode = 0
			} else {
				p.mode = 5
			}
		}
	}
}

// pwdEvent is a pwd_changed payload: the reported directory, and the
// foreground process that reported it when the server can tell.
type pwdEvent struct {
	PWD   string `json:"pwd"`
	Owner any    `json:"owner,omitempty"`
}

// titleEvent is a title_changed payload: the new title, and the foreground
// process that set it when the server can tell.
type titleEvent struct {
	Title string `json:"title"`
	Owner any    `json:"owner,omitempty"`
}

// visible drops control and format characters from reported text.
func visible(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// notify reports OSC 9 desktop notifications and OSC 9;4 progress, and
// OSC 777 notifications.
func (p *titleParser) notify(b string) {
	if p.emit == nil {
		return
	}
	if rest, ok := strings.CutPrefix(b, "9;4;"); ok || b == "9;4" {
		f := strings.Split(rest, ";")
		state := map[string]string{"0": "remove", "1": "set", "2": "error", "3": "indeterminate", "4": "pause"}[f[0]]
		if state == "" {
			state = "remove"
		}
		ev := struct {
			Progress *int   `json:"progress,omitempty"`
			State    string `json:"state"`
		}{State: state}
		if len(f) > 1 {
			if n, err := strconv.Atoi(f[1]); err == nil && n >= 0 && n <= 255 {
				ev.Progress = &n
			}
		}
		if p.progress != nil {
			p.progress(ev)
		} else {
			p.emit("terminal.progress_report", ev)
		}
		return
	}
	type note struct {
		Body  string `json:"body"`
		Title string `json:"title"`
	}
	if body, ok := strings.CutPrefix(b, "9;"); ok {
		p.emit("terminal.desktop_notification", note{visible(body), ""})
	} else if rest, ok := strings.CutPrefix(b, "777;notify;"); ok {
		title, body, _ := strings.Cut(rest, ";")
		p.emit("terminal.desktop_notification", note{visible(body), visible(title)})
	}
}

func (p *titleParser) finish() {
	b := p.buf
	if len(b) >= 2 && len(b) <= 1024 && (strings.HasPrefix(string(b), "9;") || strings.HasPrefix(string(b), "777;")) {
		p.notify(string(b))
	}
	if len(b) >= 2 && len(b) <= 1024 && (b[0] == '0' || b[0] == '2' || b[0] == '7') && b[1] == ';' {
		value := visible(string(b[2:]))
		if b[0] == '7' {
			if p.pwd != value && p.emit != nil {
				ev := pwdEvent{PWD: value}
				if p.owner != nil {
					ev.Owner = p.owner()
				}
				p.pwdOwner = ev.Owner
				p.emit("terminal.pwd_changed", ev)
			}
			p.pwd = value
		} else {
			if p.emit != nil {
				ev := titleEvent{Title: value}
				if p.owner != nil {
					ev.Owner = p.owner()
				}
				p.titleOwner = ev.Owner
				p.emit("terminal.title_changed", ev)
			}
			p.title = value
		}
	}
	p.mode = 0
}

// readOwner names the process in the foreground when the output being
// parsed was read, as events do, or is nil when the terminal cannot say.
// The caller holds t.mu.
func (t *terminal) readOwner() any {
	pid := t.readForeground
	if pid <= 0 {
		return nil
	}
	if t.readName == "" {
		t.readName = procinfo.Name(pid)
	}
	return &statusOwner{pid, t.readName}
}
