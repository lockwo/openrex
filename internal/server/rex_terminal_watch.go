package server

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/lockwo/openrex/internal/procinfo"
)

// A terminal looks at its foreground process as Rex does: shortly after
// input, after a burst of output, after the foreground process exits, and
// again while a change is settling, never on a clock. When the foreground
// process changed, the terminal looks for a program to resume at once and
// again a second and five seconds later, and has its ports looked at. A
// change of the foreground process or of its directory is a process_changed
// event.

const maxAncestors = 16

// processView is the processes in the terminal, as the process method
// and the process_changed event describe them.
type processView struct {
	child, foreground *procinfo.Process
	ancestors         []procinfo.Process
}

func describeLive(pid int) *procinfo.Process {
	if pid <= 0 {
		return nil
	}
	p := procinfo.Describe(pid)
	if p.Name == "" && p.Path == "" {
		return nil
	}
	return &p
}

// processes reads the terminal's child and foreground processes and the
// ones between them. Call it without t.mu.
func (t *terminal) processes() processView {
	var v processView
	select {
	case <-t.done:
		return v
	default:
	}
	child := 0
	if t.cmd.Process != nil {
		child = t.cmd.Process.Pid
	}
	v.child = describeLive(child)
	fg := foregroundCommand(t.dev)
	v.foreground = describeLive(fg)
	if v.foreground == nil || fg == child || child <= 0 {
		return v
	}
	for pid := procinfo.Parent(fg); ; pid = procinfo.Parent(pid) {
		p := describeLive(pid)
		if p == nil || len(v.ancestors) == maxAncestors {
			v.ancestors = nil
			break
		}
		v.ancestors = append(v.ancestors, *p)
		if pid == child {
			break
		}
	}
	return v
}

func (t *terminal) rexProcess() any {
	v := t.processes()
	t.mu.Lock()
	defer t.mu.Unlock()
	out := struct {
		LastExit   any                `json:"last_exit"`
		Child      *procinfo.Process  `json:"child,omitempty"`
		Foreground *procinfo.Process  `json:"foreground,omitempty"`
		Ancestors  []procinfo.Process `json:"ancestors,omitempty"`
		Home       string             `json:"home,omitempty"`
	}{nil, v.child, v.foreground, v.ancestors, t.terminalHome()}
	if t.exit != nil {
		out.LastExit = t.processExit
	}
	return out
}

// announceProcess sends the process_changed a terminal reports as its
// program starts, before its block_created: generation 1, with no
// foreground process yet.
func (s *Server) announceProcess(sid, bid string, t *terminal) {
	t.mu.Lock()
	t.processGeneration = 1
	t.mu.Unlock()
	s.Events.Emit("terminal.process_changed", sid, bid, struct {
		Generation int               `json:"generation"`
		Foreground *procinfo.Process `json:"foreground"`
	}{1, nil})
}

// firstProcessCheck is how long after start a terminal first describes its
// program, as Rex does.
const firstProcessCheck = 150 * time.Millisecond

// watch follows the terminal's processes until it ends.
func (t *terminal) watch() {
	defer watchJob(t)()
	portSweep.add(t)
	defer portSweep.remove(t)
	// As Rex does once a terminal's events have somewhere to go, look for
	// a program to resume in the foreground.
	t.resume.Detect(foregroundCommand(t.dev))
	// Rex counts a process_changed sent as the program starts, which
	// announceProcess sends when clients can see it, and first describes
	// the program a moment later.
	t.mu.Lock()
	t.processGeneration = max(t.processGeneration, 1)
	t.mu.Unlock()
	select {
	case <-t.done:
	case <-time.After(firstProcessCheck):
		// A look at the foreground process may have come first: then the
		// first description reports only a change.
		t.mu.Lock()
		first := t.processGeneration <= 1
		t.mu.Unlock()
		t.processChanged(first)
	}
	<-t.done
	t.stopForeground()
	t.portHints.stop()
	t.mu.Lock()
	listed := t.portsListed
	t.mu.Unlock()
	// The program's exit ends its ports; say so once if any were listed.
	if listed {
		t.emitLocked("terminal.ports_changed", portsReply{Status: "ok", Ports: []portEntry{}, Processes: []procinfo.Process{}})
	}
}

// foreground is what the terminal's looks know of its foreground process,
// under t.mu.
type foreground struct {
	// check is the pending look; first and last are the first and the
	// latest reason for it.
	check       *time.Timer
	first, last time.Time
	id          foregroundID
	// unexeced counts looks in a row that found a fork that had yet to
	// start its program.
	unexeced int
	// watched holds the processes whose exit has the terminal look.
	watched map[int]bool
	// redetect is the next look for a program to resume after a change,
	// generation the change's.
	redetect   *time.Timer
	generation int
	stopped    bool
}

// foregroundID tells foreground processes apart: a new process, or a
// process in a new directory, is a change.
type foregroundID struct {
	pid        int
	start, cwd string
}

const (
	// foregroundDelay is how long after the latest input, output or exit
	// the terminal looks at its foreground process, and foregroundLimit
	// how long after the first at most, as Rex's foregroundDue has it.
	foregroundDelay = 100 * time.Millisecond
	foregroundLimit = time.Second
	// maxUnexecedLooks is how many looks in a row wait for a fork to start
	// its program, and maxWatchedExits how many processes' exits a
	// terminal follows before it starts over.
	maxUnexecedLooks = 20
	maxWatchedExits  = 64
)

// redetectAfter is when, after the foreground process changed, Rex looks
// again for a program to resume: a program that reports for itself has
// done so by then.
var redetectAfter = [...]time.Duration{time.Second, 5 * time.Second}

// scheduleForegroundCheck has the terminal look at its foreground process
// once input, output and exits settle. The caller holds t.mu.
func (t *terminal) scheduleForegroundCheck() {
	f := &t.fg
	if t.emit == nil || f.stopped {
		return
	}
	now := time.Now()
	f.last = now
	if f.check != nil {
		return
	}
	f.first = now
	f.check = time.AfterFunc(foregroundDelay, t.foregroundTimerFired)
}

// foregroundTimerFired looks at the foreground process, or waits longer
// while input and output keep coming.
func (t *terminal) foregroundTimerFired() {
	t.mu.Lock()
	f := &t.fg
	if f.stopped {
		f.check = nil
		t.mu.Unlock()
		return
	}
	if wait := foregroundDue(time.Now(), f.first, f.last); wait > 0 {
		f.check.Reset(wait)
		t.mu.Unlock()
		return
	}
	f.check = nil
	t.mu.Unlock()
	t.checkForeground()
}

// foregroundDue is how much longer a look waits: until foregroundDelay
// after the latest reason, but no later than foregroundLimit after the
// first.
func foregroundDue(now, first, last time.Time) time.Duration {
	sinceLast, sinceFirst := now.Sub(last), now.Sub(first)
	if sinceLast >= foregroundDelay || sinceFirst >= foregroundLimit {
		return 0
	}
	return min(foregroundDelay-sinceLast, foregroundLimit-sinceFirst)
}

// checkForeground looks at the foreground process as Rex does. A new
// process or directory looks for a program to resume, schedules the looks
// that follow up on it and is described; a new process also has the ports
// looked at, and anything else counts as activity for the port sweep.
func (t *terminal) checkForeground() {
	select {
	case <-t.done:
		return
	default:
	}
	fg, key := t.foregroundKey()
	id := foregroundID{pid: fg}
	if fg > 0 {
		id.start, id.cwd = procinfo.StartID(fg), procinfo.Cwd(fg)
	}
	t.mu.Lock()
	f := &t.fg
	changed := id != f.id
	newProcess := id.pid != f.id.pid || id.start != f.id.start
	f.id = id
	if changed {
		f.unexeced = 0
	}
	forkCheck := id.pid > 0 && (changed || f.unexeced > 0)
	watch := id.pid > 0 && !f.watched[id.pid]
	if watch {
		if f.watched == nil || len(f.watched) >= maxWatchedExits {
			f.watched = map[int]bool{}
		}
		f.watched[id.pid] = true
	}
	t.mu.Unlock()
	again := false
	if forkCheck && unexecedFork(id.pid) {
		t.mu.Lock()
		if f.unexeced < maxUnexecedLooks {
			f.unexeced++
			again = true
		}
		t.mu.Unlock()
	}
	if watch {
		t.watchForegroundExit(id.pid)
	}
	if changed {
		// A program that exits hands the foreground back: its record's
		// grace starts now, not at the next look at the owners.
		t.resume.CheckOwners()
		t.resume.Detect(fg)
		t.scheduleRedetect()
	}
	t.reportForeground(key, false)
	if changed && newProcess {
		t.hintPorts()
	} else {
		notePortActivity()
	}
	if changed || again {
		t.mu.Lock()
		t.scheduleForegroundCheck()
		t.mu.Unlock()
	}
}

// unexecedFork reports whether pid is a fork that has yet to start its
// program: it still carries its parent's name.
func unexecedFork(pid int) bool {
	parent := procinfo.Parent(pid)
	if parent <= 1 {
		return false
	}
	name := procinfo.Name(pid)
	return name != "" && name == procinfo.Name(parent)
}

// watchForegroundExit has the terminal look again when pid exits.
func (t *terminal) watchForegroundExit(pid int) {
	err := procinfo.WatchExit(pid, func() {
		t.mu.Lock()
		delete(t.fg.watched, pid)
		t.scheduleForegroundCheck()
		t.mu.Unlock()
	})
	if errors.Is(err, procinfo.ErrNoProcess) {
		t.mu.Lock()
		t.scheduleForegroundCheck()
		t.mu.Unlock()
	}
}

// scheduleRedetect starts the looks for a program to resume that follow a
// change of the foreground process, in place of those of earlier changes.
func (t *terminal) scheduleRedetect() {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := &t.fg
	if f.stopped {
		return
	}
	f.generation++
	if f.redetect != nil {
		f.redetect.Stop()
	}
	generation := f.generation
	f.redetect = time.AfterFunc(redetectAfter[0], func() { t.redetect(generation, 0) })
}

// redetect is the attempt-th look for a program to resume after a change.
func (t *terminal) redetect(generation, attempt int) {
	select {
	case <-t.done:
		return
	default:
	}
	t.resume.Detect(foregroundCommand(t.dev))
	t.mu.Lock()
	defer t.mu.Unlock()
	f := &t.fg
	next := attempt + 1
	if f.stopped || generation != f.generation || next == len(redetectAfter) {
		return
	}
	f.redetect = time.AfterFunc(redetectAfter[next]-redetectAfter[attempt], func() { t.redetect(generation, next) })
}

// stopForeground stops the looks at a terminal that ended.
func (t *terminal) stopForeground() {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := &t.fg
	f.stopped = true
	if f.check != nil {
		f.check.Stop()
		f.check = nil
	}
	if f.redetect != nil {
		f.redetect.Stop()
	}
}

// emitLocked sends a block event, taking t.mu.
func (t *terminal) emitLocked(kind string, v any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.emit != nil {
		t.emit(kind, v)
	}
}

// execSettle is how long to wait for a program the terminal's process just
// forked to exec: until then it carries the parent's name, and an event
// would name the parent and hide the program, which keeps the same pid.
const execSettle = 25 * time.Millisecond

// foregroundKey reads the foreground process and the key process_changed
// compares, its pid and directory, or 0 and "" when there is no live
// foreground process. Call it without t.mu.
func (t *terminal) foregroundKey() (int, string) {
	select {
	case <-t.done:
		return 0, ""
	default:
	}
	fg := foregroundCommand(t.dev)
	if fg <= 0 {
		return 0, ""
	}
	child := 0
	if t.cmd.Process != nil {
		child = t.cmd.Process.Pid
	}
	if fg != child && child > 0 && procinfo.Name(fg) == procinfo.Name(child) {
		// A just-forked program keeps the parent's name until it execs.
		// Rex waits for the exec.
		time.Sleep(execSettle)
		if nfg := foregroundCommand(t.dev); nfg > 0 {
			fg = nfg
		}
	}
	b, _ := json.Marshal([]any{fg, procinfo.Cwd(fg)})
	return fg, string(b)
}

// processChanged sends process_changed when the foreground process or its
// directory changed, or always when forced, as when the program starts or
// a client starts receiving the terminal's output.
func (t *terminal) processChanged(force bool) {
	_, key := t.foregroundKey()
	t.reportForeground(key, force)
}

// reportForeground sends process_changed for the foreground process key
// names when it is not the one last reported, or always when forced.
func (t *terminal) reportForeground(key string, force bool) {
	// Between one foreground process exiting and the shell taking the
	// terminal back there is briefly no live foreground process. Rex reports
	// only processes it could read, so wait for the next sample.
	if key == "" && !force {
		return
	}
	t.mu.Lock()
	same := key == t.processKey
	t.mu.Unlock()
	if same && !force {
		return
	}
	v := t.processes()
	if v.foreground == nil && !force {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !force && key == t.processKey {
		return
	}
	t.reportProcessLocked(key, v)
}

// reportProcessLocked sends process_changed for a sample of the processes
// as the next generation. The caller holds t.mu.
func (t *terminal) reportProcessLocked(key string, v processView) {
	t.processKey = key
	t.processGeneration++
	if t.emit != nil {
		t.emit("terminal.process_changed", struct {
			Generation int                `json:"generation"`
			Foreground *procinfo.Process  `json:"foreground"`
			Ancestors  []procinfo.Process `json:"ancestors,omitempty"`
		}{t.processGeneration, v.foreground, v.ancestors})
	}
}

// throttle sends the newest of reports that arrive close together, as Rex
// does for progress reports: the first at once, and then at most one per
// interval, always ending with the newest.
type throttle struct {
	last    time.Time
	pending any
	timer   *time.Timer
}

const progressInterval = 250 * time.Millisecond

// progress sends a progress_report through the throttle. The caller holds
// t.mu.
func (t *terminal) progress(v any) {
	th := &t.progressThrottle
	if th.timer != nil {
		th.pending = v
		return
	}
	if wait := progressInterval - time.Since(th.last); wait > 0 {
		th.pending = v
		th.timer = time.AfterFunc(wait, t.flushProgress)
		return
	}
	th.last = time.Now()
	if t.emit != nil {
		t.emit("terminal.progress_report", v)
	}
}

func (t *terminal) flushProgress() {
	t.mu.Lock()
	defer t.mu.Unlock()
	th := &t.progressThrottle
	th.timer = nil
	if th.pending == nil {
		return
	}
	v := th.pending
	th.pending = nil
	th.last = time.Now()
	if t.emit != nil {
		t.emit("terminal.progress_report", v)
	}
}
