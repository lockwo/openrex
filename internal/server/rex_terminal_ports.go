package server

import (
	"bytes"
	"encoding/json"
	"sync"
	"time"

	"github.com/lockwo/openrex/internal/procinfo"
)

// Listening ports are looked at as Rex's port watcher does. A sweep looks
// at the ports of every terminal now and then, and a terminal's ports are
// looked at soon after a hint that its processes changed. A change of a
// terminal's listening ports is a ports_changed event.

// portFollowUps are when, after a hint, Rex looks at a terminal's ports
// again: it looks at once, and then these long after the latest hint.
var portFollowUps = [...]time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

// portHints follows up on hints that a terminal's processes changed: a new
// foreground process, or on Windows a process starting or exiting in the
// terminal's job.
type portHints struct {
	mu      sync.Mutex
	hinted  time.Time
	timer   *time.Timer
	stopped bool
}

// hintPorts looks at the terminal's ports at once and at the follow-ups,
// and counts as activity for the sweep.
func (t *terminal) hintPorts() {
	h := &t.portHints
	now := time.Now()
	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		return
	}
	h.hinted = now
	h.scheduleLocked(t, now)
	h.mu.Unlock()
	portSweep.note(now)
	go t.lookAtPorts()
}

// scheduleLocked arms the timer for the next follow-up after now. The
// caller holds h.mu.
func (h *portHints) scheduleLocked(t *terminal, now time.Time) {
	if h.stopped {
		return
	}
	for _, d := range portFollowUps {
		if at := h.hinted.Add(d); at.After(now) {
			if h.timer == nil {
				h.timer = time.AfterFunc(at.Sub(now), t.portFollowUp)
			} else {
				h.timer.Reset(at.Sub(now))
			}
			return
		}
	}
}

func (t *terminal) portFollowUp() {
	t.lookAtPorts()
	h := &t.portHints
	h.mu.Lock()
	h.scheduleLocked(t, time.Now())
	h.mu.Unlock()
}

// stop ends the follow-ups of a terminal that ended.
func (h *portHints) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopped = true
	if h.timer != nil {
		h.timer.Stop()
	}
}

// leader is the terminal's first process, whose controlling terminal the
// ports of its processes are looked up by.
func (t *terminal) leader() int {
	if t.cmd.Process != nil {
		return t.cmd.Process.Pid
	}
	return 0
}

// lookAtPorts looks at the terminal's ports now.
func (t *terminal) lookAtPorts() {
	select {
	case <-t.done:
		return
	default:
	}
	at := time.Now()
	t.portsChanged(at, procinfo.Scan(t.leader()))
}

// portsChanged sends ports_changed when the listening ports a look that
// started at "at" found differ from those last found, and reports whether
// it did. A look older than the last one counted changes nothing.
func (t *terminal) portsChanged(at time.Time, scan procinfo.Listeners) bool {
	reply := t.portsReply(scan)
	b, _ := json.Marshal(struct {
		S string
		P []portEntry
	}{reply.Status, reply.Ports})
	t.mu.Lock()
	defer t.mu.Unlock()
	if at.Before(t.portsAt) {
		return false
	}
	t.portsAt = at
	if bytes.Equal(b, t.portsKey) {
		return false
	}
	first := t.portsKey == nil
	t.portsKey = b
	t.portsListed = len(reply.Ports) > 0
	if first && !t.portsListed {
		return false
	}
	if t.emit != nil {
		t.emit("terminal.ports_changed", reply)
	}
	return true
}

// portSweeper looks at the ports of every terminal as Rex's port watcher
// sweeps them: every second while terminals are active, and once a minute
// has passed without activity, half as often at each sweep down to every
// five minutes. Sweeps take at most a two-hundredth of the time.
type portSweeper struct {
	mu    sync.Mutex
	terms map[*terminal]bool
	// every is how often to sweep, 0 for sweepEvery, and active the
	// latest activity.
	every  time.Duration
	active time.Time
	// last is when the last sweep started and cost how long it took.
	last     time.Time
	cost     time.Duration
	timer    *time.Timer
	sweeping bool
}

const (
	sweepEvery   = time.Second
	sweepQuiet   = time.Minute
	sweepSlowest = 5 * time.Minute
	sweepSoonest = 250 * time.Millisecond
	sweepShare   = 200
)

// portSweep sweeps the terminals of every server in the process.
var portSweep portSweeper

// add has the sweeps look at t, which counts as activity.
func (s *portSweeper) add(t *terminal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terms == nil {
		s.terms = map[*terminal]bool{}
	}
	s.terms[t] = true
	s.noteLocked(time.Now())
	s.armLocked()
}

// remove ends the sweeps' looks at t.
func (s *portSweeper) remove(t *terminal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.terms, t)
	if len(s.terms) == 0 && s.timer != nil {
		s.timer.Stop()
	}
}

// notePortActivity counts as activity for the sweep, as a terminal's look
// at its foreground process does.
func notePortActivity() { portSweep.note(time.Now()) }

func (s *portSweeper) note(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.noteLocked(now) {
		s.armLocked()
	}
}

// noteLocked records activity at now and reports whether sweeps were
// slower than every second until then. The caller holds s.mu.
func (s *portSweeper) noteLocked(now time.Time) bool {
	slower := s.every > sweepEvery
	s.every = 0
	if now.After(s.active) {
		s.active = now
	}
	return slower
}

// armLocked sets the timer for the next sweep. The caller holds s.mu.
func (s *portSweeper) armLocked() {
	if len(s.terms) == 0 || s.sweeping {
		return
	}
	wait := time.Duration(0)
	if !s.last.IsZero() {
		every := s.every
		if every == 0 {
			every = sweepEvery
		}
		every = max(every, sweepSoonest, min(sweepSlowest, sweepShare*s.cost))
		wait = time.Until(s.last.Add(every))
	}
	if s.timer == nil {
		s.timer = time.AfterFunc(max(wait, 0), s.sweep)
	} else {
		s.timer.Reset(max(wait, 0))
	}
}

// sweep looks at the ports of every terminal, with one look at the
// system's processes for all of them.
func (s *portSweeper) sweep() {
	s.mu.Lock()
	if len(s.terms) == 0 {
		s.mu.Unlock()
		return
	}
	terms := make([]*terminal, 0, len(s.terms))
	leaders := make([]int, 0, len(s.terms))
	for t := range s.terms {
		terms = append(terms, t)
		leaders = append(leaders, t.leader())
	}
	start := time.Now()
	s.last, s.sweeping = start, true
	s.mu.Unlock()
	changed := false
	for i, scan := range procinfo.ScanAll(leaders) {
		select {
		case <-terms[i].done:
			continue
		default:
		}
		if terms[i].portsChanged(start, scan) {
			changed = true
		}
	}
	end := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweeping, s.cost = false, end.Sub(start)
	if changed {
		s.noteLocked(end)
	} else if end.Sub(s.active) >= sweepQuiet {
		every := s.every
		if every == 0 {
			every = sweepEvery
		}
		s.every = min(2*every, sweepSlowest)
	}
	s.armLocked()
}
