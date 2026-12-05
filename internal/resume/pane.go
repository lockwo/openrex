package resume

import (
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lockwo/openrex/internal/procinfo"
)

// Process metadata comes from the kernel, never from argv[0], a process title,
// or the report. start disambiguates reused PIDs.
type process struct {
	pid, parent, sid int
	tty, start       uint64
}

const (
	maxRecords = 8
	// grace is how long a record outlives its owner, for a program that
	// exits just before the terminal ends.
	grace = 2 * time.Second
)

// Pane holds the Program Resume records of one terminal.
type Pane struct {
	store             *Store
	rules             func() *Policy
	block, token, dir string
	root              int
	since             uint64 // start time, as meta reports it, before which no owner began
	scan              scanner
	mu                sync.Mutex
	stopped           bool
	records           []*record // newest first
	last              map[int]int64
	changed           func(string, []Record)
	timer             *time.Timer
	// logged holds what the log already said about this terminal: each
	// program once, and each reason a program is not trusted once.
	logged map[string]bool
	// feeding gathers the changes one read of output makes into one
	// notification, with the last reason.
	feeding bool
	pending string
}

type record struct {
	owner      process
	o          Owner
	ancestors  []int
	program    string
	argv       []string
	cwd        string
	cwdFromKey bool
	at         time.Time
	verdict    Verdict
	detected   bool
	gone       time.Time
}

// Record is a record as program_resume_records lists it.
type Record struct {
	PID        int
	Name       string
	Program    string
	CWD        string
	ReportedAt time.Time
	Chosen     bool
	Trusted    bool
	Rule       string
	Reason     string
	// Source is "detected" for a program a rule detected without a report.
	Source  string
	Command []string
	// Env holds the variables a restart gives the command, as NAME=VALUE.
	Env []string
	// Reported is the command as the program sent it, when the one a
	// restart runs differs.
	Reported []string
}

// Attach starts holding the records of a terminal whose first process is
// pid. rules gives the trust rules in force. Without a token or a store,
// or for a server that may not resume programs, nothing is recorded.
func Attach(s *Store, rules func() *Policy, block, token, dir string, pid int) *Pane {
	if s == nil || token == "" || rules == nil {
		return nil
	}
	if _, ok := userID(); !ok {
		return nil
	}
	p := &Pane{store: s, rules: rules, block: block, token: token, dir: dir, root: pid}
	if q, ok := meta(os.Getpid()); ok {
		p.since = q.start
	}
	return p
}

// owns returns the process pid when it runs in this terminal. As Rex's
// ancestry does, it follows at most 16 parents, the terminal's included.
func (p *Pane) owns(pid int) (process, []int, bool) {
	q, ok := meta(pid)
	if !ok || q.tty == 0 || q.sid != p.root || q.start < p.since {
		return process{}, nil, false
	}
	var chain []int
	for cur := q.parent; len(chain) < 16; cur = procinfo.Parent(cur) {
		if q.pid == p.root || cur == p.root {
			return q, chain, true
		}
		if cur <= 1 {
			break
		}
		chain = append(chain, cur)
	}
	return process{}, nil, false
}

func (p *Pane) Feed(b []byte) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.feeding = true
	p.mu.Unlock()
	p.scan.feed(b, p.receive)
	p.mu.Lock()
	p.feeding = false
	if reason := p.pending; reason != "" {
		p.pending = ""
		p.notify(reason)
	}
	p.mu.Unlock()
}

// OnChange has f called, with the reason and the records then, whenever
// the records change. f must not call back into the pane.
func (p *Pane) OnChange(f func(reason string, records []Record)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.changed = f
	p.mu.Unlock()
}

// chosen is the record a restart would resume: the newest, unless the
// owner of another record is its ancestor.
func (p *Pane) chosen() *record {
	for _, r := range p.records {
		if r.detected && !r.verdict.Trusted {
			continue
		}
		hidden := false
		for _, o := range p.records {
			if o != r && slices.Contains(r.ancestors, o.owner.pid) {
				hidden = true
				break
			}
		}
		if !hidden {
			return r
		}
	}
	return nil
}

func (p *Pane) list() []Record {
	out := make([]Record, 0, len(p.records))
	c := p.chosen()
	for _, r := range p.records {
		v := Record{PID: r.owner.pid, Name: r.o.Name, Program: r.program, CWD: r.cwd, ReportedAt: r.at, Chosen: r == c,
			Trusted: r.verdict.Trusted, Reason: r.verdict.Reason, Command: r.verdict.Command}
		if r.detected {
			v.Source = "detected"
		}
		for n, val := range r.verdict.Env {
			v.Env = append(v.Env, n+"="+val)
		}
		slices.Sort(v.Env)
		if r.verdict.Trusted {
			v.Rule = r.verdict.Rule
			if !r.detected && !slices.Equal(r.verdict.Command, r.argv) {
				v.Reported = r.argv
			}
		}
		out = append(out, v)
	}
	return out
}

// Records lists the records, newest first.
func (p *Pane) Records() []Record {
	if p == nil {
		return []Record{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.list()
}

func (p *Pane) notify(reason string) {
	if p.feeding {
		p.pending = reason
		return
	}
	p.save()
	if p.changed != nil {
		p.changed(reason, p.list())
	}
}

// save keeps the record a restart would resume, if a rule trusts it.
func (p *Pane) save() {
	var saved *Saved
	if c := p.chosen(); c != nil && c.verdict.Trusted {
		saved = &Saved{Block: p.block, Rule: c.verdict.Rule, Program: c.program, Command: c.verdict.Command, CWD: c.cwd, CWDFromKey: c.cwdFromKey, Env: c.verdict.Env, Detected: c.detected}
	}
	p.store.save(p.block, saved)
}

// Snapshot saves the record a restart would resume now, as Rex's periodic
// snapshot of every block does. It drops a saved record an earlier restart
// already tried when the terminal has none of its own.
func (p *Pane) Snapshot() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.stopped {
		p.save()
	}
}

func (p *Pane) removeOwner(pid int) bool {
	n := len(p.records)
	p.records = slices.DeleteFunc(p.records, func(r *record) bool { return r.owner.pid == pid })
	return len(p.records) != n
}

func (p *Pane) receive(b []byte) {
	now := time.Now()
	r := parse(b, p.token, now.Unix())
	if r.pid == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	owner, ancestors, ok := p.owns(r.pid)
	if !ok || r.timestamp < p.last[r.pid] {
		return
	}
	if !r.valid || r.clear {
		if r.valid {
			p.remember(r.pid, r.timestamp, now.Unix())
		}
		if p.removeOwner(r.pid) {
			reason := "rejected"
			if r.valid {
				reason = "clear"
			}
			p.notify(reason)
			p.watch()
		}
		return
	}
	if !p.remember(r.pid, r.timestamp, now.Unix()) {
		return
	}
	rec := &record{owner: owner, ancestors: ancestors, argv: r.Argv, at: time.Unix(r.timestamp, 0).UTC(), cwd: r.CWD, cwdFromKey: r.CWD != ""}
	rec.program = baseName(r.Argv[0])
	rec.o = ownerInfo(owner.pid, ancestors)
	if rec.cwd == "" {
		rec.cwd = rec.o.CWD
		if rec.cwd == "" {
			rec.cwd = p.dir
		}
	}
	rec.verdict = p.rules().Check(r.Argv, rec.cwd, rec.o)
	p.removeOwner(owner.pid)
	p.records = append([]*record{rec}, p.records...)
	if len(p.records) > maxRecords {
		p.records = p.records[:maxRecords]
	}
	if c := p.chosen(); c == rec {
		p.log(rec)
	}
	p.notify("report")
	p.watch()
}

func baseName(s string) string {
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		return s[i+1:]
	}
	return s
}

// log writes what the server log says about a newly chosen record.
func (p *Pane) log(r *record) {
	if p.logged == nil {
		p.logged = map[string]bool{}
	}
	if !p.logged[r.program] {
		p.logged[r.program] = true
		args := []any{"program", r.program, "pid", r.owner.pid}
		if r.o.Wrapper != "" {
			args = append(args, "wrapper", r.o.Wrapper)
		}
		slog.Info("program resume record set", args...)
	}
	if r.verdict.Trusted {
		return
	}
	key := r.program + "\x00" + r.verdict.Reason
	if p.logged[key] {
		return
	}
	p.logged[key] = true
	args := []any{"program", r.program, "pid", r.owner.pid, "reason", r.verdict.Reason}
	if r.verdict.Rule != "" {
		args = append(args, "rule", r.verdict.Rule)
	}
	if r.verdict.Flag != "" {
		args = append(args, "flag", r.verdict.Flag)
	}
	if r.verdict.Word != "" {
		args = append(args, "word", r.verdict.Word)
	}
	slog.Info("program resume record not trusted", args...)
}

// ownerInfo reads what the rules look at about a process. chain is its
// ancestors below the terminal's first process.
func ownerInfo(pid int, chain []int) Owner {
	d := procinfo.Describe(pid)
	o := Owner{PID: pid, Name: d.Name, Exe: d.Path, CWD: d.CWD}
	if argv, env, ok := procinfo.Launch(pid); ok {
		o.Argv = argv
		o.env = map[string]string{}
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok {
				o.env[k] = v
			}
		}
	}
	for _, cur := range chain {
		if n := procinfo.Name(cur); !IsShell(n) && n != o.Name {
			o.Wrapper = n
		}
	}
	return o
}

func (p *Pane) remember(pid int, ts, now int64) bool {
	if p.last == nil {
		p.last = make(map[int]int64)
	}
	for k, t := range p.last {
		if t < now-window {
			delete(p.last, k)
		}
	}
	if len(p.last) >= 128 && p.last[pid] == 0 {
		return false
	}
	p.last[pid] = ts
	return true
}

// Detect looks at the terminal's foreground process: a program a rule
// with detect names gets a record, unless it already has one, as when it
// reported for itself. The terminal looks when its foreground process
// changes and again a little later, as Rex does.
func (p *Pane) Detect(pid int) {
	if p == nil {
		return
	}
	rules := p.rules()
	if !rules.CanDetect() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	owner, ancestors, ok := p.owns(pid)
	if !ok {
		return
	}
	for _, r := range p.records {
		if r.owner == owner {
			return
		}
	}
	o := ownerInfo(pid, ancestors)
	if IsShell(o.Name) {
		return
	}
	v, named := rules.Detect(o, o.CWD)
	if !named {
		return
	}
	rec := &record{owner: owner, o: o, ancestors: ancestors, program: v.Command[0], argv: o.Argv, cwd: o.CWD, at: time.Now().UTC().Truncate(time.Second), verdict: v, detected: true}
	if rec.cwd == "" {
		rec.cwd = p.dir
	}
	p.records = append([]*record{rec}, p.records...)
	if len(p.records) > maxRecords {
		p.records = p.records[:maxRecords]
	}
	slog.Info("program resume record detected", "program", rec.program, "pid", owner.pid, "trusted", v.Trusted)
	if !v.Trusted {
		if p.logged == nil {
			p.logged = map[string]bool{}
		}
		p.logged[rec.program] = true
		p.log(rec)
	}
	p.notify("detected")
	p.watch()
}

// ownerPoll is how often the owners of records are looked at. A record
// whose owner exited is removed when its grace ends, not at the next poll.
const ownerPoll = 250 * time.Millisecond

// watch checks the owners while there are records.
func (p *Pane) watch() {
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	if len(p.records) == 0 {
		return
	}
	next := ownerPoll
	for _, r := range p.records {
		if !r.gone.IsZero() {
			next = min(next, max(time.Until(r.gone.Add(grace)), 0))
		}
	}
	p.timer = time.AfterFunc(next, p.checkOwners)
}

func (p *Pane) alive(r *record) bool {
	q, ok := meta(r.owner.pid)
	return ok && q.start == r.owner.start && q.sid == r.owner.sid
}

// CheckOwners looks at the owners now, as when the terminal's foreground
// process changed, so an exit starts its grace when it happens.
func (p *Pane) CheckOwners() {
	if p != nil {
		p.checkOwners()
	}
}

func (p *Pane) checkOwners() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || len(p.records) == 0 {
		return
	}
	now := time.Now()
	removed := false
	p.records = slices.DeleteFunc(p.records, func(r *record) bool {
		if p.alive(r) {
			r.gone = time.Time{}
			return false
		}
		if r.gone.IsZero() {
			r.gone = now
		}
		if now.Sub(r.gone) >= grace {
			removed = true
			return true
		}
		return false
	})
	if removed {
		p.notify("owner_exited")
	}
	p.watch()
}

// Recheck applies changed trust rules to the records.
func (p *Pane) Recheck() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	changed := false
	rules := p.rules()
	for _, r := range p.records {
		v := rules.Check(r.argv, r.cwd, r.o)
		if r.detected {
			v, _ = rules.Detect(r.o, r.cwd)
		}
		if v.Trusted != r.verdict.Trusted || v.Reason != r.verdict.Reason || v.Rule != r.verdict.Rule || !slices.Equal(v.Command, r.verdict.Command) {
			changed = true
		}
		r.verdict = v
	}
	if changed {
		if c := p.chosen(); c != nil {
			p.log(c)
		}
		p.notify("rules_changed")
	}
}

// Stop ends the records. On a server's shutdown, preserve keeps the record
// a restart resumes; otherwise the terminal is gone and so is its record.
func (p *Pane) Stop(preserve bool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	p.stopped = true
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	if preserve {
		p.records = slices.DeleteFunc(p.records, func(r *record) bool {
			return !p.alive(r) && !r.gone.IsZero() && time.Since(r.gone) >= grace
		})
		p.save()
		return
	}
	p.records = nil
	p.store.save(p.block, nil)
}
