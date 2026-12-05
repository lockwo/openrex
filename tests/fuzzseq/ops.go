package main

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// op is one step of a sequence: a kind and the random numbers that choose
// its targets and options. Targets are chosen when the step runs, from the
// state the server shows then, so a step stays meaningful when shrinking
// removes the steps before it. events wraps another step, sub, that runs
// while it listens.
type op struct {
	kind string
	args []int
	sub  *op
}

const nargs = 12

type opKind struct {
	name   string
	weight int
	run    func(s *side, p *picker) []piece
}

// piece is one part of what a step printed or answered, normalized once
// the step's snapshot has taught the side the IDs it names.
type piece struct{ name, text string }

var kinds []opKind

func init() {
	kinds = []opKind{
		{"new", 6, opNew},
		{"kill", 2, opKill},
		{"split", 7, opSplit},
		{"run", 3, opRun},
		{"winnew", 4, opWindowNew},
		{"winclose", 2, opWindowClose},
		{"winrename", 2, opWindowRename},
		{"winfocus", 3, opWindowFocus},
		{"winmove", 2, opWindowMove},
		{"blockrename", 2, opBlockRename},
		{"blockclose", 3, opBlockClose},
		{"focus", 4, opFocus},
		{"zoom", 3, opZoom},
		{"move", 3, opMove},
		{"swap", 3, opSwap},
		{"sessrename", 2, opSessionRename},
		{"sessmove", 2, opSessionMove},
		{"send", 4, opSend},
		{"sendkey", 3, opSendKey},
		{"capture", 3, opCapture},
		{"wait", 2, opWait},
		{"waitexit", 1, opWaitExit},
		{"events", 2, nil},
		{"ls", 2, opList},
		{"inspect", 2, opInspect},
		{"status", 1, opStatus},
		{"attach", 3, opAttach},
		{"detach", 1, opDetach},
		{"newlayer", 3, opNewLayer},
		{"float", 2, opFloat},
		{"closelayer", 1, opCloseLayer},
		{"raiselayer", 1, opRaiseLayer},
		{"lowerlayer", 1, opLowerLayer},
		{"resizelayer", 1, opResizeLayer},
		{"layerstate", 2, opLayerState},
		{"detachblock", 2, opDetachBlock},
		{"moveblock", 2, opMoveBlock},
		{"resizepane", 2, opResizePane},
		{"zoomapi", 1, opZoomAPI},
		{"focusdir", 2, opFocusDirection},
		{"focusnext", 2, opFocusNext},
		{"transfer", 1, opTransfer},
		{"own", 1, opOwn},
		{"aclose", 3, opActorClose},
		{"aclosewin", 2, opActorCloseWindow},
		{"adestroy", 1, opActorDestroy},
		{"undo", 3, opUndo},
		{"newblock", 1, opNewBlockAPI},
		{"complete", 1, opComplete},
		{"fixture", 0, opFixture},
	}
}

func kindByName(name string) *opKind {
	for i := range kinds {
		if kinds[i].name == name {
			return &kinds[i]
		}
	}
	return nil
}

// generate makes a sequence of steps from seed.
func generate(seed uint64, steps int) []op {
	rng := rand.New(rand.NewPCG(seed, 0x6675_7a7a_7365_71))
	total := 0
	for _, k := range kinds {
		total += k.weight
	}
	one := func(allowEvents bool) op {
		for {
			w := rng.IntN(total)
			for _, k := range kinds {
				if w < k.weight {
					if k.name == "events" && !allowEvents {
						break
					}
					o := op{kind: k.name, args: make([]int, nargs)}
					for i := range o.args {
						o.args[i] = rng.IntN(1 << 16)
					}
					return o
				}
				w -= k.weight
			}
		}
	}
	var seq []op
	for range steps {
		o := one(true)
		if o.kind == "events" {
			sub := one(false)
			o.sub = &sub
		}
		seq = append(seq, o)
	}
	return seq
}

func (o op) String() string {
	var sb strings.Builder
	sb.WriteString(o.kind)
	for _, a := range o.args {
		sb.WriteByte(' ')
		sb.WriteString(strconv.Itoa(a))
	}
	if o.sub != nil {
		sb.WriteString(" | ")
		sb.WriteString(o.sub.String())
	}
	return sb.String()
}

func parseOp(line string) (op, error) {
	head, tail, hasSub := strings.Cut(line, " | ")
	f := strings.Fields(head)
	if len(f) == 0 || kindByName(f[0]) == nil {
		return op{}, fmt.Errorf("unknown step %q", line)
	}
	o := op{kind: f[0]}
	for _, a := range f[1:] {
		n, err := strconv.Atoi(a)
		if err != nil {
			return op{}, fmt.Errorf("bad number in %q", line)
		}
		o.args = append(o.args, n)
	}
	if len(o.args) == 0 {
		o.args = []int{0}
	}
	if hasSub {
		sub, err := parseOp(tail)
		if err != nil {
			return op{}, err
		}
		o.sub = &sub
	}
	return o, nil
}

// picker hands a step its random numbers and resolves them against the
// side's model.
type picker struct {
	s    *side
	args []int
	i    int
	cmd  []string
}

func (p *picker) n() int {
	v := p.args[p.i%len(p.args)] + 7919*(p.i/len(p.args))
	p.i++
	return v
}
func (p *picker) pick(n int) int { return p.n() % n }
func (p *picker) chance(pct int) bool {
	return p.n()%100 < pct
}

func (p *picker) live() map[string]bool {
	m := map[string]bool{}
	for _, x := range p.s.model.sessions {
		m[x.ID] = true
		for _, w := range x.Windows {
			m[w.ID] = true
			for _, l := range w.Layers {
				m[l.ID] = true
			}
		}
		for _, b := range x.Blocks {
			m[b.ID] = true
		}
	}
	return m
}

// stale returns an ID of kind the run has seen but that no longer exists.
func (p *picker) stale(kind string) string {
	live := p.live()
	var dead []string
	for _, e := range p.s.seen {
		if e.kind == kind && !live[e.id] {
			dead = append(dead, e.id)
		}
	}
	if len(dead) == 0 {
		return bogus(kind)
	}
	return dead[p.pick(len(dead))]
}

func bogus(kind string) string {
	return kind + ":0190a0b0-0000-7000-8000-000000000042"
}

// oddID sometimes replaces a target with a stale or made-up one.
func (p *picker) oddID(kind string) (string, bool) {
	switch p.n() % 25 {
	case 0:
		return p.stale(kind), true
	case 1:
		return bogus(kind), true
	}
	return "", false
}

func (p *picker) session() *sessionModel {
	if len(p.s.model.sessions) == 0 {
		return nil
	}
	return &p.s.model.sessions[p.pick(len(p.s.model.sessions))]
}

func (p *picker) sessionID() (string, *sessionModel) {
	if id, odd := p.oddID("session"); odd {
		return id, nil
	}
	sm := p.session()
	if sm == nil {
		return bogus("session"), nil
	}
	return sm.ID, sm
}

// target shows id the way a person might type it: the full ID, the short
// ID, or the label.
func (p *picker) target(id, label string) string {
	switch v := p.n() % 10; {
	case v == 7 && strings.Contains(id, "-"):
		return id[len(id)-6:]
	case v >= 8 && label != "":
		return label
	}
	return id
}

func (p *picker) sessionTarget() (string, *sessionModel) {
	id, sm := p.sessionID()
	if sm == nil {
		return id, nil
	}
	return p.target(id, sm.Label), sm
}

func (p *picker) windowID(sm *sessionModel) (string, *windowModel) {
	if id, odd := p.oddID("window"); odd || sm == nil || len(sm.Windows) == 0 {
		if id == "" {
			id = p.stale("window")
		}
		return id, nil
	}
	w := &sm.Windows[p.pick(len(sm.Windows))]
	return w.ID, w
}

func (p *picker) windowTarget(sm *sessionModel) string {
	id, w := p.windowID(sm)
	if w == nil {
		return id
	}
	return p.target(id, w.Label)
}

func (p *picker) blockID(sm *sessionModel) (string, *blockModel) {
	if id, odd := p.oddID("block"); odd || sm == nil || len(sm.Blocks) == 0 {
		if id == "" {
			id = p.stale("block")
		}
		return id, nil
	}
	b := &sm.Blocks[p.pick(len(sm.Blocks))]
	return b.ID, b
}

func (p *picker) blockTarget(sm *sessionModel) string {
	id, b := p.blockID(sm)
	if b == nil {
		return id
	}
	return p.target(id, b.Label)
}

func (p *picker) layerID(sm *sessionModel, floatingOnly bool) string {
	if id, odd := p.oddID("layer"); odd || sm == nil {
		if id == "" {
			id = p.stale("layer")
		}
		return id
	}
	ls := sm.allLayers()
	if floatingOnly || p.chance(70) {
		if f := sm.floatingLayers(); len(f) > 0 {
			ls = f
		}
	}
	if len(ls) == 0 {
		return p.stale("layer")
	}
	return ls[p.pick(len(ls))]
}

var (
	sessionLabels = []string{"alpha", "beta", "gamma", "alpha", "Work"}
	windowLabels  = []string{"one", "two", "logs", "one"}
	blockLabels   = []string{"left", "right", "job", "left"}
	sendTexts     = []string{"hello", "a b c", "line two", "x"}
	keys          = []string{"enter", "tab", "ctrl+c", "escape", "up", "a", "shift+left", "ctrl+d", "bogus-key"}
	programs      = [][]string{
		{"/bin/cat"},
		{"/bin/cat"},
		{"/bin/sh", "-c", "printf 'ready\\n'; exec /bin/cat"},
		{"/bin/sh", "-c", "printf 'done %s\\n' 7; exit 3"},
		{"/bin/sh", "-c", "read line; printf 'got %s\\n' \"$line\"; exit 0"},
		{"/bin/sh", "-c", "printf '\\033]0;titled\\007'; exec /bin/cat"},
	}
	bounds = []any{
		[]float64{0.1, 0.1, 0.5, 0.5},
		[]float64{0.5, 0.5, 0.4, 0.4},
		[]float64{0.2, 0.3, 0.3, 0.2},
		[]float64{0, 0, 1, 1},
		[]float64{0.6, 0.6, 0.5, 0.5},
		object{"x": 0.25, "y": 0.25, "w": 0.5, "h": 0.25},
		[]float64{0.1, 0.1, 0, 0.5},
	}
	splitDirs = []string{"right", "left", "above", "below"}
	focusDirs = []string{"left", "right", "up", "down"}
)

func (p *picker) program() []string {
	args := []string{"--shell=none"}
	if p.chance(25) {
		args = append(args, "--keep-open")
	}
	return append(append(args, "--"), programs[p.pick(len(programs))]...)
}

func (p *picker) layout() object {
	prog := programs[p.pick(len(programs))]
	return object{"block": object{"flavor": "com.superlogical.terminal.shell", "label": blockLabels[p.pick(len(blockLabels))],
		"options": object{"shell": "none", "command": prog, "working_dir": p.s.home}}}
}

// cli runs the stock CLI and records the command line.
func (p *picker) cli(args ...string) []piece {
	p.cmd = append(p.cmd, "rex "+quoteArgs(args))
	r := p.s.cli(args...)
	return []piece{{"cli", resultText(r)}}
}

func (p *picker) api(method string, payload object) []piece {
	b, _ := json.Marshal(payload)
	p.cmd = append(p.cmd, "api "+method+" "+string(b))
	return []piece{{"api", apiText(p.s.actor.call(method, payload))}}
}

func quoteArgs(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " '\"\\$\n\t;|&") {
			q[i] = strconv.Quote(a)
		} else {
			q[i] = a
		}
	}
	return strings.Join(q, " ")
}

func withSession(args []string, p *picker) ([]string, *sessionModel) {
	if p.chance(80) {
		t, sm := p.sessionTarget()
		return append(args, "-s", t), sm
	}
	return args, p.session()
}

// opFixture builds the state every sequence starts from: session alpha
// with a split window and a second window, session beta, and the actor
// attached to alpha.
func opFixture(s *side, p *picker) []piece {
	var out []piece
	out = append(out, p.cli("new", "alpha", "--window", "one", "--shell=none", "--", "/bin/cat")...)
	out = append(out, p.cli("split", "-s", "alpha", "--label", "right", "--shell=none", "--", "/bin/cat")...)
	out = append(out, p.cli("window", "new", "-s", "alpha", "two", "--shell=none", "--", "/bin/sh", "-c", "printf 'ready\\n'; exec /bin/cat")...)
	out = append(out, p.cli("new", "beta", "--shell=none", "--", "/bin/cat")...)
	var list struct {
		Sessions []struct {
			ID string `json:"session_id"`
		} `json:"sessions"`
	}
	_ = json.Unmarshal([]byte(s.cli("ls", "--json").stdout), &list)
	if len(list.Sessions) > 0 {
		out = append(out, p.api("session.attach", object{"session_id": list.Sessions[0].ID})...)
	}
	return out
}

func opNew(s *side, p *picker) []piece {
	args := []string{"new"}
	if p.chance(70) {
		args = append(args, sessionLabels[p.pick(len(sessionLabels))])
	}
	if p.chance(20) {
		args = append(args, "--window", windowLabels[p.pick(len(windowLabels))])
	}
	if p.chance(30) {
		args = append(args, "--json")
	}
	return p.cli(append(args, p.program()...)...)
}

func opKill(s *side, p *picker) []piece {
	args := []string{"kill"}
	for range 1 + p.pick(2) {
		t, _ := p.sessionTarget()
		args = append(args, t)
	}
	return p.cli(args...)
}

func splitArgs(cmd string, p *picker) []string {
	args := []string{cmd}
	if cmd == "split" || p.chance(70) {
		if p.chance(85) {
			args = append(args, "--split", splitDirs[p.pick(len(splitDirs))])
		}
	}
	var sm *sessionModel
	args, sm = withSession(args, p)
	if p.chance(40) {
		args = append(args, "-b", p.blockTarget(sm))
	} else if p.chance(25) {
		args = append(args, "-w", p.windowTarget(sm))
	}
	if p.chance(20) {
		args = append(args, "--ratio", []string{"30", "50", "75", "0", "100", "abc"}[p.pick(6)])
	}
	if p.chance(30) {
		args = append(args, "--label", blockLabels[p.pick(len(blockLabels))])
	}
	if p.chance(20) {
		args = append(args, "--focus=false")
	}
	if p.chance(20) {
		args = append(args, "--json")
	}
	return append(args, p.program()...)
}

func opSplit(s *side, p *picker) []piece { return p.cli(splitArgs("split", p)...) }
func opRun(s *side, p *picker) []piece   { return p.cli(splitArgs("run", p)...) }

func opWindowNew(s *side, p *picker) []piece {
	args := []string{"window", "new"}
	args, _ = withSession(args, p)
	if p.chance(60) {
		args = append(args, windowLabels[p.pick(len(windowLabels))])
	}
	if p.chance(25) {
		args = append(args, "--focus=false")
	}
	if p.chance(20) {
		args = append(args, "--json")
	}
	return p.cli(append(args, p.program()...)...)
}

func opWindowClose(s *side, p *picker) []piece {
	args, sm := withSession([]string{"window", "close"}, p)
	args = append(args, p.windowTarget(sm))
	if p.chance(15) {
		args = append(args, p.windowTarget(sm))
	}
	return p.cli(args...)
}

func opWindowRename(s *side, p *picker) []piece {
	args, sm := withSession([]string{"window", "rename"}, p)
	if p.chance(80) {
		args = append(args, p.windowTarget(sm))
	}
	return p.cli(append(args, windowLabels[p.pick(len(windowLabels))])...)
}

func opWindowFocus(s *side, p *picker) []piece {
	args, sm := withSession([]string{"window", "focus"}, p)
	switch p.pick(4) {
	case 0:
		args = append(args, "next")
	case 1:
		args = append(args, "prev")
	default:
		args = append(args, p.windowTarget(sm))
	}
	if p.chance(30) {
		args = append(args, "--wrap")
	}
	return p.cli(args...)
}

func opWindowMove(s *side, p *picker) []piece {
	args, sm := withSession([]string{"window", "move"}, p)
	args = append(args, p.windowTarget(sm))
	switch p.pick(5) {
	case 0:
		args = append(args, "--before", p.windowTarget(sm))
	case 1:
		args = append(args, "--after", p.windowTarget(sm))
	case 2:
		args = append(args, "--index", strconv.Itoa(p.pick(4)))
	default:
		t, _ := p.sessionTarget()
		args = append(args, "--to", t)
		if p.chance(40) {
			args = append(args, "--focus")
		}
	}
	return p.cli(args...)
}

func opBlockRename(s *side, p *picker) []piece {
	args, sm := withSession([]string{"block", "rename"}, p)
	if p.chance(80) {
		args = append(args, p.blockTarget(sm))
	}
	return p.cli(append(args, blockLabels[p.pick(len(blockLabels))])...)
}

func opBlockClose(s *side, p *picker) []piece {
	args, sm := withSession([]string{"block", "close"}, p)
	args = append(args, p.blockTarget(sm))
	if p.chance(15) {
		args = append(args, p.blockTarget(sm))
	}
	return p.cli(args...)
}

func opFocus(s *side, p *picker) []piece {
	args, sm := withSession([]string{"focus"}, p)
	switch p.pick(4) {
	case 0:
		args = append(args, focusDirs[p.pick(len(focusDirs))])
		if p.chance(40) {
			args = append(args, "--wrap")
		}
	case 1:
		args = append(args, p.windowTarget(sm))
	default:
		args = append(args, p.blockTarget(sm))
	}
	return p.cli(args...)
}

func opZoom(s *side, p *picker) []piece {
	args, sm := withSession([]string{"zoom"}, p)
	if p.chance(70) {
		args = append(args, p.blockTarget(sm))
	}
	switch p.pick(3) {
	case 0:
		args = append(args, "--on")
	case 1:
		args = append(args, "--off")
	}
	return p.cli(args...)
}

func opMove(s *side, p *picker) []piece {
	args, sm := withSession([]string{"move"}, p)
	if p.chance(80) {
		args = append(args, p.blockTarget(sm))
	}
	args = append(args, splitDirs[p.pick(len(splitDirs))], p.blockTarget(sm))
	if p.chance(20) {
		args = append(args, "--ratio", []string{"25", "60", "0"}[p.pick(3)])
	}
	return p.cli(args...)
}

func opSwap(s *side, p *picker) []piece {
	args, sm := withSession([]string{"swap"}, p)
	return p.cli(append(args, p.blockTarget(sm), p.blockTarget(sm))...)
}

func opSessionRename(s *side, p *picker) []piece {
	args := []string{"session", "rename"}
	if p.chance(85) {
		t, _ := p.sessionTarget()
		args = append(args, t)
	}
	return p.cli(append(args, sessionLabels[p.pick(len(sessionLabels))])...)
}

func opSessionMove(s *side, p *picker) []piece {
	t, _ := p.sessionTarget()
	args := []string{"session", "move", t}
	switch p.pick(3) {
	case 0:
		u, _ := p.sessionTarget()
		args = append(args, "--before", u)
	case 1:
		u, _ := p.sessionTarget()
		args = append(args, "--after", u)
	default:
		args = append(args, "--index", strconv.Itoa(p.pick(5)))
	}
	return p.cli(args...)
}

// terminalTarget picks a block for send, send-key, capture and wait.
func (p *picker) terminalTarget() []string {
	args, sm := withSession(nil, p)
	if p.chance(85) {
		args = append(args, "-b", p.blockTarget(sm))
	}
	return args
}

func opSend(s *side, p *picker) []piece {
	args := append([]string{"send"}, p.terminalTarget()...)
	text := sendTexts[p.pick(len(sendTexts))]
	if p.chance(40) {
		text += "\r"
	}
	out := p.cli(append(args, text)...)
	p.stableCapture(args[1:])
	return out
}

func opSendKey(s *side, p *picker) []piece {
	args := append([]string{"send-key"}, p.terminalTarget()...)
	for range 1 + p.pick(2) {
		k := keys[p.pick(len(keys))]
		args = append(args, k)
		if k == "ctrl+c" || k == "ctrl+d" {
			// The program may end on it, and whether a later key still
			// reaches its block is a race in Rex too.
			break
		}
	}
	out := p.cli(args...)
	if m := reKeyRace.FindStringSubmatch(out[0].text); m != nil && s.model.hasBlock(m[1]) {
		// A key that ends the block's program, such as ctrl+c to cat or
		// enter to read, races the block's close: Rex's CLI then fails
		// with this or succeeds, from one run to the next (seed 9 on a
		// Linux VM: Rex differed from itself 3 of 3 times). The block was
		// there before the step, and the events and the snapshot still
		// show whether it closed.
		out[0].text = ""
	}
	p.stableCapture(args[1:])
	return out
}

// reKeyRace is how Rex's send-key fails when its block closed while the
// keys were on their way.
var reKeyRace = regexp.MustCompile(`^\nexit 3\nstderr Error: stream response "control-\d+" failed: block not found: (block:[0-9a-f-]{36}) \(status=404 code=not_found\)\n?$`)

// hasBlock reports whether the snapshot listed the block.
func (m model) hasBlock(id string) bool {
	for _, sm := range m.sessions {
		for _, b := range sm.Blocks {
			if b.ID == id {
				return true
			}
		}
	}
	return false
}

// stableCapture waits until a terminal's screen stops changing, so the next
// step sees the same screen on both servers. It records nothing.
func (p *picker) stableCapture(target []string) {
	prev := ""
	for range 15 {
		r := p.s.cli(append([]string{"capture", "--trim"}, target...)...)
		cur := resultText(r)
		if cur == prev {
			return
		}
		prev = cur
		time.Sleep(60 * time.Millisecond)
	}
}

func opCapture(s *side, p *picker) []piece {
	target := p.terminalTarget()
	p.stableCapture(target)
	args := append([]string{"capture"}, target...)
	if p.chance(50) {
		args = append(args, "--trim")
	}
	if p.chance(20) {
		args = append(args, "--unwrap")
	}
	return p.cli(args...)
}

func opWait(s *side, p *picker) []piece {
	args, sm := withSession([]string{"wait"}, p)
	switch p.pick(4) {
	case 0:
		args = append(args, p.windowTarget(sm))
	case 1:
		t, _ := p.sessionTarget()
		args = append(args, t)
	default:
		args = append(args, p.blockTarget(sm))
	}
	args = append(args, "--for", "150ms")
	if p.chance(50) {
		args = append(args, "--json")
	}
	return p.cli(args...)
}

// clientCount is how many clients the server lists.
func (s *side) clientCount() int {
	var v struct {
		Clients []json.RawMessage `json:"clients"`
	}
	_ = json.Unmarshal(s.actor.call("client.list", object{}).Payload, &v)
	return len(v.Clients)
}

// waitForClient waits until the server lists more clients than before: a
// background CLI command has connected. Then it gives the command a moment
// to subscribe.
func (s *side) waitForClient(before int) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && s.clientCount() <= before {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
}

// finish waits up to limit for a background command, interrupts it after
// that, and returns its output, error output and exit status as pieces.
func finish(name string, b background, limit time.Duration) []piece {
	done := make(chan struct{})
	go func() { _ = b.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
		_ = b.cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = b.cmd.Process.Kill()
			<-done
		}
	}
	track(b.cmd, false)
	code := -1
	if b.cmd.ProcessState != nil {
		code = b.cmd.ProcessState.ExitCode()
	}
	return []piece{{name, b.stdout.String()}, {name + "-stderr", b.stderr.String()}, {name + "-exit", strconv.Itoa(code)}}
}

func opWaitExit(s *side, p *picker) []piece {
	args, sm := withSession([]string{"wait"}, p)
	target := p.blockTarget(sm)
	args = append(args, target, "--for", "1500ms", "--json")
	p.cmd = append(p.cmd, "rex "+quoteArgs(args)+" &")
	before := s.clientCount()
	b := s.startBackground(args...)
	s.waitForClient(before)
	pieces := p.cli("send", "-b", target, "go\r")
	return append(pieces, finish("wait", b, 3*time.Second)...)
}

func runEvents(s *side, o op) ([]piece, []string) {
	p := &picker{s: s, args: o.args}
	args := []string{"events", "--json"}
	switch p.pick(3) {
	case 0:
		args = append(args, "--all")
	case 1:
		t, _ := p.sessionTarget()
		args = append(args, "-s", t)
	}
	p.cmd = append(p.cmd, "rex "+quoteArgs(args)+" &")
	before := s.clientCount()
	b := s.startBackground(args...)
	s.waitForClient(before)
	var pieces []piece
	cmds := p.cmd
	if o.sub != nil {
		sp, sc := runOp(s, *o.sub)
		pieces, cmds = sp, append(cmds, sc...)
	}
	s.settle(200 * time.Millisecond)
	return append(pieces, finish("events", b, 0)...), cmds
}

func opList(s *side, p *picker) []piece {
	switch p.pick(6) {
	case 0:
		return p.cli("ls")
	case 1:
		return p.cli("ls", "-q", "--short=false")
	case 2:
		args, _ := withSession([]string{"window", "ls"}, p)
		return p.cli(args...)
	case 3:
		return p.cli("block", "ls", "-A", "--json")
	case 4:
		return p.cli("window", "ls", "-A", "--json")
	default:
		args, _ := withSession([]string{"block", "ls"}, p)
		return p.cli(args...)
	}
}

func opInspect(s *side, p *picker) []piece {
	switch p.pick(3) {
	case 0:
		t, _ := p.sessionTarget()
		return p.cli("session", "inspect", t)
	case 1:
		args, sm := withSession([]string{"window", "inspect"}, p)
		return p.cli(append(args, p.windowTarget(sm))...)
	default:
		args, sm := withSession([]string{"block", "inspect"}, p)
		return p.cli(append(args, p.blockTarget(sm))...)
	}
}

func opStatus(s *side, p *picker) []piece {
	switch p.pick(3) {
	case 0:
		return p.api("server.status", object{})
	case 1:
		return p.cli("api", "call", "session.list")
	default:
		return p.api("session.list", object{})
	}
}

func opAttach(s *side, p *picker) []piece {
	id, _ := p.sessionID()
	return p.api("session.attach", object{"session_id": id})
}

func opDetach(s *side, p *picker) []piece {
	id, _ := p.sessionID()
	return p.api("session.detach", object{"session_id": id})
}

func opNewLayer(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	pl := object{"session_id": id, "bounds": bounds[p.pick(len(bounds))], "layout": p.layout()}
	if p.chance(60) {
		w, _ := p.windowID(sm)
		pl["window_id"] = w
	}
	if p.chance(30) {
		pl["focus"] = p.chance(50)
	}
	return p.api("session.new_layer", pl)
}

func opFloat(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	b, _ := p.blockID(sm)
	return p.api("session.float_block", object{"session_id": id, "block_id": b, "bounds": bounds[p.pick(len(bounds))]})
}

func opCloseLayer(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	return p.api("session.close_layer", object{"session_id": id, "layer_id": p.layerID(sm, true)})
}

func layerOrder(method string, s *side, p *picker) []piece {
	id, sm := p.sessionID()
	pl := object{"session_id": id, "layer_id": p.layerID(sm, true)}
	if p.chance(30) {
		pl["relative_layer_id"] = p.layerID(sm, false)
	}
	return p.api(method, pl)
}

func opRaiseLayer(s *side, p *picker) []piece { return layerOrder("session.raise_layer", s, p) }
func opLowerLayer(s *side, p *picker) []piece { return layerOrder("session.lower_layer", s, p) }

func opResizeLayer(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	return p.api("session.resize_layer", object{"session_id": id, "layer_id": p.layerID(sm, true), "bounds": bounds[p.pick(len(bounds))]})
}

func opLayerState(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	pl := object{"session_id": id, "layer_id": p.layerID(sm, false), "state": []string{"minimized", "normal", "minimized", "hidden"}[p.pick(4)]}
	if p.chance(30) {
		pl["focus"] = true
	}
	return p.api("session.set_layer_state", pl)
}

func opDetachBlock(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	b, _ := p.blockID(sm)
	return p.api("session.detach_block", object{"session_id": id, "block_id": b})
}

func opMoveBlock(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	b, _ := p.blockID(sm)
	if sm != nil && p.chance(50) {
		for _, x := range sm.Blocks {
			if x.Placement == "detached" {
				b = x.ID
				break
			}
		}
	}
	a, _ := p.blockID(sm)
	pl := object{"session_id": id, "block_id": b, "anchor_block_id": a,
		"direction": []string{"horizontal", "vertical"}[p.pick(2)], "side": []string{"before", "after"}[p.pick(2)]}
	if p.chance(30) {
		pl["ratio"] = []float64{0.3, 0.5, 0, 0.9}[p.pick(4)]
	}
	return p.api("session.move_block", pl)
}

func opResizePane(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	a, _ := p.blockID(sm)
	b, _ := p.blockID(sm)
	return p.api("session.resize_pane", object{"session_id": id, "direction": []string{"horizontal", "vertical"}[p.pick(2)],
		"before_block_id": a, "after_block_id": b, "ratio": []float64{0.25, 0.5, 0.7, 0, 1.5}[p.pick(5)]})
}

func opZoomAPI(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	pl := object{"session_id": id}
	if p.chance(50) {
		b, _ := p.blockID(sm)
		pl["block_id"] = b
	} else if p.chance(50) {
		w, _ := p.windowID(sm)
		pl["window_id"] = w
	}
	if p.chance(60) {
		pl["zoom"] = p.chance(50)
	}
	return p.api("session.zoom_block", pl)
}

func opFocusDirection(s *side, p *picker) []piece {
	id, _ := p.sessionID()
	pl := object{"session_id": id, "direction": focusDirs[p.pick(len(focusDirs))]}
	if p.chance(40) {
		pl["wrap"] = true
	}
	return p.api("session.focus_direction", pl)
}

func opFocusNext(s *side, p *picker) []piece {
	id, _ := p.sessionID()
	m := []string{"session.focus_next_pane", "session.focus_previous_pane", "session.focus_next_window", "session.focus_previous_window"}[p.pick(4)]
	pl := object{"session_id": id}
	if p.chance(40) {
		pl["wrap"] = true
	}
	return p.api(m, pl)
}

func opTransfer(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	w, _ := p.windowID(sm)
	to, tm := p.sessionID()
	pl := object{"session_id": id, "window_id": w, "to_session_id": to}
	if p.chance(30) {
		bw, _ := p.windowID(tm)
		pl["before_window_id"] = bw
	}
	if p.chance(40) {
		pl["focus"] = true
	}
	return p.api("session.transfer_window", pl)
}

func opOwn(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	if p.chance(30) {
		b, _ := p.blockID(sm)
		return p.api("session.disown_block", object{"session_id": id, "block_ids": []string{b}})
	}
	pl := object{"session_id": id, "mode": []string{"take", "request"}[p.pick(2)]}
	if p.chance(50) {
		b, _ := p.blockID(sm)
		pl["block_ids"] = []string{b}
	}
	return p.api("session.own_block", pl)
}

func opActorClose(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	pl := object{"session_id": id, "undoable": p.chance(80)}
	if p.chance(70) {
		b, _ := p.blockID(sm)
		pl["block_id"] = b
	} else {
		w, _ := p.windowID(sm)
		pl["window_id"] = w
	}
	if p.chance(20) {
		pl["keep_last"] = true
	}
	return p.api("block.close", pl)
}

func opActorCloseWindow(s *side, p *picker) []piece {
	id, sm := p.sessionID()
	pl := object{"session_id": id, "undoable": p.chance(80)}
	if p.chance(80) {
		w, _ := p.windowID(sm)
		pl["window_id"] = w
	}
	return p.api("session.close_window", pl)
}

func opActorDestroy(s *side, p *picker) []piece {
	id, _ := p.sessionID()
	return p.api("session.destroy", object{"session_id": id, "undoable": p.chance(80)})
}

func opUndo(s *side, p *picker) []piece {
	return p.api("client.undo_close", object{})
}

func opNewBlockAPI(s *side, p *picker) []piece {
	id, _ := p.sessionID()
	if p.chance(50) {
		return p.api("session.new_block", object{"session_id": id, "flavor": "com.superlogical.onboarding.onboarding", "label": blockLabels[p.pick(len(blockLabels))]})
	}
	l := p.layout()["block"].(object)
	return p.api("session.new_block", object{"session_id": id, "flavor": l["flavor"], "label": l["label"], "options": l["options"]})
}

func opComplete(s *side, p *picker) []piece {
	kinds := [][]string{{"session"}, {"window"}, {"block"}, {"window", "block"}}[p.pick(4)]
	// No prefix that could start a short ID or a default window label:
	// those end in random hex.
	pl := object{"kinds": kinds, "prefix": []string{"", "al", "o", "l", "t", "s"}[p.pick(6)]}
	if p.chance(40) {
		id, _ := p.sessionID()
		pl["scope"] = object{"session": id}
	}
	return p.api("target.complete", pl)
}

// runOp runs one step on a side and returns what it printed, raw, and the
// commands it ran.
func runOp(s *side, o op) ([]piece, []string) {
	if o.kind == "events" {
		return runEvents(s, o)
	}
	p := &picker{s: s, args: o.args}
	pieces := kindByName(o.kind).run(s, p)
	return pieces, p.cmd
}
