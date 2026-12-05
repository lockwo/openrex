package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/lockwo/openrex/tests/internal/rexnorm"
)

type object = map[string]any

// side is one server under test, the stock Rex CLI pointed at it, and two
// control connections: actor, which performs the API steps and attaches to
// sessions, and observer, which watches every session's events.
type side struct {
	name            string
	server, rexCLI  string
	root, home      string
	socket          string
	env             []string
	candidate       bool
	cmd             *exec.Cmd
	actor, observer *wsClient
	norm            *rexnorm.Normalizer
	model           model
	seen            []idEntry
	seenSet         map[string]bool
	shortIDs        map[string]string
	genLabels       map[string]bool
}

type idEntry struct{ id, kind string }

// procs tracks every process a run starts so an interrupt can stop them.
var procs = struct {
	sync.Mutex
	live map[*exec.Cmd]bool
}{live: map[*exec.Cmd]bool{}}

func track(c *exec.Cmd, on bool) {
	procs.Lock()
	defer procs.Unlock()
	if on {
		procs.live[c] = true
	} else {
		delete(procs.live, c)
	}
}

// killAll stops every process a run started: an interrupt first, so the
// servers close their terminals, then a kill for what is left.
func killAll() {
	procs.Lock()
	defer procs.Unlock()
	for c := range procs.live {
		if c.Process != nil {
			_ = c.Process.Signal(os.Interrupt)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for c := range procs.live {
		for c.Process != nil && c.Process.Signal(syscall.Signal(0)) == nil && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if c.Process != nil {
			_ = c.Process.Kill()
		}
	}
}

func newSide(name, server, cli, root string, candidate bool, baseEnv []string, user, host string) *side {
	s := &side{name: name, server: server, rexCLI: cli, root: root, home: filepath.Join(root, "home"), candidate: candidate,
		seenSet: map[string]bool{}, shortIDs: map[string]string{}, genLabels: map[string]bool{}}
	s.socket = filepath.Join(root, "control")
	s.env = append(append([]string{}, baseEnv...),
		"HOME="+s.home, "XDG_CONFIG_HOME="+filepath.Join(root, "config"), "XDG_STATE_HOME="+filepath.Join(root, "state"),
		"XDG_RUNTIME_DIR="+filepath.Join(root, "run"), "REX_RUNTIME_DIR="+filepath.Join(root, "run"),
		"XDG_DATA_HOME="+filepath.Join(root, "data"), "XDG_CACHE_HOME="+filepath.Join(root, "cache"), "SHELL=/bin/sh")
	// Servers put their own directory first on terminals' PATH.
	roots := []string{root}
	dir := filepath.Dir(server)
	if real, err := filepath.EvalSymlinks(dir); err == nil && real != dir {
		roots = append(roots, real)
	}
	s.norm = rexnorm.New(append(roots, dir), user, host)
	return s
}

func (s *side) start() error {
	for _, p := range []string{"home", "config", "state", "run", "data", "cache", "server-state"} {
		if err := os.MkdirAll(filepath.Join(s.root, p), 0700); err != nil {
			return err
		}
	}
	args := []string{"server", "run", "--listen", "unix://" + s.socket, "--restore=false", "--state-dir", filepath.Join(s.root, "server-state")}
	if s.candidate {
		args = append(args, "--http-listen", "127.0.0.1:0")
	}
	s.cmd = exec.Command(s.server, args...)
	s.cmd.Dir = s.home
	s.cmd.Env = s.env
	log, err := os.OpenFile(filepath.Join(s.root, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	s.cmd.Stdout, s.cmd.Stderr = log, log
	procs.Lock()
	err = s.cmd.Start()
	if err == nil {
		procs.live[s.cmd] = true
	}
	procs.Unlock()
	if err != nil {
		return err
	}
	for range 200 {
		if c, e := dial(s.socket, "probe"); e == nil {
			c.close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if s.actor, err = dial(s.socket, "actor"); err != nil {
		return fmt.Errorf("%s server did not become ready: %v", s.name, err)
	}
	if s.observer, err = dial(s.socket, "observer"); err != nil {
		return err
	}
	// The actor can act on every session, as a client that hasn't joined
	// it; steps attach it to sessions too. The observer sees every session's
	// events.
	for _, c := range []*wsClient{s.actor, s.observer} {
		if m := c.call("session.attach_all", object{"event_scope": "session"}); len(m.Error) > 0 {
			return fmt.Errorf("%s: session.attach_all: %s", s.name, m.Error)
		}
	}
	return nil
}

func (s *side) stop() {
	s.actor.close()
	s.observer.close()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = s.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = s.cmd.Process.Kill()
			<-done
		}
		track(s.cmd, false)
	}
	_ = os.Remove(s.socket)
}

// cliResult is one CLI invocation: exit status and both streams.
type cliResult struct {
	code           int
	stdout, stderr string
}

func (s *side) cliCmd(args ...string) *exec.Cmd {
	full := append([]string{"--autostart=false", "--timeout", "5s", "--color", "never", "-S", "unix://" + s.socket}, args...)
	c := exec.Command(s.rexCLI, full...)
	c.Dir = s.home
	c.Env = s.env
	ownGroup(c)
	return c
}

func (s *side) cli(args ...string) cliResult {
	c := s.cliCmd(args...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	procs.Lock()
	err := c.Start()
	if err == nil {
		procs.live[c] = true
	}
	procs.Unlock()
	if err != nil {
		return cliResult{code: -1, stderr: err.Error()}
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err = <-done:
	case <-time.After(20 * time.Second):
		_ = c.Process.Kill()
		<-done
		track(c, false)
		return cliResult{code: -2, stdout: out.String(), stderr: errb.String() + "\nfuzzseq: CLI timed out"}
	}
	track(c, false)
	code := 0
	if err != nil {
		code = -1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
	}
	return cliResult{code: code, stdout: out.String(), stderr: errb.String()}
}

// background is a CLI command that runs while a step does something else,
// such as rex events or rex wait.
type background struct {
	cmd            *exec.Cmd
	stdout, stderr *bytes.Buffer
}

func (s *side) startBackground(args ...string) background {
	b := background{cmd: s.cliCmd(args...), stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
	b.cmd.Stdout, b.cmd.Stderr = b.stdout, b.stderr
	procs.Lock()
	if b.cmd.Start() == nil {
		procs.live[b.cmd] = true
	}
	procs.Unlock()
	return b
}

type message struct {
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	Seq     uint64          `json:"seq"`
	Payload json.RawMessage `json:"payload"`
	Error   json.RawMessage `json:"error"`
}

type wsClient struct {
	ws      *websocket.Conn
	id      string
	mu      sync.Mutex
	seq     int
	pending map[string]chan message
	events  []json.RawMessage
	count   int
	done    chan struct{}
}

func dial(socket, label string) (*wsClient, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
	ws, _, err := websocket.Dial(ctx, "ws://rex/api/control", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{"rex.control.v1"}})
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(16 << 20)
	err = wsjson.Write(ctx, ws, object{"type": "hello", "api_revision": 31, "client": object{"kind": "app", "platform": "web", "name": "fuzzseq", "version": "1", "label": label}})
	var welcome struct {
		Client struct {
			ID string `json:"id"`
		} `json:"client"`
	}
	if err == nil {
		err = wsjson.Read(ctx, ws, &welcome)
	}
	if err != nil {
		ws.CloseNow()
		return nil, err
	}
	c := &wsClient{ws: ws, id: welcome.Client.ID, pending: map[string]chan message{}, done: make(chan struct{})}
	go c.read()
	return c, nil
}

func (c *wsClient) read() {
	defer close(c.done)
	for {
		_, raw, err := c.ws.Read(context.Background())
		if err != nil {
			return
		}
		var m message
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		c.mu.Lock()
		switch m.Type {
		case "response":
			if ch := c.pending[m.ID]; ch != nil {
				ch <- m
				delete(c.pending, m.ID)
			}
		case "event":
			c.events = append(c.events, m.Payload)
			c.count++
		}
		c.mu.Unlock()
	}
}

func (c *wsClient) call(method string, payload any) message {
	c.mu.Lock()
	c.seq++
	id := fmt.Sprintf("fuzz-%d", c.seq)
	ch := make(chan message, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, c.ws, object{"type": "request", "id": id, "method": method, "payload": payload}); err != nil {
		return message{Error: json.RawMessage(`{"code":"fuzz_connection_closed"}`)}
	}
	select {
	case m := <-ch:
		return m
	case <-c.done:
		return message{Error: json.RawMessage(`{"code":"fuzz_connection_closed"}`)}
	case <-ctx.Done():
		return message{Error: json.RawMessage(`{"code":"fuzz_timeout"}`)}
	}
}

func (c *wsClient) drain() []json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.events
	c.events = nil
	return e
}

func (c *wsClient) received() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

func (c *wsClient) close() {
	if c != nil {
		c.ws.Close(websocket.StatusNormalClosure, "")
	}
}

// settle waits for the server to go quiet: no new events on either
// connection for a while, as the audit does between cases.
func (s *side) settle(quiet time.Duration) {
	start := time.Now()
	last := s.actor.received() + s.observer.received()
	quietSince := time.Now()
	for {
		time.Sleep(25 * time.Millisecond)
		n := s.actor.received() + s.observer.received()
		if n != last {
			last, quietSince = n, time.Now()
		}
		if time.Since(start) > 3*time.Second || time.Since(quietSince) >= quiet {
			return
		}
	}
}

var (
	reShortID      = regexp.MustCompile(`\b[0-9a-f]{6}\b`)
	reSpaces       = regexp.MustCompile(`[ \t]+`)
	reGenLabel     = regexp.MustCompile(`^[a-z]+-[a-z]+$`)
	reIDInText     = regexp.MustCompile(`\b(session|window|block|layer|split|client):[0-9a-f-]{36}\b`)
	reCLIStream    = regexp.MustCompile(`stream response "control-\d+"`)
	reDefaultLabel = regexp.MustCompile(`^(Window|Block|Session|Layer) ID$`)
	reAgo          = regexp.MustCompile(`\b\d+(\.\d+)?(ms|s|m|h) ago\b`)
)

// learn records the IDs and generated labels a snapshot shows, so later
// output can be normalized: short IDs expand to the ID they end, generated
// labels become GEN-LABEL, and stale IDs can be picked as targets.
func (s *side) learn(raw string) {
	for _, id := range reIDInText.FindAllString(raw, -1) {
		if !s.seenSet[id] {
			s.seenSet[id] = true
			s.seen = append(s.seen, idEntry{id, strings.SplitN(id, ":", 2)[0]})
			kind := strings.SplitN(id, ":", 2)[0]
			if kind == "layer" || kind == "split" {
				// The CLI shows no short layer or split IDs, and OpenRex
				// derives a tiled layer's ID from its window's.
				continue
			}
			short := id[len(id)-6:]
			if old, dup := s.shortIDs[short]; dup && old != id {
				s.shortIDs[short] = ""
			} else {
				s.shortIDs[short] = id
			}
		}
	}
}

// text normalizes CLI output.
func (s *side) text(t string) string {
	if strings.TrimSpace(t) == "" {
		return strings.TrimSpace(t)
	}
	// Generated labels are random, also where text quotes them, as in a
	// completion's "in brave-otter".
	for l := range s.genLabels {
		t = strings.ReplaceAll(t, l, "GEN-LABEL")
	}
	if tt := strings.TrimSpace(t); (strings.HasPrefix(tt, "{") || strings.HasPrefix(tt, "[")) && json.Valid([]byte(tt)) {
		return sameValueCompletions(string(s.norm.Raw(json.RawMessage(tt))))
	}
	if tt := strings.TrimSpace(t); strings.HasPrefix(tt, "{") {
		// newline-delimited JSON
		var lines []string
		ok := true
		for _, l := range strings.Split(tt, "\n") {
			if !json.Valid([]byte(l)) {
				ok = false
				break
			}
			lines = append(lines, string(s.norm.Raw(json.RawMessage(l))))
		}
		if ok {
			return strings.Join(unorderedRuns(lines), "\n")
		}
	}
	// How long ago a client connected depends on timing.
	t = reAgo.ReplaceAllString(t, "N ago")
	t = reCLIStream.ReplaceAllString(t, `stream response "control-N"`)
	t = reShortID.ReplaceAllStringFunc(t, func(m string) string {
		if id := s.shortIDs[m]; id != "" {
			return id
		}
		return m
	})
	t = s.norm.Str("", t)
	var lines []string
	for _, l := range strings.Split(t, "\n") {
		lines = append(lines, strings.TrimRight(reSpaces.ReplaceAllString(l, " "), " "))
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// unorderedRuns sorts the runs of consecutive events whose order Rex does
// not keep from one run to the next: one session's client_disconnected
// events, which Rex sends for a destroyed session's clients in map order,
// and the block_closed events of a destroyed session's blocks just before
// its session_destroyed, which Rex sends as each terminal ends. It puts a
// leaving client's per-session disconnections in session order, puts a
// client_disconnected that a program's exit raced ahead of the exit's
// closes, and moves each terminal's first process_changed to the end.
func unorderedRuns(events []string) []string {
	session := func(e string) string { s, _, _ := strings.Cut(e, `"event":`); return s }
	events = disconnectGroups(events, session)
	events = exitRace(events, session)
	runOf := func(i int, kind string) int {
		j := i
		for j < len(events) && strings.Contains(events[j], `"type":"`+kind+`"`) && session(events[j]) == session(events[i]) {
			j++
		}
		return j
	}
	for i := 0; i < len(events); {
		if j := runOf(i, "client_disconnected"); j > i {
			slices.Sort(events[i:j])
			i = j
			continue
		}
		if j := runOf(i, "block_closed"); j > i {
			if j < len(events) && strings.Contains(events[j], `"type":"session_destroyed"`) {
				slices.Sort(events[i:j])
			}
			i = j
			continue
		}
		i++
	}
	// A terminal's first process_changed, with no foreground process yet,
	// comes from its own goroutine: Rex sends it before or after the
	// block's creation events as it happens. So does the process_changed a
	// terminal sends again when its window moves to another session: Rex
	// hands the block over and its terminal reports from its own goroutine,
	// usually just before the new session's block_created but sometimes
	// after it or after the session_view_changed. Compare both at the end.
	created := map[string]bool{}
	for _, e := range events {
		if strings.Contains(e, `"type":"block_created"`) {
			created[reBlockOfEvent.FindString(e)] = true
		}
	}
	late := func(e string) bool {
		if strings.Contains(e, `"name":"process_changed","payload":{"generation":1,"foreground":null}`) {
			return true
		}
		return strings.Contains(e, `"name":"process_changed"`) && created[reBlockOfEvent.FindString(e)]
	}
	slices.SortStableFunc(events, func(a, b string) int {
		switch la, lb := late(a), late(b); {
		case la == lb:
			return 0
		case la:
			return 1
		}
		return -1
	})
	return events
}

// exitClose are the events a program's exit sends as it closes its block.
var exitClose = []string{"block_closed", "window_closed", "layer_closed", "active_window_changed", "session_view_changed"}

// exitRace moves a client_disconnected that directly follows the closes of
// a block whose program exited, in the same session, before those closes.
// A CLI that ends a program, such as rex send-key ctrl+c, disconnects as
// the program exits, and the two race in both servers: a client that stays
// connected sees either server close the block 0.3 to 1 ms after its key.
// The CLI's disconnect lands within the same millisecond. Rex's disconnect
// nearly always comes first (20 of 20 probes, also under load). OpenRex's
// comes first about four times in five, with its PTY writes queued as Rex's
// are.
func exitRace(events []string, session func(string) string) []string {
	closing := func(e string) bool {
		for _, k := range exitClose {
			if strings.Contains(e, `"type":"`+k+`"`) {
				return true
			}
		}
		return false
	}
	for i, e := range events {
		if reDisconnected.FindStringIndex(e) == nil {
			continue
		}
		j := i
		for j > 0 && session(events[j-1]) == session(e) && closing(events[j-1]) {
			j--
		}
		// Only closes that end with a block's: an exit closes its block last.
		if j < i && strings.Contains(events[i-1], `"type":"block_closed"`) {
			copy(events[j+1:i+1], events[j:i])
			events[j] = e
		}
	}
	return events
}

// reDisconnected finds the client a client_disconnected event is about.
var reDisconnected = regexp.MustCompile(`"type":"client_disconnected","payload":\{"client_id":"([^"]*)"`)

// disconnectGroups sorts by session the groups of events a client's
// disconnection sends in each session it was attached to: the owner
// changes and session_view_changed its leaving causes there, ending with
// its client_disconnected. Rex detaches a leaving client from its sessions
// in map order: usually in the order it attached them, as OpenRex does, but
// a Rex run against itself sends them in another order about a third of
// the time (fuzzseq repro-33, a window move --to whose CLI attached to both
// sessions).
func disconnectGroups(events []string, session func(string) string) []string {
	byClient := map[string][]int{}
	var clients []string
	for i, e := range events {
		if m := reDisconnected.FindStringSubmatch(e); m != nil {
			if byClient[m[1]] == nil {
				clients = append(clients, m[1])
			}
			byClient[m[1]] = append(byClient[m[1]], i)
		}
	}
	for _, c := range clients {
		ends := byClient[c]
		if len(ends) < 2 {
			continue
		}
		caused := func(e string) bool {
			return strings.Contains(e, `"previous":"`+c+`","reason":"disconnect"`) || strings.Contains(e, `"type":"session_view_changed"`)
		}
		start := ends[0]
		for start > 0 && session(events[start-1]) == session(events[ends[0]]) && caused(events[start-1]) {
			start--
		}
		groups := [][]string{events[start : ends[0]+1]}
		ok := true
		for k := 1; k < len(ends) && ok; k++ {
			g := events[ends[k-1]+1 : ends[k]+1]
			for _, e := range g {
				ok = ok && session(e) == session(events[ends[k]])
			}
			groups = append(groups, g)
		}
		if !ok {
			continue
		}
		slices.SortStableFunc(groups, func(a, b []string) int { return strings.Compare(session(a[len(a)-1]), session(b[len(b)-1])) })
		sorted := slices.Concat(groups...)
		copy(events[start:], sorted)
	}
	return events
}

// reBlockOfEvent finds the block a session event is about.
var reBlockOfEvent = regexp.MustCompile(`"block_id":"[^"]*"`)

// sameValueCompletions drops target.complete entries whose value is a
// generated session label, and sorts each run of entries with the same
// default label, such as "Window ID". Rex picks a generated label's words
// at random, so whether it starts with the step's prefix differs from run
// to run (seed 119: Rex differed from itself), and Rex orders default
// labels by the raw label, which ends in random hex.
func sameValueCompletions(doc string) string {
	var v struct {
		Completions []json.RawMessage `json:"completions"`
	}
	if !strings.HasPrefix(doc, `{"completions":[`) || json.Unmarshal([]byte(doc), &v) != nil {
		return doc
	}
	value := func(e json.RawMessage) string {
		var c struct {
			Value string `json:"value"`
		}
		_ = json.Unmarshal(e, &c)
		return c.Value
	}
	list := slices.DeleteFunc(v.Completions, func(e json.RawMessage) bool { return value(e) == "GEN-LABEL" })
	v.Completions = list
	for i := 0; i < len(list); {
		j := i + 1
		for j < len(list) && value(list[j]) == value(list[i]) {
			j++
		}
		if reDefaultLabel.MatchString(value(list[i])) {
			slices.SortFunc(list[i:j], func(a, b json.RawMessage) int { return strings.Compare(string(a), string(b)) })
		}
		i = j
	}
	b, _ := json.Marshal(v)
	return string(b)
}
