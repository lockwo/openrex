package server

import (
	"encoding/json"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/events"
)

// A restored terminal starts from its creation options without the command,
// as Rex's does: login, shell and env stay; interactive and shell=none,
// which only apply to a command, go.
func TestRestartKeepsOptionsButNotTheCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("login shells are Unix")
	}
	for _, tc := range []struct {
		name      string
		opts      string
		argv      []string
		shell     string
		holdQuick bool
	}{
		{"direct command", `{"shell":"none","command":["/bin/true"]}`, nil, "", true},
		{"direct command without login", `{"shell":"none","command":["/bin/true"],"login":false}`, []string{defaultShell()}, "", false},
		{"shell command", `{"shell":"/bin/bash","command":["/bin/true"],"interactive":true}`, nil, "/bin/bash", true},
		{"shell command without login", `{"shell":"/bin/bash","command":["/bin/true"],"login":false}`, []string{"/bin/bash"}, "", false},
		{"another shell", `{"shell":"/usr/bin/false"}`, nil, "/usr/bin/false", true},
		{"no login", `{"login":false,"env":{"RESTORED":"yes"}}`, []string{defaultShell()}, "", false},
	} {
		l, err := shellLaunch("", json.RawMessage(tc.opts))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		b := l.record(block{})
		got, hold := b.restart()
		if !slices.Equal(got.Argv, tc.argv) || got.Shell != tc.shell || hold != tc.holdQuick {
			t.Errorf("%s: restarts %q shell %q holding a quick success %v, want %q %q %v", tc.name, got.Argv, got.Shell, hold, tc.argv, tc.shell, tc.holdQuick)
		}
		if v := got.Env["RESTORED"]; strings.Contains(tc.opts, "RESTORED") && (v == nil || *v != "yes") {
			t.Errorf("%s: environment not kept: %v", tc.name, got.Env)
		}
	}
	if _, err := shellLaunch("", json.RawMessage(`{"interactive":true}`)); err == nil || !strings.Contains(err.Error(), "interactive applies only to a command run through a shell") {
		t.Fatalf("interactive without a command: %v", err)
	}
}

func TestExitPolicyClosesLikeRex(t *testing.T) {
	quick, slow := 100*time.Millisecond, 300*time.Millisecond
	var threshold uint32 = 1000
	for _, tc := range []struct {
		name     string
		opts     *exitOptions
		viaLogin bool
		ran      time.Duration
		failed   bool
		closes   bool
	}{
		{"quick success", nil, false, quick, false, true},
		{"quick failure stays to show the error", nil, false, quick, true, false},
		{"slow failure", nil, false, slow, true, true},
		{"quick success through login", nil, true, quick, false, false},
		{"slow success through login", nil, true, slow, false, true},
		{"keep open", &exitOptions{OnCompletion: new(false)}, false, slow, false, false},
		{"explicit on_completion", &exitOptions{OnCompletion: new(true)}, false, quick, true, false},
		{"longer threshold", &exitOptions{QuickExitThresholdMS: &threshold}, false, slow, true, false},
		{"zero threshold", &exitOptions{QuickExitThresholdMS: new(uint32(0))}, false, time.Millisecond, true, true},
	} {
		if got := tc.opts.policy(tc.viaLogin).closes(tc.ran, tc.failed); got != tc.closes {
			t.Errorf("%s: closes=%v, want %v", tc.name, got, tc.closes)
		}
	}
}

// awaitEvent returns the events after cursor up to and including the first
// one of kind for block.
func awaitEvent(t *testing.T, s *Server, cursor uint64, kind, block string) []events.Event {
	t.Helper()
	deadline := time.After(8 * time.Second)
	var seen []events.Event
	for {
		batch, changed := s.Events.Watch(cursor)
		for _, e := range batch.Events {
			seen = append(seen, e)
			if e.Kind == kind && e.Block == block {
				return seen
			}
		}
		cursor = batch.Next
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("no %s for %s; saw %d events", kind, block, len(seen))
		}
	}
}

func kinds(evs []events.Event, session string) []string {
	var out []string
	for _, e := range evs {
		if e.Session == session && e.Kind != "terminal.program_status_changed" && e.Kind != "terminal.title_changed" && e.Kind != "terminal.process_changed" {
			out = append(out, e.Kind)
		}
	}
	return out
}

func TestExitedBlockClosesAndKeepsItsSession(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell commands")
	}
	s := New()
	t.Cleanup(func() { s.Close() })
	h := httptest.NewServer(s)
	t.Cleanup(h.Close)
	a := clientFor(h)
	var root ids
	a.call(t, "POST", "sessions", launch{Argv: []string{"/bin/cat"}}, 201, &root)
	// A split that exits gives focus back and announces its close after the
	// layout change, without a reason.
	cursor := s.Events.Tail()
	var split ids
	a.call(t, "POST", "splits", launch{BlockID: root.Block, Direction: "right", Argv: []string{"/bin/sh", "-c", "IFS= read -r x; printf 'last:%s' \"$x\"; exit 5"}, Exit: &exitOptions{QuickExitThresholdMS: new(uint32(0))}}, 201, &split)
	a.call(t, "POST", "blocks/"+split.Block+"/input", map[string][]byte{"data": line("words")}, 204, nil)
	got := kinds(awaitEvent(t, s, cursor, "block.deleted", split.Block), root.Session)
	if want := []string{"block.created", "session.view_changed", "terminal.child_exited", "session.view_changed", "block.deleted"}; !slices.Equal(got, want) {
		t.Fatalf("split exit events %v, want %v", got, want)
	}
	// A reader already following the block still gets its tail and status.
	out, _, code := a.readUntil(t, split.Block, 0, "last:words", true)
	if code == nil || *code != 5 || !strings.Contains(string(out), "last:words") {
		t.Fatalf("closed block output %q, status %v", out, code)
	}
	a.call(t, "POST", "blocks/"+split.Block+"/input", map[string][]byte{"data": line("late")}, 404, nil)
	var v listView
	a.call(t, "GET", "sessions", nil, 200, &v)
	if w := v.Sessions[0].Windows[0]; len(w.Blocks) != 1 || w.Focus != root.Block || w.Layout.BlockID != root.Block {
		t.Fatalf("layout after exit: %+v", w)
	}
	// The last block of the last window closes the window; the session stays.
	var only ids
	a.call(t, "POST", "sessions", launch{Label: "solo", Argv: []string{"/bin/sh", "-c", "exit 0"}}, 201, &only)
	got = kinds(awaitEvent(t, s, 0, "block.deleted", only.Block), only.Session)
	if want := []string{"session.created", "window.created", "block.created", "active_window.changed", "session.view_changed", "terminal.child_exited", "window.deleted", "active_window.changed", "session.view_changed", "block.deleted"}; !slices.Equal(got, want) {
		t.Fatalf("last block exit events %v, want %v", got, want)
	}
	var view map[string]any
	rexTestCall(t, s, "session.view", map[string]string{"session_id": only.Session}, &view)
	if view["label"] != "solo" || view["windows"] != nil || view["active_window_id"] != nil {
		t.Fatalf("emptied session view: %v", view)
	}
}

func TestExitOptionsKeepBlocksOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell commands")
	}
	s := New()
	t.Cleanup(func() { s.Close() })
	var created struct {
		SessionID string                `json:"session_id"`
		Windows   []rexTestWindowResult `json:"initial_windows"`
	}
	leaf := func(cmd string, exit any) map[string]any {
		opts := map[string]any{"shell": "none", "login": false, "command": []string{"/bin/sh", "-c", cmd}}
		if exit != nil {
			opts["exit"] = exit
		}
		return map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell", "options": opts}}
	}
	rexTestCall(t, s, "session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": leaf("exec cat", nil)}}}, &created)
	sid := created.SessionID
	exited := func(exit any, cmd string) string {
		cursor := s.Events.Tail()
		var w rexTestWindowResult
		rexTestCall(t, s, "session.new_window", map[string]any{"session_id": sid, "layout": leaf(cmd, exit), "focus": false}, &w)
		awaitEvent(t, s, cursor, "terminal.child_exited", w.BlockIDs[0])
		return w.BlockIDs[0]
	}
	kept := []string{
		exited(rexKeepOpen, "exit 0"),
		// A failure within the threshold stays open so its error stays readable.
		exited(map[string]any{"quick_exit_threshold_ms": 3_600_000}, "exit 3"),
	}
	closed := exited(map[string]any{"quick_exit_threshold_ms": 0}, "exit 3")
	cursor := s.Events.Tail()
	var w rexTestWindowResult
	rexTestCall(t, s, "session.new_window", map[string]any{"session_id": sid, "layout": leaf("exit 0", nil), "focus": false}, &w)
	awaitEvent(t, s, cursor, "block.deleted", w.BlockIDs[0])
	awaitEvent(t, s, 0, "block.deleted", closed)
	var list struct {
		Blocks []rexBlockInfo `json:"blocks"`
	}
	rexTestCall(t, s, "session.list_blocks", map[string]string{"session_id": sid}, &list)
	var ids []string
	for _, b := range list.Blocks {
		ids = append(ids, b.ID)
	}
	if len(ids) != 3 || !slices.Contains(ids, kept[0]) || !slices.Contains(ids, kept[1]) {
		t.Fatalf("blocks after exits: %v, want the first and %v", ids, kept)
	}
	if _, err := s.RexCall(t.Context(), "test-client", "session.create", json.RawMessage(`{"initial_windows":[{"layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"exit":{"quick_exit_threshold_ms":-1}}}}}]}`)); err == nil {
		t.Fatal("accepted a negative quick exit threshold")
	}
}

func TestRestoredBlocksKeepTheirExitOptions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell commands")
	}
	state := t.TempDir()
	s, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := s.create("sessions", launch{Label: "kept", Argv: []string{"/bin/cat"}, Exit: keepOpen})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := s.create("sessions", launch{Label: "plain", Argv: []string{"/bin/cat"}})
	if err != nil {
		t.Fatal(err)
	}
	drawn := s.tree.Sessions[1].DefaultLabel
	s.Close()
	s, err = Open(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	// Restored blocks run fresh shells. A successful exit closes only the
	// block created without --keep-open. A login shell that succeeds
	// within the quick-exit window stays open, as at creation, so the
	// shells run past it first.
	time.Sleep(300 * time.Millisecond)
	cursor := s.Events.Tail()
	for _, id := range []ids{kept, plain} {
		term, err := s.get(id.Block, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := term.send([]byte("exit 0\n")); err != nil {
			t.Fatal(err)
		}
	}
	awaitEvent(t, s, cursor, "block.deleted", plain.Block)
	awaitEvent(t, s, cursor, "terminal.child_exited", kept.Block)
	if _, err := s.get(kept.Block, false); err != nil {
		t.Fatalf("kept-open block closed after restore: %v", err)
	}
	if err := s.SessionExists(plain.Session); err != nil {
		t.Fatalf("emptied session was dropped: %v", err)
	}
	// The name drawn at creation is still the one an empty rename restores.
	rexTestCall(t, s, "session.set_label", map[string]any{"session_id": plain.Session, "label": ""}, nil)
	if v, _ := s.list(); v.Sessions[1].Label != drawn || drawn == "" {
		t.Fatalf("restored default label %q, want %q", v.Sessions[1].Label, drawn)
	}
}

func TestDefaultLabels(t *testing.T) {
	draws := []int{0, 0, 0, 0, 26, 19, 35, 47}
	defer func(f func(int) int) { sessionNameIndex = f }(sessionNameIndex)
	sessionNameIndex = func(n int) int {
		v := draws[0]
		draws = draws[1:]
		if v >= n {
			t.Fatalf("draw %d out of range %d", v, n)
		}
		return v
	}
	// A program that runs until its session closes.
	idle := []string{"/bin/cat"}
	if runtime.GOOS == "windows" {
		idle = []string{defaultShell()}
	}
	s := New()
	t.Cleanup(func() { s.Close() })
	first, err := s.create("sessions", launch{Argv: idle})
	if err != nil {
		t.Fatal(err)
	}
	// "amber-atoll" is taken, so the next unlabeled session redraws.
	var second rexSessionID
	rexTestCall(t, s, "session.create", nil, &second)
	labeled, err := s.create("sessions", launch{Label: "work", Argv: idle})
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Sessions []sessionHead `json:"sessions"`
	}
	rexTestCall(t, s, "session.list", nil, &list)
	if got := []string{list.Sessions[0].Label, list.Sessions[1].Label, list.Sessions[2].Label}; !slices.Equal(got, []string{"amber-atoll", "shy-orchard", "work"}) {
		t.Fatalf("session labels %v", got)
	}
	// An empty rename restores the default drawn at creation, even for a
	// session created with a label. Blocks return to their ID-based label.
	rename := func(method string, p map[string]any) {
		rexTestCall(t, s, method, p, nil)
	}
	rename("session.set_label", map[string]any{"session_id": labeled.Session, "label": " "})
	rename("session.set_label", map[string]any{"session_id": first.Session, "label": "other"})
	rename("session.set_label", map[string]any{"session_id": first.Session, "label": ""})
	rename("session.set_block_label", map[string]any{"session_id": first.Session, "block_id": first.Block, "label": "x"})
	rename("session.set_block_label", map[string]any{"session_id": first.Session, "block_id": first.Block, "label": ""})
	var v listView
	v, _ = s.list()
	if v.Sessions[0].Label != "amber-atoll" || v.Sessions[2].Label != "wispy-vale" || v.Sessions[0].Windows[0].Blocks[0].Label != rexDefaultLabel("Block", first.Block) {
		t.Fatalf("defaults after empty renames: %+v", v.Sessions)
	}
	if b := v.Sessions[2].Windows[0].Blocks[0]; b.Label != "shell" {
		t.Fatalf("new block label %q, want shell", b.Label)
	}
}

func TestSessionNameFallsBackAfterCollisions(t *testing.T) {
	defer func(f func(int) int) { sessionNameIndex = f }(sessionNameIndex)
	sessionNameIndex = func(int) int { return 0 }
	s := New()
	s.tree.Sessions = append(s.tree.Sessions, session{sessionHead: sessionHead{ID: "session:taken", Label: "amber-atoll"}})
	id := "session:0198a3f2-0000-7000-8000-0000feedface"
	if got := s.defaultSessionLabel(id); got != "Session feedface" {
		t.Fatalf("fallback label %q", got)
	}
}
