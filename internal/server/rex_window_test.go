package server

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func makeTestWindow(t *testing.T, s *Server, sid string) ids {
	t.Helper()
	kind := "windows"
	if sid == "" {
		kind = "sessions"
	}
	id, err := s.create(kind, launch{SessionID: sid, Argv: shellScript(`IFS= read -r x; printf 'ran:%s:%s\n' "$REX_SESSION" "$x"`, `set /p x=&echo ran:!REX_SESSION!:!x!`), Exit: keepOpen})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func windowTestCall(t *testing.T, s *Server, sid, name string, p map[string]any) int64 {
	t.Helper()
	if p == nil {
		p = map[string]any{}
	}
	p["session_id"] = sid
	var r struct {
		Revision int64 `json:"revision"`
	}
	rexTestCall(t, s, "session."+name, p, &r)
	return r.Revision
}

func windowTestView(t *testing.T, s *Server, sid string) rexTestView {
	t.Helper()
	var view rexTestView
	rexTestCall(t, s, "session.view", rexSessionID{sid}, &view)
	return view
}

func TestRexWindowFocusMoveAndClose(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	a := makeTestWindow(t, s, "")
	b := makeTestWindow(t, s, a.Session)
	c := makeTestWindow(t, s, a.Session)
	other := makeTestWindow(t, s, "")
	child, err := s.create("splits", launch{BlockID: b.Block, Direction: "right", Argv: shellScript(`read x`, `set /p x=`), Exit: keepOpen})
	if err != nil {
		t.Fatal(err)
	}
	terms := []*terminal{s.live[b.Block], s.live[child.Block]}
	call := func(name string, p map[string]any) int64 { return windowTestCall(t, s, a.Session, name, p) }
	rev := call("focus_window", map[string]any{"window_id": a.Window})
	check := func(got int64, change bool) {
		t.Helper()
		if change {
			rev++
		}
		if got != rev {
			t.Fatalf("revision %d, want %d", got, rev)
		}
	}
	check(call("focus_previous_window", nil), false)
	check(call("focus_previous_window", map[string]any{"wrap": true}), true) // c
	check(call("focus_next_window", nil), false)
	check(call("focus_next_window", map[string]any{"wrap": true}), true) // a
	check(call("focus_block", map[string]any{"block_id": child.Block}), true)
	check(call("focus_window", map[string]any{"window_id": a.Window}), true)
	check(call("focus_next_window", nil), true) // b, still focused on child
	check(call("move_window", map[string]any{"window_id": c.Window, "before_window_id": a.Window}), true)
	check(call("move_window", map[string]any{"window_id": b.Window}), false)
	check(call("move_window", map[string]any{"window_id": a.Window}), true)
	v := windowTestView(t, s, a.Session)
	if v.Active != b.Window || len(v.Windows) != 3 || v.Windows[0].ID != c.Window || v.Windows[1].ID != b.Window || v.Windows[1].Focus != child.Block || v.Windows[2].ID != a.Window {
		t.Fatalf("move changed focus or produced wrong order: %+v", v)
	}
	for _, tc := range []struct {
		name string
		p    map[string]any
		code int
	}{
		{"focus_window", map[string]any{"window_id": other.Window}, 404},
		{"focus_next_window", map[string]any{"wrap": nil}, 400},
		{"move_window", map[string]any{"window_id": a.Window, "before_window_id": a.Window}, 400},
		{"move_window", map[string]any{"window_id": c.Window, "before_window_id": other.Window}, 404},
		{"close_window", map[string]any{"window_id": other.Window}, 404},
		{"close_window", map[string]any{"undoable": "yes"}, 400},
		{"close_window", map[string]any{"window_id": ""}, 400},
	} {
		tc.p["session_id"] = a.Session
		raw, _ := json.Marshal(tc.p)
		_, err := s.RexCall(t.Context(), "", "session."+tc.name, raw)
		var f *fault
		if !errors.As(err, &f) || f.code != tc.code {
			t.Errorf("%s: got %v, want %d", tc.name, err, tc.code)
		}
	}
	cursor := s.Events.Tail()
	check(call("close_window", nil), true) // b was in the middle, choose a
	if v := windowTestView(t, s, a.Session); len(v.Windows) != 2 || v.Active != a.Window {
		t.Fatalf("close middle selected wrong window: %+v", v)
	}
	for _, term := range terms {
		select {
		case <-term.done:
		default:
			t.Fatal("close returned before reaping a window's programs")
		}
	}
	batch, _ := s.Events.Watch(cursor)
	closed := map[string]bool{}
	for _, event := range batch.Events {
		if event.Kind == "block.deleted" {
			closed[event.Block] = true
		} else if closed[event.Block] {
			t.Fatalf("received %s after block closed", event.Kind)
		}
	}
	if !closed[b.Block] || !closed[child.Block] {
		t.Fatal("missing block closure notice for split window")
	}
	check(call("close_window", map[string]any{"window_id": a.Window}), true)
	if v := windowTestView(t, s, a.Session); v.Active != c.Window {
		t.Fatalf("close last did not select predecessor: %+v", v)
	}
	check(call("close_window", map[string]any{"window_id": nil}), true)
	if v := windowTestView(t, s, a.Session); v.Active != "" || len(v.Windows) != 0 || v.Revision != rev {
		t.Fatalf("closing final window did not leave an empty session: %+v", v)
	}
	for _, name := range []string{"focus_next_window", "focus_previous_window", "close_window"} {
		raw, _ := json.Marshal(rexSessionID{a.Session})
		if _, err := s.RexCall(t.Context(), "", "session."+name, raw); !errors.Is(err, noWindows) {
			t.Errorf("%s in empty session: %v", name, err)
		}
	}
}

func TestRexWindowTransferKeepsPTYAndRevokesOldFeed(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	a := makeTestWindow(t, s, "")
	b := makeTestWindow(t, s, "")
	feed, err := s.OpenDataFeed(a.Session, a.Block, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer feed.Close()
	fromRev, toRev := windowTestView(t, s, a.Session).Revision, windowTestView(t, s, b.Session).Revision
	cursor := s.Events.Tail()
	var result struct {
		Revision int64 `json:"revision"`
		To       int64 `json:"to_revision"`
	}
	rexTestCall(t, s, "session.transfer_window", map[string]string{"session_id": a.Session, "to_session_id": b.Session, "window_id": a.Window, "before_window_id": b.Window}, &result)
	x, y := windowTestView(t, s, a.Session), windowTestView(t, s, b.Session)
	if result.Revision != fromRev+1 || result.To != toRev+1 || x.Revision != result.Revision || y.Revision != result.To || len(x.Windows) != 0 || x.Active != "" || y.Active != b.Window || len(y.Windows) != 2 || y.Windows[0].ID != a.Window || y.Windows[0].Focus != a.Block {
		t.Fatalf("transfer result %+v, views %+v and %+v", result, x, y)
	}
	if _, err := feed.Next(t.Context()); !errors.Is(err, ErrDataClosed) {
		t.Fatalf("old feed survived transfer: %v", err)
	}
	if _, err := s.OpenDataFeed(a.Session, a.Block, 2); !errors.Is(err, noBlock) {
		t.Fatalf("reopened feed through old session: %v", err)
	}
	fresh, err := s.OpenDataFeed(b.Session, a.Block, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	rexTestCall(t, s, "com.superlogical.terminal.write", map[string]any{"session_id": b.Session, "block_id": a.Block, "args": map[string]string{"data": string(line("still-alive"))}}, nil)
	term := s.live[a.Block]
	select {
	case <-term.done:
	case <-time.After(5 * time.Second):
		t.Fatal("transferred program did not receive input")
	}
	var out struct {
		Content string `json:"content"`
	}
	rexTestCall(t, s, "com.superlogical.terminal.format", map[string]any{"session_id": b.Session, "block_id": a.Block, "args": map[string]any{"trim": true}}, &out)
	if !strings.Contains(out.Content, "ran:"+a.Session+":still-alive") {
		t.Fatalf("did not preserve running program's environment and output: %q", out.Content)
	}
	batch, _ := s.Events.Watch(cursor)
	var src, dst []string
	for _, event := range batch.Events {
		switch event.Kind {
		case "terminal.child_exited":
			if event.Block == a.Block && event.Session != b.Session {
				t.Fatal("child exit was sent to the old session")
			}
			fallthrough
		case "block.deleted", "window.deleted", "block.created", "window.created", "active_window.changed", "session.view_changed":
			if event.Session == a.Session {
				src = append(src, event.Kind)
			} else if event.Session == b.Session {
				dst = append(dst, event.Kind)
			}
		}
	}
	if !slices.Equal(src, []string{"window.deleted", "active_window.changed", "session.view_changed", "block.deleted"}) || !slices.Equal(dst, []string{"block.created", "window.created", "session.view_changed", "terminal.child_exited"}) {
		t.Fatalf("transfer event ordering: source %v, destination %v", src, dst)
	}
	rexTestCall(t, s, "session.transfer_window", map[string]any{"session_id": b.Session, "window_id": b.Window, "to_session_id": a.Session}, nil)
	if v := windowTestView(t, s, a.Session); v.Active != b.Window {
		t.Fatalf("window did not take focus in empty destination: %+v", v)
	}
	rexTestCall(t, s, "session.transfer_window", map[string]any{"session_id": a.Session, "window_id": b.Window, "to_session_id": b.Session, "focus": true}, nil)
	if v := windowTestView(t, s, b.Session); v.Active != b.Window || len(v.Windows) != 2 || v.Windows[1].ID != b.Window {
		t.Fatalf("focused transfer did not append and activate: %+v", v)
	}
}

func TestRexWindowSaveFailureLeavesWindowAndFeedIntact(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	a := makeTestWindow(t, s, "")
	b := makeTestWindow(t, s, "")
	s.path = filepath.Join(t.TempDir(), "missing", "layout.json")
	for _, tc := range []struct {
		name string
		p    map[string]string
	}{
		{"transfer_window", map[string]string{"session_id": a.Session, "window_id": a.Window, "to_session_id": b.Session}},
		{"close_window", map[string]string{"session_id": a.Session}},
	} {
		raw, _ := json.Marshal(tc.p)
		if _, err := s.RexCall(context.Background(), "", "session."+tc.name, raw); err == nil {
			t.Fatalf("%s unexpectedly committed", tc.name)
		}
	}
	if v := windowTestView(t, s, a.Session); v.Active != a.Window || len(v.Windows) != 1 || v.Windows[0].Focus != a.Block {
		t.Fatalf("failed write modified source layout: %+v", v)
	}
	feed, err := s.OpenDataFeed(a.Session, a.Block, 4)
	if err != nil {
		t.Fatalf("failed write retired source terminal: %v", err)
	}
	feed.Close()
}
