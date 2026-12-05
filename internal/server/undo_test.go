package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/events"
)

const (
	undoA = "client:aaaaaaaa-0000-4000-8000-000000000001"
	undoB = "client:bbbbbbbb-0000-4000-8000-000000000002"
)

// undoCall calls a method as a client and decodes the result.
func undoCall(t *testing.T, s *Server, client, method string, p map[string]any, out any) error {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.RexCall(WithDataClient(context.Background(), client), client, method, raw)
	if err != nil || out == nil {
		return err
	}
	b, _ := json.Marshal(res)
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
	return nil
}

func undoFault(t *testing.T, err error, code int, text string) {
	t.Helper()
	var f *fault
	if !errors.As(err, &f) || f.code != code || !strings.Contains(f.message, text) {
		t.Fatalf("got %v, want %d mentioning %q", err, code, text)
	}
}

func undoEvents(s *Server, after uint64, kind string) []events.Event {
	b, _ := s.Events.Watch(after)
	var out []events.Event
	for _, e := range b.Events {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func undoClose(t *testing.T, s *Server, client, sid, block string) {
	t.Helper()
	if err := undoCall(t, s, client, "block.close", map[string]any{"session_id": sid, "block_id": block, "undoable": true}, nil); err != nil {
		t.Fatal(err)
	}
}

type undoResult struct {
	Session string `json:"session_id"`
	Window  string `json:"window_id"`
	Block   string `json:"block_id"`
}

func undoOwners(t *testing.T, s *Server, sid string) map[string]string {
	t.Helper()
	var list struct {
		Blocks []struct {
			ID    string `json:"block_id"`
			Owner string `json:"owner"`
		} `json:"blocks"`
	}
	if err := undoCall(t, s, undoA, "session.list_blocks", map[string]any{"session_id": sid}, &list); err != nil {
		t.Fatal(err)
	}
	owners := map[string]string{}
	for _, b := range list.Blocks {
		owners[b.ID] = b.Owner
	}
	return owners
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestUndoBlockCloseRestoresPlaceForTheClosingClientOnly(t *testing.T) {
	s := New()
	defer s.Close()
	names, sid := blockTestSession(t, s)
	s.ClientAttached(undoA, sid)
	before := windowTestView(t, s, sid)
	shape := blockTestShape(before.Windows[0].Layers[0].Layout, names)
	split := before.Windows[0].Layers[0].Layout.Split.After.Split.ID
	cursor := s.Events.Tail()

	undoClose(t, s, undoA, sid, names["C"])
	if got := blockTestShape(windowTestView(t, s, sid).Windows[0].Layers[0].Layout, names); got != "h0.5(A,B)" {
		t.Fatalf("after close: %s", got)
	}
	if _, ok := undoOwners(t, s, sid)[names["C"]]; ok {
		t.Fatal("a held block is still listed")
	}
	if n := len(undoEvents(s, cursor, "block.deleted")); n != 0 {
		t.Fatalf("held block announced closed %d times", n)
	}
	s.mu.RLock()
	held := s.undo.held[names["C"]] != nil && s.live[names["C"]] == nil
	s.mu.RUnlock()
	if !held {
		t.Fatal("block not held")
	}

	undoFault(t, undoCall(t, s, undoB, "client.undo_close", nil, nil), 404, "nothing to undo")
	undoFault(t, undoCall(t, s, undoA, "client.undo_close", map[string]any{"client_id": undoB}, nil), 400, `"client_id" is not accepted`)
	var r undoResult
	if err := undoCall(t, s, undoA, "client.undo_close", nil, &r); err != nil {
		t.Fatal(err)
	}
	if r.Session != sid || r.Block != names["C"] || r.Window != before.Windows[0].ID {
		t.Fatalf("undo answered %+v", r)
	}
	after := windowTestView(t, s, sid)
	if got := blockTestShape(after.Windows[0].Layers[0].Layout, names); got != shape {
		t.Fatalf("restored %s, want %s", got, shape)
	}
	if got := after.Windows[0].Layers[0].Layout.Split.After.Split.ID; got != split {
		t.Fatalf("split ID %s, want %s", got, split)
	}
	if after.Active != before.Windows[0].ID || after.Windows[0].Focus != names["C"] {
		t.Fatalf("focus not on the restored block: %+v", after)
	}
	if got := undoOwners(t, s, sid)[names["C"]]; got != undoA {
		t.Fatalf("owner %q, want the undoing client", got)
	}
	if ev := undoEvents(s, cursor, "block.owner_changed"); len(ev) != 1 || !strings.Contains(string(ev[0].Payload), `"reason":"take"`) {
		t.Fatalf("owner events %v", ev)
	}
	undoFault(t, undoCall(t, s, undoA, "client.undo_close", nil, nil), 404, "nothing to undo")
}

func TestUndoBlockFallsBackToANewWindowAndWindowsReturnInPlace(t *testing.T) {
	s := New()
	defer s.Close()
	names, sid := blockTestSession(t, s)
	s.ClientAttached(undoA, sid)
	// C's neighbor B closes for good: C comes back in a window of its own.
	undoClose(t, s, undoA, sid, names["C"])
	if err := undoCall(t, s, undoA, "block.close", map[string]any{"session_id": sid, "block_id": names["B"]}, nil); err != nil {
		t.Fatal(err)
	}
	var r undoResult
	if err := undoCall(t, s, undoA, "client.undo_close", nil, &r); err != nil {
		t.Fatal(err)
	}
	v := windowTestView(t, s, sid)
	last := v.Windows[len(v.Windows)-1]
	if len(v.Windows) != 3 || last.ID != r.Window || r.Window == v.Windows[0].ID || last.Focus != names["C"] || v.Active != last.ID {
		t.Fatalf("fallback window: %+v, %+v", r, v)
	}
	// D was alone in its window: the window closes and comes back in place.
	cursor := s.Events.Tail()
	undoClose(t, s, undoA, sid, names["D"])
	if v := windowTestView(t, s, sid); len(v.Windows) != 2 {
		t.Fatalf("window not closed: %+v", v)
	}
	if err := undoCall(t, s, undoA, "client.undo_close", nil, &r); err != nil {
		t.Fatal(err)
	}
	v = windowTestView(t, s, sid)
	if r.Window != names["D-window"] || v.Windows[1].ID != names["D-window"] || r.Block != names["D"] {
		t.Fatalf("window came back as %+v in %+v", r, v)
	}
	if len(undoEvents(s, cursor, "window.created")) != 1 || len(undoEvents(s, cursor, "block.deleted")) != 0 {
		t.Fatal("window undo events")
	}
	// A window closed with undoable keeps its index too.
	if err := undoCall(t, s, undoA, "session.close_window", map[string]any{"session_id": sid, "window_id": names["D-window"], "undoable": true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := undoCall(t, s, undoA, "client.undo_close", nil, &r); err != nil {
		t.Fatal(err)
	}
	if v := windowTestView(t, s, sid); v.Windows[1].ID != names["D-window"] || v.Active != names["D-window"] {
		t.Fatalf("window order after undo: %+v", v)
	}
}

func TestUndoHoldsEndOnExpiryDetachAndExit(t *testing.T) {
	s := New()
	defer s.Close()
	names, sid := blockTestSession(t, s)
	s.ClientAttached(undoA, sid)
	heldNone := func() bool { s.mu.RLock(); defer s.mu.RUnlock(); return len(s.undo.held) == 0 }

	s.mu.Lock()
	s.undo.hold = 50 * time.Millisecond
	s.mu.Unlock()
	cursor := s.Events.Tail()
	undoClose(t, s, undoA, sid, names["C"])
	waitFor(t, "expiry", heldNone)
	if ev := undoEvents(s, cursor, "block.deleted"); len(ev) != 1 || ev[0].Block != names["C"] {
		t.Fatalf("expiry events %v", ev)
	}
	undoFault(t, undoCall(t, s, undoA, "client.undo_close", nil, nil), 404, "nothing to undo")

	s.mu.Lock()
	s.undo.hold = 0
	s.mu.Unlock()
	cursor = s.Events.Tail()
	undoClose(t, s, undoA, sid, names["B"])
	s.ClientDetached(undoA, sid)
	if ev := undoEvents(s, cursor, "block.deleted"); len(ev) != 1 || ev[0].Block != names["B"] {
		t.Fatalf("detach events %v", ev)
	}
	undoFault(t, undoCall(t, s, undoA, "client.undo_close", nil, nil), 404, "nothing to undo")

	// Without an attachment, undoable closes at once.
	undoClose(t, s, undoA, sid, names["A"])
	undoFault(t, undoCall(t, s, undoA, "client.undo_close", nil, nil), 404, "nothing to undo")

	// A program that exits while held, in a terminal that closes on exit,
	// frees the hold.
	s.ClientAttached(undoA, sid)
	quick, err := s.create("splits", launch{BlockID: names["D"], Direction: "right", Argv: shellScript("sleep 0.5", "ping -n 2 127.0.0.1 >nul")})
	if err != nil {
		t.Fatal(err)
	}
	cursor = s.Events.Tail()
	undoClose(t, s, undoA, sid, quick.Block)
	waitFor(t, "exit while held", heldNone)
	if ev := undoEvents(s, cursor, "block.deleted"); len(ev) != 1 || ev[0].Block != quick.Block {
		t.Fatalf("exit events %v", ev)
	}
	undoFault(t, undoCall(t, s, undoA, "client.undo_close", nil, nil), 404, "nothing to undo")

	// Leaving the server frees everything, hidden sessions included.
	undoClose(t, s, undoA, sid, names["D"])
	s.ClientLeft(undoA)
	if !heldNone() {
		t.Fatal("hold survived the client")
	}
}

func TestUndoSessionDestroy(t *testing.T) {
	s := New()
	defer s.Close()
	first := makeTestWindow(t, s, "")
	names, sid := blockTestSession(t, s)
	last := makeTestWindow(t, s, "")
	s.ClientAttached(undoA, sid)
	s.ClientAttached(undoB, sid)
	undoClose(t, s, undoA, sid, names["C"])
	undoClose(t, s, undoB, sid, names["B"])
	cursor := s.Events.Tail()
	if err := undoCall(t, s, undoA, "session.destroy", map[string]any{"session_id": sid, "undoable": true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SessionExists(sid); err == nil {
		t.Fatal("hidden session still listed")
	}
	if ev := undoEvents(s, cursor, "block.deleted"); len(ev) != 1 || ev[0].Block != names["B"] {
		t.Fatalf("another client's held close must be freed: %v", ev)
	}
	undoFault(t, undoCall(t, s, undoB, "client.undo_close", nil, nil), 404, "nothing to undo")
	var r undoResult
	if err := undoCall(t, s, undoA, "client.undo_close", nil, &r); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Sessions []sessionHead `json:"sessions"`
	}
	rexTestCall(t, s, "session.list", nil, &list)
	if len(list.Sessions) != 3 || list.Sessions[0].ID != first.Session || list.Sessions[1].ID != sid || list.Sessions[2].ID != last.Session || r.Session != sid {
		t.Fatalf("session order after undo: %+v %+v", list, r)
	}
	if ev := undoEvents(s, cursor, "session.moved"); len(ev) != 1 {
		t.Fatalf("session.moved events %v", ev)
	}
	for id, owner := range undoOwners(t, s, sid) {
		if owner != "" {
			t.Fatalf("block %s came back owned by %s", id, owner)
		}
	}
	// The caller's earlier close in the session is still its to undo, but
	// no one is attached to the session that came back.
	if err := undoCall(t, s, undoA, "client.undo_close", nil, &r); err != nil || r.Block != names["C"] {
		t.Fatalf("earlier close: %+v %v", r, err)
	}
	if owner := undoOwners(t, s, sid)[names["C"]]; owner != "" {
		t.Fatalf("unattached undo took ownership: %s", owner)
	}
}

func TestOwnershipHandoff(t *testing.T) {
	s := New()
	defer s.Close()
	names, sid := blockTestSession(t, s)
	a := names["A"]
	own := func(client, method string, p map[string]any) (map[string]string, error) {
		p["session_id"] = sid
		var r struct {
			Blocks []rexBlockOwner `json:"blocks"`
		}
		err := undoCall(t, s, client, method, p, &r)
		out := map[string]string{}
		for _, b := range r.Blocks {
			out[b.Block] = b.Owner
		}
		return out, err
	}
	undoFault(t, func() error { _, err := own(undoA, "session.own_block", map[string]any{}); return err }(), 400, "must be a client attached to the session")
	s.ClientAttached(undoA, sid)
	s.ClientAttached(undoB, sid)
	undoFault(t, func() error { _, err := own(undoA, "session.own_block", map[string]any{"mode": "steal"}); return err }(), 400, `unknown mode "steal"`)
	undoFault(t, func() error {
		_, err := own(undoA, "session.own_block", map[string]any{"block_ids": []string{"block:00000000-0000-4000-8000-000000000000"}})
		return err
	}(), 400, "is not in the session")

	reasons := func(after uint64) []string {
		var out []string
		for _, e := range undoEvents(s, after, "block.owner_changed") {
			var c ownerChange
			_ = json.Unmarshal(e.Payload, &c)
			if c.Block == a {
				out = append(out, c.Reason+":"+c.Owner)
			}
		}
		return out
	}
	cursor := s.Events.Tail()
	got, err := own(undoA, "session.own_block", map[string]any{})
	if err != nil || len(got) != 4 || got[a] != undoA {
		t.Fatalf("own all: %v %v", got, err)
	}
	if got, _ := own(undoB, "session.own_block", map[string]any{"block_ids": []string{a}, "mode": "request"}); got[a] != undoA {
		t.Fatalf("request took an owned block: %v", got)
	}
	if got, _ := own(undoA, "session.disown_block", map[string]any{"block_ids": []string{a}}); got[a] != undoB {
		t.Fatalf("disown passed to %v", got)
	}
	if got, _ := own(undoA, "session.own_block", map[string]any{"block_ids": []string{a}}); got[a] != undoA {
		t.Fatalf("take: %v", got)
	}
	s.ClientConnection(undoA, true)
	s.ClientConnection(undoA, false)
	s.ClientLeft(undoA)
	want := []string{"take:" + undoA, "disown:" + undoB, "take:" + undoA, "lost:" + undoB, "restore:" + undoA, "disconnect:" + undoB}
	if got := reasons(cursor); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("owner changes\n got %v\nwant %v", got, want)
	}

	// A terminal follows its owner's size; another client's waits.
	size := func() (int, int, string) {
		var r struct {
			Cols  int     `json:"columns"`
			Rows  int     `json:"rows"`
			Owner *string `json:"owner"`
		}
		if err := undoCall(t, s, undoB, "com.superlogical.terminal.size", map[string]any{"session_id": sid, "block_id": a, "args": map[string]any{}}, &r); err != nil {
			t.Fatal(err)
		}
		owner := ""
		if r.Owner != nil {
			owner = *r.Owner
		}
		return r.Cols, r.Rows, owner
	}
	resize := func(client string, cols, rows int) {
		if err := undoCall(t, s, client, "com.superlogical.terminal.resize", map[string]any{"session_id": sid, "block_id": a, "args": map[string]any{"columns": cols, "rows": rows}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	s.ClientAttached(undoA, sid)
	if _, err := own(undoA, "session.own_block", map[string]any{"block_ids": []string{a}}); err != nil {
		t.Fatal(err)
	}
	resize(undoA, 100, 30)
	resize(undoB, 50, 20)
	if c, r, o := size(); c != 100 || r != 30 || o != undoA {
		t.Fatalf("size %dx%d owner %s, want 100x30 from the owner", c, r, o)
	}
	s.ClientDetached(undoA, sid)
	if c, r, o := size(); c != 50 || r != 20 || o != undoB {
		t.Fatalf("size %dx%d owner %s, want the new owner's 50x20", c, r, o)
	}
}
