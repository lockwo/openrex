package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func rexCallRaw(t *testing.T, s *Server, name string, p any) any {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if p == nil {
		raw = nil
	}
	v, err := s.RexCall(t.Context(), "test-client", name, raw)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v
}

func rexCallErr(t *testing.T, s *Server, name string, p any) error {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if p == nil {
		raw = nil
	}
	_, err = s.RexCall(t.Context(), "test-client", name, raw)
	if err == nil {
		t.Fatalf("%s(%v): expected an error", name, p)
	}
	return err
}

func rexSessionOrder(t *testing.T, s *Server) []string {
	t.Helper()
	v := rexCallRaw(t, s, "session.list", nil).(map[string][]sessionHead)
	order := make([]string, len(v["sessions"]))
	for i, head := range v["sessions"] {
		order[i] = head.Label
	}
	return order
}

func faultText(err error) (int, string) {
	var f interface{ StatusCode() int }
	if errors.As(err, &f) {
		return f.StatusCode(), err.Error()
	}
	return 0, err.Error()
}

func TestRexMove(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	var created struct {
		ID string `json:"session_id"`
	}
	ids := []string{}
	for _, label := range []string{"A", "B", "C"} {
		rexTestCall(t, s, "session.create", map[string]any{"label": label}, &created)
		ids = append(ids, created.ID)
	}
	a, b, c := ids[0], ids[1], ids[2]
	move := func(p any) error {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.RexCall(t.Context(), "test-client", "session.move", raw)
		return err
	}
	if err := move(map[string]any{"session_id": a, "before_session_id": b}); err != nil {
		t.Fatal(err)
	}
	if got := rexSessionOrder(t, s); strings.Join(got, ",") != "A,B,C" {
		t.Fatal(got)
	}
	cursor := s.Events.Tail()
	if err := move(map[string]any{"session_id": c, "before_session_id": a}); err != nil {
		t.Fatal(err)
	}
	if got := rexSessionOrder(t, s); strings.Join(got, ",") != "C,A,B" {
		t.Fatal(got)
	}
	batch, _ := s.Events.Watch(cursor)
	found := false
	for _, e := range batch.Events {
		if e.Kind != "session.moved" {
			continue
		}
		found = true
		var payload struct {
			Session string `json:"session_id"`
			Before  string `json:"before_session_id"`
		}
		if err := json.Unmarshal(e.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Session != c || payload.Before != a {
			t.Fatalf("session_moved payload: %+v", payload)
		}
	}
	if !found {
		t.Fatal("no session.moved event for a move that changed the order")
	}
	// A move to where the session already is changes nothing and emits nothing.
	cursor = s.Events.Tail()
	for _, p := range []any{
		map[string]any{"session_id": c, "before_session_id": a},
		map[string]any{"session_id": b},
		map[string]any{"session_id": b, "before_session_id": nil},
	} {
		if err := move(p); err != nil {
			t.Fatal(err)
		}
	}
	if got := rexSessionOrder(t, s); strings.Join(got, ",") != "C,A,B" {
		t.Fatal(got)
	}
	if batch, _ := s.Events.Watch(cursor); len(batch.Events) != 0 {
		t.Fatalf("no-op moves emitted %v", batch.Events)
	}
	if err := move(map[string]any{"session_id": a, "before_session_id": a}); err == nil || err.Error() != "before_session_id must identify a different session" {
		t.Fatalf("self move: %v", err)
	}
	if code, text := faultText(move(map[string]any{"session_id": "session:00000000-0000-0000-0000-000000000001"})); code != 404 || !strings.Contains(text, "session session:00000000-0000-0000-0000-000000000001 not found") {
		t.Fatalf("missing session: %d %q", code, text)
	}
	if code, text := faultText(move(map[string]any{"session_id": a, "before_session_id": "session:00000000-0000-0000-0000-000000000002"})); code != 404 || !strings.Contains(text, "before session session:00000000-0000-0000-0000-000000000002 not found") {
		t.Fatalf("missing before session: %d %q", code, text)
	}
	// An unknown before_session_id kind fails decoding, as does a short UUID.
	if err := move(map[string]any{"session_id": a, "before_session_id": "block:" + strings.TrimPrefix(b, "session:")}); err == nil || !strings.Contains(err.Error(), `session ID must start with "session:"`) {
		t.Fatalf("wrong kind: %v", err)
	}
	// The revision-31 server accepts unknown keys on session.move.
	if err := move(map[string]any{"session_id": a, "unknown": true}); err != nil {
		t.Fatal(err)
	}
	if got := rexSessionOrder(t, s); strings.Join(got, ",") != "C,B,A" {
		t.Fatal(got)
	}
}

func TestRexSessionHelp(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	var created struct {
		ID string `json:"session_id"`
	}
	rexTestCall(t, s, "session.create", map[string]any{"label": "work"}, &created)
	b, err := json.Marshal(rexCallRaw(t, s, "session.help", map[string]string{"session_id": created.ID}))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		HTTP    map[string]any `json:"http"`
		Methods []struct {
			Name string `json:"name"`
		} `json:"methods"`
		BlockTypes []json.RawMessage `json:"block_types"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	http := v.HTTP
	if http["help_path"] != "/api/help" || http["control_path"] != "/api/control" {
		t.Fatalf("http field: %v", v.HTTP)
	}
	if _, ok := http["data_path"]; ok {
		t.Fatal("session.help must not offer a data path")
	}
	var names []string
	for _, m := range v.Methods {
		names = append(names, m.Name)
	}
	for _, want := range []string{"session.view", "session.new_split", "session.list_clients", "block.method"} {
		if !contains(names, want) {
			t.Fatalf("session.help methods %v lack %s", names, want)
		}
	}
	for _, exclude := range []string{"session.list", "session.create", "session.destroy", "session.attach", "server.status", "target.resolve", "session.move", "help.all", "server.stop", "session.help"} {
		if contains(names, exclude) {
			t.Fatalf("session.help methods %v include %s", names, exclude)
		}
	}
	if len(v.BlockTypes) == 0 {
		t.Fatal("session.help lists no block types")
	}
	// session_id is required and the session must exist.
	if code, text := faultText(rexCallErr(t, s, "session.help", map[string]any{})); code != 400 || text != `netapi: decoding args for "session.help": session_id is required` {
		t.Fatalf("missing session_id: %d %q", code, text)
	}
	if code, _ := faultText(rexCallErr(t, s, "session.help", map[string]string{"session_id": "session:00000000-0000-0000-0000-000000000001"})); code != 404 {
		t.Fatalf("missing session: %d", code)
	}
}

func contains(v []string, want string) bool {
	for _, x := range v {
		if x == want {
			return true
		}
	}
	return false
}
