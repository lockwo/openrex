package server

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func complete(t *testing.T, s *Server, ctx context.Context, p map[string]any) []rexCompletion {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.RexCall(ctx, "test-client", "target.complete", raw)
	if err != nil {
		t.Fatalf("target.complete: %v", err)
	}
	return v.(map[string]any)["completions"].([]rexCompletion)
}

func completionStrings(v []rexCompletion) []string {
	out := make([]string, len(v))
	for i, c := range v {
		out[i] = c.Form + ":" + c.Value
	}
	return out
}

func prefixAll(prefix string, v []string) []string {
	out := make([]string, len(v))
	for i, x := range v {
		out[i] = prefix + x
	}
	return out
}

func TestRexComplete(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	// Fixed ID endings keep short-ID matches independent of random IDs: a
	// random session ending in "be…" would also match the "be" label prefix.
	add := func(label, wlabel, blabel, ssuffix, suffix string) ids {
		id := ids{newID("session"), newID("window"), newID("block")}
		id.Session = id.Session[:len(id.Session)-6] + ssuffix
		id.Block = id.Block[:len(id.Block)-4] + suffix
		s.tree.Sessions = append(s.tree.Sessions, session{sessionHead: sessionHead{ID: id.Session, Label: label}, Windows: []window{{windowHead: windowHead{id.Window, wlabel}, Blocks: []block{{ID: id.Block, Label: blabel}}}}})
		return id
	}
	alpha := add("alpha", "shell", "Shell", "0a1a1a", "00c0de")
	beta := add("beta", "server", "logs", "0b2b2b", "00beef")
	other := add("Other", "W1", "shell", "0c3c3c", "00f00d")
	s.tree.Sessions[1].Windows = append(s.tree.Sessions[1].Windows, window{windowHead: windowHead{newID("window"), "shell"}})
	ctx := context.Background()
	call := func(p map[string]any) []string { return completionStrings(complete(t, s, ctx, p)) }

	got := call(map[string]any{"kinds": []string{"session"}, "prefix": ""})
	wantIDs := []string{rexShortID(alpha.Session), rexShortID(beta.Session), rexShortID(other.Session)}
	sort.Strings(wantIDs)
	want := append([]string{"label:alpha", "label:beta", "label:Other"}, prefixAll("id:", wantIDs)...)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("sessions: %v want %v", got, want)
	}
	if got := call(map[string]any{"kinds": []string{"session"}, "prefix": "bet"}); strings.Join(got, " ") != "label:beta" {
		t.Fatal(got)
	}
	if got := call(map[string]any{"kinds": []string{"session"}, "prefix": "be"}); strings.Join(got, " ") != "label:beta" {
		t.Fatal(got)
	}
	if got := call(map[string]any{"kinds": []string{"session"}, "prefix": rexShortID(beta.Session)[:4]}); strings.Join(got, " ") != "id:"+rexShortID(beta.Session) {
		t.Fatal(got)
	}
	// Labels keep their case and match ignoring it; surrounding space is ignored.
	if got := call(map[string]any{"kinds": []string{"session"}, "prefix": "  ALP "}); strings.Join(got, " ") != "label:alpha" {
		t.Fatal(got)
	}
	// Windows match labels, then positions in numeric order, then short IDs.
	got = call(map[string]any{"kinds": []string{"window"}, "prefix": "", "context": map[string]any{"session_id": beta.Session}})
	winIDs := []string{rexShortID(beta.Window), rexShortID(s.tree.Sessions[1].Windows[1].ID)}
	sort.Strings(winIDs)
	if strings.Join(got, " ") != "label:server label:shell ordinal:1 ordinal:2 id:"+winIDs[0]+" id:"+winIDs[1] {
		t.Fatalf("windows: %v", got)
	}
	// Position 1 matches windows 1, 10, 11 and so on, and short IDs too.
	s.tree.Sessions[1].Windows = s.tree.Sessions[1].Windows[:1]
	for i := 2; i <= 11; i++ {
		s.tree.Sessions[1].Windows = append(s.tree.Sessions[1].Windows, window{windowHead: windowHead{newID("window"), "w"}})
	}
	got = call(map[string]any{"kinds": []string{"window"}, "prefix": "1", "context": map[string]any{"session_id": beta.Session}})
	if strings.Join(got, " ") != "ordinal:1 ordinal:10 ordinal:11 id:"+rexShortID(s.tree.Sessions[1].Windows[1].ID) && !strings.HasPrefix(strings.Join(got, " "), "ordinal:1 ordinal:10 ordinal:11") {
		t.Fatalf("positions: %v", got)
	}
	// The caller's session comes from context.block_id's block first.
	got = call(map[string]any{"kinds": []string{"block"}, "prefix": "", "context": map[string]any{"session_id": other.Session, "block_id": alpha.Block}})
	if strings.Join(got, " ") != "label:Shell id:00c0de" {
		t.Fatalf("context block: %v", got)
	}
	// Kinds group completions in the order they were requested.
	got = call(map[string]any{"kinds": []string{"block", "window"}, "prefix": "s"})
	if !strings.HasPrefix(strings.Join(got, " "), "label:Shell label:shell label:server") {
		t.Fatalf("grouping: %v", got)
	}
	// A scope that matches nothing or several sessions yields no completions.
	for _, scope := range []string{"nope", "e"} {
		if got := call(map[string]any{"kinds": []string{"window"}, "prefix": "", "scope": map[string]any{"session": scope}}); len(got) != 0 {
			t.Fatalf("scope %q: %v", scope, got)
		}
	}
	// A block ID in scope.session names the session that holds it.
	got = call(map[string]any{"kinds": []string{"window"}, "prefix": "", "scope": map[string]any{"session": alpha.Block}})
	if strings.Join(got, " ") != "label:shell ordinal:1 id:"+rexShortID(alpha.Window) {
		t.Fatalf("block scope: %v", got)
	}
	// A window scope limits block completion to one window.
	got = call(map[string]any{"kinds": []string{"block"}, "prefix": "", "scope": map[string]any{"session": "beta", "window": "1"}})
	if strings.Join(got, " ") != "label:logs id:00beef" {
		t.Fatalf("window scope: %v", got)
	}
	// Clients are only offered over the native socket, which supplies the list.
	if got := call(map[string]any{"kinds": []string{"client"}, "prefix": ""}); len(got) != 0 {
		t.Fatal(got)
	}
	native := WithRexPeers(context.Background(), []RexPeer{{ID: "client:00000000-0000-0000-0000-0000aa11bb", Label: "Studio", Where: "Rex.app 1.6.0"}, {ID: "client:00000000-0000-0000-0000-0000cc22dd", Where: "rex 1.0.1"}})
	got = completionStrings(complete(t, s, native, map[string]any{"kinds": []string{"client"}, "prefix": ""}))
	if strings.Join(got, " ") != "label:Studio id:aa11bb id:cc22dd" {
		t.Fatalf("clients: %v", got)
	}
	got = completionStrings(complete(t, s, native, map[string]any{"kinds": []string{"client"}, "prefix": "st"}))
	if strings.Join(got, " ") != "label:Studio" {
		t.Fatalf("clients st: %v", got)
	}
	c := complete(t, s, native, map[string]any{"kinds": []string{"client"}, "prefix": "aa"})
	if len(c) != 1 || c[0].Target.ClientID != "client:00000000-0000-0000-0000-0000aa11bb" || c[0].Target.Where != "Rex.app 1.6.0" {
		t.Fatalf("client target: %+v", c)
	}
	// Validation matches the reference messages.
	fail := func(p map[string]any) (int, string) {
		raw, _ := json.Marshal(p)
		_, err := s.RexCall(ctx, "test-client", "target.complete", raw)
		if err == nil {
			t.Fatalf("%v: expected an error", p)
		}
		return faultText(err)
	}
	for i, tc := range []struct {
		p    map[string]any
		want string
	}{
		{map[string]any{"kinds": []string{}, "prefix": ""}, "target requests require at least one kind"},
		{map[string]any{"kinds": []string{"session", "session"}, "prefix": ""}, `kinds[1] duplicates "session"`},
		{map[string]any{"kinds": []string{"bogus"}, "prefix": ""}, "target requests support sessions, windows, blocks, and clients only"},
		{map[string]any{"kinds": []string{"client", "session"}, "prefix": ""}, "client targets cannot be resolved together with sessions, windows, or blocks"},
		{map[string]any{"kinds": []string{"session"}, "prefix": "", "scope": map[string]any{}}, "session target requests do not accept a scope"},
		{map[string]any{"kinds": []string{"window"}, "prefix": "", "scope": map[string]any{"window": "1"}}, "window target requests do not accept a window scope"},
		{map[string]any{"kinds": []string{"client"}, "prefix": "", "scope": map[string]any{"window": "1"}}, "client target requests do not accept a window scope"},
		{map[string]any{"kinds": []string{"window"}, "prefix": "a\tb"}, `target "a\tb" contains a control character`},
		{map[string]any{"kinds": []string{"window"}, "prefix": "", "scope": map[string]any{"session": "Work\n"}}, `scope.session: target "Work\n" contains a control character`},
	} {
		if code, text := fail(tc.p); code != 400 || text != tc.want {
			t.Errorf("case %d: %d %q, want 400 %q", i, code, text, tc.want)
		}
	}
	// Unknown keys are accepted, and kinds may be null.
	if got := call(map[string]any{"kinds": []string{"window"}, "prefix": "", "extra": 1, "context": map[string]any{"x": 1}}); len(got) == 0 {
		t.Fatal("unknown keys rejected")
	}
	if code, text := fail(map[string]any{"kinds": nil, "prefix": ""}); code != 400 || text != "target requests require at least one kind" {
		t.Fatalf("null kinds: %d %q", code, text)
	}
}
