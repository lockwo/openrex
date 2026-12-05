package server

import (
	"encoding/json"
	"testing"
)

func TestRexScopedTargets(t *testing.T) {
	s := New()
	add := func(label, wlabel, blabel, suffix string) ids {
		id := ids{newID("session"), newID("window"), newID("block")}
		id.Block = id.Block[:len(id.Block)-4] + suffix
		s.tree.Sessions = append(s.tree.Sessions, session{sessionHead: sessionHead{ID: id.Session, Label: label}, Windows: []window{{windowHead: windowHead{id.Window, wlabel}, Blocks: []block{{ID: id.Block, Label: blabel}}}}})
		return id
	}
	a := add("alpha", "main", "shell", "c0de")
	b := add("beta", "main", "shell", "c0de")
	resolve := func(kinds []string, queries []string, ctx, scope map[string]string) []rexLookup {
		t.Helper()
		p := map[string]any{"kinds": kinds, "queries": queries, "context": ctx}
		if scope != nil {
			p["scope"] = scope
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		v, err := s.rexResolve(raw)
		if err != nil {
			t.Fatal(err)
		}
		return v.(map[string]any)["results"].([]rexLookup)
	}
	r := resolve([]string{"block"}, []string{"SHELL", "c0de", "1", "missing", ""}, nil, nil)
	if len(r[0].Candidates) != 2 || r[0].Status != "ambiguous" || r[1].Status != "ambiguous" || r[2].Status != "not_found" || r[3].Status != "not_found" || r[4].Candidates[0].Kind != "session" {
		t.Fatalf("unscoped matches: %+v", r)
	}
	ctx := map[string]string{"session_id": b.Session, "block_id": a.Block}
	r = resolve([]string{"block"}, []string{b.Block, "c0de", "SHELL", ""}, ctx, nil)
	if r[0].Status != "not_found" {
		t.Fatalf("cross-session match: %+v", r[0])
	}
	for _, got := range r[1:] {
		if got.Target == nil || got.Target.BlockID != a.Block {
			t.Fatalf("caller block lost: %+v", got)
		}
	}
	r = resolve([]string{"block"}, []string{""}, ctx, map[string]string{"session": "BETA", "window": "1"})
	if r[0].Target == nil || r[0].Target.BlockID != b.Block {
		t.Fatalf("explicit scope: %+v", r)
	}
	r = resolve([]string{"session"}, []string{b.Block}, ctx, nil)
	if r[0].Target == nil || r[0].Target.SessionID != b.Session {
		t.Fatalf("block as session: %+v", r)
	}
	r = resolve([]string{"block"}, []string{"shell"}, nil, map[string]string{"window": "main"})
	if r[0].Status != "ambiguous" || len(r[0].Candidates) != 2 || r[0].Candidates[0].Kind != "window" {
		t.Fatalf("ambiguous scope: %+v", r)
	}
	// Clients print these reasons verbatim after the target error.
	for _, tc := range []struct {
		kinds  []string
		query  string
		scope  map[string]string
		reason string
	}{
		{[]string{"block"}, "missing", nil, ""},
		{[]string{"window", "block"}, "missing", nil, "no window or block matched"},
		{[]string{"session", "window", "block"}, "missing", nil, "no session, window, or block matched"},
		{[]string{"session"}, "", nil, "multiple sessions are available"},
		{[]string{"block"}, "", nil, "multiple sessions are available. Pass -s to select one"},
		{[]string{"block"}, "", map[string]string{"session": "gamma"}, `session scope: session "gamma" not found`},
		{[]string{"block"}, "x", map[string]string{"window": "main"}, `window scope: window "main" is ambiguous`},
		{[]string{"block"}, "", map[string]string{"session": "beta", "window": "none"}, `window scope: window "none" not found`},
	} {
		r = resolve(tc.kinds, []string{tc.query}, nil, tc.scope)
		if r[0].Reason != tc.reason {
			t.Errorf("%v %q %v: reason %q, want %q", tc.kinds, tc.query, tc.scope, r[0].Reason, tc.reason)
		}
	}
}
