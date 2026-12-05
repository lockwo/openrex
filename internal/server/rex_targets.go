package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/lockwo/openrex/internal/apitypes"
)

type rexTarget struct {
	Kind      string `json:"kind"`
	SessionID string `json:"session_id,omitempty"`
	WindowID  string `json:"window_id,omitempty"`
	BlockID   string `json:"block_id,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Label     string `json:"label"`
	Ordinal   int    `json:"ordinal,omitempty"`
	Where     string `json:"where,omitempty"`
}

func (t rexTarget) id() string {
	switch t.Kind {
	case "block":
		return t.BlockID
	case "window":
		return t.WindowID
	case "client":
		return t.ClientID
	default:
		return t.SessionID
	}
}

type rexLookup struct {
	Query      string      `json:"query"`
	Status     string      `json:"status"`
	Target     *rexTarget  `json:"target,omitempty"`
	Reason     string      `json:"reason,omitempty"`
	Candidates []rexTarget `json:"candidates,omitempty"`
}

func rexMatches(query string, matches []rexTarget) rexLookup {
	r := rexLookup{Query: query, Status: "not_found"}
	switch len(matches) {
	case 0:
	case 1:
		r.Status, r.Target = "resolved", &matches[0]
	default:
		r.Status, r.Candidates = "ambiguous", matches
	}
	return r
}

type rexScope = apitypes.TargetScope

func rexSuffix(q string) bool {
	if len(q) < 4 || len(q) > 32 {
		return false
	}
	for _, c := range q {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// Each stage wins over all later stages, even if its result is ambiguous.
func rexNamedTargets(q string, targets []rexTarget) rexLookup {
	query := strings.TrimSpace(q)
	prefix, _, _ := strings.Cut(query, ":")
	fullID := strings.Contains(query, ":") && (prefix == "block" || prefix == "session" || prefix == "window" || prefix == "client")
	ordinal, _ := strconv.Atoi(query)
	suffix := rexSuffix(query)
	best := 4
	var hits []rexTarget
	for _, t := range targets {
		rank := 4
		switch {
		case query == t.id():
			rank = 0
		case fullID:
			continue
		case strings.EqualFold(query, t.Label):
			rank = 1
		case t.Kind == "window" && ordinal > 0 && t.Ordinal == ordinal:
			rank = 2
		case suffix:
			_, uuid, _ := strings.Cut(t.id(), ":")
			if strings.HasSuffix(strings.ReplaceAll(uuid, "-", ""), strings.ToLower(query)) {
				rank = 3
			}
		}
		if rank < best {
			best, hits = rank, hits[:0]
		}
		if rank == best && rank < 4 {
			hits = append(hits, t)
		}
	}
	return rexMatches(q, hits)
}

// rexKindList joins kinds for a message: "block or window", or
// "session, window, or block".
func rexKindList(kinds []string) string {
	if len(kinds) == 2 {
		return kinds[0] + " or " + kinds[1]
	}
	return strings.Join(kinds[:len(kinds)-1], ", ") + ", or " + kinds[len(kinds)-1]
}

func (s *Server) rexResolve(raw json.RawMessage) (any, error) {
	var p apitypes.TargetResolveInput
	if err := rexNetapiStruct("target.resolve", raw, &p); err != nil {
		return nil, err
	}
	kindList := apitypes.TargetKindStrings(p.Kinds)
	kinds, err := rexKinds(kindList)
	if err != nil {
		return nil, err
	}
	if len(p.Queries) == 0 {
		return nil, &fault{400, "target resolution requires at least one query"}
	}
	if kinds["client"] {
		return s.rexResolveClients(p.Queries), nil
	}
	var scope rexScope
	if p.Scope != nil {
		scope = *p.Scope
		if kinds["session"] || scope.Window != "" && !(len(kinds) == 1 && kinds["block"]) {
			return nil, &fault{400, "scope is not valid for these target kinds"}
		}
	}
	for _, q := range p.Queries {
		if strings.IndexFunc(q, unicode.IsControl) >= 0 {
			return nil, &fault{400, "target query contains a control character"}
		}
	}
	if strings.IndexFunc(scope.Session, unicode.IsControl) >= 0 || strings.IndexFunc(scope.Window, unicode.IsControl) >= 0 {
		return nil, &fault{400, "target scope contains a control character"}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, unavailable
	}
	l := s.tree
	sessions := make([]rexTarget, len(l.Sessions))
	for i, se := range l.Sessions {
		sessions[i] = rexTarget{Kind: "session", SessionID: se.ID, Label: se.Label}
	}
	ci, cj, _ := l.findBlock(p.Context.BlockID)
	if ci < 0 {
		if d := l.blockSession(p.Context.BlockID); d >= 0 {
			ci = d
		}
	}
	if ci < 0 {
		ci = l.findSession(p.Context.SessionID)
	}
	// Explicit session scope and block-to-session coercion ignore caller context.
	lookup := func(q string, candidates []rexTarget, blockAsSession bool) rexLookup {
		if blockAsSession && strings.HasPrefix(q, "block:") {
			if i := l.blockSession(q); i >= 0 {
				return rexMatches(q, sessions[i:i+1])
			}
		}
		return rexNamedTargets(q, candidates)
	}
	results := make([]rexLookup, len(p.Queries))
	out := map[string]any{"results": results}
	scopeFailed := func(r rexLookup, kind, query string) {
		r.Reason = kind + " scope: " + kind + " " + strconv.Quote(query) + " not found"
		if r.Status == "ambiguous" {
			r.Reason = kind + " scope: " + kind + " " + strconv.Quote(query) + " is ambiguous"
		}
		for i, q := range p.Queries {
			r.Query = q
			results[i] = r
		}
	}
	selected := ci
	if scope.Session != "" {
		r := lookup(scope.Session, sessions, true)
		if r.Target == nil {
			scopeFailed(r, "session", scope.Session)
			return out, nil
		}
		selected = l.findSession(r.Target.SessionID)
	}
	var windows, blocks []rexTarget
	multiple := selected < 0 && len(sessions) > 1
	for i, se := range l.Sessions {
		if selected >= 0 && i != selected {
			continue
		}
		start := len(blocks)
		for j, w := range se.Windows {
			where := "window " + strconv.Itoa(j+1)
			wt := rexTarget{Kind: "window", SessionID: se.ID, WindowID: w.ID, Label: w.Label, Ordinal: j + 1}
			if multiple {
				where += " of " + se.Label
				wt.Where = "in " + se.Label
			}
			windows = append(windows, wt)
			if kinds["block"] {
				for _, b := range w.Blocks {
					blocks = append(blocks, rexTarget{Kind: "block", SessionID: se.ID, WindowID: w.ID, BlockID: b.ID, Label: b.Label, Where: where})
				}
			}
		}
		if kinds["block"] {
			where := "detached"
			if multiple {
				where += " in " + se.Label
			}
			for _, b := range se.Detached {
				blocks = append(blocks, rexTarget{Kind: "block", SessionID: se.ID, BlockID: b.ID, Label: b.Label, Where: where})
			}
			// Rex lists a session's blocks, placed and detached, by ID, as
			// session.list_blocks does.
			slices.SortFunc(blocks[start:], func(a, b rexTarget) int { return strings.Compare(a.BlockID, b.BlockID) })
		}
	}
	windowID := ""
	if scope.Window != "" {
		r := rexNamedTargets(scope.Window, windows)
		if r.Target == nil {
			scopeFailed(r, "window", scope.Window)
			return out, nil
		}
		selected, windowID = l.findSession(r.Target.SessionID), r.Target.WindowID
		filtered := blocks[:0]
		for _, t := range blocks {
			if t.WindowID == windowID {
				filtered = append(filtered, t)
			}
		}
		blocks = filtered
	}
	var targets []rexTarget
	if kinds["session"] {
		targets = append(targets, sessions...)
	}
	if kinds["window"] {
		targets = append(targets, windows...)
	}
	targets = append(targets, blocks...)
	defaultTarget := func(q string) rexLookup {
		i := selected
		if i < 0 && len(sessions) == 1 {
			i = 0
		}
		if i < 0 {
			r := rexMatches(q, sessions)
			if len(sessions) == 0 {
				r.Reason = "no sessions"
			}
			if r.Status == "ambiguous" {
				r.Reason = "multiple sessions are available"
				if kinds["block"] || kinds["window"] {
					r.Reason += ". Pass -s to select one"
				}
			}
			return r
		}
		se := l.Sessions[i]
		if !kinds["block"] && !kinds["window"] {
			return rexMatches(q, sessions[i:i+1])
		}
		j := se.activeWindow()
		if windowID != "" {
			for n, w := range se.Windows {
				if w.ID == windowID {
					j = n
					break
				}
			}
		} else if i == ci && cj >= 0 {
			j = cj
		}
		if j < 0 {
			r := rexMatches(q, nil)
			r.Reason = "session has no windows"
			return r
		}
		w := se.Windows[j]
		id := w.ID
		if kinds["block"] {
			id = w.focusedBlock()
			if windowID == "" && i == ci && cj >= 0 {
				id = p.Context.BlockID
			}
		}
		for n := range targets {
			if targets[n].id() == id {
				return rexMatches(q, targets[n:n+1])
			}
		}
		return rexMatches(q, nil)
	}
	for i, q := range p.Queries {
		if strings.TrimSpace(q) == "" {
			results[i] = defaultTarget(q)
		} else {
			blockSessions := kinds["session"] && !kinds["block"]
			results[i] = lookup(q, targets, blockSessions)
			if reason := rexMissReason(q, kindList, kinds, blockSessions); results[i].Status == "not_found" && reason != "" {
				results[i].Reason = reason
			}
		}
	}
	return out, nil
}

// rexIDKinds are the ID prefixes Rex recognizes in a target query.
var rexIDKinds = map[string]bool{"session": true, "window": true, "block": true, "client": true, "layer": true, "split": true}

// rexMissReason explains a query that matched nothing, as Rex does: a full
// ID of another kind names its kind, and a query of several kinds that
// isn't a full ID of one of them matched none. A full ID of a kind it
// looked for, such as a block that has closed, gets no reason.
func rexMissReason(q string, kindList []string, kinds map[string]bool, blockSessions bool) string {
	prefix, _, isID := strings.Cut(strings.TrimSpace(q), ":")
	switch {
	case isID && prefix == "block" && blockSessions:
		return fmt.Sprintf("no open block has ID %q", q)
	case isID && rexIDKinds[prefix] && !kinds[prefix] && len(kindList) == 1:
		return fmt.Sprintf("%q is a %s ID, not a %s", q, prefix, kindList[0])
	case isID && rexIDKinds[prefix] && !kinds[prefix]:
		return fmt.Sprintf("%q is a %s ID; expected %s", q, prefix, rexKindList(kindList))
	case len(kindList) > 1 && !(isID && kinds[prefix]):
		return "no " + rexKindList(kindList) + " matched"
	}
	return ""
}
