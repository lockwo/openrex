package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/lockwo/openrex/internal/apitypes"
)

// The native control handler supplies the connected control clients for
// target.complete with kinds ["client"]; stateless HTTP callers see none.
type RexPeer struct {
	ID    string
	Label string
	Where string
}

type rexPeersKey struct{}

func WithRexPeers(ctx context.Context, list []RexPeer) context.Context {
	return context.WithValue(ctx, rexPeersKey{}, list)
}

func rexPeers(ctx context.Context) []RexPeer {
	list, _ := ctx.Value(rexPeersKey{}).([]RexPeer)
	return list
}

// peerAttached is installed by the native control handler so a session scope
// limits client completion to clients attached to that session. Without it no
// peer matches a session scope.
var rexPeerAttached func(clientID, sessionID string) bool

type rexCompletion struct {
	Value  string    `json:"value"`
	Form   string    `json:"form"`
	Target rexTarget `json:"target"`
}

// The short ID a person can type or be offered: the last six hexadecimal
// digits of an ID, without the kind prefix or dashes.
func rexShortID(id string) string {
	_, uuid, _ := strings.Cut(id, ":")
	hex := strings.ReplaceAll(uuid, "-", "")
	return hex[max(0, len(hex)-6):]
}

func rexKinds(kinds []string) (map[string]bool, error) {
	set := make(map[string]bool, len(kinds))
	for i, k := range kinds {
		switch {
		case k != "session" && k != "window" && k != "block" && k != "client":
			return nil, &fault{400, "target requests support sessions, windows, blocks, and clients only"}
		case set[k]:
			return nil, &fault{400, fmt.Sprintf("kinds[%d] duplicates %q", i, k)}
		case len(set) > 0 && (k == "client" || set["client"]):
			return nil, &fault{400, "client targets cannot be resolved together with sessions, windows, or blocks"}
		}
		set[k] = true
	}
	if len(set) == 0 {
		return nil, &fault{400, "target requests require at least one kind"}
	}
	return set, nil
}

// Completion matches the start of labels, window positions and short IDs. An
// empty prefix matches everything; one made only of hexadecimal digits also
// matches the start of short IDs, ignoring case.
func (s *Server) rexComplete(ctx context.Context, raw json.RawMessage) (any, error) {
	var p apitypes.TargetCompleteInput
	if err := rexNetapiStruct("target.complete", raw, &p); err != nil {
		return nil, err
	}
	kindList := apitypes.TargetKindStrings(p.Kinds)
	kinds, err := rexKinds(kindList)
	if err != nil {
		return nil, err
	}
	var scope rexScope
	if p.Scope != nil {
		scope = *p.Scope
		if kinds["session"] {
			return nil, &fault{400, "session target requests do not accept a scope"}
		}
		if scope.Window != "" && !kinds["block"] {
			kind := "window"
			if kinds["client"] {
				kind = "client"
			}
			return nil, &fault{400, kind + " target requests do not accept a window scope"}
		}
	}
	check := func(kind, text string) error {
		if strings.IndexFunc(text, unicode.IsControl) >= 0 {
			where := ""
			if kind != "" {
				where = kind + ": "
			}
			return &fault{400, fmt.Sprintf("%starget %q contains a control character", where, text)}
		}
		return nil
	}
	if err := check("", p.Prefix); err != nil {
		return nil, err
	}
	if err := check("scope.session", scope.Session); err != nil {
		return nil, err
	}
	if err := check("scope.window", scope.Window); err != nil {
		return nil, err
	}
	prefix := strings.ToLower(strings.TrimSpace(p.Prefix))
	hexPrefix := prefix == "" || strings.IndexFunc(prefix, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) < 0
	empty := map[string]any{"completions": []rexCompletion{}}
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
	ci, _, _ := l.findBlock(p.Context.BlockID)
	if ci < 0 {
		ci = l.findSession(p.Context.SessionID)
	}
	selected := ci
	if scope.Session != "" {
		r := lookupScopeSession(l, scope.Session, sessions)
		if r.Target == nil {
			return empty, nil
		}
		selected = l.findSession(r.Target.SessionID)
	}
	completions := []rexCompletion{}
	addSorted := func(form string, targets []rexTarget, value func(rexTarget) string, byLower bool) {
		list := make([]rexCompletion, 0, len(targets))
		for _, t := range targets {
			list = append(list, rexCompletion{Value: value(t), Form: form, Target: t})
		}
		// Equal values come in ID order, across sessions, as in Rex.
		slices.SortStableFunc(list, func(a, b rexCompletion) int {
			x, y := a.Value, b.Value
			if byLower {
				x, y = strings.ToLower(x), strings.ToLower(y)
			}
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
			return strings.Compare(a.Target.id(), b.Target.id())
		})
		completions = append(completions, list...)
	}
	if kinds["client"] {
		var labels, ids []RexPeer
		for _, peer := range rexPeers(ctx) {
			if selected >= 0 && (rexPeerAttached == nil || !rexPeerAttached(peer.ID, sessions[selected].SessionID)) {
				continue
			}
			// A client without a label has no label to offer.
			if peer.Label != "" && (prefix == "" || strings.HasPrefix(strings.ToLower(peer.Label), prefix)) {
				labels = append(labels, peer)
			}
			if hexPrefix && strings.HasPrefix(rexShortID(peer.ID), prefix) {
				ids = append(ids, peer)
			}
		}
		peerTarget := func(peer RexPeer) rexTarget {
			return rexTarget{Kind: "client", ClientID: peer.ID, Label: peer.Label, Where: peer.Where}
		}
		sort.SliceStable(labels, func(i, j int) bool { return strings.ToLower(labels[i].Label) < strings.ToLower(labels[j].Label) })
		sort.SliceStable(ids, func(i, j int) bool { return rexShortID(ids[i].ID) < rexShortID(ids[j].ID) })
		for _, peer := range labels {
			completions = append(completions, rexCompletion{Value: peer.Label, Form: "label", Target: peerTarget(peer)})
		}
		for _, peer := range ids {
			completions = append(completions, rexCompletion{Value: rexShortID(peer.ID), Form: "id", Target: peerTarget(peer)})
		}
		return map[string]any{"completions": completions}, nil
	}
	var windows, blocks []rexTarget
	multiple := selected < 0 && len(sessions) > 1
	// Completion crosses sessions in creation order, not the session.list order.
	order := make([]int, len(l.Sessions))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := l.Sessions[order[a]].Seq, l.Sessions[order[b]].Seq
		if x == 0 {
			x = 1 << 62
		}
		if y == 0 {
			y = 1 << 62
		}
		return x < y
	})
	for _, i := range order {
		if selected >= 0 && i != selected {
			continue
		}
		se := l.Sessions[i]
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
		}
	}
	if scope.Window != "" {
		r := rexNamedTargets(scope.Window, windows)
		if r.Target == nil {
			return empty, nil
		}
		windowID := r.Target.WindowID
		filtered := blocks[:0]
		for _, t := range blocks {
			if t.WindowID == windowID {
				filtered = append(filtered, t)
			}
		}
		blocks = filtered
	}
	for _, k := range kindList {
		var targets []rexTarget
		switch k {
		case "session":
			targets = sessions
		case "window":
			targets = windows
		case "block":
			targets = blocks
		}
		var labels, ordinals, ids []rexTarget
		for _, t := range targets {
			if prefix == "" || strings.HasPrefix(strings.ToLower(t.Label), prefix) {
				labels = append(labels, t)
			}
			if t.Kind == "window" && strings.HasPrefix(strconv.Itoa(t.Ordinal), prefix) {
				ordinals = append(ordinals, t)
			}
			if hexPrefix && strings.HasPrefix(rexShortID(t.id()), prefix) {
				ids = append(ids, t)
			}
		}
		addSorted("label", labels, func(t rexTarget) string { return t.Label }, true)
		// Window positions sort numerically, ties keep the session order.
		sort.SliceStable(ordinals, func(i, j int) bool { return ordinals[i].Ordinal < ordinals[j].Ordinal })
		completions = append(completions, completionsFor("ordinal", ordinals)...)
		addSorted("id", ids, func(t rexTarget) string { return rexShortID(t.id()) }, false)
	}
	return map[string]any{"completions": completions}, nil
}

func completionsFor(form string, targets []rexTarget) []rexCompletion {
	list := make([]rexCompletion, 0, len(targets))
	for _, t := range targets {
		list = append(list, rexCompletion{Value: strconv.Itoa(t.Ordinal), Form: form, Target: t})
	}
	return list
}

// A scope.session may be the full ID of a block, which names the session that
// holds it, as in target.resolve.
func lookupScopeSession(l layout, q string, sessions []rexTarget) rexLookup {
	if strings.HasPrefix(q, "block:") {
		if i, _, _ := l.findBlock(q); i >= 0 {
			return rexMatches(q, sessions[i:i+1])
		}
	}
	return rexNamedTargets(q, sessions)
}
