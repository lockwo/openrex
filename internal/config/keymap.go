package config

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// RequestLayer is a layer a client sends in client.keymap.
type RequestLayer struct {
	Name     string    `json:"name"`
	Bindings []Binding `json:"bindings"`
	Removals []Removal `json:"removals"`
}

// KeymapRequest is client.keymap's input.
type KeymapRequest struct {
	Actions       []Action       `json:"actions"`
	ServerActions string         `json:"server_actions"`
	Defaults      []RequestLayer `json:"defaults"`
	Overrides     []RequestLayer `json:"overrides"`
}

// ModeInfo describes a mode in a keymap.
type ModeInfo struct {
	Name      string     `json:"name"`
	Exclusive bool       `json:"exclusive"`
	Blocked   [][]string `json:"blocked,omitempty"`
}

// Keymap is client.keymap's result, without its config member.
type Keymap struct {
	Bindings    []Binding    `json:"bindings"`
	Diagnostics []Diagnostic `json:"diagnostics"`
	Actions     []Action     `json:"actions,omitempty"`
	Modes       []ModeInfo   `json:"modes,omitempty"`
}

// UnmarshalJSON keeps a removal's mode and keys as sent.
func (r *Removal) UnmarshalJSON(b []byte) error {
	var w struct {
		Keys   []string `json:"keys"`
		Action string   `json:"action"`
		Mode   string   `json:"mode"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*r = Removal{Keys: w.Keys, Action: w.Action, Mode: w.Mode}
	return nil
}

// UnmarshalJSON reads a request binding. Its source is ignored.
func (b *Binding) UnmarshalJSON(raw []byte) error {
	var w struct {
		Keys   []string        `json:"keys"`
		Action string          `json:"action"`
		Args   json.RawMessage `json:"args"`
		Mode   string          `json:"mode"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return err
	}
	if string(w.Args) == "null" {
		w.Args = nil
	}
	*b = Binding{Keys: w.Keys, Action: w.Action, Args: w.Args, Mode: w.Mode}
	return nil
}

type stackLayer struct {
	name     string
	reported bool
	deflt    bool
	file     bool
	Layer
}

type entry struct {
	Binding
	layer int
}

type modeState struct {
	exclusive   bool
	declared    bool
	source      string
	reported    bool
	blocked     [][]string
	blockedSeen map[string]bool
}

func requestLayers(kind string, list []RequestLayer, names map[string]bool, deflt bool) ([]stackLayer, error) {
	out := make([]stackLayer, 0, len(list))
	for i, l := range list {
		where := fmt.Sprintf("%s[%d]", kind, i)
		switch {
		case l.Name == "":
			return nil, fmt.Errorf("%s: a layer needs a name, which is what its bindings report as their source", where)
		case strings.Contains(l.Name, ":"):
			return nil, fmt.Errorf("%s: layer name %q contains a colon, which is reserved for the \"file:line\" of a configuration", where, l.Name)
		case names[l.Name]:
			return nil, fmt.Errorf("%s: layer name %q is used by another layer of this request", where, l.Name)
		}
		names[l.Name] = true
		where = fmt.Sprintf("%s (%s)", where, l.Name)
		sl := stackLayer{name: l.Name, reported: !deflt, deflt: deflt}
		for j, b := range l.Bindings {
			if b.Mode != "" {
				if err := ValidMode(b.Mode); err != nil {
					return nil, fmt.Errorf("%s: bindings[%d]: %s", where, j, err)
				}
			}
			b.Keys, b.readable = SpellKeys(b.Keys)
			b.Source = l.Name
			sl.Bindings = append(sl.Bindings, b)
		}
		for j, r := range l.Removals {
			if r.Mode != "" {
				if err := ValidMode(r.Mode); err != nil {
					return nil, fmt.Errorf("%s: removals[%d]: %s", where, j, err)
				}
			}
			if len(r.Keys) == 0 {
				if r.Mode == "" {
					return nil, fmt.Errorf("%s: removals[%d]: a removal needs keys, or a mode to remove", where, j)
				}
				if r.Action != "" {
					return nil, fmt.Errorf("%s: removals[%d]: a removal with no keys removes mode %q and cannot name action %q", where, j, r.Mode, r.Action)
				}
				r.Keys = []string{}
				r.readable = true
			} else {
				r.Keys, r.readable = SpellKeys(r.Keys)
			}
			r.source = l.Name
			sl.Removals = append(sl.Removals, r)
		}
		out = append(out, sl)
	}
	return out, nil
}

// ServerActions is what the server offers bindings: the configuration file's
// actions and every block method and block action.
type ServerActions struct {
	Config []Action
	Blocks []Action
}

// Resolve stacks a client's layers around the configuration file and the
// client's scripts, from bottom to top: defaults, file, scripts, overrides.
func Resolve(req KeymapRequest, file, scripts *State, server ServerActions) (Keymap, error) {
	names := map[string]bool{}
	defaults, err := requestLayers("defaults", req.Defaults, names, true)
	if err != nil {
		return Keymap{}, err
	}
	overrides, err := requestLayers("overrides", req.Overrides, names, false)
	if err != nil {
		return Keymap{}, err
	}
	layers := defaults
	if file != nil {
		layers = append(layers, stackLayer{reported: true, file: true, Layer: file.Layer})
	}
	if scripts != nil {
		layers = append(layers, stackLayer{reported: true, file: true, Layer: scripts.Layer})
	}
	layers = append(layers, overrides...)

	var diags []Diagnostic
	if file != nil {
		diags = append(diags, file.Diagnostics...)
	}
	check := len(req.Actions) > 0
	known := map[string]Action{"client.key.forward": {Name: "client.key.forward"}}
	clientActions := map[string]bool{}
	for _, a := range req.Actions {
		known[a.Name] = a
		clientActions[a.Name] = true
	}
	serverSchemas := map[string]Action{}
	for _, list := range [][]Action{server.Config, server.Blocks} {
		for _, a := range list {
			known[a.Name] = a
			serverSchemas[a.Name] = a
		}
	}

	var live []entry
	modes := map[string]*modeState{}
	mode := func(name string) *modeState {
		m := modes[name]
		if m == nil {
			m = &modeState{blockedSeen: map[string]bool{}}
			modes[name] = m
		}
		return m
	}
	perLayer := make([][]Diagnostic, len(layers))
	for li, l := range layers {
		for _, r := range l.Removals {
			if r.Mode != "" && len(r.Keys) == 0 {
				kept := live[:0]
				for _, e := range live {
					if e.Mode != r.Mode {
						kept = append(kept, e)
					}
				}
				live = kept
				delete(modes, r.Mode)
				continue
			}
			n := 0
			kept := live[:0]
			for _, e := range live {
				if e.Mode == r.Mode && slicesEqual(e.Keys, r.Keys) && (r.Action == "" || e.Action == r.Action && (r.fn == nil || e.fn == r.fn)) {
					n++
					continue
				}
				kept = append(kept, e)
			}
			live = kept
			blocks := r.Mode != "" && r.Action == ""
			if blocks {
				m := mode(r.Mode)
				if k := JoinKeys(r.Keys); !m.blockedSeen[k] {
					m.blockedSeen[k] = true
					m.blocked = append(m.blocked, r.Keys)
				}
			}
			if n == 0 && r.removed == 0 && !l.deflt && r.readable && !blocks {
				key := JoinKeys(r.Keys)
				shown := key
				if r.Mode != "" {
					shown = r.Mode + "/" + key
				}
				perLayer[li] = append(perLayer[li], Diagnostic{Severity: "warning", Source: r.source, Message: fmt.Sprintf("nothing is bound to %q", shown), Key: key, Mode: r.Mode})
			}
		}
		for _, d := range l.Modes {
			m := mode(d.Name)
			m.exclusive, m.declared, m.source, m.reported = d.Exclusive, true, d.Source, l.reported
		}
		for _, b := range l.Bindings {
			live = append(live, entry{Binding: b, layer: li})
			if b.Mode != "" {
				mode(b.Mode)
			}
		}
	}
	for li, l := range layers {
		diags = append(diags, perLayer[li]...)
		if check && l.reported {
			for _, b := range l.Bindings {
				diags = append(diags, checkBinding(b, known, clientActions, serverSchemas, modes)...)
			}
		}
	}
	bound := map[string]bool{}
	for _, e := range live {
		bound[e.Mode] = true
	}
	var declared []string
	for name, m := range modes {
		if m.declared && m.reported && !bound[name] {
			declared = append(declared, name)
		}
	}
	slices.Sort(declared)
	for _, name := range declared {
		diags = append(diags, Diagnostic{Severity: "warning", Source: modes[name].source, Message: fmt.Sprintf("mode %q is declared but nothing is bound in it", name), Mode: name})
	}
	diags = append(diags, conflicts(live, layers)...)

	km := Keymap{Bindings: make([]Binding, len(live)), Diagnostics: diags}
	for i, e := range live {
		km.Bindings[len(live)-1-i] = e.Binding
	}
	if km.Diagnostics == nil {
		km.Diagnostics = []Diagnostic{}
	}
	for _, name := range sortedModes(modes) {
		m := modes[name]
		km.Modes = append(km.Modes, ModeInfo{Name: name, Exclusive: m.exclusive, Blocked: m.blocked})
	}
	switch req.ServerActions {
	case "none":
	case "configured":
		km.Actions = append(km.Actions, server.Config...)
	default:
		km.Actions = append(append(km.Actions, server.Config...), server.Blocks...)
	}
	return km, nil
}

func sortedModes(m map[string]*modeState) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func checkBinding(b Binding, known map[string]Action, client map[string]bool, server map[string]Action, modes map[string]*modeState) []Diagnostic {
	if !b.readable {
		return nil
	}
	d := Diagnostic{Severity: "warning", Source: b.Source, Action: b.Action, Key: JoinKeys(b.Keys), Mode: b.Mode}
	if b.Action == "client.key.forward" {
		return nil
	}
	if _, ok := known[b.Action]; !ok {
		d.Message = fmt.Sprintf("unknown action %q", b.Action)
		return []Diagnostic{d}
	}
	var args any
	if len(b.Args) > 0 {
		_ = json.Unmarshal(b.Args, &args)
	}
	if client[b.Action] {
		if b.Action == "client.mode.enter" {
			if obj, ok := args.(map[string]any); ok {
				if name, ok := obj["name"].(string); ok && modes[name] == nil {
					d.Message = fmt.Sprintf("mode %q is not defined", name)
					return []Diagnostic{d}
				}
			}
		}
		return nil
	}
	a, ok := server[b.Action]
	if !ok {
		return nil
	}
	switch {
	case a.Kind == "block" && len(a.Args) == 0:
		if len(b.Args) > 0 {
			d.Message = fmt.Sprintf("%q takes no arguments", b.Action)
			return []Diagnostic{d}
		}
	case len(a.Args) > 0:
		if msg := ValidateArgs(a.Args, args); msg != "" {
			d.Message = fmt.Sprintf("arguments for %q: %s", b.Action, msg)
			return []Diagnostic{d}
		}
	}
	return nil
}

func conflicts(live []entry, layers []stackLayer) []Diagnostic {
	type group struct {
		key     string
		entries []entry
	}
	var order []string
	groups := map[string]*group{}
	for _, e := range live {
		if !e.readable || len(e.Keys) == 0 {
			continue
		}
		k := e.Mode + "\x00" + e.Keys[0]
		g := groups[k]
		if g == nil {
			g = &group{key: e.Keys[0]}
			groups[k] = g
			order = append(order, k)
		}
		g.entries = append(g.entries, e)
	}
	slices.SortStableFunc(order, func(a, b string) int { return strings.Compare(groups[a].key, groups[b].key) })
	var out []Diagnostic
	for _, k := range order {
		g := groups[k].entries
		top := g[len(g)-1]
		wantSeq := len(top.Keys) == 1
		for i := len(g) - 2; i >= 0; i-- {
			loser := g[i]
			if (len(loser.Keys) > 1) != wantSeq {
				continue
			}
			if layers[loser.layer].deflt && layers[top.layer].deflt {
				break
			}
			d := Diagnostic{Severity: "warning", Source: loser.Source, Action: loser.Action, Key: JoinKeys(loser.Keys), Mode: loser.Mode}
			if wantSeq {
				d.Message = fmt.Sprintf("key sequence %q (%s) cannot start, because %q is bound to %q above it (%s)", JoinKeys(loser.Keys), loser.Source, JoinKeys(top.Keys), top.Action, top.Source)
			} else {
				d.Message = fmt.Sprintf("%q (%s) cannot fire, because key sequence %q is bound above it (%s)", JoinKeys(loser.Keys), loser.Source, JoinKeys(top.Keys), top.Source)
			}
			out = append(out, d)
			break
		}
	}
	return out
}
