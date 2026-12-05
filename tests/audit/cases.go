package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

type schema struct {
	Type        any                `json:"type"`
	Properties  map[string]*schema `json:"properties"`
	Required    []string           `json:"required"`
	Enum        []any              `json:"enum"`
	Minimum     *float64           `json:"minimum"`
	Maximum     *float64           `json:"maximum"`
	Description string             `json:"description"`
}
type methodDoc struct {
	Name            string   `json:"name"`
	Local           bool     `json:"local"`
	InputSchema     *schema  `json:"input_schema"`
	ValidationNotes []string `json:"validation_notes"`
}
type blockMethod struct {
	Name   string `json:"name"`
	Invoke struct {
		Method string `json:"method"`
	} `json:"invoke"`
	ArgsSchema *schema `json:"args_schema"`
	Creator    string
}
type docs struct {
	Methods    []methodDoc `json:"methods"`
	BlockTypes []struct {
		Creator string        `json:"creator"`
		Methods []blockMethod `json:"methods"`
	} `json:"block_types"`
}

func loadDocs(path string) (map[string]methodDoc, []blockMethod) {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var d docs
	if err = json.Unmarshal(b, &d); err != nil {
		panic(err)
	}
	m := map[string]methodDoc{}
	for _, x := range d.Methods {
		m[x.Name] = x
	}
	var bm []blockMethod
	for _, t := range d.BlockTypes {
		for _, x := range t.Methods {
			x.Creator = t.Creator
			bm = append(bm, x)
		}
	}
	sort.Slice(bm, func(i, j int) bool { return bm[i].Invoke.Method < bm[j].Invoke.Method })
	return m, bm
}
func (s *schema) types() []string {
	if s == nil || s.Type == nil {
		return nil
	}
	switch t := s.Type.(type) {
	case string:
		return []string{t}
	case []any:
		r := []string{}
		for _, v := range t {
			r = append(r, v.(string))
		}
		return r
	}
	return nil
}
func (s *schema) requiredSet() map[string]bool {
	r := map[string]bool{}
	if s != nil {
		for _, k := range s.Required {
			r[k] = true
		}
	}
	return r
}

type step struct {
	Method  string
	Payload any
}
type kase struct {
	ID           string
	Method       string
	Payload      any
	Setup, After []step
	Special      string
}

// wrongValue returns a value of the wrong type for the property, or nil.
func wrongValue(p *schema) any {
	for _, t := range p.types() {
		switch t {
		case "string":
			return 123
		case "boolean":
			return "true"
		case "integer":
			return "7"
		case "number":
			return "x"
		case "object":
			return "x"
		case "array":
			return "x"
		}
	}
	return nil
}
func nullAllowed(p *schema) bool {
	for _, t := range p.types() {
		if t == "null" {
			return true
		}
	}
	return false
}
func kindOf(name string) string {
	n := strings.TrimSuffix(name, "_ids")
	for _, k := range []string{"session", "window", "block", "client", "layer"} {
		if strings.Contains(n, k+"_id") || n == k+"_id" {
			return k
		}
	}
	switch name {
	case "id":
		return "host"
	case "device_id":
		return "nodekey"
	case "call_id":
		return "call"
	}
	return ""
}

var fakeUUID = "00000000-0000-0000-0000-000000000001"

func nonexistentID(kind string) string {
	switch kind {
	case "host":
		return "host:00000000-0000-0000-0000-000000000002"
	case "nodekey":
		return "nodekey:" + strings.Repeat("0", 64)
	case "call":
		return "audit-no-such-call"
	}
	if kind == "" {
		return "nope"
	}
	return kind + ":" + fakeUUID
}
func wrongKindID(kind string) string {
	other := map[string]string{"session": "block", "block": "session", "window": "block", "client": "session", "layer": "window", "host": "session", "nodekey": "session"}
	k := other[kind]
	if k == "" {
		k = "block"
	}
	return k + ":" + fakeUUID
}

var lenNote = regexp.MustCompile(`up to (\d+) (characters|bytes)`)

func propCases(prefix string, base object, props map[string]*schema, required map[string]bool, id string) []kase {
	var out []kase
	keys := []string{}
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := props[k]
		add := func(tag string, mutate func(object)) {
			b := object{}
			for bk, bv := range base {
				b[bk] = bv
			}
			mutate(b)
			out = append(out, kase{ID: id + "/" + tag, Payload: b})
		}
		if required[k] {
			add("missing-"+k, func(b object) { delete(b, k) })
		}
		if w := wrongValue(p); w != nil {
			add("wrongtype-"+k, func(b object) { b[k] = w })
		}
		if !nullAllowed(p) {
			add("null-"+k, func(b object) { b[k] = nil })
		} else {
			add("null-"+k, func(b object) { b[k] = nil })
		}
		for _, t := range p.types() {
			switch t {
			case "string":
				if len(p.Enum) > 0 {
					add("enum-"+k, func(b object) { b[k] = "bogus-value" })
				} else {
					add("empty-"+k, func(b object) { b[k] = "" })
				}
				if m := lenNote.FindStringSubmatch(p.Description); m != nil {
					var n int
					_ = json.Unmarshal([]byte(m[1]), &n)
					add("toolong-"+k, func(b object) { b[k] = strings.Repeat("x", n+1) })
				}
			case "integer":
				add("noninteger-"+k, func(b object) { b[k] = 1.5 })
				if p.Minimum != nil {
					add("below-min-"+k, func(b object) { b[k] = *p.Minimum - 1 })
				}
				if p.Maximum != nil {
					add("above-max-"+k, func(b object) { b[k] = *p.Maximum + 1 })
				}
			case "number":
				if p.Minimum != nil {
					add("below-min-"+k, func(b object) { b[k] = *p.Minimum - 1 })
				}
				if p.Maximum != nil {
					add("above-max-"+k, func(b object) { b[k] = *p.Maximum + 1 })
				}
			}
		}
		if kind := kindOf(k); kind != "" {
			switch k {
			case "block_ids", "attach_session_ids":
				add("noexist-"+k, func(b object) { b[k] = []any{nonexistentID(kind)} })
				add("malformed-"+k, func(b object) { b[k] = []any{"not-an-id"} })
			default:
				add("noexist-"+k, func(b object) { b[k] = nonexistentID(kind) })
				add("wrongkind-"+k, func(b object) { b[k] = wrongKindID(kind) })
				add("malformed-"+k, func(b object) { b[k] = "not-an-id" })
			}
		}
	}
	addAll := func() {
		b := object{}
		for bk, bv := range base {
			b[bk] = bv
		}
		b["unexpected_key"] = 1
		out = append(out, kase{ID: id + "/unknown-key", Payload: b})
	}
	addAll()
	return out
}

func controlCases(name string, doc methodDoc, base object, extras []kase) []kase {
	out := []kase{{ID: name + "/valid", Method: name, Payload: base}}
	for _, e := range extras {
		e.Method = name
		if e.Payload == nil {
			b := object{}
			for k, v := range base {
				b[k] = v
			}
			e.Payload = b
		}
		out = append(out, e)
	}
	out = append(out, kase{ID: name + "/payload-array", Method: name, Payload: []any{}}, kase{ID: name + "/payload-null", Method: name, Payload: nil})
	if doc.InputSchema != nil {
		out = append(out, propCases(name, base, doc.InputSchema.Properties, doc.InputSchema.requiredSet(), name)...)
	}
	for i := range out {
		out[i].Method = name
	}
	return out
}

var blockWrappers = map[string]string{
	"com.superlogical.fs": "$fs", "com.superlogical.onboarding": "$onboarding", "com.superlogical.terminal": "$block", "com.superlogical.tunnel": "$tunnel",
}

func blockCases(bm blockMethod, args object, extras []kase) []kase {
	name := bm.Invoke.Method
	wrap := func(a any) object {
		return object{"session_id": "$session", "block_id": blockWrappers[bm.Creator], "method": bm.Name, "args": a}
	}
	base := wrap(args)
	out := []kase{{ID: name + "/valid", Method: name, Payload: base}}
	wrapper := &schema{Properties: map[string]*schema{
		"session_id": {Type: "string"}, "block_id": {Type: "string"}, "method": {Type: "string"},
	}, Required: []string{"session_id", "block_id", "method"}}
	out = append(out, propCases(name, base, wrapper.Properties, wrapper.requiredSet(), name)...)
	out = append(out,
		kase{ID: name + "/method-bogus", Method: name, Payload: object{"session_id": "$session", "block_id": blockWrappers[bm.Creator], "method": "bogus", "args": object{}}},
		kase{ID: name + "/args-wrongtype", Method: name, Payload: wrap("x")},
		kase{ID: name + "/args-absent", Method: name, Payload: object{"session_id": "$session", "block_id": blockWrappers[bm.Creator], "method": bm.Name}},
	)
	if bm.ArgsSchema != nil {
		req := bm.ArgsSchema.requiredSet()
		sub := propCases(name+"/args", args, bm.ArgsSchema.Properties, req, name+"/args")
		for i := range sub {
			sub[i].Payload = wrap(sub[i].Payload)
			sub[i].Method = name
		}
		out = append(out, sub...)
	}
	for _, e := range extras {
		e.Method = name
		if e.Payload == nil {
			b := object{}
			for k, v := range args {
				b[k] = v
			}
			e.Payload = wrap(b)
		}
		out = append(out, e)
	}
	return out
}

func catLayout() object {
	return object{"block": object{"flavor": "com.superlogical.terminal.shell", "label": "new", "options": object{"shell": "none", "command": []any{"/bin/cat"}}}}
}

// shellLayout places one terminal with these creator options.
func shellLayout(opts object) object {
	return object{"block": object{"flavor": "com.superlogical.terminal.shell", "label": "new", "options": opts}}
}

// rexAppOptions are the creator options Rex.app sends for a new terminal
// at API revision 24: its shell, PATH additions, size, theme and the text
// to type, with env values of each kind.
func rexAppOptions() object {
	return object{"shell": "none", "login": false, "command": []any{"/bin/cat"}, "cwd": "",
		"path_prepend": []any{"/opt/audit/bin", ""}, "initial_input": "hello\n",
		"size":  object{"columns": 100, "rows": 30, "cell_width_px": 9, "cell_height_px": 18},
		"theme": object{"foreground": "#d6deeb", "background": "#011627", "cursor": "#80a4c2", "palette": []any{"1=#ef5350"}, "scheme": "dark"},
		"env":   object{"AUDIT_N": 1.5e3, "AUDIT_OFF": false, "AUDIT_GONE": nil, "AUDIT_S": "x"}}
}

// shellOptionCases are creator options for each of the shell flavor's
// options: valid ones and one malformed value each way Rex rejects one.
func shellOptionCases() []struct {
	id   string
	opts object
} {
	cat := func(k string, v any) object {
		return object{"shell": "none", "login": false, "command": []any{"/bin/cat"}, k: v}
	}
	return []struct {
		id   string
		opts object
	}{
		{"rexapp", rexAppOptions()},
		{"args", object{"shell": "/bin/cat", "login": false, "args": []any{"-u"}}},
		{"args-and-command", object{"command": []any{"/bin/cat"}, "args": []any{"-u"}}},
		{"args-empty", cat("args", []any{})},
		{"args-wrongtype", cat("args", "x")},
		{"args-interactive", object{"shell": "/bin/sh", "interactive": true, "args": []any{"-c", "true"}}},
		{"args-shell-none", object{"shell": "none", "args": []any{"-u"}}},
		{"path_prepend-null", cat("path_prepend", nil)},
		{"path_prepend-wrongtype", cat("path_prepend", "x")},
		{"path_prepend-item", cat("path_prepend", []any{1})},
		{"size-null", cat("size", nil)},
		{"size-empty", cat("size", object{})},
		{"size-zero", cat("size", object{"columns": 0, "rows": 0})},
		{"size-rows", cat("size", object{"columns": 10})},
		{"size-above-max", cat("size", object{"columns": 70000, "rows": 30})},
		{"size-negative", cat("size", object{"columns": -1, "rows": 5})},
		{"size-fraction", cat("size", object{"columns": 1.5, "rows": 5})},
		{"size-cell-half", cat("size", object{"columns": 10, "rows": 5, "cell_width_px": 8})},
		{"size-cell-zero", cat("size", object{"columns": 10, "rows": 5, "cell_width_px": 0, "cell_height_px": 16})},
		{"size-cell-above-max", cat("size", object{"columns": 10, "rows": 5, "cell_width_px": 70000, "cell_height_px": 16})},
		{"size-unknown-key", cat("size", object{"columns": 10, "rows": 5, "bogus": 1})},
		{"size-wrongtype", cat("size", "x")},
		{"theme-null", cat("theme", nil)},
		{"theme-wrongtype", cat("theme", "x")},
		{"theme-color", cat("theme", object{"foreground": "zz"})},
		{"theme-palette-entry", cat("theme", object{"palette": []any{"x"}})},
		{"theme-palette-index", cat("theme", object{"palette": []any{"300=#ff0000"}})},
		{"theme-palette-wrongtype", cat("theme", object{"palette": "x"})},
		{"theme-scheme", cat("theme", object{"scheme": "bogus", "background": "#ffffff"})},
		{"initial_input-wrongtype", cat("initial_input", 5)},
		{"initial_input-empty", cat("initial_input", "")},
		{"env-true", cat("env", object{"A": true})},
		{"env-object", cat("env", object{"Z": true, "A": object{}})},
		{"env-array", cat("env", object{"A": []any{1}})},
		{"env-empty-name", cat("env", object{"": "x"})},
		{"env-equals", cat("env", object{"A=B": "x"})},
		{"env-nul-name", cat("env", object{"A\x00": "x"})},
		{"env-nul-value", cat("env", object{"A": "x\x00y"})},
		{"env-wrongtype", cat("env", "x")},
		{"env-before-size", object{"env": object{"A": true}, "size": object{"columns": 0}}},
		{"interactive-before-env", object{"shell": "none", "interactive": true, "command": []any{"/bin/cat"}, "env": object{"A": true}}},
		{"size-before-theme", object{"size": object{"columns": 0}, "theme": object{"foreground": "zz"}}},
	}
}

// bases and extras are hand-built per method; generation adds the rest.
func allCases(methods map[string]methodDoc, bms []blockMethod) ([]kase, []string) {
	L := catLayout()
	ob := object{"block": object{"flavor": "com.superlogical.onboarding.onboarding", "label": "new"}}
	key := object{"key": "key_g", "mods": "ctrl", "consumed_mods": "", "text": "", "unshifted_codepoint": 103, "composing": false, "action": "press"}
	nodekey := "nodekey:2de6d32549084995e0bd5c6a8c0f5b6f6c2f5a8e0d4b7a1c9e3f2a6b8d0c4e71"
	host := object{"id": "host:0199abcd-1234-7abc-8def-0123456789ab", "label": "studio", "endpoints": []any{"studio.tail1234.ts.net"}, "added_from": "laptop"}
	bases := map[string]object{
		"block.close":           {"session_id": "$session", "block_id": "$block"},
		"block.event":           {"session_id": "$session", "block_id": "$block", "event": object{"type": "paste", "payload": object{"text": "echo hello\n"}}},
		"block.method":          {"session_id": "$session", "block_id": "$block", "method": "write", "args": object{"data": "echo hello\n"}},
		"block_creator.list":    {},
		"client.action":         {"action": "com.superlogical.terminal.reset", "origin": "key", "session_id": "$session", "block_id": "$block"},
		"client.inspect":        {"client_id": "$client"},
		"client.key":            {"session_id": "$session", "key": key},
		"client.keymap":         {},
		"client.list":           {"kinds": []any{"app"}},
		"client.perform":        {"client_id": "$client", "action": "pane.split", "args": object{"direction": "right"}, "origin": "cli", "timeout_ms": 3000},
		"client.reply":          {"call_id": "audit-no-such-call", "result": object{"revision": 7}},
		"client.set_label":      {"label": "studio"},
		"client.set_script":     {"scripts": []any{object{"name": "init.lua", "source": "rex.bind(\"ctrl+g\", function(ctx, ev)\n  return true\nend)"}}},
		"client.undo_close":     {},
		"data.connect":          {"session_id": "$session", "block_id": "$block", "data_ref_id": "terminal", "subprotocol": "rex.data.terminal.v1"},
		"focus_history.reverse": {},
		"help.all":              {}, "hosts.list": {},
		"hosts.put":                      {"host": host},
		"hosts.remove":                   {"id": "host:0199abcd-1234-7abc-8def-0123456789ab"},
		"server.apple.grant_file_access": {"files": []any{object{"path": "$file", "token": "sandbox-extension-token"}}},
		"server.apple.privacy_status":    {}, "server.config_reload": {}, "server.pairing.close": {},
		"server.pairing.confirm": {"device_id": nodekey},
		"server.pairing.open":    {"name": "studio"},
		"server.pairing.reject":  {"device_id": nodekey},
		"server.pairing.remove":  {"device_id": nodekey},
		"server.status":          {}, "server.stop": {"if_idle": true},
		"server.tailscale.disable": {}, "server.tailscale.logout": {},
		"server.tailscale.rename": {"hostname": "studio"},
		"server.version":          {}, "server.whoami": {},
		"session.attach":                {"session_id": "$other_session"},
		"session.attach_all":            {"event_scope": "session"},
		"session.bootstrap":             {"event_scope": "session", "preferred_session_id": "$session"},
		"session.close_layer":           {"session_id": "$session", "layer_id": "$layer"},
		"session.close_window":          {"session_id": "$session", "window_id": "$other_window"},
		"session.create":                {"label": "work", "initial_windows": []any{object{"window_label": "editor", "layout": L}}},
		"session.describe_block":        {"session_id": "$session", "block_id": "$block"},
		"session.destroy":               {"session_id": "$other_session"},
		"session.detach":                {"session_id": "$session"},
		"session.detach_block":          {"session_id": "$session", "block_id": "$block"},
		"session.disown_block":          {"session_id": "$session", "block_ids": []any{"$other_block"}},
		"session.float_block":           {"session_id": "$session", "block_id": "$block", "bounds": []any{0.1, 0.1, 0.6, 0.5}},
		"session.focus_block":           {"session_id": "$session", "block_id": "$other_block"},
		"session.focus_direction":       {"session_id": "$session", "direction": "right", "wrap": true},
		"session.focus_next_pane":       {"session_id": "$session", "wrap": true},
		"session.focus_next_window":     {"session_id": "$session"},
		"session.focus_previous_pane":   {"session_id": "$session", "wrap": true},
		"session.focus_previous_window": {"session_id": "$session"},
		"session.focus_window":          {"session_id": "$session", "window_id": "$other_window"},
		"session.help":                  {"session_id": "$session"},
		"session.list":                  {},
		"session.list_blocks":           {"session_id": "$session"},
		"session.list_clients":          {"session_id": "$session"},
		"session.lower_layer":           {"session_id": "$session", "layer_id": "$layer"},
		"session.move":                  {"session_id": "$session", "before_session_id": "$other_session"},
		"session.move_block":            {"session_id": "$session", "block_id": "$block", "anchor_block_id": "$other_block", "direction": "vertical"},
		"session.move_window":           {"session_id": "$session", "window_id": "$window", "before_window_id": "$other_window"},
		"session.new_block":             {"session_id": "$session", "flavor": "com.superlogical.terminal.shell", "label": "logs"},
		"session.new_layer":             {"session_id": "$session", "window_id": "$window", "bounds": []any{0.1, 0.1, 0.8, 0.6}, "layout": ob, "focus": true},
		"session.new_split":             {"session_id": "$session", "anchor_id": "$block", "direction": "horizontal", "side": "after", "layout": L, "focus": true},
		"session.new_window":            {"session_id": "$session", "window_label": "server", "layout": L},
		"session.own_block":             {"session_id": "$session", "block_ids": []any{"$other_block"}, "mode": "request"},
		"session.raise_layer":           {"session_id": "$session", "layer_id": "$layer"},
		"session.resize_layer":          {"session_id": "$session", "layer_id": "$layer", "bounds": []any{0.2, 0.15, 0.5, 0.6}},
		"session.resize_pane":           {"session_id": "$session", "direction": "horizontal", "before_block_id": "$block", "after_block_id": "$other_block", "ratio": 0.65},
		"session.set_block_label":       {"session_id": "$session", "block_id": "$block", "label": "shell"},
		"session.set_label":             {"session_id": "$session", "label": "work"},
		"session.set_layer_state":       {"session_id": "$session", "layer_id": "$layer", "state": "minimized"},
		"session.set_window_label":      {"session_id": "$session", "window_id": "$window", "label": "editor"},
		"session.swap_blocks":           {"session_id": "$session", "block_id": "$block", "other_block_id": "$other_block"},
		"session.transfer_window":       {"session_id": "$session", "window_id": "$other_window", "to_session_id": "$other_session"},
		"session.view":                  {"session_id": "$session"},
		"session.zoom_block":            {"session_id": "$session", "block_id": "$block", "zoom": true},
		"target.complete":               {"kinds": []any{"block", "window"}, "prefix": "s", "context": object{"block_id": "$block"}},
		"target.resolve":                {"kinds": []any{"block"}, "queries": []any{"first", "second"}, "scope": object{"session": "alpha"}},
	}
	extras := map[string][]kase{
		"client.action":           {{ID: "client.action/servers", Payload: object{"action": "com.superlogical.terminal.reset", "origin": "key", "session_id": "$session", "block_id": "$block", "servers": []any{}}}},
		"client.keymap":           {{ID: "client.keymap/valid-full", Payload: object{"actions": []any{object{"name": "pane.split", "kind": "client", "title": "Split Pane"}}, "server_actions": "", "defaults": []any{object{"name": "default", "bindings": []any{object{"keys": []any{"cmd+d"}, "action": "pane.split", "args": object{"direction": "right"}}}}}, "overrides": []any{object{"name": "settings", "bindings": []any{object{"keys": []any{"cmd+e"}, "action": "pane.split"}}, "removals": []any{object{"keys": []any{"cmd+d"}, "action": "pane.split"}}}}}}},
		"client.list":             {{ID: "client.list/session", Payload: object{"session_id": "$session"}}},
		"client.reply":            {{ID: "client.reply/valid", Special: "client.reply"}},
		"client.undo_close":       {{ID: "client.undo_close/valid", Special: "undo_close"}},
		"data.connect":            {{ID: "data.connect/bogus-ref", Payload: object{"session_id": "$session", "block_id": "$block", "data_ref_id": "bogus", "subprotocol": "rex.data.terminal.v1"}}, {ID: "data.connect/bogus-subprotocol", Payload: object{"session_id": "$session", "block_id": "$block", "data_ref_id": "terminal", "subprotocol": "bogus.v1"}}},
		"focus_history.reverse":   {{ID: "focus_history.reverse/session", Payload: object{"session_id": "$session"}}, {ID: "focus_history.reverse/not_window", Payload: object{"not_window_id": "$window"}}, {ID: "focus_history.reverse/cursor", Payload: object{"cursor": 1}}},
		"hosts.remove":            {{ID: "hosts.remove/valid", Special: "hosts_remove"}},
		"server.stop":             {{ID: "server.stop/valid", Special: "server_stop"}},
		"session.attach":          {{ID: "session.attach/again", Payload: object{"session_id": "$session"}}},
		"session.attach_all":      {{ID: "session.attach_all/all", Payload: object{"event_scope": "all"}}, {ID: "session.attach_all/bogus", Payload: object{"event_scope": "bogus"}}},
		"session.bootstrap":       {{ID: "session.bootstrap/all", Payload: object{"event_scope": "all"}}, {ID: "session.bootstrap/bogus", Payload: object{"event_scope": "bogus"}}, {ID: "session.bootstrap/tickets", Payload: object{"event_scope": "session", "attach_session_ids": []any{"$session"}, "data_tickets": []any{object{"creator_name": "com.superlogical.terminal", "data_ref_id": "terminal", "subprotocol": "rex.data.terminal.v1"}}}}},
		"session.close_window":    {{ID: "session.close_window/undoable", Payload: object{"session_id": "$session", "window_id": "$other_window", "undoable": true}}},
		"session.create":          {{ID: "session.create/no-windows", Payload: object{}}, {ID: "session.create/idempotency", Special: "idempotency"}},
		"session.destroy":         {{ID: "session.destroy/undoable", Payload: object{"session_id": "$other_session", "undoable": true}}, {ID: "session.destroy/alpha", Payload: object{"session_id": "$session"}}},
		"session.new_block":       {{ID: "session.new_block/onboarding", Payload: object{"session_id": "$session", "flavor": "com.superlogical.onboarding.onboarding", "label": "logs"}}, {ID: "session.new_block/options", Payload: object{"session_id": "$session", "flavor": "com.superlogical.terminal.shell", "label": "logs", "options": object{"shell": "none", "command": []any{"/bin/cat"}}}}, {ID: "session.new_block/bad-options", Payload: object{"session_id": "$session", "flavor": "com.superlogical.terminal.shell", "options": object{"shell": "none", "bogus": 1}}}, {ID: "session.new_block/bad-flavor", Payload: object{"session_id": "$session", "flavor": "com.bogus.nope"}}},
		"session.new_layer":       {{ID: "session.new_layer/bounds-zero", Payload: object{"session_id": "$session", "window_id": "$window", "bounds": []any{0.1, 0.1, 0, 0.5}, "layout": ob}}, {ID: "session.new_layer/bounds-outside", Payload: object{"session_id": "$session", "window_id": "$window", "bounds": []any{0.9, 0.9, 0.5, 0.5}, "layout": ob}}, {ID: "session.new_layer/no-window", Payload: object{"session_id": "$session", "bounds": []any{0.1, 0.1, 0.8, 0.6}, "layout": ob}}, {ID: "session.new_layer/bad-layout", Payload: object{"session_id": "$session", "window_id": "$window", "bounds": []any{0.1, 0.1, 0.8, 0.6}, "layout": object{"split": object{}}}}},
		"session.new_split":       {{ID: "session.new_split/ratio-0", Payload: object{"session_id": "$session", "anchor_id": "$block", "direction": "horizontal", "side": "after", "layout": L, "ratio": 0}}, {ID: "session.new_split/ratio-1", Payload: object{"session_id": "$session", "anchor_id": "$block", "direction": "horizontal", "side": "after", "layout": L, "ratio": 1}}, {ID: "session.new_split/bad-layout", Payload: object{"session_id": "$session", "anchor_id": "$block", "direction": "horizontal", "side": "after", "layout": object{"block": object{}}}}, {ID: "session.new_split/window-anchor", Payload: object{"session_id": "$session", "window_id": "$window", "direction": "vertical", "side": "before", "layout": L}}},
		"session.new_window":      {{ID: "session.new_window/no-layout", Payload: object{"session_id": "$session", "window_label": "server"}}, {ID: "session.new_window/split-layout", Payload: object{"session_id": "$session", "layout": object{"split": object{"direction": "horizontal", "before": L, "after": ob, "ratio": 0.7}}}}, {ID: "session.new_window/bad-layout", Payload: object{"session_id": "$session", "layout": object{"bogus": 1}}}, {ID: "session.new_window/focus", Payload: object{"session_id": "$session", "window_label": "server", "layout": L, "focus": true}}},
		"session.own_block":       {{ID: "session.own_block/mode-bogus", Payload: object{"session_id": "$session", "block_ids": []any{"$other_block"}, "mode": "bogus"}}, {ID: "session.own_block/no-ids", Payload: object{"session_id": "$session"}}},
		"session.resize_pane":     {{ID: "session.resize_pane/ratio-0", Payload: object{"session_id": "$session", "direction": "horizontal", "before_block_id": "$block", "after_block_id": "$other_block", "ratio": 0}}, {ID: "session.resize_pane/ratio-1", Payload: object{"session_id": "$session", "direction": "horizontal", "before_block_id": "$block", "after_block_id": "$other_block", "ratio": 1}}, {ID: "session.resize_pane/not-adjacent", Payload: object{"session_id": "$session", "direction": "vertical", "before_block_id": "$block", "after_block_id": "$other_block", "ratio": 0.5}}},
		"session.set_layer_state": {{ID: "session.set_layer_state/bogus", Payload: object{"session_id": "$session", "layer_id": "$layer", "state": "bogus"}}, {ID: "session.set_layer_state/maximized", Payload: object{"session_id": "$session", "layer_id": "$layer", "state": "maximized", "focus": true}}},
		"session.transfer_window": {{ID: "session.transfer_window/focus", Payload: object{"session_id": "$session", "window_id": "$other_window", "to_session_id": "$other_session", "focus": false}}},
		"session.zoom_block":      {{ID: "session.zoom_block/off", Payload: object{"session_id": "$session", "block_id": "$block", "zoom": false}}, {ID: "session.zoom_block/toggle", Payload: object{"session_id": "$session", "block_id": "$block"}}},
		"block.close":             {{ID: "block.close/window", Payload: object{"session_id": "$session", "window_id": "$other_window"}}, {ID: "block.close/keep_last", Payload: object{"session_id": "$session", "window_id": "$other_window", "keep_last": true}}, {ID: "block.close/both", Payload: object{"session_id": "$session", "block_id": "$block", "window_id": "$window"}}, {ID: "block.close/detached", Special: "close_detached"}},
		"block.event":             {{ID: "block.event/bogus-type", Payload: object{"session_id": "$session", "block_id": "$block", "event": object{"type": "bogus"}}}, {ID: "block.event/key", Payload: object{"session_id": "$session", "block_id": "$block", "event": object{"type": "key", "payload": key}}}},
		"block.method":            {{ID: "block.method/title", Payload: object{"session_id": "$session", "block_id": "$block", "method": "title", "args": object{}}}, {ID: "block.method/wrong-creator", Payload: object{"session_id": "$session", "block_id": "$onboarding", "method": "write", "args": object{"data": "x"}}}, {ID: "block.method/short-name", Payload: object{"session_id": "$session", "block_id": "$block", "method": "bogus", "args": object{}}}},
		"target.complete":         {{ID: "target.complete/scope", Payload: object{"kinds": []any{"window", "block"}, "prefix": "", "scope": object{"session": "alpha"}}}, {ID: "target.complete/bogus-kind", Payload: object{"kinds": []any{"bogus"}, "prefix": "s"}}, {ID: "target.complete/tab", Payload: object{"kinds": []any{"window"}, "prefix": "a\tb"}}},
		"target.resolve":          {{ID: "target.resolve/empty", Payload: object{"kinds": []any{"block"}, "queries": []any{""}}}, {ID: "target.resolve/bogus-kind", Payload: object{"kinds": []any{"bogus"}, "queries": []any{"first"}}}, {ID: "target.resolve/no-scope-match", Payload: object{"kinds": []any{"block"}, "queries": []any{"first"}, "scope": object{"session": "beta"}}}},
		"session.view":            {{ID: "session.view/beta", Payload: object{"session_id": "$other_session"}}},
		"session.list_clients":    {{ID: "session.list_clients/beta", Payload: object{"session_id": "$other_session"}}},
	}
	for _, c := range shellOptionCases() {
		extras["session.create"] = append(extras["session.create"], kase{ID: "session.create/options-" + c.id, Payload: object{"label": "work", "initial_windows": []any{object{"window_label": "editor", "layout": shellLayout(c.opts)}}}})
	}
	extras["session.new_block"] = append(extras["session.new_block"],
		kase{ID: "session.new_block/options-rexapp", Payload: object{"session_id": "$session", "flavor": "com.superlogical.terminal.shell", "label": "logs", "options": rexAppOptions()}},
		kase{ID: "session.new_block/options-theme-color", Payload: object{"session_id": "$session", "flavor": "com.superlogical.terminal.shell", "options": object{"shell": "none", "command": []any{"/bin/cat"}, "theme": object{"cursor": "red"}}}})
	extras["session.new_window"] = append(extras["session.new_window"], kase{ID: "session.new_window/options-rexapp", Payload: object{"session_id": "$session", "window_label": "server", "layout": shellLayout(rexAppOptions())}})
	extras["session.new_split"] = append(extras["session.new_split"], kase{ID: "session.new_split/options-rexapp", Payload: object{"session_id": "$session", "anchor_id": "$block", "direction": "horizontal", "side": "after", "layout": shellLayout(rexAppOptions())}})
	// The wheel and focus events Rex.app sends, and malformed ones.
	event := func(id, typ string, payload any) kase {
		ev := object{"type": typ}
		if payload != nil {
			ev["payload"] = payload
		}
		return kase{ID: "block.event/" + id, Payload: object{"session_id": "$session", "block_id": "$block", "event": ev}}
	}
	extras["block.event"] = append(extras["block.event"],
		event("wheel-line", "wheel", object{"delta_y": -3, "delta_mode": "line", "x": 2, "y": 1}),
		event("wheel-pixel", "wheel", object{"delta_y": 24.5, "delta_x": 3, "pixel": object{"x": 20, "y": 40}, "mods": "shift"}),
		event("wheel-page", "wheel", object{"delta_y": 1, "delta_mode": "page"}),
		event("wheel-mode-index", "wheel", object{"delta_y": 1, "delta_mode": 2}),
		event("wheel-mode-bogus", "wheel", object{"delta_y": 1, "delta_mode": "bogus"}),
		event("wheel-mode-range", "wheel", object{"delta_y": 1, "delta_mode": 7}),
		event("wheel-delta-wrongtype", "wheel", object{"delta_y": "1"}),
		event("wheel-pixel-wrongtype", "wheel", object{"pixel": "x"}),
		event("wheel-mods-wrongtype", "wheel", object{"mods": 5}),
		event("wheel-x-fraction", "wheel", object{"x": 1.5}),
		event("wheel-payload-wrongtype", "wheel", "x"),
		event("wheel-no-payload", "wheel", nil),
		event("focus-out", "focus", object{"action": "out"}),
		event("focus-in", "focus", object{"action": "in"}),
		event("focus-index", "focus", object{"action": 1}),
		event("focus-empty", "focus", object{}),
		event("focus-bogus", "focus", object{"action": "bogus"}),
		event("focus-range", "focus", object{"action": 5}),
		event("focus-null-action", "focus", object{"action": nil}),
		event("focus-payload-wrongtype", "focus", "x"),
		event("focus-no-payload", "focus", nil),
		event("mouse-pixel-wrongtype", "mouse", object{"pixel": "x"}),
	)
	var out []kase
	names := []string{}
	for n := range methods {
		names = append(names, n)
	}
	sort.Strings(names)
	skipped := []string{}
	for _, n := range names {
		switch n {
		case "server.tailscale.enable", "server.tailscale.login":
			skipped = append(skipped, n)
			continue
		}
		b, ok := bases[n]
		if !ok {
			skipped = append(skipped, n+" (no base)")
			continue
		}
		out = append(out, controlCases(n, methods[n], b, extras[n])...)
	}
	argBases := map[string]object{
		"com.superlogical.fs.download_begin":       {"ref": "download:3f0e4a8e-7b7a-4c55-9a4c-1d1d1d1d1d1d", "paths": []any{"sample.txt"}},
		"com.superlogical.fs.upload_begin":         {"ref": "upload:6b1d3c2a-8f4e-4a7b-9c0d-1d1d1d1d1d1d", "path": "$home", "roots": 1, "entries": 1, "size": 5},
		"com.superlogical.onboarding.set_step":     {"step": "welcome"},
		"com.superlogical.onboarding.state":        {},
		"com.superlogical.terminal.blob_read":      {"id": 0, "offset": 0, "max_bytes": 100},
		"com.superlogical.terminal.clear":          {},
		"com.superlogical.terminal.clipboard_read": {},
		"com.superlogical.terminal.download_begin": {"ref": "download:3f0e4a8e-7b7a-4c55-9a4c-1d1d1d1d1d1d", "path": "$file"},
		"com.superlogical.terminal.format":         {"format": "plain", "max_bytes": 1000},
		"com.superlogical.terminal.input_mode":     {}, "com.superlogical.terminal.modes": {}, "com.superlogical.terminal.ports": {},
		"com.superlogical.terminal.process": {}, "com.superlogical.terminal.program_resume_records": {}, "com.superlogical.terminal.program_status": {},
		"com.superlogical.terminal.pwd": {}, "com.superlogical.terminal.reset": {}, "com.superlogical.terminal.size": {}, "com.superlogical.terminal.title": {},
		"com.superlogical.terminal.list_dir":     {"path": "$home", "prefix": "", "limit": 10, "files": true},
		"com.superlogical.terminal.resize":       {"columns": 80, "rows": 24},
		"com.superlogical.terminal.set_theme":    {"scheme": "dark"},
		"com.superlogical.terminal.upload_begin": {"ref": "upload:6b1d3c2a-8f4e-4a7b-9c0d-1d1d1d1d1d1d", "name": "note.txt", "size": 5},
		"com.superlogical.terminal.write":        {"data": "x\n"},
		"com.superlogical.tunnel.info":           {},
	}
	blockExtras := map[string][]kase{
		"com.superlogical.terminal.format":         {{ID: "com.superlogical.terminal.format/bogus-format", Payload: object{"session_id": "$session", "block_id": "$block", "method": "format", "args": object{"format": "bogus"}}}, {ID: "com.superlogical.terminal.format/all-flags", Payload: object{"session_id": "$session", "block_id": "$block", "method": "format", "args": object{"format": "html", "trim": true, "unwrap": true, "extra_charsets": true, "extra_cursor": true, "extra_hyperlink": true, "extra_keyboard": true, "extra_kitty_keyboard": true, "extra_modes": true, "extra_palette": true, "extra_protection": true, "extra_pwd": true, "extra_scrolling_region": true, "extra_style": true, "extra_tabstops": true}}}},
		"com.superlogical.terminal.blob_read":      {{ID: "com.superlogical.terminal.blob_read/noexist", Payload: object{"session_id": "$session", "block_id": "$block", "method": "blob_read", "args": object{"id": 999999}}}},
		"com.superlogical.terminal.upload_begin":   {{ID: "com.superlogical.terminal.upload_begin/batch", Payload: object{"session_id": "$session", "block_id": "$block", "method": "upload_begin", "args": object{"ref": "upload:6b1d3c2a-8f4e-4a7b-9c0d-1d1d1d1d1d1d", "name": "note.txt", "size": 5, "batch": "drop-1", "index": 0, "count": 2}}}},
		"com.superlogical.terminal.write":          {{ID: "com.superlogical.terminal.write/wrong-creator", Payload: object{"session_id": "$session", "block_id": "$onboarding", "method": "write", "args": object{"data": "x"}}}},
		"com.superlogical.terminal.download_begin": {{ID: "com.superlogical.terminal.download_begin/missing-file", Payload: object{"session_id": "$session", "block_id": "$block", "method": "download_begin", "args": object{"ref": "download:3f0e4a8e-7b7a-4c55-9a4c-1d1d1d1d1d1d", "path": "$home/nope.txt"}}}, {ID: "com.superlogical.terminal.download_begin/etag", Payload: object{"session_id": "$session", "block_id": "$block", "method": "download_begin", "args": object{"ref": "download:3f0e4a8e-7b7a-4c55-9a4c-1d1d1d1d1d1d", "path": "$file", "if_none_match": "etag"}}}},
		"com.superlogical.terminal.resize":         {{ID: "com.superlogical.terminal.resize/zero", Payload: object{"session_id": "$session", "block_id": "$block", "method": "resize", "args": object{"columns": 0, "rows": 0}}}, {ID: "com.superlogical.terminal.resize/cells", Payload: object{"session_id": "$session", "block_id": "$block", "method": "resize", "args": object{"columns": 80, "rows": 24, "cell_width_px": 10, "cell_height_px": 20}}}},
		"com.superlogical.onboarding.set_step":     {{ID: "com.superlogical.onboarding.set_step/bogus", Payload: object{"session_id": "$session", "block_id": "$onboarding", "method": "set_step", "args": object{"step": "bogus"}}}},
	}
	for _, bm := range bms {
		a, ok := argBases[bm.Invoke.Method]
		if !ok {
			skipped = append(skipped, bm.Invoke.Method+" (no base)")
			continue
		}
		out = append(out, blockCases(bm, a, blockExtras[bm.Invoke.Method])...)
	}
	return out, skipped
}
func describePayload(v any) string {
	b, _ := json.Marshal(v)
	if len(b) > 200 {
		b = b[:200]
	}
	return string(b)
}

var _ = fmt.Sprintf
