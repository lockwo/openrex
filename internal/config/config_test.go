package config

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Spellings and messages below are what Rex 1.0.0 (build 2275) reports.

func TestKeySpelling(t *testing.T) {
	for in, want := range map[string]string{
		"Cmd+Shift+D": "shift+cmd+d", "command+option+control+shift+a": "ctrl+alt+shift+cmd+a",
		"cmd+ctrl+a": "ctrl+cmd+a", "escape": "esc", "plus": "+", "cmd++": "cmd++", "bracketleft": "[",
		"cmd+[keya]": "cmd+[KeyA]", "F5": "f5", "f25": "f25", " cmd+a": "cmd+a", "cmd + a": "cmd+a", ">": ">",
	} {
		if got, err := ParseKey(in); err != nil || got != want {
			t.Errorf("ParseKey(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for in, want := range map[string]string{
		"return": `unknown key "return"`, "fn+a": `unknown key "fn"`, "cmd+shift": `key binding "cmd+shift" is missing a key`,
		"cmd+": `invalid key binding "cmd+"`, "cmd+a+b": `key binding "cmd+a+b" has multiple keys`, "f26": `unknown key "f26"`,
		"[Fn]": `unknown physical key "[Fn]"`, "[KeyA": `invalid physical key "[KeyA"`, "!": `unknown key "!"`,
	} {
		if _, err := ParseKey(in); err == nil || err.Error() != want {
			t.Errorf("ParseKey(%q) error = %v; want %s", in, err, want)
		}
	}
	for in, want := range map[string]string{
		"resize/": `"resize/" names mode "resize" but no key after the slash`, "ctrl+b>": `key sequence "ctrl+b>" has an empty key`,
		"Bad/x":  `mode name "Bad" may contain only lowercase letters, digits, underscores and hyphens`,
		"root/x": `mode name "root" is reserved for bindings outside every mode`, "a/b/c": `unknown key "b/c"`,
	} {
		if _, _, err := ParseBinding(in); err == nil || err.Error() != want {
			t.Errorf("ParseBinding(%q) error = %v; want %s", in, err, want)
		}
	}
	if mode, keys, err := ParseBinding("resize/ctrl+b>c"); err != nil || mode != "resize" || JoinKeys(keys) != "ctrl+b c" {
		t.Errorf("ParseBinding(resize/ctrl+b>c) = %q %v %v", mode, keys, err)
	}
}

func load(t *testing.T, src string) *State {
	t.Helper()
	path := filepath.Join(t.TempDir(), "init.lua")
	if err := os.WriteFile(path, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	st := Load(path, Server)
	t.Cleanup(st.Close)
	return st
}

func diagnosticLines(ds []Diagnostic) string {
	var b strings.Builder
	for _, d := range ds {
		b.WriteString(d.Severity + " " + d.Source + ": " + d.Message + "\n")
	}
	return b.String()
}

func TestLoadSkipsBadCallsAndKeepsGoing(t *testing.T) {
	st := load(t, `rex.bind("cmd+d", "pane.split", { direction = "right" })
rex.bind({ "cmd+k" }, "pane.split")
rex.bind("ctrl+b>c", "window.new")
rex.action{ name = "Bad-Name", title = "x", run = function() end }
rex.action{ name = "ok", run = function() end }
rex.mode("resize", { exclusive = "yes" })
rex.bind("resize/q", function() end)
rex.set("foo.bar", 1)
rex.host{ label = "x" }
rex.unbind("cmd+f", 5)
local v, e = rex.call("session.list")
rex.action{ name = "a1", title = "A", run = function() end, args = { x = "strin" } }
`)
	want := `error init.lua:2: rex.bind: expected a string, got table
error init.lua:4: rex.action: action name "Bad-Name" must match [a-z0-9_]+
error init.lua:5: rex.action: field "title" is required
error init.lua:6: rex.mode: option "exclusive" must be a boolean, got string
error init.lua:7: rex.bind: "resize/q" binds a function, but a binding in a mode can only bind an action by name, so define one with rex.action and bind that
warning init.lua:8: rex.set: this version of Rex does not know the setting "foo.bar", so this line has no effect
warning init.lua:9: rex.host: member "endpoints" is required, so this host is ignored
error init.lua:10: rex.unbind: expected an action name or function, got number
warning init.lua:11: rex.call: the configuration file cannot call session.list here: there is no client in scope
error init.lua:12: rex.action: field "args": unknown shorthand type "strin" for "x"
`
	if got := diagnosticLines(st.Diagnostics); got != want {
		t.Errorf("diagnostics:\n%s\nwant:\n%s", got, want)
	}
	if len(st.Layer.Bindings) != 2 || st.Failed {
		t.Errorf("bindings %d, failed %v", len(st.Layer.Bindings), st.Failed)
	}
}

func TestLoadStopsAtRaisedErrors(t *testing.T) {
	st := load(t, "rex.bind(\"cmd+e\", \"x\")\nsyntax error here\n")
	if !st.Failed || diagnosticLines(st.Diagnostics) != "error init.lua:2: parse error near 'error'\n" {
		t.Errorf("failed %v, %q", st.Failed, diagnosticLines(st.Diagnostics))
	}
	st = load(t, "rex.bind(\"cmd+e\", \"x\")\nerror(\"boom\")\n")
	if !st.Failed || diagnosticLines(st.Diagnostics) != "error init.lua:2: boom\n" || len(st.Layer.Bindings) != 1 {
		t.Errorf("failed %v, %q", st.Failed, diagnosticLines(st.Diagnostics))
	}
}

func TestMissingFileLoadsEmpty(t *testing.T) {
	st := Load(filepath.Join(t.TempDir(), "init.lua"), Server)
	if st.Exists || st.Failed || st.Hash != "" || len(st.Diagnostics) != 0 {
		t.Errorf("%+v", st)
	}
}

func resolve(t *testing.T, file *State, req string) Keymap {
	t.Helper()
	var r KeymapRequest
	if err := json.Unmarshal([]byte(req), &r); err != nil {
		t.Fatal(err)
	}
	server := ServerActions{Blocks: []Action{{Name: "com.superlogical.terminal.write", Kind: "block", Args: json.RawMessage(`{"type":"object","properties":{"data":{"type":"string"}},"required":["data"],"additionalProperties":false}`)}}}
	for _, a := range file.Actions {
		server.Config = append(server.Config, *a)
	}
	km, err := Resolve(r, file, nil, server)
	if err != nil {
		t.Fatal(err)
	}
	return km
}

func bindingLines(bs []Binding) string {
	var b strings.Builder
	for _, x := range bs {
		key := JoinKeys(x.Keys)
		if x.Mode != "" {
			key = x.Mode + "/" + key
		}
		b.WriteString(key + " " + x.Action + " " + string(x.Args) + " " + x.Source + "\n")
	}
	return b.String()
}

func TestResolveStacksLayers(t *testing.T) {
	file := load(t, `rex.bind("cmd+e", "pane.split", { direction = "down" })
rex.action{ name = "dev_layout", title = "Dev", args = { branch = "string", n = "integer?" }, run = function() end }
rex.unbind("cmd+d")
rex.bind("ctrl+b>c", "pane.split")
rex.bind("cmd+g", "dev_layout", { branch = 3 })
rex.bind("cmd+h", "com.superlogical.terminal.write", { more = 1 })
rex.bind("ctrl+g", function(ctx, ev) return true end)
rex.mode("resize", { exclusive = true })
rex.bind("resize/left", "pane.resize", { direction = "left" })
rex.unbind("resize/escape")
`)
	req := `{"actions":[{"name":"pane.split"},{"name":"pane.zoom"},{"name":"pane.close"},{"name":"client.mode.enter"}],
 "defaults":[{"name":"default","bindings":[{"keys":["cmd+d"],"action":"pane.split","args":{"direction":"right"}},{"keys":["cmd+w"],"action":"pane.close"},{"keys":["cmd+e"],"action":"pane.zoom"},{"keys":["ctrl+b"],"action":"pane.zoom"},{"keys":["cmd+Q"],"action":"pane.zoom"},{"keys":["cmd+wat"],"action":"pane.zoom"}]}],
 "overrides":[{"name":"settings","bindings":[{"keys":["cmd+w"],"action":"pane.split"},{"keys":["cmd+y"],"action":"nope.action"},{"keys":["cmd+m"],"action":"client.mode.enter","args":{"name":"zzz"}}],"removals":[{"keys":["cmd+x"]}]}]}`
	km := resolve(t, file, req)
	wantBindings := `cmd+m client.mode.enter {"name":"zzz"} settings
cmd+y nope.action  settings
cmd+w pane.split  settings
resize/left pane.resize {"direction":"left"} init.lua:9
ctrl+g client.key.forward  init.lua:7
cmd+h com.superlogical.terminal.write {"more":1} init.lua:6
cmd+g dev_layout {"branch":3} init.lua:5
ctrl+b c pane.split  init.lua:4
cmd+e pane.split {"direction":"down"} init.lua:1
cmd+wat pane.zoom  default
cmd+q pane.zoom  default
ctrl+b pane.zoom  default
cmd+e pane.zoom  default
cmd+w pane.close  default
`
	if got := bindingLines(km.Bindings); got != wantBindings {
		t.Errorf("bindings:\n%s\nwant:\n%s", got, wantBindings)
	}
	wantDiags := `warning init.lua:5: arguments for "dev_layout": "branch" must be string, not integer
warning init.lua:6: arguments for "com.superlogical.terminal.write": missing required property "data"
warning init.lua:9: unknown action "pane.resize"
warning settings: nothing is bound to "cmd+x"
warning settings: unknown action "nope.action"
warning settings: mode "zzz" is not defined
warning default: "ctrl+b" (default) cannot fire, because key sequence "ctrl+b c" is bound above it (init.lua:4)
`
	if got := diagnosticLines(km.Diagnostics); got != wantDiags {
		t.Errorf("diagnostics:\n%s\nwant:\n%s", got, wantDiags)
	}
	if len(km.Modes) != 1 || km.Modes[0].Name != "resize" || !km.Modes[0].Exclusive || JoinKeys(km.Modes[0].Blocked[0]) != "esc" {
		t.Errorf("modes %+v", km.Modes)
	}
	// Without actions in the request, nothing is checked against a client.
	km = resolve(t, file, `{}`)
	if got := diagnosticLines(km.Diagnostics); got != "warning init.lua:3: nothing is bound to \"cmd+d\"\n" {
		t.Errorf("empty request diagnostics: %q", got)
	}
}

func TestResolveRejectsBadLayers(t *testing.T) {
	file := load(t, "")
	for req, want := range map[string]string{
		`{"defaults":[{"name":"a:b"}]}`:                                                `defaults[0]: layer name "a:b" contains a colon, which is reserved for the "file:line" of a configuration`,
		`{"defaults":[{"name":""}]}`:                                                   `defaults[0]: a layer needs a name, which is what its bindings report as their source`,
		`{"defaults":[{"name":"a"}],"overrides":[{"name":"a"}]}`:                       `overrides[0]: layer name "a" is used by another layer of this request`,
		`{"defaults":[{"name":"a","removals":[{"keys":[],"mode":"m","action":"y"}]}]}`: `defaults[0] (a): removals[0]: a removal with no keys removes mode "m" and cannot name action "y"`,
	} {
		var r KeymapRequest
		_ = json.Unmarshal([]byte(req), &r)
		if _, err := Resolve(r, file, nil, ServerActions{}); err == nil || err.Error() != want {
			t.Errorf("%s: %v", req, err)
		}
	}
}

func TestSequenceConflicts(t *testing.T) {
	file := load(t, `rex.bind("cmd+k", "pane.zoom")
rex.bind("cmd+k>s", "pane.zoom")
rex.bind("cmd+j>s", "pane.zoom")
rex.bind("cmd+j", "pane.zoom")
`)
	want := `warning init.lua:3: key sequence "cmd+j s" (init.lua:3) cannot start, because "cmd+j" is bound to "pane.zoom" above it (init.lua:4)
warning init.lua:1: "cmd+k" (init.lua:1) cannot fire, because key sequence "cmd+k s" is bound above it (init.lua:2)
`
	if got := diagnosticLines(resolve(t, file, `{}`).Diagnostics); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestInvokeActions(t *testing.T) {
	st := load(t, `rex.action{ name = "dev", title = "Dev", run = function(ctx, args)
  rex.client.queue("pane.zoom", { x = 1 })
  local v, e = rex.session.view{}
  return { origin = ctx.origin, session = ctx.session_id, branch = args.branch, view = v }
end }
rex.action{ name = "boom", title = "Boom", run = function() error("kaboom") end }
rex.action{ name = "yes", title = "Yes", run = function() return true end }
`)
	var called string
	run := Run{Session: "session:s", Origin: "key", Call: func(_ context.Context, server, method string, args any) (any, error) {
		called = method + " " + args.(map[string]any)["session_id"].(string)
		return map[string]any{"revision": 1.0}, nil
	}}
	res, err := st.Invoke(context.Background(), "dev", map[string]any{"branch": "main"}, run)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(res.Value)
	if string(got) != `{"branch":"main","origin":"key","session":"session:s","view":{"revision":1}}` || called != "session.view session:s" {
		t.Errorf("result %s, called %q", got, called)
	}
	if len(res.Queue) != 1 || res.Queue[0].Action != "pane.zoom" || string(res.Queue[0].Args) != `{"x":1}` {
		t.Errorf("queue %+v", res.Queue)
	}
	if _, err := st.Invoke(context.Background(), "boom", nil, run); err == nil || err.Error() != "init.lua:6: kaboom" {
		t.Errorf("error %v", err)
	}
	if res, err := st.Invoke(context.Background(), "yes", nil, run); err != nil || res.Present {
		t.Errorf("true is no result: %+v %v", res, err)
	}
}

func TestScriptsBindFunctions(t *testing.T) {
	st, err := LoadScripts([]Script{{Name: "s.lua", Source: "rex.bind(\"ctrl+g\", function() return true end)\nrex.bind(\"ctrl+hoem\",\"pane.zoom\")\nrex.bind(\"ctrl+x>y\", function() end)"}})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if strings.Join(st.FunctionKeys, ",") != "ctrl+g" || diagnosticLines(st.Diagnostics) != "error s.lua:2: unknown key \"hoem\"\n" {
		t.Errorf("keys %v, %q", st.FunctionKeys, diagnosticLines(st.Diagnostics))
	}
	if _, err := LoadScripts([]Script{{Source: "syntax error"}}); err == nil || !strings.Contains(err.Error(), "<string> line:1(column:12) near 'error'") {
		t.Errorf("syntax error: %v", err)
	}
}

func TestPromptAnswers(t *testing.T) {
	st := load(t, `rex.action{ name = "ask", title = "Ask", run = function() local v, why, detail = rex.ui.pick{ title = "Fruit", items = { "Apple", { id = "b", title = "Banana" } }, multiple = true, timeout = 2 } return { v = v, why = why } end }
rex.action{ name = "guarded", title = "G", run = function() return { pcall(rex.ui.input, { title = "x" }) } end }
rex.action{ name = "bad", title = "B", run = function() return rex.ui.pick{ title = "x", items = { "a", "a" } } end }`)
	var asked *Prompt
	var gotTimeout time.Duration
	run := Run{Prompt: func(_ context.Context, action string, p *Prompt, timeout time.Duration) (json.RawMessage, string, string) {
		asked, gotTimeout = p, timeout
		return json.RawMessage(`{"ids":["Apple","b"]}`), "", ""
	}}
	res, err := st.Invoke(context.Background(), "ask", nil, run)
	got, _ := json.Marshal(res.Value)
	if err != nil || string(got) != `{"v":["Apple","b"]}` || gotTimeout != 2*time.Second {
		t.Fatalf("%s %v %v", got, err, gotTimeout)
	}
	p, _ := json.Marshal(asked)
	if string(p) != `{"kind":"pick","title":"Fruit","multiple":true,"items":[{"id":"Apple","title":"Apple"},{"id":"b","title":"Banana"}]}` {
		t.Errorf("prompt %s", p)
	}
	for raw, want := range map[string]string{`{"ids":["zzz"]}`: `the prompt has no item with the id "zzz"`, `{"text":"x"}`: "the prompt doesn't take typed text", `{"cancelled":true}`: "", `{"ids":["b"]}`: ""} {
		if why := asked.Accept(json.RawMessage(raw)); why != want {
			t.Errorf("Accept(%s) = %q", raw, why)
		}
	}
	res, _ = st.Invoke(context.Background(), "guarded", nil, run)
	if got, _ := json.Marshal(res.Value); !strings.Contains(string(got), `"3":"failed"`) {
		t.Errorf("a prompt inside pcall must fail without asking: %s", got)
	}
	if _, err := st.Invoke(context.Background(), "bad", nil, run); err == nil || !strings.Contains(err.Error(), `rex.ui.pick: items[2] has the id "a", which an earlier item has too`) {
		t.Errorf("duplicate ids: %v", err)
	}
}

func TestKeyFunctions(t *testing.T) {
	st := load(t, `rex.bind("ctrl+g", function(ctx, ev) return ev.keybinding == "ctrl+g" and ctx.block_id == "block:b" end)
rex.bind("ctrl+x>ctrl+s", function(ctx, ev) return ev.prefix[1] == "ctrl+x" end)`)
	run := Run{Session: "session:s", Block: "block:b"}
	ev := map[string]any{"keybinding": "ctrl+g"}
	if ok, err := st.DispatchKey(context.Background(), nil, []string{"ctrl+g", "ctrl+[KeyG]"}, ev, run); !ok || err != nil {
		t.Errorf("ctrl+g: %v %v", ok, err)
	}
	if ok, _ := st.DispatchKey(context.Background(), nil, []string{"ctrl+s"}, map[string]any{}, run); ok {
		t.Error("a key alone must not reach a sequence's function")
	}
	if ok, _ := st.DispatchKey(context.Background(), []string{"ctrl+x"}, []string{"ctrl+s"}, map[string]any{"prefix": []any{"ctrl+x"}}, run); !ok {
		t.Error("ctrl+x ctrl+s")
	}
}

func TestStreamingCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("streams through /bin/sh and cat, which Windows does not have")
	}
	st := load(t, `rex.action{ name = "ex", title = "Ex", run = function()
  local out = {}
  local h = rex.exec.start({ "/bin/sh", "-c", "echo a; cat" }, { stdin = true, stdout = function(s) out[#out+1] = s end })
  h:write("in\n"); h:close_stdin()
  local r = h:wait(5)
  return { out = table.concat(out), code = r.code, running = h:running() }
end }`)
	res, err := st.Invoke(context.Background(), "ex", nil, Run{})
	got, _ := json.Marshal(res.Value)
	if err != nil || string(got) != `{"code":0,"out":"a\nin\n","running":false}` {
		t.Errorf("exec.start: %s %v", got, err)
	}
}
