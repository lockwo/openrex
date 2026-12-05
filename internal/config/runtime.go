package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/luavalue"
	lua "github.com/yuin/gopher-lua"
)

// ActionTimeout limits one configuration file action, including the time it
// waits on other servers.
const ActionTimeout = 30 * time.Second

// ClientAction is an action the configuration file asked the client to
// perform with rex.client.queue.
type ClientAction struct {
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args,omitempty"`
}

// Run describes who an action runs for.
type Run struct {
	Session, Block, Client, Origin, Server string
	// Servers are the names of the other servers the client listed.
	Servers []string
	// Call makes an API call on server ("" is this server).
	Call func(ctx context.Context, server, method string, args any) (any, error)
	// Prompt asks the person for an answer, for rex.ui. It returns the
	// client's result, or a reason and detail when there is no answer.
	Prompt func(ctx context.Context, action string, p *Prompt, timeout time.Duration) (json.RawMessage, string, string)
}

type invocation struct {
	Run
	ctx    context.Context
	queue  []ClientAction
	depth  int
	action bool // Inside an action's run, where queue and prompts work.
	name   string
	// protected counts the pcall and xpcall calls in progress, where a
	// prompt can't pause the action.
	protected int
	// procs are the commands rex.exec.start started, stopped when the
	// action returns unless detached.
	procs []*startedProc
}

// ErrNotFound reports an action the file doesn't define.
var ErrNotFound = errors.New("not found")

// ErrReloaded reports an action whose file was reloaded while it ran.
var ErrReloaded = errors.New("the configuration file was reloaded while the action ran")

// Result is what an action returned and the client actions it queued.
type Result struct {
	Value   any
	Present bool
	Queue   []ClientAction
}

// FindAction returns the action the file defines with name.
func (st *State) FindAction(name string) *Action {
	if st == nil {
		return nil
	}
	for _, a := range st.Actions {
		if a.Name == name {
			return a
		}
	}
	return nil
}

// Invoke runs the action name with args.
func (st *State) Invoke(ctx context.Context, name string, args map[string]any, run Run) (Result, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || st.L == nil {
		return Result{}, ErrReloaded
	}
	a := st.FindAction(name)
	if a == nil {
		return Result{}, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, ActionTimeout)
	defer cancel()
	inv := &invocation{Run: run, ctx: ctx, action: true, name: name}
	st.run = inv
	defer func() { inv.drainProcs(st.L); st.run = nil; inv.stopProcs() }()
	L := st.L
	L.SetContext(ctx)
	defer L.RemoveContext()
	if args == nil {
		args = map[string]any{}
	}
	L.Push(a.run)
	L.Push(st.context(L, inv))
	L.Push(luavalue.ToLua(L, args))
	err := L.PCall(2, 1, nil)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return Result{}, context.DeadlineExceeded
		}
		if st.closed {
			return Result{}, ErrReloaded
		}
		return Result{}, errors.New(st.shorten(luaMessage(err)))
	}
	ret := L.Get(-1)
	L.Pop(1)
	res := Result{Queue: inv.queue}
	if res.Queue == nil {
		res.Queue = []ClientAction{}
	}
	if ret != lua.LNil && ret != lua.LTrue {
		v, err := luavalue.FromLua(ret, map[*lua.LTable]bool{})
		if err != nil {
			return Result{}, err
		}
		res.Value, res.Present = v, true
	}
	return res, nil
}

func (st *State) context(L *lua.LState, inv *invocation) *lua.LTable {
	t := L.NewTable()
	set := func(k, v string) {
		if v != "" {
			t.RawSetString(k, lua.LString(v))
		}
	}
	set("session_id", inv.Session)
	set("block_id", inv.Block)
	set("client_id", inv.Client)
	set("origin", inv.Origin)
	set("server", inv.Server)
	return t
}

func (st *State) noClient(method string) string {
	if st.mode == Check {
		return "script API invoker is not configured"
	}
	return fmt.Sprintf("the configuration file cannot call %s here: there is no client in scope", method)
}

// call makes an API call for the running action, or fails at load.
func (st *State) call(L *lua.LState, label, server, method string, args any) int {
	if st.run == nil || st.run.Call == nil {
		msg := st.noClient(method)
		st.diag(L, "warning", "%s: %s", label, msg)
		L.Push(lua.LNil)
		L.Push(lua.LString(msg))
		return 2
	}
	out, err := st.run.Call(st.run.ctx, server, method, args)
	if err != nil {
		L.Push(lua.LNil)
		L.Push(lua.LString(err.Error()))
		return 2
	}
	L.Push(luavalue.ToLua(L, out))
	return 1
}

// CallArgs reads an API call's arguments as Rex sends them: nothing as an
// empty object, a table as its JSON, and any other value as it is, for the
// server to refuse. A table JSON cannot hold is the call's error.
func CallArgs(L *lua.LState, pos int) (any, error) {
	v := L.Get(pos)
	if v == lua.LNil {
		return map[string]any{}, nil
	}
	x, err := luavalue.FromLua(v, map[*lua.LTable]bool{})
	if err != nil {
		return nil, errors.New(strings.TrimPrefix(jsonEncodeError(err), "rex.json.encode: "))
	}
	if list, ok := x.([]any); ok && len(list) == 0 {
		return map[string]any{}, nil
	}
	return x, nil
}

// failed returns nil and err's message to Lua.
func failed(L *lua.LState, err error) int {
	L.Push(lua.LNil)
	L.Push(lua.LString(err.Error()))
	return 2
}

// Namespace is a table of API functions, each made by fn when a script
// first looks it up, as Rex's rex.session is.
func Namespace(L *lua.LState, names []string, fn func(name string) *lua.LFunction) *lua.LTable {
	t, meta := L.NewTable(), L.NewTable()
	meta.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		name, ok := L.Get(2).(lua.LString)
		if !ok || !slices.Contains(names, string(name)) {
			L.Push(lua.LNil)
			return 1
		}
		f := fn(string(name))
		L.CheckTable(1).RawSetString(string(name), f)
		L.Push(f)
		return 1
	}))
	L.SetMetatable(t, meta)
	return t
}

var sessionMethods = strings.Fields("view list_blocks list_clients describe_block new_window new_split new_block new_layer close_window close_layer move_block swap_blocks detach_block float_block zoom_block resize_pane resize_layer set_layer_state raise_layer lower_layer move_window focus_block focus_window focus_direction focus_next_pane focus_previous_pane focus_next_window focus_previous_window set_label set_window_label set_block_label own_block disown_block help")

// apiTable builds the session, block and call functions for server ("" is
// this server). Calls through another server fill in no IDs.
func (st *State) apiTable(L *lua.LState, t *lua.LTable, server string) {
	prefix := "rex."
	if server != "" {
		prefix = "rex.server(" + fmt.Sprintf("%q", server) + ")."
	}
	t.RawSetString("call", L.NewFunction(func(L *lua.LState) int {
		method := L.CheckString(1)
		args, err := CallArgs(L, 2)
		if err != nil {
			return failed(L, err)
		}
		return st.call(L, prefix+"call", server, method, args)
	}))
	t.RawSetString("session", Namespace(L, sessionMethods, func(n string) *lua.LFunction {
		return L.NewFunction(func(L *lua.LState) int {
			args, err := CallArgs(L, 1)
			if err != nil {
				return failed(L, err)
			}
			if obj, ok := args.(map[string]any); ok && obj["session_id"] == nil && server == "" && st.run != nil && st.run.Session != "" {
				obj["session_id"] = st.run.Session
			}
			return st.call(L, prefix+"session."+n, server, "session."+n, args)
		})
	}))
	block := L.NewTable()
	t.RawSetString("block", block)
	block.RawSetString("call", L.NewFunction(func(L *lua.LState) int {
		creator, method := L.CheckString(1), L.CheckString(2)
		args, err := CallArgs(L, 3)
		if err != nil {
			return failed(L, err)
		}
		req := map[string]any{"args": args}
		if obj, ok := args.(map[string]any); ok {
			for _, k := range []string{"session_id", "block_id"} {
				if v, ok := obj[k]; ok {
					req[k] = v
					delete(obj, k)
				}
			}
		}
		if server == "" && st.run != nil {
			if _, ok := req["session_id"]; !ok && st.run.Session != "" {
				req["session_id"] = st.run.Session
			}
			if _, ok := req["block_id"]; !ok && st.run.Block != "" {
				req["block_id"] = st.run.Block
			}
		}
		return st.call(L, prefix+"block.call", server, creator+"."+method, req)
	}))
}

func (st *State) installRuntime(L *lua.LState, rex *lua.LTable) {
	st.apiTable(L, rex, "")
	rex.RawSetString("servers", L.NewFunction(func(L *lua.LState) int {
		list := L.NewTable()
		if st.run != nil {
			for _, s := range st.run.Servers {
				list.Append(lua.LString(s))
			}
		}
		L.Push(list)
		return 1
	}))
	rex.RawSetString("server", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		if st.loading {
			L.RaiseError("rex.server cannot be used while the file loads: it chooses the server for an API call, and API calls run from actions and key handlers after the file has loaded")
		}
		found := false
		if st.run != nil {
			for _, s := range st.run.Servers {
				found = found || s == name
			}
		}
		if !found {
			L.RaiseError("rex.server: no server named %q: the request being handled did not list one", name)
		}
		t := L.NewTable()
		st.apiTable(L, t, name)
		L.Push(t)
		return 1
	}))
	rex.RawSetString("invoke", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		args, _ := CallArgs(L, 2)
		fail := func(msg string) int {
			L.Push(lua.LNil)
			L.Push(lua.LString(msg))
			return 2
		}
		if st.loading {
			msg := fmt.Sprintf("cannot invoke %q while the file loads: actions run once it has loaded", name)
			st.diag(L, "warning", "rex.invoke: %s", msg)
			return fail(msg)
		}
		a := st.FindAction(name)
		if a == nil {
			return fail(fmt.Sprintf("the configuration file defines no action %q", name))
		}
		inv := st.run
		if inv == nil {
			return fail("nothing is being invoked")
		}
		if inv.depth >= 16 {
			return fail("actions can nest only 16 deep")
		}
		inv.depth++
		defer func() { inv.depth-- }()
		origin := inv.Origin
		inv.Origin = "script"
		defer func() { inv.Origin = origin }()
		action := inv.action
		inv.action = false
		defer func() { inv.action = action }()
		L.Push(a.run)
		L.Push(st.context(L, inv))
		L.Push(luavalue.ToLua(L, args))
		if err := L.PCall(2, 1, nil); err != nil {
			return fail(st.shorten(luaMessage(err)))
		}
		return 1
	}))
	client := L.NewTable()
	rex.RawSetString("client", client)
	client.RawSetString("queue", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		var raw json.RawMessage
		if v := L.Get(2); v != lua.LNil {
			var err error
			if raw, _, err = luaJSON(v); err != nil {
				L.ArgError(2, err.Error())
			}
		}
		if st.run == nil {
			L.RaiseError("rex.client.queue: no client in scope to perform %q: nothing is being invoked", name)
		}
		st.run.queue = append(st.run.queue, ClientAction{Action: name, Args: raw})
		return 0
	}))
	st.installUI(L, rex)
	st.installProtected(L)
	rex.RawSetString("log", L.NewFunction(func(L *lua.LState) int { return 0 }))
	InstallJSON(L, rex)
	InstallLayout(L, rex)
	st.installExec(L, rex)
}

// jsonEncodeError is rex.json.encode's message for a value JSON cannot hold.
func jsonEncodeError(err error) string {
	var unsupported *json.UnsupportedValueError
	msg := err.Error()
	switch {
	case errors.As(err, &unsupported):
		msg = "cannot encode infinity or NaN as JSON"
	case msg == "cyclic Lua table":
		msg = "cannot encode a table that contains itself"
	case strings.HasPrefix(msg, "cannot encode Lua "):
		msg += " as JSON"
	}
	return "rex.json.encode: " + msg
}

// InstallJSON provides rex.json, the same for init.lua and rex do.
func InstallJSON(L *lua.LState, rex *lua.LTable) {
	fail := func(L *lua.LState, msg string) int {
		L.Push(lua.LNil)
		L.Push(lua.LString(msg))
		return 2
	}
	j := L.NewTable()
	rex.RawSetString("json", j)
	j.RawSetString("encode", L.NewFunction(func(L *lua.LState) int {
		v, err := luavalue.FromLua(L.Get(1), map[*lua.LTable]bool{})
		if err != nil {
			return fail(L, jsonEncodeError(err))
		}
		var b []byte
		if opts, ok := L.Get(2).(*lua.LTable); ok && opts.RawGetString("indent") == lua.LTrue {
			b, err = json.MarshalIndent(v, "", "  ")
		} else {
			b, err = json.Marshal(v)
		}
		if err != nil {
			return fail(L, jsonEncodeError(err))
		}
		L.Push(lua.LString(b))
		return 1
	}))
	j.RawSetString("decode", L.NewFunction(func(L *lua.LState) int {
		text, ok := L.Get(1).(lua.LString)
		if !ok {
			return fail(L, fmt.Sprintf("rex.json.decode: text must be a string, got %s", L.Get(1).Type()))
		}
		var v any
		if err := json.Unmarshal([]byte(text), &v); err != nil {
			return fail(L, "rex.json.decode: text is not valid JSON")
		}
		L.Push(luavalue.ToLua(L, v))
		return 1
	}))
}

// InstallLayout provides rex.layout, the same for init.lua and rex do.
func InstallLayout(L *lua.LState, rex *lua.LTable) {
	layout := L.NewTable()
	rex.RawSetString("layout", layout)
	layout.RawSetString("block", L.NewFunction(func(L *lua.LState) int {
		t := L.NewTable()
		t.RawSetString("block", L.CheckTable(1))
		L.Push(t)
		return 1
	}))
	for _, direction := range []string{"horizontal", "vertical"} {
		layout.RawSetString(direction, L.NewFunction(func(L *lua.LState) int {
			s, t := L.NewTable(), L.NewTable()
			s.RawSetString("direction", lua.LString(direction))
			s.RawSetString("ratio", L.CheckNumber(1))
			s.RawSetString("before", L.CheckTable(2))
			s.RawSetString("after", L.CheckTable(3))
			t.RawSetString("split", s)
			L.Push(t)
			return 1
		}))
	}
}

// withContext is cmd bound to ctx, which stops it.
func withContext(ctx context.Context, cmd *exec.Cmd) *exec.Cmd {
	c := exec.CommandContext(ctx, cmd.Args[0], cmd.Args[1:]...)
	c.Path, c.Err, c.Dir, c.Env, c.Stdin = cmd.Path, cmd.Err, cmd.Dir, cmd.Env, cmd.Stdin
	return c
}

// execFailed returns a command's failure to Lua. While the file loads,
// Rex also warns about it.
func (st *State) execFailed(L *lua.LState, err error) int {
	if st.loading {
		st.diag(L, "warning", "rex.exec: %s", strings.TrimPrefix(err.Error(), "rex.exec: "))
	}
	return failed(L, err)
}

// installExec provides rex.exec, which runs a command to completion.
func (st *State) installExec(L *lua.LState, rex *lua.LTable) {
	execT := L.NewTable()
	run := L.NewFunction(func(L *lua.LState) int {
		o, err := CommandOptions(L, 1, false, func(format string, a ...any) { st.diag(L, "warning", format, a...) })
		if err != nil {
			return st.execFailed(L, err)
		}
		ctx := context.Background()
		if st.run != nil {
			ctx = st.run.ctx
		}
		cancel := context.CancelFunc(func() {})
		if o.Timeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, o.Timeout)
		}
		defer cancel()
		cmd := withContext(ctx, o.Cmd)
		var stdout, stderr bytes.Buffer
		if o.Stdout != lua.LFalse {
			cmd.Stdout = &stdout
		}
		if o.Stderr != lua.LFalse {
			cmd.Stderr = &stderr
		}
		if err := StartError(cmd, cmd.Start()); err != nil {
			return st.execFailed(L, err)
		}
		err = cmd.Wait()
		var exitErr *exec.ExitError
		if err != nil && !errors.As(err, &exitErr) {
			return failed(L, err)
		}
		res := L.NewTable()
		code := cmd.ProcessState.ExitCode()
		timedOut := ctx.Err() == context.DeadlineExceeded
		res.RawSetString("code", lua.LNumber(code))
		res.RawSetString("stdout", lua.LString(stdout.String()))
		res.RawSetString("stderr", lua.LString(stderr.String()))
		res.RawSetString("timed_out", lua.LBool(timedOut))
		res.RawSetString("ok", lua.LBool(code == 0 && !timedOut))
		L.Push(res)
		return 1
	})
	meta := L.NewTable()
	meta.RawSetString("__call", L.NewFunction(func(L *lua.LState) int {
		L.Remove(1)
		L.Insert(run, 1)
		L.Call(L.GetTop()-1, lua.MultRet)
		return L.GetTop()
	}))
	L.SetMetatable(execT, meta)
	execT.RawSetString("start", L.NewFunction(st.execStart))
	rex.RawSetString("exec", execT)
}
