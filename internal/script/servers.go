package script

import (
	"github.com/lockwo/openrex/internal/config"
	"github.com/lockwo/openrex/internal/luavalue"
	"github.com/lockwo/openrex/internal/transport"
	lua "github.com/yuin/gopher-lua"
)

// Hosts lists the labels of the hosts this device knows, for rex.servers.
// main sets it.
var Hosts = func() []string { return nil }

// ReachHost finds the host labeled label for rex.server, returning how to
// connect to it. main sets it.
var ReachHost = func(label string) (func() (*transport.Server, Opener, error), bool) { return nil, false }

// sessionMethods are the session methods rex.session offers a script.
var sessionMethods = []string{"view", "list_blocks", "list_clients", "describe_block", "new_window", "new_split", "new_block", "new_layer", "close_window", "close_layer", "move_block", "swap_blocks", "detach_block", "float_block", "zoom_block", "resize_pane", "resize_layer", "set_layer_state", "raise_layer", "lower_layer", "move_window", "focus_block", "focus_window", "focus_direction", "focus_next_pane", "focus_previous_pane", "focus_next_window", "focus_previous_window", "set_label", "set_window_label", "set_block_label", "own_block", "disown_block", "attach", "detach", "help"}

// pushResult returns a call's result to Lua, or nil and its error.
func pushResult(L *lua.LState, out object, err error) int {
	if err != nil {
		L.Push(lua.LNil)
		L.Push(lua.LString(err.Error()))
		return 2
	}
	L.Push(luavalue.ToLua(L, out))
	return 1
}

// apiTable gives t the call, session and block functions, which call
// through c. With implicit, they fill in the session and block the script
// runs in. Arguments that are not a table go to the server as they are.
func apiTable(L *lua.LState, t *lua.LTable, c *client, implicit bool) {
	t.RawSetString("call", L.NewFunction(func(L *lua.LState) int {
		method := L.CheckString(1)
		args, err := config.CallArgs(L, 2)
		if err != nil {
			return pushResult(L, nil, err)
		}
		out, err := c.callValue(method, args)
		return pushResult(L, out, err)
	}))
	t.RawSetString("session", config.Namespace(L, sessionMethods, func(name string) *lua.LFunction {
		return L.NewFunction(func(L *lua.LState) int {
			args, err := config.CallArgs(L, 1)
			if err != nil {
				return pushResult(L, nil, err)
			}
			if a, ok := args.(object); ok && implicit && a["session_id"] == nil && c.session != "" {
				a["session_id"] = c.session
			}
			out, err := c.callValue("session."+name, args)
			return pushResult(L, out, err)
		})
	}))
	block := L.NewTable()
	t.RawSetString("block", block)
	block.RawSetString("call", L.NewFunction(func(L *lua.LState) int {
		creator, method := L.CheckString(1), L.CheckString(2)
		args, err := config.CallArgs(L, 3)
		if err != nil {
			return pushResult(L, nil, err)
		}
		req := object{"args": args}
		if implicit && c.session != "" {
			req["session_id"] = c.session
		}
		if implicit && c.block != "" {
			req["block_id"] = c.block
		}
		if a, ok := args.(object); ok {
			for _, k := range []string{"session_id", "block_id"} {
				if v, ok := a[k]; ok {
					req[k] = v
					delete(a, k)
				}
			}
		}
		out, err := c.callValue(creator+"."+method, req)
		return pushResult(L, out, err)
	}))
}

// installServers provides rex.servers, the hosts this device knows, and
// rex.server, which calls one of them.
func (r *runtime) installServers() {
	L, rex := r.L, r.rex
	rex.RawSetString("servers", L.NewFunction(func(L *lua.LState) int {
		list := L.NewTable()
		for _, label := range Hosts() {
			list.Append(lua.LString(label))
		}
		L.Push(list)
		return 1
	}))
	tables := map[string]*lua.LTable{}
	rex.RawSetString("server", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		if t := tables[name]; t != nil {
			L.Push(t)
			return 1
		}
		reach, ok := ReachHost(name)
		if !ok {
			L.RaiseError("rex.server: no host named %q: rex hosts lists the hosts this device knows", name)
		}
		c := &client{ctx: r.ctx, reach: reach}
		if r.remotes == nil {
			r.remotes = map[string]*client{}
		}
		r.remotes[name] = c
		t := L.NewTable()
		apiTable(L, t, c, false)
		tables[name] = t
		L.Push(t)
		return 1
	}))
}
