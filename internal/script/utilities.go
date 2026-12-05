package script

import (
	"errors"
	"fmt"
	"strings"

	"github.com/lockwo/openrex/internal/config"
	"github.com/lockwo/openrex/internal/luavalue"
	lua "github.com/yuin/gopher-lua"
)

func (r *runtime) perform(action string, args object) (object, error) {
	if r.clientID == "" {
		return nil, errors.New("no client is targeted")
	}
	req := object{"client_id": r.clientID, "action": action, "origin": r.opts.origin}
	if args != nil {
		req["args"] = args
	}
	if r.client.session != "" {
		req["session_id"] = r.client.session
	}
	if r.client.block != "" {
		req["block_id"] = r.client.block
	}
	return r.client.call("client.perform", req)
}

func (r *runtime) installUtilities() {
	L, rex := r.L, r.rex
	config.InstallJSON(L, rex)
	config.InstallLayout(L, rex)
	rex.RawSetString("log", L.NewFunction(func(L *lua.LState) int {
		level, s := "info", L.CheckString(1)
		if L.GetTop() > 1 {
			level, s = s, L.CheckString(2)
			switch level {
			case "info", "debug", "warn", "error":
			default:
				L.RaiseError("rex.log: level must be debug, info, warn or error, got %q", level)
			}
		}
		fmt.Fprintf(r.stderr, "%s: %s\n", level, s)
		return 0
	}))
	clientAPI := L.NewTable()
	rex.RawSetString("client", clientAPI)
	clientAPI.RawSetString("queue", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		var params object
		if args := L.OptTable(2, nil); args != nil {
			v, err := luavalue.FromLua(args, map[*lua.LTable]bool{})
			var ok bool
			params, ok = v.(object)
			if err != nil || !ok {
				L.ArgError(2, "expected argument object")
			}
		}
		if _, err := r.perform(name, params); err != nil {
			L.RaiseError("rex.client.queue: %s", err)
		}
		return 0
	}))
	rex.RawSetString("invoke", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		args := L.OptTable(2, nil)
		if args == nil {
			args = L.NewTable()
		}
		if r.depth >= 16 {
			return luaError(L, errors.New("action nesting limit exceeded"))
		}
		if fn := r.decl.ActionFunc(name); fn != nil {
			r.depth++
			defer func() { r.depth-- }()
			origin := "script"
			if r.entryAction && r.depth == 1 {
				// An action sees cli as api, as configuration file actions do.
				origin = r.opts.origin
				if origin == "cli" {
					origin = "api"
				}
			}
			ctx := r.context(r.client.session, r.client.block, origin)
			if err := r.call(L, fn, 1, ctx, args); err != nil {
				if e, ok := err.(*lua.ApiError); ok && e.Object != nil {
					return luaError(L, errors.New(e.Object.String()))
				}
				return luaError(L, err)
			}
			return 1
		}
		v, err := luavalue.FromLua(args, map[*lua.LTable]bool{})
		if err != nil {
			return luaError(L, err)
		}
		params, ok := v.(object)
		if !ok {
			return luaError(L, errors.New("action arguments must be an object"))
		}
		sid, bid := r.client.session, r.client.block
		// The HTTP RPC exposes the block method directly, even without a native control connection.
		if method, ok := strings.CutPrefix(name, "com.superlogical.terminal."); ok {
			if sid != "" && bid == "" {
				view, err := r.client.call("session.view", object{"session_id": sid})
				if err != nil {
					return luaError(L, err)
				}
				windows, _ := view["windows"].([]any)
				for _, v := range windows {
					w, _ := v.(object)
					if w["window_id"] == view["active_window_id"] {
						bid, _ = w["focused_block_id"].(string)
						break
					}
				}
			}
			res, err := r.client.call("com.superlogical.terminal."+method, object{"session_id": sid, "block_id": bid, "args": params})
			if err != nil {
				return luaError(L, err)
			}
			L.Push(luavalue.ToLua(L, res))
			return 1
		}
		if r.entryAction && r.depth == 0 && strings.Contains(name, ".") {
			res, err := r.perform(name, params)
			if err != nil {
				return luaError(L, err)
			}
			L.Push(luavalue.ToLua(L, res["result"]))
			return 1
		}
		req := object{"action": name, "args": params, "origin": r.opts.origin}
		if sid != "" {
			req["session_id"] = sid
		}
		if bid != "" {
			req["block_id"] = bid
		}
		res, err := r.client.call("client.action", req)
		if err != nil {
			return luaError(L, err)
		}
		queued, _ := res["client_actions"].([]any)
		for _, entry := range queued {
			item, _ := entry.(object)
			action, ok := item["action"].(string)
			if !ok {
				return luaError(L, errors.New("invalid queued client action"))
			}
			params, _ := item["args"].(object)
			if _, err := r.perform(action, params); err != nil {
				return luaError(L, err)
			}
		}
		L.Push(luavalue.ToLua(L, res["result"]))
		return 1
	}))
}
