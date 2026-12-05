package config

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/luavalue"
	lua "github.com/yuin/gopher-lua"
)

// KeyTimeout limits a Lua function bound to a key.
const KeyTimeout = 5 * time.Second

// HasKeyFunction reports a function bound to exactly prefix and then one of
// spellings.
func (st *State) HasKeyFunction(prefix, spellings []string) bool {
	return st != nil && st.keyFunctions(prefix, spellings) != nil
}

func (st *State) keyFunctions(prefix, spellings []string) []*lua.LFunction {
	var fns []*lua.LFunction
	for i := len(st.keyFns) - 1; i >= 0; i-- {
		b := st.keyFns[i]
		if len(b.Keys) != len(prefix)+1 || !slicesEqual(b.Keys[:len(prefix)], prefix) {
			continue
		}
		for _, k := range spellings {
			if b.Keys[len(prefix)] == k {
				fns = append(fns, b.fn)
				break
			}
		}
	}
	return fns
}

// DispatchKey runs the functions bound to the key, newest first, until one
// returns true. ev is the key event the functions receive.
func (st *State) DispatchKey(ctx context.Context, prefix, spellings []string, ev map[string]any, run Run) (bool, error) {
	if st == nil {
		return false, nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || st.L == nil {
		return false, nil
	}
	fns := st.keyFunctions(prefix, spellings)
	if len(fns) == 0 {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, KeyTimeout)
	defer cancel()
	inv := &invocation{Run: run, ctx: ctx}
	st.run = inv
	defer func() { inv.drainProcs(st.L); st.run = nil; inv.stopProcs() }()
	L := st.L
	L.SetContext(ctx)
	defer L.RemoveContext()
	for _, fn := range fns {
		t := L.NewTable()
		for k, v := range map[string]string{"session_id": run.Session, "block_id": run.Block} {
			if v != "" {
				t.RawSetString(k, lua.LString(v))
			}
		}
		L.Push(fn)
		L.Push(t)
		L.Push(luavalue.ToLua(L, ev))
		if err := L.PCall(2, 1, nil); err != nil {
			if ctx.Err() == context.DeadlineExceeded {
				return false, errors.New("the Lua function bound to " + strings.Join(append(append([]string{}, prefix...), spellings[0]), " ") + " ran longer than 5s")
			}
			return false, err
		}
		ret := L.Get(-1)
		L.Pop(1)
		if ret == lua.LTrue {
			return true, nil
		}
	}
	return false, nil
}
