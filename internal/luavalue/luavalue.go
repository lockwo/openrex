// Package luavalue converts between Lua values and decoded JSON, the way the
// Rex Lua API passes tables to and from server calls.
package luavalue

import (
	"errors"
	"fmt"

	lua "github.com/yuin/gopher-lua"
)

// Object is a decoded JSON object.
type Object = map[string]any

// FromLua converts a Lua value to JSON data. A dense 1-based table is an
// array; any other table, including an empty one, is an object.
func FromLua(v lua.LValue, visiting map[*lua.LTable]bool) (any, error) {
	// A short acyclic Lua graph can expand exponentially as a JSON tree.
	remaining := 32 << 20
	return jsonValue(v, visiting, &remaining)
}

func jsonValue(v lua.LValue, visiting map[*lua.LTable]bool, remaining *int) (any, error) {
	switch v := v.(type) {
	case *lua.LNilType:
		return nil, nil
	case lua.LString:
		if len(v) > *remaining {
			return nil, errors.New("Lua value exceeds JSON size limit")
		}
		*remaining -= len(v)
		return string(v), nil
	case lua.LBool:
		return bool(v), nil
	case lua.LNumber:
		return float64(v), nil
	case *lua.LTable:
		if visiting[v] {
			return nil, errors.New("cyclic Lua table")
		}
		if len(visiting) >= 128 {
			return nil, errors.New("Lua table nesting exceeds 128")
		}
		visiting[v] = true
		defer delete(visiting, v)
		// A dense 1-based table encodes as an array. Every other table is
		// an object, with numeric keys spelled as they are in Lua.
		n, highest := 0, 0
		dense := true
		v.ForEach(func(k, _ lua.LValue) {
			n++
			i, ok := k.(lua.LNumber)
			if !ok || i < 1 || lua.LNumber(int(i)) != i {
				dense = false
				return
			}
			highest = max(highest, int(i))
		})
		// Charge for entries before allocating, including objects and boxed values.
		if n > *remaining/128 {
			return nil, errors.New("Lua value exceeds JSON size limit")
		}
		*remaining -= n * 128
		if n == 0 {
			if meta, ok := v.Metatable.(*lua.LTable); ok && meta.RawGetString("openrex_array") == lua.LTrue {
				return []any{}, nil
			}
			return Object{}, nil
		}
		if dense && n == highest {
			list := make([]any, n)
			for i := range list {
				item, err := jsonValue(v.RawGetInt(i+1), visiting, remaining)
				if err != nil {
					return nil, err
				}
				list[i] = item
			}
			return list, nil
		}
		obj := make(Object, n)
		var err error
		v.ForEach(func(k, val lua.LValue) {
			if err != nil {
				return
			}
			switch k.Type() {
			case lua.LTString, lua.LTNumber:
				key := k.String()
				if len(key) > *remaining {
					err = errors.New("Lua value exceeds JSON size limit")
					return
				}
				*remaining -= len(key)
				obj[key], err = jsonValue(val, visiting, remaining)
			default:
				err = fmt.Errorf("cannot encode %s as a JSON object key", k.Type())
			}
		})
		return obj, err
	default:
		return nil, fmt.Errorf("cannot encode Lua %s", v.Type())
	}
}

// ToLua converts decoded JSON to a Lua value. Arrays keep an array marker so
// an empty one converts back to [].
func ToLua(L *lua.LState, v any) lua.LValue {
	switch v := v.(type) {
	case nil:
		return lua.LNil
	case string:
		return lua.LString(v)
	case float64:
		return lua.LNumber(v)
	case bool:
		return lua.LBool(v)
	case Object:
		t := L.NewTable()
		for k, x := range v {
			t.RawSetString(k, ToLua(L, x))
		}
		return t
	case []any:
		t := L.NewTable()
		meta := L.NewTypeMetatable("openrex.array")
		meta.RawSetString("openrex_array", lua.LTrue)
		L.SetMetatable(t, meta)
		for _, x := range v {
			t.Append(ToLua(L, x))
		}
		return t
	default:
		panic("unexpected JSON type")
	}
}
