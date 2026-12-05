package config

import (
	"fmt"
	"slices"

	"github.com/lockwo/openrex/internal/hosts"
	lua "github.com/yuin/gopher-lua"
)

func (st *State) hostDiag(L *lua.LState, format string, a ...any) {
	src, _ := st.where(L)
	d := Diagnostic{Severity: "warning", Source: src, Message: fmt.Sprintf(format, a...)}
	st.Diagnostics = append(st.Diagnostics, d)
	st.HostDiagnostics = append(st.HostDiagnostics, d)
}

// hostOf reads a rex.host table, checking its members in Rex's order:
// unknown members, label, endpoint or endpoints, id, then icon. The label
// and endpoints are checked as a host record later, when the server lists
// its hosts.
func hostOf(t *lua.LTable) (Host, string) {
	var h Host
	var unknown []string
	t.ForEach(func(k, _ lua.LValue) {
		switch name := lua.LVAsString(k); {
		case k.Type() != lua.LTString:
			unknown = append(unknown, k.String())
		case name != "label" && name != "id" && name != "icon" && name != "endpoint" && name != "endpoints":
			unknown = append(unknown, name)
		}
	})
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return h, fmt.Sprintf("unknown member %q", unknown[0])
	}
	str := func(name string) (string, bool, string) {
		v := t.RawGetString(name)
		if v == lua.LNil {
			return "", false, ""
		}
		s, ok := v.(lua.LString)
		if !ok {
			return "", true, fmt.Sprintf("member %q must be a string, got %s", name, typeName(v))
		}
		return string(s), true, ""
	}
	label, set, problem := str("label")
	if problem != "" {
		return h, problem
	}
	if !set {
		return h, `member "label" is required`
	}
	h.Label = label
	single, list := t.RawGetString("endpoint"), t.RawGetString("endpoints")
	switch {
	case single != lua.LNil && list != lua.LNil:
		return h, `set "endpoint" or "endpoints", not both`
	case single != lua.LNil:
		e, _, problem := str("endpoint")
		if problem != "" {
			return h, problem
		}
		h.Endpoints = []string{e}
	case list == lua.LNil:
		return h, `member "endpoints" is required`
	default:
		items, ok := list.(*lua.LTable)
		if !ok {
			return h, fmt.Sprintf(`member "endpoints" must be a list of strings, got %s`, typeName(list))
		}
		// A list has the keys 1 to n and nothing else.
		n, top, named := 0, 0, false
		items.ForEach(func(k, _ lua.LValue) {
			n++
			if i, ok := k.(lua.LNumber); !ok || float64(i) != float64(int(i)) || int(i) < 1 {
				named = true
			} else {
				top = max(top, int(i))
			}
		})
		if named || top != n {
			return h, `member "endpoints" must be a list of strings, not a table with names`
		}
		if n == 0 {
			return h, `member "endpoints" is empty, but a host needs at least one endpoint`
		}
		for i := 1; i <= n; i++ {
			s, ok := items.RawGetInt(i).(lua.LString)
			if !ok {
				return h, fmt.Sprintf(`member "endpoints" item %d must be a string, got %s`, i, typeName(items.RawGetInt(i)))
			}
			h.Endpoints = append(h.Endpoints, string(s))
		}
	}
	id, set, problem := str("id")
	if problem != "" {
		return h, problem
	}
	if set {
		canonical, err := hosts.ParseID(id)
		if err != nil {
			return h, fmt.Sprintf(`member "id": %v`, err)
		}
		h.ID = canonical
	}
	icon, _, problem := str("icon")
	if problem != "" {
		return h, problem
	}
	h.Icon = icon
	return h, ""
}
