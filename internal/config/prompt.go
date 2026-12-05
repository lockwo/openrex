package config

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// Prompt is a question rex.ui puts to the person, as client_prompt_requested
// carries it.
type Prompt struct {
	Kind        string       `json:"kind"`
	Title       string       `json:"title"`
	Placeholder string       `json:"placeholder,omitempty"`
	Value       string       `json:"value,omitempty"`
	Confirm     string       `json:"confirm,omitempty"`
	Multiple    bool         `json:"multiple,omitempty"`
	AllowOther  bool         `json:"allow_other,omitempty"`
	Items       []PromptItem `json:"items,omitempty"`
}

// PromptItem is one choice of a pick prompt.
type PromptItem struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	Icon     string `json:"icon,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Selected bool   `json:"selected,omitempty"`
}

// Accept checks a client's answer to the prompt, returning why it can't be
// taken, or "" when it can.
func (p *Prompt) Accept(raw json.RawMessage) string {
	var r struct {
		Text      *string   `json:"text"`
		IDs       *[]string `json:"ids"`
		Cancelled bool      `json:"cancelled"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "the result must be an object with text, ids, or cancelled"
	}
	set := 0
	for _, b := range []bool{r.Text != nil, r.IDs != nil, r.Cancelled} {
		if b {
			set++
		}
	}
	switch {
	case set != 1:
		return "the result must set exactly one of text, ids, and cancelled"
	case r.Cancelled:
		return ""
	case p.Kind == "input":
		if r.Text == nil {
			return "an input prompt takes text, not ids"
		}
		return ""
	case r.Text != nil:
		if !p.AllowOther {
			return "the prompt doesn't take typed text"
		}
		return ""
	}
	if len(*r.IDs) == 0 || !p.Multiple && len(*r.IDs) != 1 {
		return "the prompt takes exactly one id"
	}
	for _, id := range *r.IDs {
		if !slices.ContainsFunc(p.Items, func(it PromptItem) bool { return it.ID == id }) {
			return fmt.Sprintf("the prompt has no item with the id %q", id)
		}
	}
	return ""
}

const notHere = "a prompt can only be shown from the body of an action, not from a function bound directly to a key, an event handler, pcall, xpcall, rex.invoke or a callback such as a table.sort comparator. To prompt from a key, define rex.action{ name = \"x\", run = ... } and bind it with rex.bind(key, \"x\")"

// luaStringField reads a string option, which Lua converts from a number.
func luaStringField(L *lua.LState, fn string, t *lua.LTable, field string) string {
	switch v := t.RawGetString(field).(type) {
	case *lua.LNilType:
		return ""
	case lua.LString:
		return string(v)
	case lua.LNumber:
		return v.String()
	default:
		L.RaiseError("rex.ui.%s: %s must be a string, got %s", fn, field, typeName(v))
	}
	return ""
}

var promptOptions = map[string][]string{
	"input": {"title", "placeholder", "value", "confirm", "timeout"},
	"pick":  {"title", "placeholder", "value", "confirm", "timeout", "multiple", "allow_other", "items"},
}

// pickIcons are the icons a pick item may show, as Rex 1.0.1 lists them.
var pickIcons = []string{"document", "folder", "branch", "terminal", "code", "server", "database", "package", "globe", "link", "person", "tag", "clock", "star", "gear", "plus"}

// readPrompt reads rex.ui.input's or rex.ui.pick's options. A mistake in them
// raises an error, and an option Rex doesn't know is warned about.
func (st *State) readPrompt(L *lua.LState, fn string) (*Prompt, time.Duration) {
	t, ok := L.Get(1).(*lua.LTable)
	if !ok {
		L.RaiseError("rex.ui.%s: expected a table of options, got %s", fn, typeName(L.Get(1)))
	}
	var unknown []string
	t.ForEach(func(k, _ lua.LValue) {
		if !slices.Contains(promptOptions[fn], k.String()) {
			unknown = append(unknown, k.String())
		}
	})
	slices.Sort(unknown)
	for _, k := range unknown {
		st.diag(L, "warning", "rex.ui.%s: option %q is not supported by this version of Rex and was ignored", fn, k)
	}
	p := &Prompt{Kind: fn, Title: luaStringField(L, fn, t, "title")}
	if p.Title == "" {
		L.RaiseError("rex.ui.%s: title is required", fn)
	}
	p.Placeholder = luaStringField(L, fn, t, "placeholder")
	p.Value = luaStringField(L, fn, t, "value")
	p.Confirm = luaStringField(L, fn, t, "confirm")
	timeout := 300 * time.Second
	if v := t.RawGetString("timeout"); v != lua.LNil {
		n, ok := v.(lua.LNumber)
		if !ok {
			L.RaiseError("rex.ui.%s: timeout must be a number, got %s", fn, typeName(v))
		}
		if !(n > 0) {
			L.RaiseError("rex.ui.%s: timeout must be a number of seconds more than zero, got %s", fn, LuaNumber(float64(n)))
		}
		timeout = min(time.Duration(float64(n)*float64(time.Second)), time.Hour)
	}
	if fn != "pick" {
		return p, timeout
	}
	flag := func(name string) bool {
		switch v := t.RawGetString(name).(type) {
		case *lua.LNilType:
			return false
		case lua.LBool:
			return bool(v)
		default:
			L.RaiseError("rex.ui.pick: %s must be true or false, got %s", name, typeName(v))
		}
		return false
	}
	p.Multiple = flag("multiple")
	p.AllowOther = flag("allow_other")
	items, ok := t.RawGetString("items").(*lua.LTable)
	if !ok {
		L.RaiseError("rex.ui.pick: items must be a list, got %s", typeName(t.RawGetString("items")))
	}
	n := items.Len()
	var named []string
	items.ForEach(func(k, _ lua.LValue) {
		if i, ok := k.(lua.LNumber); !ok || float64(i) != float64(int(i)) || int(i) < 1 || int(i) > n {
			named = append(named, k.String())
		}
	})
	if len(named) > 0 {
		slices.Sort(named)
		L.RaiseError("rex.ui.pick: items must be a list, but it has the key %q", named[0])
	}
	if n > 2000 {
		L.RaiseError("rex.ui.pick: items has %d entries, and the most is 2000", n)
	}
	seen := map[string]bool{}
	for i := 1; i <= n; i++ {
		var it PromptItem
		switch v := items.RawGetInt(i).(type) {
		case lua.LString:
			it = PromptItem{ID: string(v), Title: string(v)}
		case *lua.LTable:
			var unknown []string
			v.ForEach(func(k, _ lua.LValue) {
				if !slices.Contains([]string{"id", "title", "subtitle", "icon", "detail", "selected"}, k.String()) {
					unknown = append(unknown, k.String())
				}
			})
			slices.Sort(unknown)
			for _, k := range unknown {
				st.diag(L, "warning", "rex.ui.pick: item field %q is not supported by this version of Rex and was ignored", k)
			}
			item := fmt.Sprintf("pick: items[%d]", i)
			it.ID = luaStringField(L, item, v, "id")
			if it.ID == "" {
				L.RaiseError("rex.ui.pick: items[%d]: id is required", i)
			}
			it.Title = luaStringField(L, item, v, "title")
			if it.Title == "" {
				it.Title = it.ID
			}
			it.Subtitle = luaStringField(L, item, v, "subtitle")
			it.Icon = luaStringField(L, item, v, "icon")
			if it.Icon != "" && !slices.Contains(pickIcons, it.Icon) {
				st.diag(L, "warning", "rex.ui.pick: items[%d]: icon %q is not one Rex has and was ignored", i, it.Icon)
				it.Icon = ""
			}
			it.Detail = luaStringField(L, item, v, "detail")
			it.Selected = lua.LVAsBool(v.RawGetString("selected"))
		default:
			L.RaiseError("rex.ui.pick: items[%d] must be a table or a string, got %s", i, typeName(v))
		}
		if seen[it.ID] {
			L.RaiseError("rex.ui.pick: items[%d] has the id %q, which an earlier item has too", i, it.ID)
		}
		seen[it.ID] = true
		p.Items = append(p.Items, it)
	}
	return p, timeout
}

func (st *State) installUI(L *lua.LState, rex *lua.LTable) {
	ui := L.NewTable()
	rex.RawSetString("ui", ui)
	for _, name := range []string{"input", "pick"} {
		ui.RawSetString(name, L.NewFunction(func(L *lua.LState) int {
			noAnswer := func(reason, detail string) int {
				L.Push(lua.LNil)
				L.Push(lua.LString(reason))
				if detail == "" {
					return 2
				}
				L.Push(lua.LString(detail))
				return 3
			}
			p, timeout := st.readPrompt(L, name)
			switch {
			case st.mode == Check:
				if st.loading {
					st.diag(L, "warning", "rex.ui.%s: unsupported", name)
				}
				return noAnswer("unsupported", "")
			case st.mode == Do:
				// A rex do script has no client to ask.
				L.Push(lua.LNil)
				L.Push(lua.LString("unsupported"))
				L.Push(lua.LNil)
				return 3
			case st.loading:
				st.diag(L, "warning", "rex.ui.%s: %s", name, notHere)
				return noAnswer("failed", "rex.ui."+name+": "+notHere)
			}
			inv := st.run
			if inv == nil || !inv.action || inv.protected > 0 || inv.Prompt == nil {
				return noAnswer("failed", "rex.ui."+name+": "+notHere)
			}
			raw, reason, detail := inv.Prompt(inv.ctx, inv.name, p, timeout)
			if raw == nil {
				return noAnswer(reason, detail)
			}
			var r struct {
				Text      *string  `json:"text"`
				IDs       []string `json:"ids"`
				Cancelled bool     `json:"cancelled"`
			}
			_ = json.Unmarshal(raw, &r)
			switch {
			case r.Cancelled:
				return noAnswer("cancelled", "")
			case r.Text != nil && name == "input":
				L.Push(lua.LString(*r.Text))
			case r.Text != nil:
				t := L.NewTable()
				t.RawSetString("text", lua.LString(*r.Text))
				L.Push(t)
			case p.Multiple:
				t := L.NewTable()
				for _, id := range r.IDs {
					t.Append(lua.LString(id))
				}
				L.Push(t)
			default:
				L.Push(lua.LString(r.IDs[0]))
			}
			return 1
		}))
	}
}

// installProtected counts pcall and xpcall calls, inside which a prompt
// can't pause its action.
func (st *State) installProtected(L *lua.LState) {
	for _, name := range []string{"pcall", "xpcall"} {
		orig := L.GetGlobal(name)
		L.SetGlobal(name, L.NewFunction(func(L *lua.LState) int {
			if inv := st.run; inv != nil {
				inv.protected++
				defer func() { inv.protected-- }()
			}
			n := L.GetTop()
			L.Insert(orig, 1)
			L.Call(n, lua.MultRet)
			return L.GetTop()
		}))
	}
}
