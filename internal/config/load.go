// Package config loads Rex's configuration file, init.lua, and the Lua
// scripts clients load with client.set_script, and resolves keymaps from
// them. Lua runs with gopher-lua, as in Rex.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/lockwo/openrex/internal/luavalue"
	"github.com/lockwo/openrex/internal/resume"
	lua "github.com/yuin/gopher-lua"
)

// Path returns the configuration file: REX_CONFIG, else rex/init.lua in the
// account's configuration directory ($XDG_CONFIG_HOME/rex or ~/.config/rex,
// %AppData%\rex on Windows).
func Path() string {
	if p := os.Getenv("REX_CONFIG"); p != "" {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
		return p
	}
	var dir string
	switch {
	case runtime.GOOS == "windows":
		dir = os.Getenv("AppData")
	case os.Getenv("XDG_CONFIG_HOME") != "":
		dir = os.Getenv("XDG_CONFIG_HOME")
	default:
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "rex", "init.lua")
}

// Diagnostic is a problem to show the user.
type Diagnostic struct {
	Severity string `json:"severity"`
	Source   string `json:"source,omitempty"`
	Message  string `json:"message"`
	Action   string `json:"action,omitempty"`
	Key      string `json:"key,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

// Binding binds keys to an action. A function binding has Action
// client.key.forward.
type Binding struct {
	Keys   []string        `json:"keys"`
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args,omitempty"`
	Source string          `json:"source,omitempty"`
	Mode   string          `json:"mode,omitempty"`

	fn       *lua.LFunction
	readable bool
	full     string // The source with its full path, as rex.bindings reports it.
}

// Removal takes keys off the layers beneath its own.
type Removal struct {
	Keys   []string `json:"keys"`
	Action string   `json:"action,omitempty"`
	Mode   string   `json:"mode,omitempty"`

	source   string
	fn       *lua.LFunction
	readable bool
	removed  int // Bindings the file itself lost to this removal.
}

// ModeDecl declares a mode.
type ModeDecl struct {
	Name      string
	Exclusive bool
	Source    string
	full      string
}

// Layer is one place bindings come from.
type Layer struct {
	Name     string
	Bindings []Binding
	Removals []Removal
	Modes    []ModeDecl
}

// Action describes an action a key can be bound to.
type Action struct {
	Name        string          `json:"name"`
	Kind        string          `json:"kind,omitempty"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	Category    string          `json:"category,omitempty"`
	Keywords    string          `json:"keywords,omitempty"`
	Args        json.RawMessage `json:"args,omitempty"`
	Repeats     bool            `json:"repeats,omitempty"`
	Source      string          `json:"source,omitempty"`

	run  *lua.LFunction
	full string
}

// Host is a rex.host declaration. ID is the canonical id member, or empty
// when the declaration leaves it out.
type Host struct {
	Label     string
	ID        string
	Icon      string
	Endpoints []string
	Source    string
}

// Mode selects where Lua runs, which changes what the API may do.
type Mode int

const (
	// Check is rex config check: no server to call.
	Check Mode = iota
	// Server is the server's own configuration file.
	Server
	// Client is a client's client.set_script scripts.
	Client
	// Do is a rex do script, which declares as init.lua does but has no
	// keymap of its own and no client to prompt.
	Do
)

// State is one load of a configuration file or a client's scripts.
type State struct {
	Path    string
	Exists  bool
	Hash    string
	Layer   Layer
	Actions []*Action
	Hosts   []Host
	// HostDiagnostics are the warnings about rex.host declarations, which
	// hosts.list reports. They are in Diagnostics too.
	HostDiagnostics []Diagnostic
	Diagnostics     []Diagnostic
	// Failed is set when the file stopped with an error before its end.
	Failed bool
	// Keys are the single keys bound to Lua functions.
	FunctionKeys []string
	// Resume is what rex.set set under resume, and policy the rules it
	// leaves in force.
	Resume *resume.Settings
	policy *resume.Policy

	mode    Mode
	L       *lua.LState
	mu      sync.Mutex
	dir     string
	loading bool
	run     *invocation
	on      int
	closed  bool
	// keyFns are the functions bound to keys, which run when their keys
	// are pressed. Bindings and removals after the file loads change only
	// these: the keymap stays as the file left it.
	keyFns []Binding
	// chunk is the name Lua knows a rex do script by, and shown is how
	// its messages name it.
	chunk, shown string
	// warnings receives a rex do script's warnings once it has loaded.
	warnings io.Writer
}

var compileError = regexp.MustCompile(`(?s)^(.*) line:(\d+)\(column:\d+\) near '(.*)':\s+(.*?)\s*$`)
var located = regexp.MustCompile(`(?s)^(.+?):(\d+): (.*)$`)

// shorten names a source as Rex reports it: relative to the file's
// directory, or a rex do script as its command line named it.
func (st *State) shorten(s string) string {
	if st.chunk != "" {
		return strings.ReplaceAll(s, st.chunk, st.shown)
	}
	if st.dir == "" {
		return s
	}
	return strings.ReplaceAll(s, st.dir+string(filepath.Separator), "")
}

// shortenLocation shortens the location an error message starts with,
// leaving the rest of the message as it is.
func (st *State) shortenLocation(msg string) string {
	if m := located.FindStringSubmatch(msg); m != nil {
		return st.shorten(m[1]) + ":" + m[2] + ": " + m[3]
	}
	return msg
}

// where is the Lua line that called the running function, skipping Go
// functions such as pcall in between, as Rex's call sites do.
func (st *State) where(L *lua.LState) (short, full string) {
	for level := 1; ; level++ {
		dbg, ok := L.GetStack(level)
		if !ok {
			return "", ""
		}
		if _, err := L.GetInfo("Sl", dbg, lua.LNil); err != nil || dbg.What == "G" {
			continue
		}
		w := dbg.Source + ":" + strconv.Itoa(dbg.CurrentLine)
		return st.shorten(w), w
	}
}

// diag records a problem while the file loads. Once it has loaded, an
// error is raised in the caller instead.
func (st *State) diag(L *lua.LState, severity, format string, a ...any) {
	if !st.loading && severity == "error" {
		L.RaiseError(format, a...)
	}
	if !st.loading && st.warnings != nil {
		fmt.Fprintf(st.warnings, "warn: "+format+"\n", a...)
		return
	}
	src, _ := st.where(L)
	st.Diagnostics = append(st.Diagnostics, Diagnostic{Severity: severity, Source: src, Message: fmt.Sprintf(format, a...)})
}

// Load runs the configuration file at path. A missing file loads as empty.
func Load(path string, mode Mode) *State {
	st := &State{Path: path, mode: mode, dir: filepath.Dir(path)}
	src, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			st.Diagnostics = append(st.Diagnostics, Diagnostic{Severity: "error", Message: err.Error()})
			st.Failed = true
		}
		return st
	}
	st.Exists = true
	hash := sha256.New()
	hash.Write(src)
	// Each module beside the file adds a NUL, its path relative to the
	// file's directory with forward slashes, a NUL, and its source.
	st.L = st.newLua(func(name string, b []byte) {
		if rel, err := filepath.Rel(st.dir, name); err == nil && filepath.IsLocal(rel) {
			name = filepath.ToSlash(rel)
		}
		hash.Write([]byte{0})
		hash.Write([]byte(name))
		hash.Write([]byte{0})
		hash.Write(b)
	})
	st.loading = true
	st.exec(src, path)
	st.loading = false
	st.Hash = hex.EncodeToString(hash.Sum(nil))
	st.finish()
	return st
}

// Script is one client.set_script source.
type Script struct {
	Name   string `json:"name"`
	Source string `json:"source"`
}

// LoadScripts runs a client's scripts. A syntax error or an error raised at
// the top level fails the whole load.
func LoadScripts(scripts []Script) (*State, error) {
	st := &State{mode: Client}
	st.L = st.newLua(nil)
	st.loading = true
	defer func() { st.loading = false }()
	for _, s := range scripts {
		name := s.Name
		if name == "" {
			name = "<string>"
		}
		fn, err := st.L.Load(strings.NewReader(s.Source), name)
		if err != nil {
			st.Close()
			return nil, err
		}
		st.L.Push(fn)
		if err := st.L.PCall(0, 0, nil); err != nil {
			st.Close()
			return nil, errors.New(luaMessage(err))
		}
	}
	st.loading = false
	st.finish()
	return st, nil
}

// NewDo gives a rex do script's rex table what Rex shares between such
// scripts and init.lua: rex.bind, rex.unbind, rex.mode, rex.bindings,
// rex.modes, rex.action, rex.host, rex.set, rex.match and rex.ui. chunk is
// the name Lua knows the script by, and shown how messages name it. The
// script loads until Loaded.
func NewDo(L *lua.LState, rex *lua.LTable, chunk, shown string, warnings io.Writer) *State {
	st := &State{mode: Do, loading: true, chunk: chunk, shown: shown, warnings: warnings}
	st.installKeys(L, rex)
	st.installDeclarations(L, rex)
	st.installUI(L, rex)
	return st
}

// Loaded ends a rex do script's load and returns the problems it found.
func (st *State) Loaded() []Diagnostic {
	st.loading = false
	return st.Diagnostics
}

// ActionFunc is the run function of the action name, or nil when the
// script defines none.
func (st *State) ActionFunc(name string) *lua.LFunction {
	if a := st.FindAction(name); a != nil {
		return a.run
	}
	return nil
}

// ShortenLocation shortens the location a message starts with, as Rex
// reports errors.
func (st *State) ShortenLocation(msg string) string { return st.shortenLocation(msg) }

// Warn reports a problem that does not stop the script: a diagnostic while
// it loads, a warn line once it runs.
func (st *State) Warn(L *lua.LState, format string, a ...any) { st.diag(L, "warning", format, a...) }

func luaMessage(err error) string {
	var apiErr *lua.ApiError
	if errors.As(err, &apiErr) && apiErr.Object != nil {
		return apiErr.Object.String()
	}
	return err.Error()
}

// exec runs the file. Rex reports a syntax error in the file itself with
// its location, and any other error that stops the file by the location it
// starts with, which alone is shortened.
func (st *State) exec(src []byte, path string) {
	fn, err := st.L.Load(strings.NewReader(string(src)), path)
	if err != nil {
		st.Failed = true
		d := Diagnostic{Severity: "error", Message: strings.TrimRight(err.Error(), "\n")}
		if m := compileError.FindStringSubmatch(d.Message); m != nil {
			d.Source, d.Message = st.shorten(m[1])+":"+m[2], fmt.Sprintf("%s near '%s'", m[4], m[3])
		}
		st.Diagnostics = append(st.Diagnostics, d)
		return
	}
	st.L.Push(fn)
	if err = st.L.PCall(0, 0, nil); err == nil {
		return
	}
	st.Failed = true
	// A diagnostic is one line: Rex joins the message's lines and tabs.
	d := Diagnostic{Severity: "error", Message: strings.Join(strings.Fields(luaMessage(err)), " ")}
	if m := located.FindStringSubmatch(d.Message); m != nil {
		d.Source, d.Message = st.shorten(m[1])+":"+m[2], m[3]
	}
	st.Diagnostics = append(st.Diagnostics, d)
}

func (st *State) finish() {
	for _, w := range st.ResumeRules().Warnings {
		st.Diagnostics = append(st.Diagnostics, Diagnostic{Severity: "warning", Source: w.Source, Message: w.Message})
	}
	if st.on > 0 {
		verb := "handlers here do"
		if st.on == 1 {
			verb = "handler here does"
		}
		st.Diagnostics = append(st.Diagnostics, Diagnostic{Severity: "warning", Message: fmt.Sprintf("%d rex.on %s nothing. Handlers in init.lua run from a later version of Rex", st.on, verb)})
	}
	seen := map[string]bool{}
	for _, b := range st.Layer.Bindings {
		if b.fn == nil || b.Mode != "" {
			continue
		}
		st.keyFns = append(st.keyFns, b)
		if len(b.Keys) == 1 && !seen[b.Keys[0]] {
			seen[b.Keys[0]] = true
			st.FunctionKeys = append(st.FunctionKeys, b.Keys[0])
		}
	}
}

// Close releases the Lua state. Running actions fail with conflict.
func (st *State) Close() {
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.closed = true
	if st.L != nil {
		st.L.Close()
	}
}

// HasErrors reports a diagnostic with severity error.
func HasErrors(ds []Diagnostic) bool {
	for _, d := range ds {
		if d.Severity == "error" {
			return true
		}
	}
	return false
}

func typeName(v lua.LValue) string {
	switch v.Type() {
	case lua.LTNil:
		return "nil"
	case lua.LTBool:
		return "boolean"
	case lua.LTNumber:
		return "number"
	case lua.LTString:
		return "string"
	case lua.LTFunction:
		return "function"
	case lua.LTTable:
		return "table"
	}
	return v.Type().String()
}

func (st *State) newLua(module func(string, []byte)) *lua.LState {
	L := lua.NewState()
	for lib, key := range map[string]string{"os": "execute", "io": "popen"} {
		L.SetField(L.GetGlobal(lib), key, L.NewFunction(func(L *lua.LState) int {
			L.RaiseError("%s.%s is unavailable; use rex.exec", lib, key)
			return 0
		}))
	}
	if st.dir != "" {
		pkg := L.GetGlobal("package").(*lua.LTable)
		pkg.RawSetString("path", lua.LString(filepath.Join(st.dir, "?.lua")+";"+filepath.Join(st.dir, "?", "init.lua")))
		loaders, _ := pkg.RawGetString("loaders").(*lua.LTable)
		if loaders != nil {
			// Modules beside the file load first, and count toward the hash.
			own := L.NewFunction(func(L *lua.LState) int {
				name := L.CheckString(1)
				rel := strings.ReplaceAll(name, ".", string(filepath.Separator))
				for _, p := range []string{filepath.Join(st.dir, rel+".lua"), filepath.Join(st.dir, rel, "init.lua")} {
					b, err := os.ReadFile(p)
					if err != nil {
						continue
					}
					if module != nil {
						module(p, b)
					}
					fn, err := L.Load(strings.NewReader(string(b)), p)
					if err != nil {
						L.RaiseError("%s", err.Error())
					}
					L.Push(fn)
					return 1
				}
				// Not found: Lua's own loaders say where they looked.
				return 0
			})
			// Rex adds why it looked nowhere else.
			hint := L.NewFunction(func(L *lua.LState) int {
				L.Push(lua.LString(`Rex looks for modules only where package.path says, never in the working directory or in LUA_PATH. To load modules from another directory, add it to package.path first, for example: package.path = package.path .. ";/path/to/lib/?.lua"`))
				return 1
			})
			list := []lua.LValue{own}
			for i := 1; i <= loaders.Len(); i++ {
				list = append(list, loaders.RawGetInt(i))
			}
			list = append(list, hint)
			for i, v := range list {
				loaders.RawSetInt(i+1, v)
			}
		}
	}
	rex := L.NewTable()
	L.SetGlobal("rex", rex)
	st.installKeys(L, rex)
	st.installDeclarations(L, rex)
	st.installOn(L, rex)
	st.installRuntime(L, rex)
	return L
}

// luaJSON encodes a Lua table as JSON for binding arguments.
func luaJSON(v lua.LValue) (json.RawMessage, any, error) {
	x, err := luavalue.FromLua(v, map[*lua.LTable]bool{})
	if err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(x)
	return b, x, err
}

// keySpec reads a binding's key, which Lua converts from a number as it
// does any string argument.
func keySpec(v lua.LValue) (string, bool) {
	switch x := v.(type) {
	case lua.LString:
		return string(x), true
	case lua.LNumber:
		return x.String(), true
	}
	return "", false
}

func (st *State) installKeys(L *lua.LState, rex *lua.LTable) {
	rex.RawSetString("bind", L.NewFunction(func(L *lua.LState) int {
		spec, ok := keySpec(L.Get(1))
		if !ok {
			st.diag(L, "error", "rex.bind: expected a string, got %s", typeName(L.Get(1)))
			return 0
		}
		target := L.Get(2)
		var fn *lua.LFunction
		var action string
		switch t := target.(type) {
		case lua.LString:
			if t == "" {
				L.RaiseError("action name is required")
			}
			action = string(t)
		case *lua.LFunction:
			fn, action = t, "client.key.forward"
		default:
			st.diag(L, "error", "rex.bind: expected an action name or function, got %s", typeName(target))
			return 0
		}
		var args json.RawMessage
		if a := L.Get(3); a != lua.LNil {
			t, ok := a.(*lua.LTable)
			if !ok {
				st.diag(L, "error", "rex.bind: expected a table, got %s", typeName(a))
				return 0
			}
			raw, _, err := luaJSON(t)
			if err != nil {
				L.RaiseError("binding arguments: %s", strings.Replace(err.Error(), "cannot encode Lua function", "cannot encode Lua function as JSON", 1))
			}
			args = raw
		}
		if !st.loading && fn == nil {
			L.RaiseError("rex.bind: a binding to an action is read when the file loads and cannot be added while it runs")
		}
		mode, keys, err := ParseBinding(spec)
		if err != nil {
			st.diag(L, "error", "%s", err.Error())
			return 0
		}
		if fn != nil && mode != "" {
			st.diag(L, "error", "rex.bind: %q binds a function, but a binding in a mode can only bind an action by name, so define one with rex.action and bind that", spec)
			return 0
		}
		src, full := st.where(L)
		b := Binding{Keys: keys, Action: action, Args: args, Source: src, Mode: mode, fn: fn, readable: true, full: full}
		if st.loading {
			st.Layer.Bindings = append(st.Layer.Bindings, b)
		} else {
			st.keyFns = append(st.keyFns, b)
		}
		return 0
	}))
	rex.RawSetString("unbind", L.NewFunction(func(L *lua.LState) int {
		first := L.Get(1)
		if t, ok := first.(*lua.LTable); ok {
			if !st.loading {
				L.RaiseError("rex.unbind: a mode or a binding from rex.bindings is removed while the file loads and cannot be removed while it runs")
			}
			return st.unbindTable(L, t)
		}
		spec, ok := keySpec(first)
		if !ok {
			st.diag(L, "error", "rex.unbind: expected a string, got %s", typeName(first))
			return unbound(L, 0)
		}
		var action string
		var fn *lua.LFunction
		switch t := L.Get(2).(type) {
		case *lua.LNilType:
		case lua.LString:
			action = string(t)
		case *lua.LFunction:
			fn = t
		default:
			st.diag(L, "error", "rex.unbind: expected an action name or function, got %s", typeName(t))
			return unbound(L, 0)
		}
		mode, keys, err := ParseBinding(spec)
		if err != nil {
			st.diag(L, "error", "%s", err.Error())
			return unbound(L, 0)
		}
		matches := func(b Binding) bool {
			return b.Mode == mode && slicesEqual(b.Keys, keys) && (action == "" && fn == nil || action != "" && b.fn == nil && b.Action == action || fn != nil && b.fn == fn)
		}
		n := 0
		if !st.loading {
			// Only functions are bound once the file has loaded.
			kept := st.keyFns[:0]
			for _, b := range st.keyFns {
				if matches(b) {
					n++
					continue
				}
				kept = append(kept, b)
			}
			st.keyFns = kept
			L.Push(lua.LNumber(n))
			return 1
		}
		kept := st.Layer.Bindings[:0]
		for _, b := range st.Layer.Bindings {
			if matches(b) {
				n++
				continue
			}
			kept = append(kept, b)
		}
		st.Layer.Bindings = kept
		src, _ := st.where(L)
		if fn != nil {
			action = "client.key.forward"
		}
		st.Layer.Removals = append(st.Layer.Removals, Removal{Keys: keys, Action: action, Mode: mode, source: src, fn: fn, readable: true, removed: n})
		L.Push(lua.LNumber(n))
		return 1
	}))
	rex.RawSetString("mode", L.NewFunction(func(L *lua.LState) int {
		if !st.loading {
			L.RaiseError("rex.mode: a mode is declared when the file loads and cannot be declared while it runs")
		}
		spec, ok := keySpec(L.Get(1))
		if !ok {
			st.diag(L, "error", "rex.mode: expected a string, got %s", typeName(L.Get(1)))
			return 0
		}
		name := lua.LString(spec)
		if err := ValidMode(spec); err != nil {
			st.diag(L, "error", "rex.mode: %s", err.Error())
			return 0
		}
		d := ModeDecl{Name: string(name)}
		if o := L.Get(2); o != lua.LNil {
			t, ok := o.(*lua.LTable)
			if !ok {
				st.diag(L, "error", "rex.mode: expected a table, got %s", typeName(o))
				return 0
			}
			bad := false
			t.ForEach(func(k, v lua.LValue) {
				switch {
				case bad:
				case k.String() == "exclusive":
					b, ok := v.(lua.LBool)
					if !ok {
						st.diag(L, "error", "rex.mode: option \"exclusive\" must be a boolean, got %s", typeName(v))
						bad = true
						return
					}
					d.Exclusive = bool(b)
				default:
					st.diag(L, "warning", "rex.mode: option %q is not supported by this version of Rex and was ignored", k.String())
				}
			})
			if bad {
				return 0
			}
		}
		d.Source, d.full = st.where(L)
		st.Layer.Modes = append(st.Layer.Modes, d)
		return 0
	}))
	rex.RawSetString("bindings", L.NewFunction(func(L *lua.LState) int {
		if !st.loading {
			L.RaiseError("rex.bindings: bindings are listed while the file loads and cannot be listed while it runs")
		}
		list := L.NewTable()
		f, ok := st.bindingFilter(L, L.Get(1))
		if !ok {
			L.Push(list)
			return 1
		}
		for _, b := range st.Layer.Bindings {
			if !f.matches(b) {
				continue
			}
			key := strings.Join(b.Keys, ">")
			t := L.NewTable()
			t.RawSetString("key", lua.LString(key))
			if b.Mode != "" {
				t.RawSetString("mode", lua.LString(b.Mode))
			}
			if b.fn != nil {
				t.RawSetString("fn", b.fn)
			} else {
				t.RawSetString("action", lua.LString(b.Action))
			}
			if b.Args != nil {
				var x any
				_ = json.Unmarshal(b.Args, &x)
				t.RawSetString("args", luavalue.ToLua(L, x))
			}
			t.RawSetString("source", lua.LString(b.full))
			list.Append(t)
		}
		L.Push(list)
		return 1
	}))
	rex.RawSetString("modes", L.NewFunction(func(L *lua.LState) int {
		if !st.loading {
			L.RaiseError("rex.modes: modes are listed while the file loads and cannot be listed while it runs")
		}
		list := L.NewTable()
		seen := map[string]int{}
		for _, d := range st.Layer.Modes {
			t := L.NewTable()
			t.RawSetString("name", lua.LString(d.Name))
			t.RawSetString("exclusive", lua.LBool(d.Exclusive))
			t.RawSetString("source", lua.LString(d.full))
			if i, ok := seen[d.Name]; ok {
				list.RawSetInt(i, t)
				continue
			}
			list.Append(t)
			seen[d.Name] = list.Len()
		}
		for _, b := range st.Layer.Bindings {
			if b.Mode == "" {
				continue
			}
			if _, ok := seen[b.Mode]; ok {
				continue
			}
			t := L.NewTable()
			t.RawSetString("name", lua.LString(b.Mode))
			t.RawSetString("exclusive", lua.LFalse)
			t.RawSetString("source", lua.LString(b.full))
			list.Append(t)
			seen[b.Mode] = list.Len()
		}
		L.Push(list)
		return 1
	}))
}

// bindingFilter is rex.bindings's choice of bindings.
type bindingFilter struct {
	keys         []string
	mode, action string
}

func (f bindingFilter) matches(b Binding) bool {
	return (f.keys == nil || slicesEqual(b.Keys, f.keys)) && (f.mode == "" || b.Mode == f.mode) && (f.action == "" || b.fn == nil && b.Action == f.action)
}

// bindingFilter reads rex.bindings's filter, reporting a mistake in it.
func (st *State) bindingFilter(L *lua.LState, v lua.LValue) (bindingFilter, bool) {
	var f bindingFilter
	if v == lua.LNil {
		return f, true
	}
	t, ok := v.(*lua.LTable)
	if !ok {
		st.diag(L, "error", "rex.bindings: expected a table, got %s", typeName(v))
		return f, false
	}
	var unknown []string
	t.ForEach(func(k, _ lua.LValue) {
		if name := k.String(); name != "key" && name != "mode" && name != "action" {
			unknown = append(unknown, name)
		}
	})
	if len(unknown) > 0 {
		slices.Sort(unknown)
		st.diag(L, "error", "rex.bindings: unknown field %q", unknown[0])
		return f, false
	}
	fields := map[string]string{}
	for _, name := range []string{"key", "mode", "action"} {
		switch x := t.RawGetString(name).(type) {
		case *lua.LNilType:
		case lua.LString:
			fields[name] = string(x)
		default:
			st.diag(L, "error", "rex.bindings: field %q must be a string, got %s", name, typeName(x))
			return f, false
		}
	}
	f.mode, f.action = fields["mode"], fields["action"]
	if f.mode != "" {
		if err := ValidMode(f.mode); err != nil {
			st.diag(L, "error", "rex.bindings: %s", err.Error())
			return f, false
		}
	}
	if key, ok := fields["key"]; ok {
		mode, keys, err := ParseBinding(key)
		if err != nil {
			st.diag(L, "error", "rex.bindings: %s", err.Error())
			return f, false
		}
		if mode != "" {
			st.diag(L, "error", "rex.bindings: field \"key\" %q names mode %q, which belongs in the field \"mode\"", key, mode)
			return f, false
		}
		f.keys = keys
	}
	return f, true
}

// unbound returns how many bindings rex.unbind removed, which is 0 after a
// mistake it reported.
func unbound(L *lua.LState, n int) int {
	L.Push(lua.LNumber(n))
	return 1
}

func (st *State) unbindTable(L *lua.LState, t *lua.LTable) int {
	var fields []string
	t.ForEach(func(k, _ lua.LValue) { fields = append(fields, k.String()) })
	if m, ok := t.RawGetString("mode").(lua.LString); ok && len(fields) == 1 {
		if err := ValidMode(string(m)); err != nil {
			st.diag(L, "error", "rex.unbind: %s", err.Error())
			return unbound(L, 0)
		}
		n := 0
		kept := st.Layer.Bindings[:0]
		for _, b := range st.Layer.Bindings {
			if b.Mode == string(m) {
				n++
				continue
			}
			kept = append(kept, b)
		}
		st.Layer.Bindings = kept
		modes := st.Layer.Modes[:0]
		for _, d := range st.Layer.Modes {
			if d.Name != string(m) {
				modes = append(modes, d)
			}
		}
		st.Layer.Modes = modes
		src, _ := st.where(L)
		st.Layer.Removals = append(st.Layer.Removals, Removal{Keys: []string{}, Mode: string(m), source: src, readable: true, removed: n})
		L.Push(lua.LNumber(n))
		return 1
	}
	if src, ok := t.RawGetString("source").(lua.LString); ok {
		for i, b := range st.Layer.Bindings {
			if b.full == string(src) && strings.Join(b.Keys, ">") == lua.LVAsString(t.RawGetString("key")) && b.Mode == lua.LVAsString(t.RawGetString("mode")) {
				st.Layer.Bindings = append(st.Layer.Bindings[:i], st.Layer.Bindings[i+1:]...)
				L.Push(lua.LNumber(1))
				return 1
			}
		}
		L.Push(lua.LNumber(0))
		return 1
	}
	field := "mode"
	for _, f := range fields {
		if f != "mode" {
			field = f
			break
		}
	}
	st.diag(L, "error", "rex.unbind: expected { mode = name } or a binding from rex.bindings, but the table has the field %q", field)
	return unbound(L, 0)
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var actionNamePattern = regexp.MustCompile(`^[a-z0-9_]+$`)

func (st *State) installDeclarations(L *lua.LState, rex *lua.LTable) {
	rex.RawSetString("action", L.NewFunction(func(L *lua.LState) int {
		if !st.loading {
			L.RaiseError("rex.action: an action is defined when the file loads and cannot be added while it runs")
		}
		t, ok := L.Get(1).(*lua.LTable)
		if !ok {
			st.diag(L, "error", "rex.action: expected a table, got %s", typeName(L.Get(1)))
			return 0
		}
		a := &Action{Kind: "lua", Category: "Actions"}
		str := func(field string, required bool) (string, bool) {
			v := t.RawGetString(field)
			if v == lua.LNil {
				if required {
					st.diag(L, "error", "rex.action: field %q is required", field)
					return "", false
				}
				return "", true
			}
			s, ok := v.(lua.LString)
			if !ok {
				st.diag(L, "error", "rex.action: field %q must be a string, got %s", field, typeName(v))
				return "", false
			}
			return string(s), true
		}
		var good bool
		if a.Name, good = str("name", true); !good {
			return 0
		}
		if !actionNamePattern.MatchString(a.Name) {
			st.diag(L, "error", "rex.action: action name %q must match [a-z0-9_]+", a.Name)
			return 0
		}
		if a.Title, good = str("title", true); !good {
			return 0
		}
		switch run := t.RawGetString("run").(type) {
		case *lua.LFunction:
			a.run = run
		case *lua.LNilType:
			st.diag(L, "error", "rex.action: field \"run\" is required")
			return 0
		default:
			st.diag(L, "error", "rex.action: field \"run\" must be a function, got %s", typeName(run))
			return 0
		}
		if a.Description, good = str("description", false); !good {
			return 0
		}
		var category string
		if category, good = str("category", false); !good {
			return 0
		}
		if category != "" {
			a.Category = category
		}
		if a.Keywords, good = str("keywords", false); !good {
			return 0
		}
		if r := t.RawGetString("repeats"); r != lua.LNil {
			b, ok := r.(lua.LBool)
			if !ok {
				st.diag(L, "error", "rex.action: field \"repeats\" must be a boolean, got %s", typeName(r))
				return 0
			}
			a.Repeats = bool(b)
		}
		if args := t.RawGetString("args"); args != lua.LNil {
			schema, err := argsSchema(args)
			if err != nil {
				st.diag(L, "error", "rex.action: field \"args\": %s", err.Error())
				return 0
			}
			a.Args = schema
		}
		var unknown []string
		t.ForEach(func(k, _ lua.LValue) {
			switch k.String() {
			case "name", "title", "run", "description", "category", "keywords", "repeats", "args":
			default:
				unknown = append(unknown, k.String())
			}
		})
		for _, k := range unknown {
			st.diag(L, "warning", "rex.action: field %q is not supported by this version of Rex and was ignored", k)
		}
		a.Source, a.full = st.where(L)
		for i, old := range st.Actions {
			if old.Name == a.Name {
				// init.lua names the earlier definition by its full path,
				// a rex do script as its command line named it.
				at := old.full
				if st.mode == Do {
					at = old.Source
				}
				st.diag(L, "warning", "action %q is already defined at %s, so this definition replaces it", a.Name, at)
				st.Actions[i] = a
				return 0
			}
		}
		st.Actions = append(st.Actions, a)
		return 0
	}))
	rex.RawSetString("host", L.NewFunction(func(L *lua.LState) int {
		if !st.loading {
			L.RaiseError("rex.host: hosts can only be declared while the file loads")
		}
		t, ok := L.Get(1).(*lua.LTable)
		if !ok {
			st.hostDiag(L, "rex.host: expected a table, got %s, so no host was declared", typeName(L.Get(1)))
			return 0
		}
		h, problem := hostOf(t)
		if problem != "" {
			st.hostDiag(L, "rex.host: %s, so this host is ignored", problem)
			return 0
		}
		h.Source, _ = st.where(L)
		st.Hosts = append(st.Hosts, h)
		return 0
	}))
	rex.RawSetString("set", L.NewFunction(func(L *lua.LState) int {
		if !st.loading {
			L.RaiseError("rex.set: settings can only be set while the file loads")
		}
		key, ok := L.Get(1).(lua.LString)
		if !ok {
			st.diag(L, "error", "rex.set: expected the setting's name as a string, got %s", typeName(L.Get(1)))
			return 0
		}
		if L.Get(2) == lua.LNil {
			st.diag(L, "error", "rex.set(%q): expected a value, got nil. Set an item to false to remove it", string(key))
			return 0
		}
		src, _ := st.where(L)
		if msg, warn := st.resumeSettings().Set(string(key), luaValue(L.Get(2), 0), src); msg != "" {
			severity := "error"
			if warn {
				severity = "warning"
			}
			st.diag(L, severity, "%s", msg)
		}
		return 0
	}))
	st.installMatch(L, rex)
}

// installOn counts init.lua's rex.on handlers, which do nothing.
func (st *State) installOn(L *lua.LState, rex *lua.LTable) {
	rex.RawSetString("on", L.NewFunction(func(L *lua.LState) int {
		if !st.loading {
			L.RaiseError("rex.on: handlers are registered while the script loads")
		}
		L.CheckString(1)
		L.CheckFunction(2)
		st.on++
		return 0
	}))
}

var matchKinds = map[string]bool{"uuid": true, "id": true, "name": true, "any": true}

// installMatch provides rex.match. Each matcher is a table that names its
// kind, such as { match = "uuid" }, and calling one with a table of
// options adds them. rex.set checks matchers when the rules are compiled.
func (st *State) installMatch(L *lua.LState, rex *lua.LTable) {
	match, meta, callable := L.NewTable(), L.NewTable(), L.NewTable()
	callable.RawSetString("__call", L.NewFunction(func(L *lua.LState) int {
		kind := L.CheckTable(1).RawGetString("match")
		out := L.NewTable()
		n := L.GetTop() - 1
		if opts, ok := L.Get(2).(*lua.LTable); ok && n == 1 && matchKinds[lua.LVAsString(kind)] {
			opts.ForEach(func(k, v lua.LValue) { out.RawSet(k, v) })
		} else if n > 0 {
			args := L.NewTable()
			for i := 1; i <= n; i++ {
				args.RawSetInt(i, L.Get(i+1))
			}
			out.RawSetString("args", args)
		}
		out.RawSetString("match", kind)
		L.Push(out)
		return 1
	}))
	under := L.NewFunction(func(L *lua.LState) int {
		out := L.NewTable()
		out.RawSetString("match", lua.LString("under"))
		if dir, ok := L.Get(1).(lua.LString); ok {
			out.RawSetString("dir", dir)
		} else {
			st.diag(L, "error", "rex.match.under: expected a directory as a string, got %s", typeName(L.Get(1)))
		}
		L.Push(out)
		return 1
	})
	meta.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		name := L.Get(2)
		if name == lua.LString("under") {
			L.Push(under)
			return 1
		}
		m := L.NewTable()
		m.RawSetString("match", name)
		L.SetMetatable(m, callable)
		L.Push(m)
		return 1
	}))
	L.SetMetatable(match, meta)
	rex.RawSetString("match", match)
}

// ResumeRules are the Program Resume trust rules the file leaves in force.
func (st *State) ResumeRules() *resume.Policy {
	if st.policy == nil {
		st.policy = st.resumeSettings().Compile(st.Failed)
	}
	return st.policy
}

// resumeSettings is what rex.set has set under resume so far.
func (st *State) resumeSettings() *resume.Settings {
	if st.Resume == nil {
		home, _ := os.UserHomeDir()
		st.Resume = resume.NewSettings(home)
	}
	return st.Resume
}

// luaValue turns a value init.lua gave rex.set into a setting value. A
// table whose keys are 1 to n is a list.
func luaValue(v lua.LValue, depth int) any {
	switch x := v.(type) {
	case lua.LBool:
		return bool(x)
	case lua.LNumber:
		return float64(x)
	case lua.LString:
		return string(x)
	case *lua.LTable:
		if depth > 16 {
			return nil
		}
		n := x.Len()
		seq := n > 0
		count := 0
		x.ForEach(func(k, _ lua.LValue) {
			count++
			if f, ok := k.(lua.LNumber); !ok || float64(f) != float64(int(f)) || int(f) < 1 || int(f) > n {
				seq = false
			}
		})
		if seq && count == n {
			out := make([]any, n)
			for i := range n {
				out[i] = luaValue(x.RawGetInt(i+1), depth+1)
			}
			return out
		}
		out := map[string]any{}
		x.ForEach(func(k, e lua.LValue) {
			out[k.String()] = luaValue(e, depth+1)
		})
		return out
	}
	return nil
}

// argsSchema turns rex.action's args into a JSON Schema: either one already,
// or a table of shorthand types such as { branch = "string", n = "integer?" }.
func argsSchema(v lua.LValue) (json.RawMessage, error) {
	t, ok := v.(*lua.LTable)
	if !ok {
		return nil, fmt.Errorf("expected a table, got %s", typeName(v))
	}
	if isSchema(t) {
		raw, _, err := luaJSON(t)
		return raw, err
	}
	props := map[string]any{}
	var required []string
	var fail error
	t.ForEach(func(k, val lua.LValue) {
		if fail != nil {
			return
		}
		name := k.String()
		s, ok := val.(lua.LString)
		if !ok {
			fail = fmt.Errorf("shorthand type for %q must be a string, got %s", name, typeName(val))
			return
		}
		typ, optional := strings.CutSuffix(string(s), "?")
		switch typ {
		case "string", "number", "integer", "boolean", "object", "array":
			props[name] = map[string]any{"type": typ}
		case "any":
			props[name] = map[string]any{}
		default:
			fail = fmt.Errorf("unknown shorthand type %q for %q", string(s), name)
			return
		}
		if !optional {
			required = append(required, name)
		}
	})
	if fail != nil {
		return nil, fail
	}
	schema := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		slices.Sort(required)
		schema["required"] = required
	}
	return json.Marshal(schema)
}

func isSchema(t *lua.LTable) bool {
	if t.RawGetString("properties") != lua.LNil || t.RawGetString("$schema") != lua.LNil {
		return true
	}
	typ, ok := t.RawGetString("type").(lua.LString)
	return ok && typ == "object"
}
