package script

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/clicolor"
	"github.com/lockwo/openrex/internal/config"
	"github.com/lockwo/openrex/internal/luavalue"
	lua "github.com/yuin/gopher-lua"
)

const maxTimers = 1024
const maxDeferredEvents = 512

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("script stopped with status %d", e.code)
}

type handler struct {
	event string
	fn    *lua.LFunction
}
type alarm struct {
	fn       *lua.LFunction
	due      time.Time
	interval time.Duration
	order    uint64
}
type runtime struct {
	L                                       *lua.LState
	client                                  *client
	rex                                     *lua.LTable
	opts                                    options
	stderr                                  io.Writer
	ctx                                     context.Context
	cancel                                  context.CancelCauseFunc
	scope, homeSession, homeBlock, clientID string
	feed                                    chan json.RawMessage
	subscribed                              bool
	handlers                                []*handler
	pending                                 []notice
	timers                                  map[*alarm]bool
	serial                                  uint64
	loaded, entryAction                     bool
	// decl holds what the script declares as init.lua does: its actions,
	// bindings, modes, hosts and settings.
	decl *config.State
	// remotes are the connections rex.server made, by host.
	remotes  map[string]*client
	depth    int
	streams  chan streamChunk
	children map[*process]bool
}

func (r *runtime) abort(L *lua.LState, code int, err error) {
	r.cancel(&exitError{code, err})
	L.RaiseError("script stopped")
}
func (r *runtime) result(err error) int {
	if cause := context.Cause(r.ctx); cause != nil {
		err = cause
	}
	code := 1
	var stop *exitError
	if errors.As(err, &stop) {
		code = stop.code
		err = stop.err
	}
	if err != nil {
		if e, ok := err.(*lua.ApiError); ok {
			clicolor.Error(r.stderr, r.decl.ShortenLocation(e.Object.String()))
		} else {
			clicolor.Error(r.stderr, err)
		}
	}
	return code
}

// seconds reads a duration argument of the function fn, named param in
// errors, as Rex's rex.sleep, rex.after, rex.every, rex.wait and a process
// handle's wait do. A duration too long to measure never ends.
func seconds(L *lua.LState, pos int, positive bool, fn, param string) time.Duration {
	if !strings.Contains(fn, ":") {
		fn = "rex." + fn
	}
	n, ok := L.Get(pos).(lua.LNumber)
	if !ok {
		L.RaiseError("%s: %s must be a number, got %s", fn, param, L.Get(pos).Type())
	}
	x := float64(n)
	switch {
	case math.IsNaN(x) || x < 0:
		L.RaiseError("%s: %s must be zero or more, got %s", fn, param, config.LuaNumber(x))
	case positive && x == 0:
		L.RaiseError("%s: %s must be greater than zero, got %s", fn, param, config.LuaNumber(x))
	case x >= float64(math.MaxInt64)/float64(time.Second):
		return math.MaxInt64
	}
	d := time.Duration(x * float64(time.Second))
	if x > 0 && d == 0 {
		return time.Nanosecond
	}
	return d
}
func setID(t *lua.LTable, k, v string) {
	if v != "" {
		t.RawSetString(k, lua.LString(v))
	} else {
		t.RawSetString(k, lua.LNil)
	}
}
func (r *runtime) context(session, block, origin string) *lua.LTable {
	t := r.L.NewTable()
	setID(t, "session_id", session)
	setID(t, "block_id", block)
	setID(t, "origin", origin)
	if origin != "" {
		setID(t, "client_id", r.clientID)
	}
	return t
}
func (r *runtime) call(L *lua.LState, fn *lua.LFunction, nret int, args ...lua.LValue) error {
	parent := r.children
	r.children = nil
	defer func() {
		for p := range r.children {
			p.stop()
		}
		r.children = parent
	}()
	return L.CallByParam(lua.P{Fn: fn, NRet: nret, Protect: true}, args...)
}
func (r *runtime) callback(L *lua.LState, fn *lua.LFunction, args ...lua.LValue) {
	if err := r.call(L, fn, 0, args...); err != nil && r.ctx.Err() == nil {
		if r.opts.failFast {
			r.cancel(&exitError{1, err})
		} else {
			r.result(err)
		}
	}
}
func (r *runtime) installRuntime() {
	L, rex := r.L, r.rex
	rex.RawSetString("stop", L.NewFunction(func(L *lua.LState) int {
		n := lua.LNumber(0)
		if v := L.Get(1); v != lua.LNil {
			var ok bool
			n, ok = v.(lua.LNumber)
			if !ok || n != lua.LNumber(int(n)) {
				L.ArgError(1, "expected integer exit code")
			}
		}
		r.abort(L, int(n), nil)
		return 0
	}))
	rex.RawSetString("sleep", L.NewFunction(func(L *lua.LState) int {
		timer := time.NewTimer(seconds(L, 1, false, "sleep", "seconds"))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.ctx.Done():
			L.RaiseError("script stopped")
		}
		return 0
	}))
	rex.RawSetString("on", L.NewFunction(func(L *lua.LState) int {
		if r.loaded || r.depth > 0 {
			L.RaiseError("rex.on: handlers are registered while the script loads")
		}
		if len(r.handlers) >= 1024 {
			L.RaiseError("too many event handlers")
		}
		r.handlers = append(r.handlers, &handler{eventName(L.CheckString(1)), L.CheckFunction(2)})
		return 0
	}))
	rex.RawSetString("wait", L.NewFunction(r.wait))
	meta := L.NewTypeMetatable("openrex.timer")
	meta.RawSetString("__index", meta)
	get := func(L *lua.LState) *alarm {
		a, ok := L.CheckUserData(1).Value.(*alarm)
		if !ok {
			L.ArgError(1, "expected timer")
		}
		return a
	}
	meta.RawSetString("active", L.NewFunction(func(L *lua.LState) int { L.Push(lua.LBool(r.timers[get(L)])); return 1 }))
	meta.RawSetString("cancel", L.NewFunction(func(L *lua.LState) int { a := get(L); delete(r.timers, a); a.fn = nil; return 0 }))
	for _, name := range []string{"every", "after"} {
		rex.RawSetString(name, L.NewFunction(func(L *lua.LState) int {
			d := seconds(L, 1, name == "every", name, "seconds")
			fn, ok := L.Get(2).(*lua.LFunction)
			if !ok {
				L.RaiseError("rex.%s: fn must be a function, got %s", name, L.Get(2).Type())
			}
			if len(r.timers) >= maxTimers {
				r.abort(L, 1, fmt.Errorf("active timer limit (%d) exceeded", maxTimers))
			}
			r.serial++
			a := &alarm{fn: fn, due: time.Now().Add(d), order: r.serial}
			if name == "every" {
				a.interval = d
			}
			r.timers[a] = true
			u := L.NewUserData()
			u.Value = a
			L.SetMetatable(u, meta)
			L.Push(u)
			return 1
		}))
	}
}
func (r *runtime) receive(raw json.RawMessage) (notice, error) {
	n, err := unpack(raw)
	if err == nil && r.scope != "" && n.topic == "session_destroyed" && n.value["session_id"] == r.scope {
		return notice{}, &exitError{0, nil}
	}
	return n, err
}
func (r *runtime) wait(L *lua.LState) int {
	if err := r.subscribe(); err != nil {
		var refused *apiError
		if !errors.As(err, &refused) {
			// The server went away: the script stops as when it does later.
			r.cancel(&exitError{4, err})
		}
		L.RaiseError("%s", err)
	}
	str, ok := L.Get(1).(lua.LString)
	if !ok {
		L.RaiseError("rex.wait: name must be a string, got %s", L.Get(1).Type())
	}
	name := eventName(string(str))
	filter := L.Get(2)
	pos := 3
	if filter.Type() == lua.LTNumber {
		pos = 2
		filter = lua.LNil
	}
	var fields object
	var pred *lua.LFunction
	switch f := filter.(type) {
	case *lua.LTable:
		v, err := luavalue.FromLua(f, map[*lua.LTable]bool{})
		var ok bool
		fields, ok = v.(object)
		if err != nil || !ok {
			L.ArgError(2, "expected field filter")
		}
	case *lua.LFunction:
		pred = f
	case *lua.LNilType:
	default:
		L.ArgError(2, "expected table or function filter")
	}
	var timeout <-chan time.Time
	if L.Get(pos) != lua.LNil {
		t := time.NewTimer(seconds(L, pos, false, "wait", "timeout"))
		defer t.Stop()
		timeout = t.C
	}
	for {
		select {
		case <-r.ctx.Done():
			L.RaiseError("script stopped")
		case <-timeout:
			L.Push(lua.LNil)
			L.Push(lua.LString("timeout"))
			return 2
		case e := <-r.feed:
			n, err := r.receive(e)
			if err != nil {
				r.cancel(err)
				L.RaiseError("script stopped")
			}
			for _, h := range r.handlers {
				if n.matches(h.event) {
					if len(r.pending) >= maxDeferredEvents {
						r.abort(L, 1, errors.New("too many events deferred while waiting"))
					}
					r.pending = append(r.pending, n)
					break
				}
			}
			if !n.matches(name) {
				continue
			}
			match := true
			for k, v := range fields {
				if !reflect.DeepEqual(n.value[k], v) {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			ev, ctx := luavalue.ToLua(L, n.value), r.context(n.session, n.block, "")
			if pred != nil {
				if err := L.CallByParam(lua.P{Fn: pred, NRet: 1, Protect: true}, ev, ctx); err != nil {
					L.RaiseError("%s", err)
				}
				match = lua.LVAsBool(L.Get(-1))
				L.Pop(1)
				if !match {
					continue
				}
			}
			L.Push(ev)
			L.Push(ctx)
			return 2
		}
	}
}
func (r *runtime) dispatch(n notice) {
	cs, cb := r.client.session, r.client.block
	r.client.session, r.client.block = n.session, n.block
	defer func() { r.client.session, r.client.block = cs, cb }()
	// off() may remove this or another handler during dispatch.
	var matching []*handler
	for _, h := range r.handlers {
		if n.matches(h.event) {
			matching = append(matching, h)
		}
	}
	for _, h := range matching {
		if r.ctx.Err() != nil {
			return
		}
		if h.fn != nil {
			r.callback(r.L, h.fn, r.context(n.session, n.block, ""), luavalue.ToLua(r.L, n.value))
		}
	}
}
func (r *runtime) loop() error {
	if len(r.handlers) > 0 {
		if err := r.subscribe(); err != nil {
			return &exitError{4, err}
		}
		scope := "every session"
		if r.scope != "" {
			scope = "session " + r.scope
			if r.opts.session != "" {
				scope = "session " + r.opts.session
			}
		}
		fmt.Fprintf(r.stderr, "listening: %d handler%s, %s; Ctrl-C to stop\n", len(r.handlers), plural(len(r.handlers)), scope)
	} else if len(r.timers) > 0 {
		fmt.Fprintf(r.stderr, "running: %d timer%s; Ctrl-C to stop\n", len(r.timers), plural(len(r.timers)))
	}
	if r.opts.duration > 0 {
		t := time.AfterFunc(r.opts.duration, func() { r.cancel(&exitError{0, nil}) })
		defer t.Stop()
	}
	wake := time.NewTimer(time.Hour)
	defer wake.Stop()
	for len(r.handlers)+len(r.timers) > 0 {
		if err := context.Cause(r.ctx); err != nil {
			return err
		}
		var a *alarm
		for x := range r.timers {
			if a == nil || x.due.Before(a.due) || x.due.Equal(a.due) && x.order < a.order {
				a = x
			}
		}
		var tick <-chan time.Time
		if a != nil {
			wake.Reset(time.Until(a.due))
			tick = wake.C
		}
		if len(r.pending) > 0 {
			n := r.pending[0]
			r.pending[0] = notice{}
			r.pending = r.pending[1:]
			r.dispatch(n)
			continue
		}
		select {
		case <-r.ctx.Done():
			return context.Cause(r.ctx)
		case c := <-r.streams:
			r.output(r.L, c)
		case e := <-r.feed:
			n, err := r.receive(e)
			if err != nil {
				return err
			}
			r.dispatch(n)
		case now := <-tick:
			fn := a.fn
			if a.interval == 0 {
				delete(r.timers, a)
				a.fn = nil
			} else {
				a.due = now.Add(a.interval - (now.Sub(a.due) % a.interval))
			}
			r.callback(r.L, fn, r.context(r.homeSession, r.homeBlock, "timer"))
		}
	}
	return context.Cause(r.ctx)
}
func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
