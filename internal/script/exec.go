package script

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lockwo/openrex/internal/config"
	lua "github.com/yuin/gopher-lua"
)

// Readers drain both pipes concurrently. Only the Lua owner invokes callbacks.
// A slow callback backpressures the child rather than queuing unbounded output.
type streamChunk struct {
	fn   *lua.LFunction
	data string
}
type streamWriter struct {
	r     *runtime
	scope context.Context
	fn    *lua.LFunction
}

func (w streamWriter) Write(b []byte) (int, error) {
	select {
	case w.r.streams <- streamChunk{w.fn, string(b)}:
	case <-w.scope.Done():
	case <-w.r.ctx.Done():
	}
	return len(b), nil
}
func (r *runtime) output(L *lua.LState, c streamChunk) { r.callback(L, c.fn, lua.LString(c.data)) }

const captureLimit = 8 << 20

type capture struct {
	buf      bytes.Buffer
	overflow bool
}

func (w *capture) Write(b []byte) (int, error) {
	if !w.overflow {
		if len(b) > captureLimit-w.buf.Len() {
			w.overflow = true
			w.buf.Reset()
		} else {
			w.buf.Write(b)
		}
	}
	return len(b), nil
}

type process struct {
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	done        chan struct{}
	cancel      context.CancelFunc
	out, errout *capture
	err         error
	timedOut    atomic.Bool
	text        bool
}

func (p *process) stop() {
	p.cancel()
	select {
	case <-p.done:
		return
	default:
		_ = signalProcess(p.cmd.Process, "SIGKILL")
	}
	<-p.done
}
func luaError(L *lua.LState, err error) int {
	L.Push(lua.LNil)
	L.Push(lua.LString(err.Error()))
	return 2
}
func (p *process) result(L *lua.LState) int {
	var exit *exec.ExitError
	if p.err != nil && !errors.As(p.err, &exit) {
		return luaError(L, p.err)
	}
	v := L.NewTable()
	for k, w := range map[string]*capture{"stdout": p.out, "stderr": p.errout} {
		if w != nil {
			if w.overflow {
				return luaError(L, fmt.Errorf("%s exceeds %d byte capture limit; use a streaming callback", k, captureLimit))
			}
			s := w.buf.String()
			if p.text && goruntime.GOOS == "windows" {
				s = strings.ReplaceAll(s, "\r\n", "\n")
			}
			v.RawSetString(k, lua.LString(s))
		}
	}
	code := p.cmd.ProcessState.ExitCode()
	v.RawSetString("code", lua.LNumber(code))
	v.RawSetString("ok", lua.LBool(code == 0 && !p.timedOut.Load()))
	if s := processSignal(p.cmd.ProcessState); s != "" {
		v.RawSetString("signal", lua.LString(s))
	}
	if p.timedOut.Load() {
		v.RawSetString("timed_out", lua.LTrue)
	}
	L.Push(v)
	return 1
}
func (r *runtime) waitProcess(L *lua.LState, p *process, timeout <-chan time.Time) int {
	for {
		select {
		case <-r.ctx.Done():
			L.RaiseError("script stopped")
		case <-p.done:
			delete(r.children, p)
			return p.result(L)
		case <-timeout:
			return luaError(L, errors.New("timeout"))
		case c := <-r.streams:
			r.output(L, c)
		}
	}
}

func (r *runtime) installExec() {
	L := r.L
	get := func(L *lua.LState) *process {
		p, ok := L.CheckUserData(1).Value.(*process)
		if !ok {
			L.ArgError(1, "expected process")
		}
		return p
	}
	methods := L.NewTable()
	meta := L.NewTypeMetatable("openrex.process")
	meta.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		p := get(L)
		name := L.CheckString(2)
		if name == "pid" {
			L.Push(lua.LNumber(p.cmd.Process.Pid))
		} else {
			L.Push(methods.RawGetString(name))
		}
		return 1
	}))
	methods.RawSetString("wait", L.NewFunction(func(L *lua.LState) int {
		p := get(L)
		var ch <-chan time.Time
		if L.Get(2) != lua.LNil {
			t := time.NewTimer(seconds(L, 2, false, "h:wait", "seconds"))
			defer t.Stop()
			ch = t.C
		}
		return r.waitProcess(L, p, ch)
	}))
	methods.RawSetString("running", L.NewFunction(func(L *lua.LState) int {
		select {
		case <-get(L).done:
			L.Push(lua.LFalse)
		default:
			L.Push(lua.LTrue)
		}
		return 1
	}))
	methods.RawSetString("kill", L.NewFunction(func(L *lua.LState) int {
		p := get(L)
		sig := L.OptString(2, "SIGTERM")
		select {
		case <-p.done:
			return luaError(L, os.ErrProcessDone)
		default:
		}
		if err := signalProcess(p.cmd.Process, sig); err != nil {
			return luaError(L, err)
		}
		L.Push(lua.LTrue)
		return 1
	}))
	methods.RawSetString("close_stdin", L.NewFunction(func(L *lua.LState) int {
		p := get(L)
		if p.stdin != nil {
			_ = p.stdin.Close()
			p.stdin = nil
		}
		L.Push(lua.LTrue)
		return 1
	}))
	methods.RawSetString("write", L.NewFunction(func(L *lua.LState) int {
		p := get(L)
		s := L.CheckString(2)
		if p.stdin == nil {
			return luaError(L, errors.New("stdin closed"))
		}
		in := p.stdin
		done := make(chan error, 1)
		go func() { _, err := io.WriteString(in, s); done <- err }()
		for {
			select {
			case <-r.ctx.Done():
				L.RaiseError("script stopped")
			case err := <-done:
				if err != nil {
					return luaError(L, err)
				}
				L.Push(lua.LTrue)
				return 1
			case c := <-r.streams:
				r.output(L, c)
			}
		}
	}))
	execAPI := L.NewTable()
	slots := make(chan struct{}, 128)
	start := func(async bool) lua.LGFunction {
		return func(L *lua.LState) int {
			pos := 1
			if !async {
				pos = 2
			}
			opts, err := config.CommandOptions(L, pos, async, func(format string, a ...any) { r.decl.Warn(L, format, a...) })
			if err != nil {
				return luaError(L, err)
			}
			cmd := opts.Cmd
			ctx, cancel := context.WithCancel(context.Background())
			p := &process{cmd: cmd, cancel: cancel, done: make(chan struct{}), text: opts.Text}
			stream := func(v lua.LValue, dst **capture) io.Writer {
				if v == lua.LFalse {
					return nil
				}
				if fn, ok := v.(*lua.LFunction); ok {
					return streamWriter{r, ctx, fn}
				}
				*dst = &capture{}
				return *dst
			}
			cmd.Stdout, cmd.Stderr = stream(opts.Stdout, &p.out), stream(opts.Stderr, &p.errout)
			select {
			case slots <- struct{}{}:
			default:
				cancel()
				return luaError(L, errors.New("too many running subprocesses"))
			}
			if opts.OpenStdin {
				in, err := cmd.StdinPipe()
				if err != nil {
					<-slots
					cancel()
					return luaError(L, err)
				}
				p.stdin = in
			}
			configureProcess(cmd)
			cmd.WaitDelay = 2 * time.Second
			if err := config.StartError(cmd, cmd.Start()); err != nil {
				if p.stdin != nil {
					p.stdin.Close()
				}
				<-slots
				cancel()
				return luaError(L, err)
			}
			if opts.Timeout > 0 {
				go func() {
					t := time.NewTimer(opts.Timeout)
					defer t.Stop()
					select {
					case <-p.done:
						return
					case <-ctx.Done():
						return
					case <-t.C:
					}
					p.timedOut.Store(true)
					_ = signalProcess(cmd.Process, "SIGTERM")
					t.Reset(2 * time.Second)
					select {
					case <-p.done:
					case <-ctx.Done():
					case <-t.C:
						_ = signalProcess(cmd.Process, "SIGKILL")
					}
				}()
			}
			go func() { p.err = cmd.Wait(); close(p.done); cancel(); <-slots }()
			if !opts.Detach {
				if r.children == nil {
					r.children = map[*process]bool{}
				}
				for old := range r.children {
					select {
					case <-old.done:
						delete(r.children, old)
					default:
					}
				}
				r.children[p] = true
			}
			if !async {
				return r.waitProcess(L, p, nil)
			}
			u := L.NewUserData()
			u.Value = p
			L.SetMetatable(u, meta)
			L.Push(u)
			return 1
		}
	}
	mt := L.NewTable()
	mt.RawSetString("__call", L.NewFunction(start(false)))
	L.SetMetatable(execAPI, mt)
	execAPI.RawSetString("start", L.NewFunction(start(true)))
	r.rex.RawSetString("exec", execAPI)
}
