package config

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// startedProc is a command rex.exec.start started. Its output reaches the
// Lua callbacks while the action waits for it with h:wait, and output that
// arrived by the time the action returns reaches them then, as on Rex.
type startedProc struct {
	cmd            *exec.Cmd
	stdin          io.WriteCloser
	chunks         chan procChunk
	done           chan struct{}
	readers        sync.WaitGroup
	stdout, stderr bytes.Buffer
	onOut, onErr   *lua.LFunction
	detach         bool
	timedOut       bool
	cancel         context.CancelFunc
}

type procChunk struct {
	fn   *lua.LFunction
	data string
}

func (inv *invocation) stopProcs() {
	for _, p := range inv.procs {
		if !p.detach {
			p.kill(syscall.SIGTERM)
		}
	}
}

// drainProcs runs the callbacks for output that has already arrived, once
// the action or key function has returned and before its commands stop.
func (inv *invocation) drainProcs(L *lua.LState) {
	for _, p := range inv.procs {
		if L == nil {
			return
		}
		for {
			select {
			case c := <-p.chunks:
				L.Push(c.fn)
				L.Push(lua.LString(c.data))
				if L.PCall(1, 0, nil) != nil {
					return
				}
				continue
			default:
			}
			break
		}
	}
}

func (p *startedProc) running() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *startedProc) kill(sig syscall.Signal) error {
	if !p.running() || p.cmd.Process == nil {
		return errors.New("the command is not running")
	}
	return p.cmd.Process.Signal(sig)
}

var signals = map[string]syscall.Signal{"SIGTERM": syscall.SIGTERM, "SIGKILL": syscall.SIGKILL, "SIGINT": syscall.SIGINT, "SIGHUP": syscall.SIGHUP, "SIGQUIT": syscall.SIGQUIT}

// pump reads one stream: to its callback when it has one, else to the
// result's buffer.
func (p *startedProc) pump(r io.Reader, fn *lua.LFunction, buf *bytes.Buffer) {
	defer p.readers.Done()
	b := make([]byte, 32<<10)
	for {
		n, err := r.Read(b)
		if n > 0 {
			if fn != nil {
				p.chunks <- procChunk{fn, string(b[:n])}
			} else {
				buf.Write(b[:n])
			}
		}
		if err != nil {
			return
		}
	}
}

// execStart is rex.exec.start: it starts a command and returns a handle.
func (st *State) execStart(L *lua.LState) int {
	o, err := CommandOptions(L, 1, true, func(format string, a ...any) { st.diag(L, "warning", format, a...) })
	if err != nil {
		return st.execFailed(L, err)
	}
	ctx := context.Background()
	if st.run != nil && !o.Detach {
		ctx = st.run.ctx
	}
	p := &startedProc{chunks: make(chan procChunk, 256), done: make(chan struct{}), detach: o.Detach}
	p.onOut, _ = o.Stdout.(*lua.LFunction)
	p.onErr, _ = o.Stderr.(*lua.LFunction)
	if o.Timeout > 0 {
		ctx, p.cancel = context.WithTimeout(ctx, o.Timeout)
	}
	p.cmd = withContext(ctx, o.Cmd)
	p.cmd.Cancel = func() error { return p.cmd.Process.Signal(syscall.SIGTERM) }
	p.cmd.WaitDelay = 2 * time.Second
	fail := func(err error) int {
		L.Push(lua.LNil)
		L.Push(lua.LString(err.Error()))
		return 2
	}
	if o.OpenStdin {
		if p.stdin, err = p.cmd.StdinPipe(); err != nil {
			return fail(err)
		}
	}
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		return fail(err)
	}
	errs, err := p.cmd.StderrPipe()
	if err != nil {
		return fail(err)
	}
	if err := StartError(p.cmd, p.cmd.Start()); err != nil {
		return st.execFailed(L, err)
	}
	p.readers.Add(2)
	go p.pump(out, p.onOut, &p.stdout)
	go p.pump(errs, p.onErr, &p.stderr)
	go func() {
		p.readers.Wait()
		_ = p.cmd.Wait()
		p.timedOut = ctx.Err() == context.DeadlineExceeded
		if p.cancel != nil {
			p.cancel()
		}
		close(p.done)
	}()
	if st.run != nil {
		st.run.procs = append(st.run.procs, p)
	}
	h := L.NewTable()
	h.RawSetString("pid", lua.LNumber(p.cmd.Process.Pid))
	methods := L.NewTable()
	methods.RawSetString("wait", L.NewFunction(func(L *lua.LState) int { return st.procWait(L, p) }))
	methods.RawSetString("write", L.NewFunction(func(L *lua.LState) int {
		data := L.CheckString(2)
		if p.stdin == nil {
			return fail(errors.New("standard input is not open; start the command with stdin = true"))
		}
		if _, err := io.WriteString(p.stdin, data); err != nil {
			return fail(err)
		}
		L.Push(lua.LTrue)
		return 1
	}))
	methods.RawSetString("close_stdin", L.NewFunction(func(L *lua.LState) int {
		if p.stdin != nil {
			_ = p.stdin.Close()
		}
		return 0
	}))
	methods.RawSetString("kill", L.NewFunction(func(L *lua.LState) int {
		sig := syscall.SIGTERM
		switch v := L.Get(2).(type) {
		case lua.LString:
			s, ok := signals[strings.ToUpper(string(v))]
			if !ok {
				return fail(errors.New("unknown signal " + string(v)))
			}
			sig = s
		case lua.LNumber:
			sig = syscall.Signal(int(v))
		}
		if err := p.kill(sig); err != nil {
			return fail(err)
		}
		L.Push(lua.LTrue)
		return 1
	}))
	methods.RawSetString("running", L.NewFunction(func(L *lua.LState) int { L.Push(lua.LBool(p.running())); return 1 }))
	meta := L.NewTable()
	meta.RawSetString("__index", methods)
	L.SetMetatable(h, meta)
	L.Push(h)
	return 1
}

// procWait runs output callbacks until the command exits, then returns the
// same result as rex.exec.
func (st *State) procWait(L *lua.LState, p *startedProc) int {
	var timeout <-chan time.Time
	if n, ok := L.Get(2).(lua.LNumber); ok && n >= 0 {
		t := time.NewTimer(time.Duration(float64(n) * float64(time.Second)))
		defer t.Stop()
		timeout = t.C
	}
	deliver := func(c procChunk) {
		L.Push(c.fn)
		L.Push(lua.LString(c.data))
		L.Call(1, 0)
	}
	for {
		select {
		case c := <-p.chunks:
			deliver(c)
			continue
		case <-p.done:
		case <-timeout:
			L.Push(lua.LNil)
			L.Push(lua.LString("timeout"))
			return 2
		}
		break
	}
	for {
		select {
		case c := <-p.chunks:
			deliver(c)
			continue
		default:
		}
		break
	}
	res := L.NewTable()
	code := p.cmd.ProcessState.ExitCode()
	res.RawSetString("code", lua.LNumber(code))
	if ws, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		res.RawSetString("signal", lua.LString(signalName(ws.Signal())))
	}
	res.RawSetString("stdout", lua.LString(p.stdout.String()))
	res.RawSetString("stderr", lua.LString(p.stderr.String()))
	res.RawSetString("timed_out", lua.LBool(p.timedOut))
	res.RawSetString("ok", lua.LBool(code == 0 && !p.timedOut))
	L.Push(res)
	return 1
}

func signalName(s syscall.Signal) string {
	for name, v := range signals {
		if v == s {
			return name
		}
	}
	return s.String()
}
