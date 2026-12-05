package script

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/rexcontrol"
	"github.com/lockwo/openrex/internal/server"
	"github.com/lockwo/openrex/internal/transport"
)

// liveServer serves a server on a control socket, as server run does, and
// connects scripts to it. stop ends the server's connections.
func liveServer(t *testing.T) (stop func()) {
	t.Helper()
	for _, name := range []string{"REX_SESSION", "REX_BLOCK", "REX_CLIENT", "OPENREX_TOKEN"} {
		t.Setenv(name, "")
	}
	dir, err := os.MkdirTemp("", "rx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for _, key := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(key, dir)
	}
	s := server.New()
	path := filepath.Join(dir, "s")
	if goruntime.GOOS == "windows" {
		// A local server listens on a named pipe there, named as uniquely
		// as the directory.
		path = `\\.\pipe\openrex-test-` + filepath.Base(dir)
	}
	ln, err := rexcontrol.ListenLocal(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := rexcontrol.New(ctx, s, ln)
	done := make(chan struct{})
	go func() { defer close(done); _ = h.Serve(ln, rexcontrol.PeerAdmit) }()
	stop = func() { cancel(); ln.Close(); <-done }
	t.Cleanup(func() { stop(); s.Close() })
	saved := Connect
	Connect = func() (*transport.Server, Opener, error) {
		srv := transport.Local(path)
		return srv, srv.Open, nil
	}
	t.Cleanup(func() { Connect = saved })
	return sync.OnceFunc(stop)
}
func runTest(t *testing.T, expected int, args ...string) (string, string) {
	t.Helper()
	var out, why bytes.Buffer
	status := Run(args, nil, &out, &why)
	if status != expected {
		t.Fatalf("exit %d, want %d: %s %s", status, expected, out.String(), why.String())
	}
	return out.String(), why.String()
}
func TestArgumentsAndActions(t *testing.T) {
	liveServer(t)
	p := filepath.Join(t.TempDir(), "args.json")
	if err := os.WriteFile(p, []byte(`{"n":"2","x":[false,1]}`), 0600); err != nil {
		t.Fatal(err)
	}
	script := `rex.action{name="test",title="test",run=function(ctx,args) return {v=args.n,ok=not args.x[1],origin=ctx.origin} end}`
	path := filepath.Join(t.TempDir(), "actions.lua")
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	out, _ := runTest(t, 0, path, "-a", "test", "--args", "@"+p)
	if out != "{\"ok\":true,\"origin\":\"api\",\"v\":\"2\"}\n" {
		t.Fatal(out)
	}
	runTest(t, 2, "-e", "return 1", "--args", "{}", "x=1")
	runTest(t, 2, "-e", "return 1", "x=1", "x=2")
	runTest(t, 2, "-e", "return 1", "--args", "[]")
}
func TestTimersCannotInterruptOrEscapeStop(t *testing.T) {
	liveServer(t)
	out, why := runTest(t, 19, "-e", `local count=0; local t; t=rex.every(.001,function(ctx) assert(ctx.origin=='timer');count=count+1;if count==2 then t:cancel();assert(not t:active());pcall(function()rex.stop(19)end);print('continued') end end); rex.sleep(.015); print(count)`)
	if out != "0\n" || strings.Contains(why, "Error:") {
		t.Fatal(out, why)
	}
	out, why = runTest(t, 1, "-e", `pcall(function() for n=1,1025 do rex.after(60,function()end) end end); print('continued')`)
	if out != "" || !strings.Contains(why, "1024") {
		t.Fatal(out, why)
	}
}
func TestWaitAndHandlersUseRealEvents(t *testing.T) {
	liveServer(t)
	out, _ := runTest(t, 0, "--all", "--fail-fast", "--for", "2s", "-e", `local id=assert(rex.call('session.create',{label='original'})).session_id
local got=0; local function renamed(ctx,e) assert(ctx.session_id==id and e.payload.label=='changed' and rex.session.view{}.label=='changed');got=got+1;print('handled'); end
rex.on('session_label_changed',renamed)
-- As Rex's, a script hears events once it first waits.
assert(rex.wait('unused',nil,.001)==nil)
assert(rex.call('session.set_label',{session_id=id,label='changed'}));local e,c=rex.wait('session_label_changed',function(e,c)return c.session_id==id and e.label=='changed' end,1);assert(e and c.session_id==id and got==0);local a,b=rex.wait('unused',{label='a'},.001);assert(a==nil and b=='timeout');print('waited')`)
	if out != "waited\nhandled\n" {
		t.Fatal(out)
	}
}
func TestHandlerFailureAndFailFast(t *testing.T) {
	liveServer(t)
	const script = `rex.on('session_created',function()error('bad event',0)end);rex.on('session_created',function()rex.stop(9)end);rex.after(0,function()assert(rex.call('session.create',{label='event'}))end)`
	for _, fast := range []bool{false, true} {
		code := 9
		args := []string{"--all", "--for", "1s", "-e", script}
		if fast {
			code = 1
			args = append(args, "--fail-fast")
		}
		_, why := runTest(t, code, args...)
		if !strings.Contains(why, "Error: bad event") {
			t.Fatal(why)
		}
	}
}
func TestScopedSessionDestruction(t *testing.T) {
	liveServer(t)
	runTest(t, 0, "-e", `assert(rex.call('session.create',{label='temporary'}))`)
	out, _ := runTest(t, 0, "-s", "temporary", "--for", "1s", "-e", `assert(rex.call('session.destroy',{session_id=rex.session_id}));rex.wait('nothing',nil,1);print('continued')`)
	if out != "" {
		t.Fatal(out)
	}
}

type readyWriter struct {
	once  sync.Once
	ready chan struct{}
}

func (w *readyWriter) Write(b []byte) (int, error) {
	w.once.Do(func() { close(w.ready) })
	return len(b), nil
}
func TestDisconnectStopsWaitingScript(t *testing.T) {
	stop := liveServer(t)
	ready := &readyWriter{ready: make(chan struct{})}
	done := make(chan int, 1)
	go func() { done <- Run([]string{"-e", `print('ready');rex.wait('missing')`}, nil, ready, io.Discard) }()
	select {
	case <-ready.ready:
	case <-time.After(time.Second):
		t.Fatal("not listening")
	}
	stop()
	select {
	case code := <-done:
		if code != 4 {
			t.Fatal(code)
		}
	case <-time.After(time.Second):
		t.Fatal("script did not observe disconnection")
	}
}
func TestExecProcessLifecycle(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("POSIX test command")
	}
	liveServer(t)
	out, _ := runTest(t, 0, "-e", `local r=assert(rex.exec({'/bin/sh','-c','cat; printf %s "$X" >&2; exit 8'},{env={X='one two'},clear_env=true,stdin='input'}));assert(r.code==8 and not r.ok and r.stdout=='input' and r.stderr=='one two');local chunks={};local h=assert(rex.exec.start({'/bin/cat'},{stdin=true,stdout=function(s)table.insert(chunks,s)end}));assert(h:running() and h.pid>0);local a,b=h:wait(.001);assert(not a and b=='timeout');assert(h:write('local'));h:close_stdin();r=assert(h:wait());assert(r.ok and r.stdout==nil and not h:running() and h:wait().ok);local late=assert(rex.exec({'/bin/sleep','3'},{timeout=.01}));assert(late.timed_out and late.signal=='SIGTERM');return table.concat(chunks)`)
	if out != "\"local\"\n" {
		t.Fatal(out)
	}
}

func TestCommandOwnershipEndsWithCallback(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("POSIX commands")
	}
	liveServer(t)
	out, _ := runTest(t, 0, "--fail-fast", "-e", `
local owned = assert(rex.exec.start({'/bin/sleep','5'}))
local kept = assert(rex.exec.start({'/bin/sh','-c','sleep .02; printf detached'},{detach=true}))
rex.after(0,function()
  assert(not owned:running() and not owned:wait().ok)
  print(assert(kept:wait()).stdout)
end)`)
	if out != "detached\n" {
		t.Fatal(out)
	}
}

func TestTimerRestoresStartingContext(t *testing.T) {
	liveServer(t)
	id, _ := runTest(t, 0, "-e", `print(assert(rex.call('session.create',{label='home'})).session_id)`)
	t.Setenv("REX_SESSION", strings.TrimSpace(id))
	out, _ := runTest(t, 0, "--all", "--fail-fast", "--for", "1s", "-e", `
local other=assert(rex.call('session.create',{label='other'})).session_id
rex.on('session_label_changed',function(ctx)
  assert(ctx.session_id==other and rex.session.view{}.label=='foreign')
  rex.after(0,function(ctx)
    assert(ctx.session_id==rex.session_id and rex.session.view{}.label=='home')
    print('back home'); rex.stop()
  end)
end)
rex.after(0,function() assert(rex.call('session.set_label',{session_id=other,label='foreign'})) end)`)
	if out != "back home\n" {
		t.Fatal(out)
	}
}
