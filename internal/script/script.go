// Package script runs Lua and its subprocesses locally. Only server API calls
// and the events they subscribe to cross the client's control connection.
package script

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lockwo/openrex/internal/buildinfo"
	"github.com/lockwo/openrex/internal/clicolor"
	"github.com/lockwo/openrex/internal/config"
	"github.com/lockwo/openrex/internal/luavalue"
	"github.com/lockwo/openrex/internal/transport"
	lua "github.com/yuin/gopher-lua"
)

type object = map[string]any

// apiError is a failed server call, worded as Rex's CLI words it.
type apiError struct {
	id      string
	code    int // the HTTP-style status
	reason  string
	message string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("stream response %q failed: %s (status=%d code=%s)", e.id, e.message, e.code, e.reason)
}

// Opener opens a control connection to the server the invocation chose,
// within its --timeout, failing as every other command does.
type Opener func(ctx context.Context, info *transport.ClientInfo, token string) (*transport.Control, error)

// Connect reaches the server the invocation chose, starting the local one
// if it is missing, as every Rex command does. main sets it.
var Connect func() (*transport.Server, Opener, error)

// Timeout is the invocation's --timeout, which limits each nonstreaming
// request. main sets it.
var Timeout = func() time.Duration { return 0 }

// limit bounds one request by the invocation's --timeout when the client
// is limited: api and events requests are, as Rex's are, while a script's
// own calls may wait as long as their methods do.
func (c *client) limit() (context.Context, context.CancelFunc) {
	if d := Timeout(); c.limited && d > 0 {
		return context.WithTimeout(c.context(), d)
	}
	return context.WithCancel(c.context())
}

// client is the script's one connection to the server for its whole run,
// as a Rex script's is.
type client struct {
	session, block string
	ctx            context.Context
	srv            *transport.Server
	conn           *transport.Control
	limited        bool
	// reach connects to a host other than the invocation's server.
	reach func() (*transport.Server, Opener, error)
}

func newClient() *client {
	return &client{block: os.Getenv("REX_BLOCK"), session: os.Getenv("REX_SESSION")}
}

func (c *client) context() context.Context {
	if c.ctx == nil {
		return context.Background()
	}
	return c.ctx
}

func (c *client) connect() error {
	if c.conn != nil {
		return nil
	}
	reach := c.reach
	if reach == nil {
		reach = Connect
	}
	srv, open, err := reach()
	if err != nil {
		return err
	}
	conn, err := open(c.context(), &transport.ClientInfo{Kind: "cli", Platform: transport.Platform(), Name: "openrex", Version: buildinfo.Version()}, "")
	if err != nil {
		srv.Close()
		return err
	}
	c.srv, c.conn = srv, conn
	return nil
}

func (c *client) close() {
	if c.conn != nil {
		c.conn.Close()
		c.srv.Close()
	}
}

// callRaw calls a method and returns its result as the server sent it.
// callRaw sends args, a JSON object, as written: its keys keep their
// order, as they do from Rex's CLI.
func (c *client) callRaw(name string, args json.RawMessage) (json.RawMessage, error) {
	if err := c.connect(); err != nil {
		return nil, err
	}
	var payload any
	if args != nil {
		payload = args
	}
	var out json.RawMessage
	ctx, cancel := c.limit()
	defer cancel()
	err := c.conn.Call(ctx, name, payload, &out)
	var we *transport.WireError
	if errors.As(err, &we) {
		return nil, &apiError{we.ID, we.Status, we.Code, we.Message}
	}
	return out, err
}

func (c *client) call(name string, args object) (object, error) {
	var payload any
	if args != nil {
		payload = args
	}
	return c.callValue(name, payload)
}

// callValue calls a method with any arguments, which the server checks.
func (c *client) callValue(name string, payload any) (object, error) {
	if err := c.connect(); err != nil {
		return nil, err
	}
	var out object
	ctx, cancel := c.limit()
	defer cancel()
	err := c.conn.Call(ctx, name, payload, &out)
	var we *transport.WireError
	if errors.As(err, &we) {
		return nil, &apiError{we.ID, we.Status, we.Code, we.Message}
	}
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = object{}
	}
	return out, nil
}

func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(err error) int { clicolor.Error(stderr, err); return 1 }
	o, err := parseOptions(args, stdin)
	if err != nil {
		clicolor.Error(stderr, err)
		writeDoUsage(stderr)
		return 2
	}
	if o.help {
		fmt.Fprintln(stdout, doHelp)
		return 0
	}
	name := o.name
	// Lua knows a file by its full path, and messages show the path as
	// given. Rex names -e and stdin scripts as Lua does.
	chunk, shown := name, name
	var src io.Reader
	switch {
	case name == "-e":
		src = strings.NewReader(o.code)
	case name == "-":
		src = stdin
		chunk, shown = "stdin", "stdin"
	case strings.HasSuffix(name, ".lua") || strings.ContainsAny(name, `/\`):
		file, err := os.Open(name)
		if err != nil {
			return fail(err)
		}
		defer file.Close()
		src = file
		if abs, err := filepath.Abs(name); err == nil {
			chunk = abs
		}
	default:
		if o.action != "" {
			return fail(errors.New("use --action with a script"))
		}
		return runAction(o, stdout, stderr)
	}
	L := lua.NewState()
	defer L.Close()
	c := newClient()
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupt)
	go func() {
		select {
		case <-interrupt:
			cancel(&exitError{130, nil})
		case <-ctx.Done():
		}
	}()
	c.ctx = ctx
	defer c.close()
	if err := c.connect(); err != nil {
		clicolor.Error(stderr, err)
		return exitCode(err)
	}
	if err := c.target(o.session, o.block); err != nil {
		clicolor.Error(stderr, err)
		return exitCode(err)
	}
	// A script scoped to a session attaches it at once, and hears its
	// events from the start.
	scope := ""
	if o.session != "" && !o.all {
		scope = c.session
		if _, err := c.call("session.attach", object{"session_id": scope}); err != nil {
			return fail(err)
		}
	}
	rex := L.NewTable()
	L.SetGlobal("rex", rex)
	r := &runtime{
		L: L, rex: rex, client: c, ctx: ctx, cancel: cancel, opts: o, stderr: stderr,
		scope: scope, homeSession: c.session, homeBlock: c.block, clientID: os.Getenv("REX_CLIENT"),
		feed: make(chan json.RawMessage, maxDeferredEvents), timers: make(map[*alarm]bool),
		streams: make(chan streamChunk),
	}
	L.SetContext(ctx)
	setID(rex, "session_id", c.session)
	setID(rex, "block_id", c.block)
	setID(rex, "client_id", r.clientID)
	argsTable := luavalue.ToLua(L, o.args)
	rex.RawSetString("args", argsTable)
	r.decl = config.NewDo(L, rex, chunk, shown, stderr)
	r.installRuntime()
	r.installExec()
	r.installUtilities()
	invokeAction := rex.RawGetString("invoke").(*lua.LFunction)
	L.SetField(L.GetGlobal("os"), "exit", rex.RawGetString("stop"))
	for lib, key := range map[string]string{"os": "execute", "io": "popen"} {
		L.SetField(L.GetGlobal(lib), key, L.NewFunction(func(L *lua.LState) int { L.RaiseError("%s.%s is unavailable; use rex.exec", lib, key); return 0 }))
	}
	apiTable(L, rex, c, true)
	r.installServers()
	defer func() {
		for _, remote := range r.remotes {
			remote.close()
		}
	}()
	L.SetGlobal("print", L.NewFunction(func(L *lua.LState) int {
		for i := 1; i <= L.GetTop(); i++ {
			if i > 1 {
				fmt.Fprint(stdout, "\t")
			}
			fmt.Fprint(stdout, L.Get(i).String())
		}
		fmt.Fprintln(stdout)
		return 0
	}))
	fn, err := L.Load(src, chunk)
	if err != nil {
		return fail(err)
	}
	err = r.call(L, fn, 1)
	for _, d := range r.decl.Loaded() {
		if d.Source != "" {
			fmt.Fprintf(stderr, "%s %s: %s\n", d.Severity, d.Source, d.Message)
		} else {
			fmt.Fprintf(stderr, "%s: %s\n", d.Severity, d.Message)
		}
	}
	if err != nil || ctx.Err() != nil {
		return r.result(err)
	}
	r.loaded = true
	if o.action != "" {
		L.Pop(1)
		r.entryAction = true
		if err := r.call(L, invokeAction, 2, lua.LString(o.action), argsTable); err != nil || ctx.Err() != nil {
			return r.result(err)
		}
		if why := L.Get(-1); why != lua.LNil {
			return fail(errors.New(why.String()))
		}
		L.Pop(1)
		r.entryAction = false
	}
	if ret := L.Get(-1); ret != lua.LNil {
		x, err := luavalue.FromLua(ret, map[*lua.LTable]bool{})
		if err != nil {
			return fail(err)
		}
		enc := json.NewEncoder(stdout)
		if o.pretty {
			enc.SetIndent("", "  ")
		}
		if err = enc.Encode(x); err != nil {
			return fail(err)
		}
	}
	if err := r.loop(); err != nil {
		return r.result(err)
	}
	return 0
}
