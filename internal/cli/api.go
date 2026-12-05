package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/buildinfo"
	"github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/settings"
	"github.com/lockwo/openrex/internal/sshaskpass"
	"github.com/lockwo/openrex/internal/status"
	"github.com/lockwo/openrex/internal/transport"
)

type failure struct {
	code    int
	message string
}

func (e *failure) Error() string { return e.message }
func fail(code int, format string, values ...any) error {
	return &failure{code: code, message: fmt.Sprintf(format, values...)}
}

// rpcFailure is a control request the server refused, worded as Rex's CLI
// words it.
type rpcFailure struct {
	*failure
	wire *transport.WireError
}

func (e *rpcFailure) Unwrap() error { return e.failure }

// client is one invocation's connection to its server, which it opens on
// first use and keeps for the rest of the command, as Rex's CLI does.
type client struct {
	srv *transport.Server
	// env names the variable that chose the server, which prefixes
	// connection errors.
	env  string
	conn *transport.Control
	// info is the client information of the hello; nil sends none.
	info *transport.ClientInfo
	// views are the session views session.attach returned.
	views map[string]json.RawMessage
	// dialErr is why the last connection to the server failed.
	dialErr error
}

// cliInfo is how this CLI introduces itself to the server.
func cliInfo() *transport.ClientInfo {
	return &transport.ClientInfo{Kind: "cli", Platform: transport.Platform(), Name: "openrex", Version: buildinfo.Version()}
}

// serverChoice is the -S value of this invocation.
var serverChoice string

// chooseServer finds the server this invocation talks to: -S, else
// REX_SERVER (ignored when it is no endpoint), else OPENREX_URL, OpenRex's
// HTTP listener, else the local server's default endpoint.
func chooseServer() (*transport.Server, string, error) {
	if serverChoice != "" {
		s, err := resolveServer(serverChoice)
		return s, "", err
	}
	if v := os.Getenv("REX_SERVER"); v != "" {
		if s, err := transport.Parse(v); err == nil {
			if transport.IsLabel(v) {
				s, err = resolveServer(v)
			}
			return s, "REX_SERVER", err
		}
	}
	return localServer()
}

// localServer is this machine's own server: OPENREX_URL, OpenRex's HTTP
// listener, else the local server's default endpoint. -S and REX_SERVER do
// not change it.
func localServer() (*transport.Server, string, error) {
	if v := os.Getenv("OPENREX_URL"); v != "" {
		s, err := transport.Parse(v)
		if err != nil {
			return nil, "", fail(4, "OPENREX_URL: %v", err)
		}
		if s.IsHTTP() {
			u, _ := url.Parse(s.Origin())
			if u.Scheme != "https" && !settings.Loopback(u.Hostname()) {
				return nil, "", fail(4, "OPENREX_URL must be an HTTPS origin or a loopback HTTP origin")
			}
			if !settings.Loopback(u.Hostname()) && os.Getenv("OPENREX_TOKEN") == "" {
				return nil, "", fail(4, "set OPENREX_TOKEN to the credential for the remote HTTPS server")
			}
			if s.Token, err = settings.Token(false); err != nil {
				return nil, "", fail(4, "%v", err)
			}
		}
		return s, "", nil
	}
	s, err := transport.Default()
	if err != nil {
		return nil, "", fail(4, "%v", err)
	}
	return s, "", nil
}

// resolveServer reads a -S value: an address, or the label of a host.
func resolveServer(value string) (*transport.Server, error) {
	if transport.IsLabel(value) {
		if r := localHost(value); r != nil {
			return reachHost(r)
		}
	}
	return parseServer(value)
}

// parseServer reads a server address, giving OpenRex's HTTP listener its
// credential.
func parseServer(value string) (*transport.Server, error) {
	s, err := transport.Parse(value)
	if err != nil {
		return nil, fail(2, "%v", err)
	}
	// OpenRex's HTTP listener asks for the owner's credential. It goes only
	// to a loopback origin of this machine, or one OPENREX_TOKEN is for.
	if s.IsHTTP() {
		u, _ := url.Parse(s.Origin())
		if os.Getenv("OPENREX_TOKEN") != "" || settings.Loopback(u.Hostname()) {
			s.Token, _ = settings.Token(false)
		}
	}
	return s, nil
}

// connect reaches the server, first starting the local one if it is the
// server meant and it is missing, as Rex's --autostart does.
func connect() (*client, error) {
	c, err := dial()
	if err != nil {
		return nil, err
	}
	if err := c.start(); err != nil {
		return nil, err
	}
	return c, nil
}

// connectLocal reaches this machine's own server, whatever -S and
// REX_SERVER say, starting it as connect does.
func connectLocal() (*client, error) {
	s, _, err := localServer()
	if err != nil {
		return nil, err
	}
	c := &client{srv: s, info: cliInfo()}
	if err := c.start(); err != nil {
		return nil, err
	}
	return c, nil
}

// start starts the local server the client is meant to reach if it is
// missing and autostart allows it.
func (c *client) start() error {
	if !c.srv.IsLocal() || c.srv.Listening() {
		return nil
	}
	root, _ := endpoint.RuntimeRoot()
	switch {
	case !autostart:
		return c.prefixed(fail(4, "no OpenRex server is running at %s, and autostart is disabled", c.srv.Path))
	case c.srv.Pipe || !within(c.srv.Path, root):
		return c.prefixed(fail(4, "no OpenRex server is running at %s. OpenRex starts a server on its own only for your personal socket, below %s, so it did not start one here.\nTo run a server of your own there, run: openrex server run --listen %s", c.srv.Path, root, c.srv.Path))
	}
	// Like Rex's, a server a command starts stops once it is idle, and the
	// start is part of connecting, within --timeout.
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	_, _, err := startServer(ctx, startRequest{exitEmpty: true, listen: c.srv})
	if errors.Is(err, context.DeadlineExceeded) {
		return c.prefixed(fail(4, "connecting to Rex server %s timed out after %s; increase --timeout: %v", c.srv.TimeoutName(), requestTimeout, context.DeadlineExceeded))
	}
	return err
}

// Server reaches the server this invocation chose, starting the local one
// as any command does: what do, api and events connect to. open opens a
// control connection to it within the global --timeout, failing as every
// command does.
func Server() (srv *transport.Server, open func(context.Context, *transport.ClientInfo, string) (*transport.Control, error), err error) {
	c, err := connect()
	if err != nil {
		return nil, nil, err
	}
	return c.srv, c.open, nil
}

// RequestTimeout is the global --timeout of this invocation.
func RequestTimeout() time.Duration { return requestTimeout }

// dial picks the server without starting one.
func dial() (*client, error) {
	s, env, err := chooseServer()
	if err != nil {
		return nil, err
	}
	return &client{srv: s, env: env, info: cliInfo()}, nil
}

func within(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (c *client) prefixed(err error) error {
	var f *failure
	if c.env != "" && errors.As(err, &f) {
		f.message = c.env + ": " + f.message
	}
	return err
}

// errNotLocal is Rex's refusal of a command that acts only on a server of
// this machine when the invocation names another.
const errNotLocal = "operation requires a local Unix server endpoint"

// requireLocal refuses a server that is not a socket or pipe of this
// machine, as Rex's server stop, start and logs do. OpenRex's own loopback
// HTTP listener, reached through OPENREX_URL, counts as this machine's.
func (c *client) requireLocal() error {
	if c.srv.IsLocal() || c.ownHTTP() {
		return nil
	}
	return c.prefixed(fail(1, errNotLocal))
}

// ownHTTP reports whether the client reached this machine's own server
// through OPENREX_URL at a loopback origin, with neither -S nor REX_SERVER
// naming another server.
func (c *client) ownHTTP() bool {
	if explicitServer || c.env != "" || os.Getenv("OPENREX_URL") == "" || !c.srv.IsHTTP() {
		return false
	}
	u, err := url.Parse(c.srv.Origin())
	return err == nil && settings.Loopback(u.Hostname())
}

// logEndpoint is the endpoint whose server start log belongs to the server
// the client reached: its socket, or for OPENREX_URL's loopback listener
// the default socket, the server that openrex server start runs. It is ""
// for a server elsewhere.
func (c *client) logEndpoint() string {
	switch {
	case c.srv.IsLocal():
		return c.endpointName()
	case c.ownHTTP():
		if d, err := transport.Default(); err == nil {
			return d.Name
		}
	}
	return ""
}

// control returns the invocation's connection, opening it on first use.
func (c *client) control(ctx context.Context) (*transport.Control, error) {
	if c.conn != nil {
		return c.conn, nil
	}
	conn, err := c.open(ctx, c.info, "")
	if err != nil {
		return nil, err
	}
	c.conn = conn
	return conn, nil
}

// open opens a further connection to the same server: with a reconnect
// token, one that resumes an earlier client.
func (c *client) open(ctx context.Context, info *transport.ClientInfo, token string) (*transport.Control, error) {
	// Like Rex, every --timeout is a deadline: 0 or less times out at once.
	var dctx context.Context
	var cancel context.CancelFunc
	if c.srv.SSH != nil && sshaskpass.Interactive() {
		dctx, cancel = sshaskpass.WithTimeout(ctx, requestTimeout)
	} else {
		dctx, cancel = context.WithTimeout(ctx, requestTimeout)
	}
	defer cancel()
	conn, err := c.srv.Open(dctx, info, token)
	if err != nil {
		c.dialErr = err
		return nil, c.connectError(ctx, dctx, err)
	}
	return conn, nil
}

func (c *client) connectError(ctx, dctx context.Context, err error) error {
	if ctx.Err() != nil {
		if c.srv.SSH != nil && errors.Is(ctx.Err(), context.Canceled) {
			return fail(130, "interrupted")
		}
		return ctx.Err()
	}
	if dctx.Err() != nil {
		if printed := transport.SSHPrinted(err); printed != "" {
			return c.prefixed(fail(4, "connecting to Rex server %s timed out after %s before ssh finished. %s", c.srv.Name, requestTimeout, printed))
		}
		return c.prefixed(fail(4, "connecting to Rex server %s timed out after %s; increase --timeout: %v", c.srv.TimeoutName(), requestTimeout, dctx.Err()))
	}
	var missing *transport.ErrNotRunning
	if errors.As(err, &missing) {
		return c.prefixed(fail(4, "no OpenRex server is running at %s, and autostart is disabled", missing.Path))
	}
	return c.prefixed(fail(4, "%v", err))
}

// dialControl opens a connection of its own, as forward does to resume
// its client after the server drops it. labeled names this machine in the
// hello.
func (c *client) dialControl(ctx context.Context, labeled bool, token string) (*transport.Control, error) {
	info := cliInfo()
	if labeled {
		info.Label = clientLabel()
	}
	return c.open(ctx, info, token)
}

func clientLabel() string {
	name, _ := os.Hostname()
	name, _, _ = strings.Cut(name, ".")
	return name
}

// close ends the invocation's connection normally.
func (c *client) close() {
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
	c.srv.Close()
}

// drop ends the invocation's connection as Rex's server status does,
// without a closing handshake.
func (c *client) drop() {
	if c.conn != nil {
		c.conn.Drop()
		c.conn = nil
	}
	c.srv.Close()
}

// rpc calls a rex.control.v1 method on the invocation's connection.
// Failures read like the stock client's, with the request's ID.
func (c *client) rpc(ctx context.Context, method string, payload, result any) error {
	conn, err := c.control(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	return wireFailure(conn.Call(ctx, method, payload, result))
}

// wireFailure words a failed request as Rex's CLI does.
func wireFailure(err error) error {
	var we *transport.WireError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &we):
		exit := 1
		switch we.Code {
		case "not_found", "session_not_found":
			exit = 3
		case "unauthorized":
			exit = 4
		}
		return &rpcFailure{&failure{exit, fmt.Sprintf("stream response %q failed: %s (status=%d code=%s)", we.ID, we.Message, we.Status, we.Code)}, we}
	case errors.Is(err, transport.ErrClosed):
		return fail(4, "%v", err)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return err
	}
	return fail(4, "%v", err)
}

// attach attaches the invocation to a session, as Rex's CLI does before it
// acts on one.
func (c *client) attach(ctx context.Context, session string) error {
	var res struct {
		View json.RawMessage `json:"view"`
	}
	if err := c.rpc(ctx, "session.attach", map[string]string{"session_id": session}, &res); err != nil {
		return err
	}
	if c.views == nil {
		c.views = map[string]json.RawMessage{}
	}
	c.views[session] = res.View
	return nil
}

type block struct {
	ID            string         `json:"block_id"`
	Label         string         `json:"label"`
	Direction     string         `json:"direction"`
	ExitCode      *int           `json:"exit_code"`
	Cols          int            `json:"cols,omitempty"`
	Rows          int            `json:"rows,omitempty"`
	Title         string         `json:"title,omitempty"`
	ProgramStatus *status.Record `json:"program_status,omitempty"`
}

// encodeRaw is a payload as JSON, for messages.
func encodeRaw(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
