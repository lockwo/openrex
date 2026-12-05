package cli

import (
	"context"
	"errors"
	"fmt"
	"github.com/lockwo/openrex/internal/transport"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

// The commands that move bytes between this machine and a server: cp,
// forward and open, and block stream, which Rex lists but does not run.

var portFlagCheck = func(v string) error {
	_, err := strconv.ParseUint(v, 0, 16)
	return err
}

func init() {
	session := func(usage string) flagSpec {
		return flagSpec{name: "session", short: "s", typ: stringFlag, varname: "SESSION", usage: usage}
	}
	one := func(kind string) []flagSpec {
		return []flagSpec{
			{name: "bind", short: "b", typ: stringFlag, varname: "ADDRESS", def: "127.0.0.1", usage: "listen on ADDRESS (* means every interface)"},
			{name: "port", short: "p", typ: stringFlag, varname: "PORT", usage: "listen on PORT (0 picks a free port)", check: portFlagCheck},
			session("keep the forward's block in session SESSION"),
		}
	}
	rexCommands = append(rexCommands,
		&rexCommand{path: "open", use: "open URL|FILE...", short: "Open URLs and files on the Rex client's machine", long: openLong, offline: true,
			args: minArgs(1), run: runOpen},
		&rexCommand{path: "cp", use: "cp [-r] SOURCE... DEST", short: "Copy files to or from a server", long: cpLong,
			flags: []flagSpec{
				{name: "recursive", short: "r", typ: boolFlag, usage: "copy directories and everything in them"},
				{name: "progress", typ: boolFlag, usage: "show how far the copy has got, on standard error"},
				session("keep the copy's block in session SESSION"),
			}, run: runCp},
		&rexCommand{path: "forward", use: "forward", short: "Forward TCP ports and Unix sockets", aliases: []string{"fwd"}},
		&rexCommand{path: "forward new", use: "new (-L|-R) ([bind_address:]port|socket):(host:hostport|socket)...", short: "Forward ports and sockets until interrupted", long: forwardNewLong,
			flags: []flagSpec{
				{name: "local", short: "L", typ: arrayFlag, varname: "stringArray", usage: "listen here on port or socket and connect to host:hostport or socket from the server"},
				{name: "remote", short: "R", typ: arrayFlag, varname: "stringArray", usage: "listen on the server on port or socket and connect to host:hostport or socket from here"},
				session("keep the forwards' blocks in session SESSION"),
			}, args: noArgs, run: runForwardNew},
		&rexCommand{path: "forward open", use: "open [flags] (URL | [host:]port | BLOCK)", short: "Forward a local port to a server-side target and open it", long: forwardOpenLong,
			flags: append(one("open"), flagSpec{name: "url-only", typ: boolFlag, usage: "print the URL without opening it"}), args: exactArgs(1), run: runForwardOpen},
		&rexCommand{path: "forward share", use: "share [flags] (URL | [host:]port)", short: "Forward a server port to a target on this machine's side", long: forwardShareLong,
			flags: one("share"), args: exactArgs(1), run: runForwardShare},
		&rexCommand{path: "forward ssh-agent", use: "ssh-agent", short: "Forward this machine's SSH agent to a session's terminals", long: forwardAgentLong,
			flags: []flagSpec{
				{name: "agent", typ: stringFlag, varname: "PATH", usage: "forward the agent listening on socket PATH instead of the one SSH_AUTH_SOCK names"},
				session("forward the agent to the terminals in session SESSION"),
			}, args: noArgs, run: runForwardAgent},
		&rexCommand{path: "forward ls", use: "ls", short: "List forwards", long: forwardLsLong,
			flags: []flagSpec{fSession, fAll("forwards"), fJSON("forwards"), fQuiet, fShort}, args: noArgs, run: runForwardList},
		&rexCommand{path: "forward close", use: "close [FORWARD...]", short: "Close forwards", long: forwardCloseLong,
			flags:     []flagSpec{fSession, {name: "orphaned", typ: boolFlag, usage: "close every orphaned forward in the session"}, {name: "all", typ: boolFlag, usage: "close every forward in the session"}},
			exclusive: [][]string{{"orphaned", "all"}}, run: runForwardClose},
		&rexCommand{path: "block stream", use: "stream BLOCK [DATA_REF]", short: "Stream block data", offline: true,
			run: func(context.Context, *client, *invocation) (int, error) {
				return 0, fail(1, "command \"openrex block stream\" is not implemented")
			}},
	)
}

const cpLong = `Copy files and directories between this machine and a server.

A path on the server starts with a colon, and the server is the one --server
names, or the default one:

  openrex cp report.pdf :docs/
  openrex -S build cp ':out/*.tar.gz' .

A known host's label can stand before the colon instead, as in scp:

  openrex cp -r ./site web:/var/www/

Exactly one side is on the server: either every source, or the destination.
A path on the server is relative to the home directory there unless it is
absolute, and a leading ~ is the home directory too. On a Windows server,
:/C:/data is C:\data, as in the URL file:///C:/data, and :\data is data at
the top of the drive that holds the home directory. Quote a pattern meant
for the server so that the shell leaves it alone. Patterns use *, ? and
[...], and a directory needs -r.

The destination follows cp's rules. If it is a directory, the sources go
inside it. Otherwise there must be one source, which takes that name. A file
replaces a file. A directory that is already there is merged into, and files
in it that were not sent are left alone. A file where a directory is, or the
reverse, stops the copy before anything changes.

Nothing appears at the destination until the whole copy has arrived, so a
copy that fails or is interrupted leaves the destination as it was.
Permissions and modification times are kept. Ownership is not. A source
that is a symbolic link is followed, and links inside a directory are copied
as links. Devices, FIFOs and sockets inside a directory are skipped, and
one named as a source is an error.

The copy runs through an fs block that openrex cp creates on the server and
closes when it is done. A server started with --no-fs does not offer one.`

const openLong = `Open URLs and files on the computer where the Rex client is running.

Each argument is a URL or the path of a file on this machine. A URL opens in
the app that the other computer uses for it, such as its browser. A file is
downloaded there through the terminal and opened in its default app.

  openrex open https://example.com/login
  openrex open report.pdf ../notes.md

A link to localhost is forwarded first, so it still reaches this machine when
the other computer opens it. You can therefore use openrex open as $BROWSER for a
tool that signs in through a page on a local port. Some tools expect $BROWSER
to be the name of one program, with no arguments. For those, openrex is also
installed as openrex-open, which does the same as openrex open:

  export BROWSER=openrex-open

An argument that names a file here is a file. Anything else that starts with
a scheme, such as https: or mailto:, is a URL.

The app that opens them is, in order: the client --client or REX_CLIENT
names, the client that owns the block openrex open runs in, the client that owns
the focused block of the default window, or the only app connected to the
server. With several apps connected and none of those to choose by, name one
with --client. Pass -v to see which app was used and why.

A Rex terminal sets BROWSER to openrex-open for the programs it starts, unless
BROWSER is already set. To have terminals leave BROWSER alone, set
REX_BROWSER=off in the server's environment.`

const forwardNewLong = `Forward TCP connections and Unix sockets through a Rex server, like ssh -L and
ssh -R.

-L (a port here, a target the server can reach)
[bind_address:]port:host:hostport listens on this machine on <port>, and
connects each local connection to <host>:<hostport> from the server.

-R (a port on the server, a target this machine can reach)
[bind_address:]port:host:hostport listens on the server on <port>, and connects
each remote connection to <host>:<hostport> from this machine.

The bind address defaults to 127.0.0.1. Use * for every interface. Port 0 picks
a free port. Give -L and -R as many times as you like to create multiple
forwards. They will all be managed by this process and have the same lifetime.

Either end of a forward can be a Unix socket in place of a port. A part with a
slash in it is the path of a socket:

  -L /tmp/docker.sock:/var/run/docker.sock   a socket here to a socket there
  -L 8080:/run/app.sock                      a port here to a socket there
  -R '~/agent.sock':$SSH_AUTH_SOCK           a socket there to a socket here
  -R /run/app.sock:localhost:3000            a socket there to a port here

Each forward is a tunnel block in the session chosen with --session, or the
default session. openrex forward new runs in the foreground until interrupted,
then closes its blocks. It prints nothing while it works unless -v is given.

When the connection to the server drops, openrex forward new reconnects and carries
on with the same blocks. TCP connections that were open when it dropped are
reset.

A forward whose block is closed, for example with openrex forward close, stops.
openrex forward new exits once it has no forwards left. If the session is
destroyed, it exits with status 3, as for a session that does not exist.

A openrex forward new that is killed leaves its forwards' blocks behind. Setting
up the same forward again from this machine takes over its block instead of
making a new one, so running the same command again works. A -R forward on
port 0 always gets a new port. A socket on the server is recognized by its
path as you typed it, so type it the same way. Blocks that a client on another
machine may still come back for are left alone.


Unix sockets:

A path on this machine may be relative, and a leading ~/ is your home
directory here. A path on the server must be absolute or start with ~/, which
is the home directory of the account the server runs as. Quote a server path
that starts with ~/ when it comes first, as in the -R example: your shell
expands an unquoted ~ at the start of an argument to your home directory on
this machine. A path cannot contain a colon.

A socket that a forward listens on is created so that only its owner can
connect, with any missing directories above it, and is removed when the
forward closes. If the path already holds a socket that nothing listens on,
which a killed program leaves behind, the forward replaces it. A socket that is
in use, or any other file, is left alone and the forward fails. The socket a
forward connects to need not exist until a connection is made.

Unix sockets are not supported on a machine that runs Windows, whichever end
of the forward it is. A Windows machine can still hold the TCP end.
`

const forwardOpenLong = `Forward a port on this machine to a target that the server can reach, and
open it. This is openrex forward new -L for the common case of one forward.

The target is a URL, such as http://localhost:8080/app or postgres://db/app,
or host:port, or a port, which means that port on the server's localhost. A
target without a scheme is taken to be http. A URL without a port uses the
usual port for its scheme, if known.

The target can also be a terminal block, given by its ID or label, as openrex
block ls shows them. The forward then goes to the port that a program in the
terminal is listening on, such as a development server started there, and is
opened as http. If the terminal's programs listen on several ports,
openrex forward open lists them and forwards none. An argument that reads as a
URL, host:port or port is always taken as one, so name a block whose label
reads that way by its ID. The server finds the ports of programs that are
still attached to the terminal, so it does not find a daemon's.

The forward listens on --bind and --port, by default 127.0.0.1 and a free
port. Once it listens, openrex forward open prints the target's URL with its host
and port changed to where the forward listens, and opens that URL. An http or
https URL goes to $BROWSER if it is set: a list of commands separated by
colons, in which %s stands for the URL. Any other URL, or one $BROWSER cannot
open, goes to the system's handler for its scheme. With --url-only, it is
only printed.

A browser sends its requests to localhost and the forward's port, and does not
use the target's own name. A site that checks the Host header, or that serves
https with a certificate for its own name, may not work through the forward.

The forward's block is kept in the session chosen with --session, or the
default session. For a terminal block it is kept in the terminal's session,
and --session says which session to look for the terminal in.

openrex forward open runs in the foreground like openrex forward new, until it is
interrupted or the forward is closed with openrex forward close.`

const forwardShareLong = `Forward a port on the server to a target that this machine can reach. This is
openrex forward new -R for the common case of one forward.

The target is a URL, such as http://localhost:3000, or host:port, or a port,
which means that port on this machine's localhost. URLs without a port are
read as for openrex forward open.

The forward listens on the server on --bind and --port, by default 127.0.0.1
and a free port. Use --bind '*' to let other machines connect to it. Once it
listens, openrex forward share prints where: the target's URL with its host and
port changed, if the target is a URL, or else host:port. With --bind '*' the
host is the server's, as openrex reached it.

Clients send their requests to the server's address, and do not use the
target's own name. A site that checks the Host header, or that serves https
with a certificate for its own name, may not work through the forward.

openrex forward share runs in the foreground like openrex forward new, until it is
interrupted or the forward is closed with openrex forward close.`

const forwardAgentLong = `Forward this machine's SSH agent to the terminals in a session, so that ssh
and git there can use your keys without the keys leaving this machine. It is
like ssh -A.

Every Rex terminal has an SSH_AUTH_SOCK of its own. While openrex forward
ssh-agent runs, that socket leads to your agent in every terminal in the
session, including terminals that were already open. You do not need to
restart a shell or set anything in it. When the command stops, the terminals
go back to the agent of the machine the server runs on, if it has one.

The agent forwarded is the one SSH_AUTH_SOCK names where you run the command.
Use --agent to forward another socket, such as gpg-agent's ssh socket.

The forward is a tunnel block in the session chosen with --session, or the
default session, and only that session's terminals use it. A terminal in a
window that is moved to another session uses that session's agent from then
on. openrex forward ls lists the forward, and openrex forward close stops it.

openrex forward ssh-agent runs in the foreground like openrex forward new, until it is
interrupted. If it is killed, programs in the session find an agent that does
not answer until you run it again, which takes the forward over, or close it
with openrex forward close. A session has one forwarded agent at a time, and the
newest wins: a second openrex forward ssh-agent, from this machine or another,
replaces the first, which stops.

Anyone who can act as the account the server runs as can use your agent while
the forward is up, as with ssh -A. They cannot read your keys.

A shell profile that sets SSH_AUTH_SOCK itself replaces the terminal's own,
and the forward does not reach that shell. Neither this machine nor the
server may run Windows.`

const forwardLsLong = `List the forwards in a session.

STATE is active while the client carrying the forward is connected, away while
it is disconnected but may come back, and orphaned once nothing carries it, for
example after its openrex forward new was killed. An orphaned forward that listens
on the server keeps its port or socket and ends every connection to it at once,
so openrex forward ls warns about orphans. Close them with openrex forward close.

DIRECTION shows where the forward listens and where it connects from:
client -> server is a -L forward, and server -> client is a -R one. LISTEN and
CONNECT each show an address and port, or the path of a Unix socket. A field
the client did not report shows -.`

const forwardCloseLong = `Close forwards.

Provide the forwards' IDs as openrex forward ls shows them. Close every orphaned
forward in the session with --orphaned, or every forward with --all.`

var urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+:`)

func runOpen(ctx context.Context, _ *client, in *invocation) (int, error) {
	// Every argument is checked before the server is contacted, as Rex does.
	urls := make([]string, len(in.args))
	for i, a := range in.args {
		if _, err := os.Stat(a); err == nil {
			abs, err := filepath.Abs(a)
			if err != nil {
				return 0, fail(1, "%v", err)
			}
			urls[i] = (&url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}).String()
			continue
		}
		if !urlScheme.MatchString(a) {
			return 0, fail(3, "%s: no such file, and not a URL", a)
		}
		urls[i] = a
	}
	c, err := connect()
	if err != nil {
		return 0, err
	}
	defer c.close()
	blocks, err := c.resolve(ctx, []string{"block"}, []string{""}, "", "")
	if err != nil {
		return 0, err
	}
	b := blocks[0]
	conn, err := c.control(ctx)
	if err != nil {
		return 0, err
	}
	if err := conn.Call(ctx, "session.attach", map[string]string{"session_id": b.Session}, nil); err != nil {
		return 0, fail(1, "%v", err)
	}
	var described struct {
		Block struct {
			Owner string `json:"owner"`
		} `json:"block"`
	}
	if err := conn.Call(ctx, "session.describe_block", map[string]string{"session_id": b.Session, "block_id": b.Block}, &described); err != nil {
		return 0, fail(1, "%v", err)
	}
	var app target
	var why string
	resolveClient := func(query string) error {
		var r []resolution
		if err := conn.Call(ctx, "target.resolve", map[string]any{"kinds": []string{"client"}, "queries": []string{query}}, &struct {
			Results *[]resolution `json:"results"`
		}{&r}); err != nil {
			return fail(1, "%v", err)
		}
		if len(r) != 1 || r[0].Status != "resolved" || r[0].Target == nil {
			if len(r) != 1 {
				return fail(4, "invalid target.resolve result count")
			}
			return targetError([]string{"client"}, query, r[0])
		}
		app = *r[0].Target
		return nil
	}
	switch {
	case in.set["client"]:
		why = "named by --client"
		err = resolveClient(in.str("client"))
	case described.Block.Owner != "":
		why = "the owner of block " + shortID(b.Block)
		err = resolveClient(described.Block.Owner)
	default:
		why = "the only app connected"
		err = resolveClient("")
	}
	if err != nil {
		return 0, err
	}
	if in.num("verbose") > 0 {
		name := app.Label
		if app.Where != "" {
			name += " (" + app.Where + ")"
		}
		fmt.Fprintf(in.stderr, "openrex open: using %s, %s\n", name, why)
	}
	for _, u := range urls {
		err := conn.Call(ctx, "client.perform", map[string]any{"client_id": app.Client, "action": "client.url.open", "args": map[string]string{"url": u}, "origin": "cli", "session_id": b.Session, "block_id": b.Block, "timeout_ms": 10000}, nil)
		var we *transport.WireError
		if errors.As(err, &we) {
			return 0, fail(1, "%s", we.Message)
		}
		if err != nil {
			return 0, err
		}
	}
	return 0, nil
}
