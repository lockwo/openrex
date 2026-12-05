package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/clicolor"
	"github.com/lockwo/openrex/internal/transport"
)

var (
	fSession = flagSpec{name: "session", short: "s", typ: stringFlag, varname: "SESSION", usage: "use session SESSION"}
	fWindow  = flagSpec{name: "window", short: "w", typ: stringFlag, varname: "WINDOW", usage: "use window WINDOW"}
	fBlock   = flagSpec{name: "block", short: "b", typ: stringFlag, varname: "BLOCK", usage: "select block BLOCK"}
	fQuiet   = flagSpec{name: "quiet", short: "q", typ: boolFlag, usage: "print IDs only, one per line"}
	fShort   = flagSpec{name: "short", typ: boolFlag, def: "true", usage: "show short IDs (--short=false shows full IDs)"}
)

func fJSON(what string) flagSpec {
	return flagSpec{name: "json", typ: boolFlag, usage: "output " + what + " as JSON"}
}
func fAll(what string) flagSpec {
	return flagSpec{name: "all", short: "A", typ: boolFlag, usage: "list " + what + " in every session"}
}

const blockDefault = `If BLOCK is omitted, OpenRex uses REX_BLOCK when it names a live block.
Otherwise it uses the focused block of the default window.`

var rexCommands []*rexCommand

// withExamples sets a command's example lines, for factories shared by a
// top-level command and its block form whose examples spell the full path.
func withExamples(cmd *rexCommand, examples string) *rexCommand {
	cmd.examples = examples
	return cmd
}

func init() {
	sessionLs := &rexCommand{use: "ls", short: "List sessions", flags: []flagSpec{fJSON("sessions"), fQuiet, fShort}, args: noArgs, exclusive: [][]string{{"json", "quiet"}}, run: runSessionList}
	sessionKill := func(path string) *rexCommand {
		return &rexCommand{path: path, use: path[strings.LastIndex(path, " ")+1:] + " SESSION...", short: "Kill sessions",
			long: `End sessions and every program running in them.

SESSION is a session's label, ID, or ID suffix. Rex finds every session before it ends any of them, so a mistyped name changes nothing.`,
			examples: `openrex kill work
openrex kill build logs`,
			args: minArgs(1), run: runKill}
	}
	zoom := func(path string) *rexCommand {
		return &rexCommand{path: path, use: path[strings.LastIndex(path, " ")+1:] + " [BLOCK]", short: "Zoom a block to fill its window",
			long: `Zoom a block to fill its window.

Zoom changes only how the block is displayed. It does not change the underlying
window layout. Without --on or --off, the command toggles the current zoom state.
Use --on or --off to set the state explicitly.

BLOCK may be passed as an argument or with --block. If BLOCK is omitted, Rex
uses REX_BLOCK when it identifies a live block. Otherwise, Rex uses the focused
block in the default window.`,
			flags: []flagSpec{fBlock, fSession, fWindow, {name: "on", typ: boolFlag, usage: "enable zoom"}, {name: "off", typ: boolFlag, usage: "disable zoom"}},
			args:  maxArgs(1), exclusive: [][]string{{"on", "off"}}, run: runZoom}
	}
	swap := func(path string) *rexCommand {
		return &rexCommand{path: path, use: path[strings.LastIndex(path, " ")+1:] + " BLOCK OTHER", short: "Swap two blocks",
			long: `Swap the layout positions of two visible blocks.

The blocks may be in different windows, but they must belong to the same
session. Rex resolves both block arguments before changing the layout. The
surrounding layout is unchanged.`,
			flags: []flagSpec{fSession, fWindow}, args: exactArgs(2), run: runSwap}
	}
	move := func(path string) *rexCommand {
		return &rexCommand{path: path, use: path[strings.LastIndex(path, " ")+1:] + " [BLOCK] DIRECTION ANCHOR", short: "Move a block next to another",
			long: `Move a block next to an anchor block.

DIRECTION selects BLOCK's new position relative to ANCHOR. It must be right,
left, above, or below. The two blocks may be in different windows, but both
must be visible and belong to the same session.

If BLOCK is omitted, Rex uses REX_BLOCK when it identifies a visible block.
Otherwise, Rex uses the focused block in the default window. The --ratio flag
sets the percentage of the resulting split assigned to BLOCK. PCT must be
between 1 and 99.

If a block label is also a direction word, identify the block by its full block
ID or a hexadecimal ID suffix.`,
			flags: []flagSpec{{name: "ratio", typ: intFlag, varname: "PCT", def: "50", usage: "give the moved block PCT percent of the split"}, fSession, fWindow},
			args: func(cmd *rexCommand, args []string) error {
				if len(args) < 2 || len(args) > 3 {
					return usage(cmd, "requires DIRECTION and ANCHOR, with an optional BLOCK")
				}
				return nil
			}, run: runMove}
	}
	unimplemented := func(path, use, short string) *rexCommand {
		return &rexCommand{path: path, use: use, short: short, offline: true, run: func(context.Context, *client, *invocation) (int, error) {
			return 0, fail(1, "command \"openrex %s\" is not implemented", path)
		}}
	}
	sessionLs.path = "session ls"
	topLs := *sessionLs
	topLs.path = "ls"
	rexCommands = append(rexCommands, []*rexCommand{
		&topLs, sessionLs,
		{path: "session inspect", use: "inspect [SESSION]", short: "Inspect a session", long: `Show a session and the clients attached to it.

If SESSION is omitted, Rex uses the session containing REX_BLOCK when available. Otherwise, it uses the session in REX_SESSION, or the only session if there is just one.`, flags: []flagSpec{fJSON("session information")}, args: maxArgs(1), run: runSessionInspect},
		{path: "session rename", use: "rename [SESSION] LABEL", short: "Rename a session", long: `Change a session's label to LABEL.

If SESSION is omitted, Rex uses the session containing REX_BLOCK when available. Otherwise, it uses the session in REX_SESSION, or the only session if there is just one.`, args: rangeArgs(1, 2), run: runRename},
		{path: "session move", use: "move [SESSION] (--before S | --after S | --index N)", short: "Move a session",
			examples: `openrex session move logs --before work
openrex session move build --after logs
openrex session move --index 1
openrex session move build --index 99`,
			long: `Move a session to a new place in the session order.

The session order is the order that session ls prints. SESSION, --before, and
--after name a session by its label or ID, not by its position in the order.

Exactly one of --before, --after, or --index is required. Positions count from
one. An index past the end moves the session to the end. Moving a session to
where it already is does nothing and succeeds.

If SESSION is omitted, Rex uses the session containing REX_BLOCK when
available. Otherwise, it uses the session in REX_SESSION, or the only session if
there is just one.`,
			flags: []flagSpec{{name: "before", typ: stringFlag, varname: "S", usage: "move immediately before session S"}, {name: "after", typ: stringFlag, varname: "S", usage: "move immediately after session S"}, {name: "index", typ: intFlag, varname: "N", usage: "move to one-based position N"}},
			args:  maxArgs(1), oneRequired: [][]string{{"before", "after", "index"}}, exclusive: [][]string{{"before", "after", "index"}}, run: runSessionMove},
		withExamples(sessionKill("session kill"), `openrex kill work
openrex kill build logs`), withExamples(sessionKill("kill"), `openrex kill work
openrex kill build logs`),
		{path: "window ls", use: "ls", short: "List windows", flags: []flagSpec{fSession, fAll("windows"), fJSON("windows"), fQuiet, fShort}, args: noArgs, exclusive: [][]string{{"json", "quiet"}}, run: runWindowList},
		{path: "window inspect", use: "inspect [WINDOW]", short: "Inspect a window", long: `Show the details of a window.

If WINDOW is omitted, Rex uses the window containing REX_BLOCK when available. Otherwise, it uses the active window in the default session.`, flags: []flagSpec{fSession, fJSON("window information")}, args: maxArgs(1), run: runWindowInspect},
		{path: "window focus", use: "focus [WINDOW|next|prev]", short: "Focus a window", long: `Focus a window by ID, label, position, or ID suffix.

If WINDOW is omitted, focus the window containing REX_BLOCK when available.
Otherwise, focus the active window in the default session. Use next or prev to
move through window order.`, flags: []flagSpec{fSession, {name: "wrap", typ: boolFlag, usage: "wrap next and prev at the ends"}}, args: maxArgs(1), run: runFocus},
		{path: "window move", use: "move [WINDOW] (--before W | --after W | --index N | --to SESSION) [-s SESSION]", short: "Move a window",
			examples: `openrex window move logs --before editor
openrex window move 3 --after 1
openrex window move --index 1
openrex window move -s work build --index 99
openrex window move logs --to ops
openrex window move -s work build --to ops --before deploy --focus`,
			long: `Move a window within its session's window order, or to another session.

Within a session, exactly one of --before, --after, or --index is required.
Window positions are numbered from one in the same order shown by window ls. An
index past the end moves the window to the end.

With --to, the window moves to SESSION. The window goes to the end of that
session unless --before, --after, or --index places it among the session's
windows. Add --focus to make it the active window there.

If WINDOW is omitted, Rex uses the window containing REX_BLOCK when available.
Otherwise, Rex uses the active window in the default session.`,
			flags: []flagSpec{{name: "before", typ: stringFlag, varname: "W", usage: "move immediately before window W"}, {name: "after", typ: stringFlag, varname: "W", usage: "move immediately after window W"}, {name: "index", typ: intFlag, varname: "N", usage: "move to one-based position N"}, {name: "to", typ: stringFlag, varname: "SESSION", usage: "move to SESSION, keeping the window's blocks running"}, {name: "focus", typ: boolFlag, usage: "with --to, make the window active in its new session"}, fSession},
			args:  maxArgs(1), oneRequired: [][]string{{"before", "after", "index", "to"}}, exclusive: [][]string{{"before", "after", "index"}}, run: runWindowMove},
		{path: "window rename", use: "rename [WINDOW] LABEL", short: "Rename a window", long: `Change a window's label to LABEL.

If WINDOW is omitted, Rex uses the window containing REX_BLOCK when available. Otherwise, it uses the active window in the default session.`, flags: []flagSpec{fSession}, args: rangeArgs(1, 2), run: runRename},
		{path: "window close", use: "close WINDOW...", short: "Close windows", flags: []flagSpec{fSession}, args: minArgs(1), run: runClose},
		{path: "window new", use: "new [-s SESSION] [LABEL] [-- COMMAND...]", short: "Create a window",
			examples: `openrex window new
openrex window new logs -- tail -f app.log
openrex window new logs --focus=false -- tail -f app.log
openrex window new -s build tests`,
			long: `Create a window in the selected session. The new window becomes active
by default. Use --focus=false to keep the active window and focused block
unchanged. If the session has no active window, the new window becomes active
even with --focus=false.`,
			flags: []flagSpec{fSession, {name: "cwd", short: "c", typ: stringFlag, varname: "DIR", usage: "start the terminal in directory DIR"}, {name: "keep-open", typ: boolFlag, usage: "keep the terminal open after its command exits"},
				{name: "shell", typ: stringFlag, varname: "SHELL", usage: "run COMMAND through SHELL's login environment (none starts it directly)"}, {name: "interactive", typ: boolFlag, usage: "also read the shell's interactive startup files, such as ~/.zshrc"},
				{name: "env", typ: arrayFlag, varname: "NAME", usage: "set NAME=VALUE, or copy NAME from this shell (repeatable, saved with the terminal, not for secrets)"},
				{name: "focus", typ: boolFlag, def: "true", usage: "make the new window active (--focus=false leaves the current window active)"}, fJSON("the created window")},
			dash: true, run: runWindowNew},
		{path: "focus", use: "focus TARGET|DIRECTION", short: "Focus a block or window",
			examples: `openrex focus left
openrex focus left --wrap
openrex focus next --wrap
openrex focus 2
openrex focus logs
openrex focus -s build editor`,
			long: `Focus a block or window.

The directions left, right, up, and down move between blocks by position. Next
and prev move through the blocks in layout order. Focus stops at the edge of
the layout or the end of the order. Use --wrap to continue from the other side.

A target can be a block or window ID, label, or ID suffix. A positive integer
selects a window by its one-based position. If a target matches both a block
and a window, use a full ID to select the intended resource.`,
			flags: []flagSpec{fSession, fWindow, {name: "wrap", typ: boolFlag, usage: "continue from the other side at the edge"}},
			args: func(cmd *rexCommand, args []string) error {
				if len(args) == 0 {
					return usage(cmd, "direction or target is required")
				}
				if len(args) > 1 {
					return usage(cmd, "accepts 1 arg, received %d", len(args))
				}
				return nil
			}, run: runFocus},
		withExamples(zoom("zoom"), `openrex zoom
openrex zoom --off
openrex zoom -b logs --on`), withExamples(move("move"), `openrex move below editor
openrex move logs right editor --ratio 30
openrex move c2a9f3 above 1bc2a9 -s work`), withExamples(swap("swap"), `openrex swap editor logs
openrex swap c2a9f3 1bc2a9`),
		unimplemented("resize", "resize [BLOCK]", "Resize a block"),
		{path: "block ls", use: "ls", short: "List blocks", flags: []flagSpec{fSession, fWindow, fAll("blocks"), fJSON("blocks"), fQuiet, fShort}, args: noArgs, exclusive: [][]string{{"json", "quiet"}}, run: runBlockList},
		{path: "block inspect", use: "inspect [BLOCK]", short: "Inspect a block", long: `Show the details of a block, including the methods it has.

If BLOCK is omitted, Rex uses REX_BLOCK if it names a live block. Otherwise, it uses the focused block of the default window.`, flags: []flagSpec{fSession, fWindow, fJSON("block information")}, args: maxArgs(1), run: runBlockInspect},
		{path: "block focus", use: "focus [BLOCK]", short: "Focus a block", long: `Focus a block by ID, label, or ID suffix.

If BLOCK is omitted, focus the block named by REX_BLOCK when available.
Otherwise, focus the current block in the default window.`, flags: []flagSpec{fSession, fWindow}, args: maxArgs(1), run: runFocus},
		withExamples(zoom("block zoom"), `openrex block zoom
openrex block zoom --off
openrex block zoom -b logs --on`), withExamples(move("block move"), `openrex block move below editor
openrex block move logs right editor --ratio 30
openrex block move c2a9f3 above 1bc2a9 -s work`), withExamples(swap("block swap"), `openrex block swap editor logs
openrex block swap c2a9f3 1bc2a9`),
		{path: "block call", use: "call METHOD [ARGS]", short: "Call a block method",
			examples: `openrex block call process
openrex block call -b c2a9f3 write '{"data":"ls\n"}'
openrex block call -b logs format @request.json
echo '{"format":"text","trim":true}' | openrex block call format -`,
			long: `Call a method exposed by a block.

Use openrex block inspect to list methods and openrex block inspect --json to view their
schemas.

METHOD is the block's method name. ARGS must be a JSON object. Pass the object
directly, use @path to read it from a file, or use - to read it from stdin. When
ARGS is omitted, the request sends no arguments.

When --block is omitted, Rex uses REX_BLOCK if it names a live block. Otherwise,
it uses the focused block of the default window.

Method results are JSON. Output written to a terminal uses two-space indentation.
Redirected output stays on one line for use in scripts.
`,
			flags: []flagSpec{fBlock, fSession, fWindow}, args: rangeArgs(1, 2), run: runBlockCall},
		{path: "block rename", use: "rename [BLOCK] LABEL", short: "Rename a block", long: `Change a block's label to LABEL.

If BLOCK is omitted, Rex uses REX_BLOCK if it names a live block. Otherwise, it uses the focused block of the default window.`, flags: []flagSpec{fSession, fWindow}, args: rangeArgs(1, 2), run: runRename},
		{path: "block close", use: "close BLOCK...", short: "Close blocks", flags: []flagSpec{fSession, fWindow}, args: minArgs(1), run: runClose},
		unimplemented("block new", "new FLAVOR", "Create a block"),
		{path: "server stop", use: "stop", short: "Stop the server", sortFlags: true,
			long: `Stop the server.

Stopping the server ends every program running in its sessions.

Without --server, the command stops the server that REX_SERVER names, as other commands use it, and otherwise your own server on this machine. In a Rex terminal, REX_SERVER names the server that the terminal belongs to. The command never stops a server on another machine. If --server or REX_SERVER names one, it reports an error instead.

With --if-idle, the server stops only if it has no sessions and no other client is connected. Otherwise it keeps running, and the command says what is using it and exits with status 1. A client that connects at the same moment is refused, so it never starts work that the stop would end.

With --discard, the command also deletes the server's saved sessions once it has stopped, so the next start begins with none. If no server is running, it only deletes them. If the stop is refused, nothing is deleted. Pass --state-dir if the server was started with one.

--if-idle needs a server recent enough to support it. With an older server, the command leaves the server running and exits with status 4. Without --if-idle, openrex server stop works with a server of any version.`,
			flags: []flagSpec{{name: "discard", typ: boolFlag, usage: "delete the saved sessions once the server has stopped"}, {name: "if-idle", typ: boolFlag, usage: "stop only if the server has no sessions and no other connected clients"}, {name: "state-dir", typ: stringFlag, varname: "DIR", usage: "find the saved sessions for --discard below DIR"}},
			args:  noArgs, offline: true, run: runServerStop},
	}...)
	rexCommands = append(rexCommands, hostsCommands...)
	rexCommands = append(rexCommands, tailscaleCommands...)
	rexCommands = append(rexCommands, configCommands...)
}

// runRex parses and executes a Rex-tree command.
func runRex(cmd *rexCommand, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	in, help, err := parseRex(cmd, args)
	if err != nil {
		return 0, err
	}
	// A group without a run of its own shows its help, as Rex does.
	if help || cmd.run == nil && len(in.args) == 0 {
		return 0, cmd.help(stdout)
	}
	if cmd.run == nil {
		return 0, groupError(cmd, in.args)
	}
	if err := applyGlobals(cmd, in); err != nil {
		return 0, err
	}
	in.out, in.stderr, in.stdin = stdout, stderr, stdin
	ctx, cancel := interruptContext()
	defer cancel()
	if cmd.offline {
		return cmd.run(ctx, nil, in)
	}
	if strings.HasPrefix(cmd.path, "server tailscale ") {
		return runLocalControl(ctx, cmd, in)
	}
	c, err := connect()
	if err != nil {
		return 0, err
	}
	defer c.close()
	return cmd.run(ctx, c, in)
}

// runLocalControl runs a server tailscale command as Rex's does: on the
// server -S or REX_SERVER names, which must be on this machine, or on
// OPENREX_URL's own loopback server, without starting one.
func runLocalControl(ctx context.Context, cmd *rexCommand, in *invocation) (int, error) {
	c, err := dial()
	if err != nil {
		return 0, err
	}
	defer c.close()
	if !c.srv.IsLocal() && !c.ownHTTP() {
		where := c.srv.Name
		if c.srv.SSH == nil && len(c.srv.Bases) > 0 {
			where = c.srv.Bases[0]
		}
		return 0, c.prefixed(fail(1, "%s: %s", errNotLocal, where))
	}
	code, err := cmd.run(ctx, c, in)
	var missing *transport.ErrNotRunning
	if err != nil && unreachable(err) && errors.As(c.dialErr, &missing) {
		return 0, c.prefixed(fail(1, "openrex server is not running\n%s", c.unanswered(false)))
	}
	return code, err
}

// Views returned by session.view, decoded only as far as the CLI needs.
type viewBlock struct {
	ID     string `json:"block_id"`
	Label  string `json:"label"`
	Flavor string `json:"flavor"`
}
type viewWindow struct {
	ID      string `json:"window_id"`
	Label   string `json:"label"`
	Focused string `json:"focused_block_id"`
	Zoomed  string `json:"zoomed_block_id"`
	Layers  []struct {
		Blocks []viewBlock `json:"blocks"`
	} `json:"layers"`
}

func (w viewWindow) blocks() []viewBlock {
	var all []viewBlock
	for _, l := range w.Layers {
		all = append(all, l.Blocks...)
	}
	return all
}

type sessionView struct {
	ID      string       `json:"session_id"`
	Label   string       `json:"label"`
	Active  string       `json:"active_window_id"`
	Windows []viewWindow `json:"windows"`
	raw     json.RawMessage
	rawWins []json.RawMessage
}

func (c *client) view(ctx context.Context, id string) (sessionView, error) {
	var v sessionView
	if err := c.rpc(ctx, "session.view", map[string]string{"session_id": id}, &v.raw); err != nil {
		return v, err
	}
	return v, v.decode()
}

// listedView is a session's view for a listing: the one attaching
// returned, as Rex's listings use it, or else a fresh one.
func (c *client) listedView(ctx context.Context, id string) (sessionView, error) {
	raw, ok := c.views[id]
	if !ok || len(raw) == 0 {
		return c.view(ctx, id)
	}
	v := sessionView{raw: raw}
	return v, v.decode()
}

func (v *sessionView) decode() error {
	var wins struct {
		Windows []json.RawMessage `json:"windows"`
	}
	if err := json.Unmarshal(v.raw, v); err != nil {
		return fail(4, "invalid server response: %v", err)
	}
	if err := json.Unmarshal(v.raw, &wins); err != nil {
		return fail(4, "invalid server response: %v", err)
	}
	v.rawWins = wins.Windows
	return nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// emptyHint tells a person that a listing is empty. Like Rex, it goes to
// standard error, and only when that is a terminal.
func emptyHint(in *invocation, empty bool, hint string) {
	if empty && clicolor.IsTerminal(in.stderr) {
		fmt.Fprintln(in.stderr, hint)
	}
}

func idColumn(in *invocation, id string) string {
	if in.on("short") {
		return shortID(id)
	}
	return id
}

func runSessionList(ctx context.Context, c *client, in *invocation) (int, error) {
	var list struct {
		Sessions []namedSession `json:"sessions"`
	}
	if err := c.rpc(ctx, "session.list", nil, &list); err != nil {
		return 0, err
	}
	if list.Sessions == nil {
		list.Sessions = []namedSession{}
	}
	var err error
	switch {
	case in.on("json"):
		err = encodeJSON(in.out, list)
	case in.on("quiet"):
		for _, s := range list.Sessions {
			fmt.Fprintln(in.out, s.ID)
		}
	default:
		rows := [][]string{{"LABEL", "ID"}}
		for _, s := range list.Sessions {
			rows = append(rows, []string{s.Label, idColumn(in, s.ID)})
		}
		err = table(in.out, rows)
	}
	if err != nil {
		return 0, err
	}
	emptyHint(in, len(list.Sessions) == 0, "No sessions. Run 'openrex new' to create one.")
	return 0, nil
}

func optionalArg(in *invocation, n int) string {
	if len(in.args) == n {
		return in.args[0]
	}
	return ""
}

func runSessionInspect(ctx context.Context, c *client, in *invocation) (int, error) {
	t, err := c.resolveOne(ctx, "session", optionalArg(in, 1), "", "")
	if err != nil {
		return 0, err
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	v, err := c.view(ctx, t.Session)
	if err != nil {
		return 0, err
	}
	// The inspecting invocation is attached, so it appears among the
	// session's clients.
	var clients struct {
		Clients []json.RawMessage `json:"clients"`
	}
	if err := c.rpc(ctx, "session.list_clients", map[string]string{"session_id": t.Session}, &clients); err != nil {
		return 0, err
	}
	if in.on("json") {
		list, _ := json.Marshal(clients.Clients)
		raw, err := spliceObject(v.raw, nil, []string{`"clients":` + string(list)})
		if err != nil {
			return 0, err
		}
		return 0, encodeJSON(in.out, raw)
	}
	fmt.Fprintf(in.out, "session: %s\nlabel: %s\nactive-window: %s\nwindows: %d\nclients:\n", v.ID, v.Label, dash(v.Active), len(v.Windows))
	var rows [][]string
	for _, raw := range clients.Clients {
		var cl struct {
			ID        string `json:"client_id"`
			Principal struct {
				Display   string `json:"display"`
				Transport string `json:"transport"`
			} `json:"principal"`
			Connected time.Time `json:"connected_at"`
		}
		_ = json.Unmarshal(raw, &cl)
		rows = append(rows, []string{"  " + cl.Principal.Display + " over " + cl.Principal.Transport, age(time.Since(cl.Connected)) + " ago", cl.ID})
	}
	if err := table(in.out, rows); err != nil {
		return 0, err
	}
	rows = [][]string{{"WINDOW", "LABEL", "ACTIVE", "FOCUSED BLOCK", "BLOCKS"}}
	for _, w := range v.Windows {
		rows = append(rows, []string{w.ID, w.Label, fmt.Sprint(w.ID == v.Active), dash(w.Focused), fmt.Sprint(len(w.blocks()))})
	}
	fmt.Fprintln(in.out)
	return 0, table(in.out, rows)
}

func age(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", max(0, int(d.Seconds())))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

func runRename(ctx context.Context, c *client, in *invocation) (int, error) {
	query, label := "", in.args[len(in.args)-1]
	if len(in.args) == 2 {
		query = in.args[0]
	}
	kind := in.cmd.path[:strings.Index(in.cmd.path, " ")]
	t, err := c.resolveOne(ctx, kind, query, in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	p := map[string]string{"session_id": t.Session, "label": label}
	method := "session.set_label"
	switch kind {
	case "window":
		method, p["window_id"] = "session.set_window_label", t.Window
	case "block":
		method, p["block_id"] = "session.set_block_label", t.Block
	}
	return 0, c.rpc(ctx, method, p, nil)
}

func runSessionMove(ctx context.Context, c *client, in *invocation) (int, error) {
	if in.set["index"] && in.num("index") < 1 {
		return 0, usage(in.cmd, "--index must be a positive integer")
	}
	t, err := c.resolveOne(ctx, "session", optionalArg(in, 1), "", "")
	if err != nil {
		return 0, err
	}
	anchor := ""
	if q := in.str("before") + in.str("after"); in.set["before"] || in.set["after"] {
		a, err := c.resolveOne(ctx, "session", q, "", "")
		if err != nil {
			return 0, err
		}
		anchor = a.Session
	}
	before := anchor
	if !in.set["before"] {
		before = ""
		var list struct {
			Sessions []namedSession `json:"sessions"`
		}
		if err := c.rpc(ctx, "session.list", nil, &list); err != nil {
			return 0, err
		}
		var others []string
		for _, s := range list.Sessions {
			if s.ID != t.Session || s.ID == anchor {
				others = append(others, s.ID)
			}
		}
		if in.set["index"] {
			if i := in.num("index"); i <= len(others) {
				before = others[i-1]
			}
		} else if i := slices.Index(others, anchor); i >= 0 {
			for _, id := range others[i+1:] {
				if id != t.Session {
					before = id
					break
				}
			}
		}
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	p := map[string]string{"session_id": t.Session}
	if before != "" {
		p["before_session_id"] = before
	}
	return 0, c.rpc(ctx, "session.move", p, nil)
}

func runKill(ctx context.Context, c *client, in *invocation) (int, error) {
	targets, err := c.resolve(ctx, []string{"session"}, in.args, "", "")
	if err != nil {
		return 0, err
	}
	for _, t := range targets {
		if err := c.attach(ctx, t.Session); err != nil {
			return 0, err
		}
		if err := c.rpc(ctx, "session.destroy", map[string]string{"session_id": t.Session}, nil); err != nil {
			return 0, err
		}
	}
	return 0, nil
}

func runClose(ctx context.Context, c *client, in *invocation) (int, error) {
	kind := in.cmd.path[:strings.Index(in.cmd.path, " ")]
	targets, err := c.resolve(ctx, []string{kind}, in.args, in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	for _, t := range targets {
		if err := c.attach(ctx, t.Session); err != nil {
			return 0, err
		}
		method, p := "block.close", map[string]string{"session_id": t.Session, "block_id": t.Block}
		if kind == "window" {
			method, p = "session.close_window", map[string]string{"session_id": t.Session, "window_id": t.Window}
		}
		if err := c.rpc(ctx, method, p, nil); err != nil {
			return 0, err
		}
	}
	return 0, nil
}

// listedSessions selects the sessions a listing covers: every session with
// --all or when several sessions leave the default ambiguous, otherwise the
// selected one.
func (c *client) listedSessions(ctx context.Context, in *invocation) ([]namedSession, error) {
	if !in.on("all") {
		results, err := c.resolveAll(ctx, []string{"session"}, []string{in.str("session")}, "", "")
		if err != nil {
			return nil, err
		}
		r := results[0]
		if r.Status == "resolved" && r.Target != nil {
			return []namedSession{{r.Target.Session, r.Target.Label}}, c.attach(ctx, r.Target.Session)
		}
		if in.set["session"] || r.Status != "ambiguous" {
			return nil, targetError([]string{"session"}, in.str("session"), r)
		}
	}
	// Rex attaches to every session to list them.
	var list struct {
		Sessions []namedSession `json:"sessions"`
	}
	return list.Sessions, c.rpc(ctx, "session.attach_all", map[string]string{"event_scope": "session"}, &list)
}

func runWindowList(ctx context.Context, c *client, in *invocation) (int, error) {
	sessions, err := c.listedSessions(ctx, in)
	if err != nil {
		return 0, err
	}
	if in.on("json") {
		if len(sessions) != 1 || in.on("all") {
			return 0, usage(in.cmd, "openrex window ls --json requires one session. Pass -s SESSION")
		}
		v, err := c.listedView(ctx, sessions[0].ID)
		if err != nil {
			return 0, err
		}
		if err := encodeJSON(in.out, v.raw); err != nil {
			return 0, err
		}
		emptyHint(in, len(v.Windows) == 0, "No windows.")
		return 0, nil
	}
	multi := len(sessions) > 1
	header := []string{"#", "LABEL", "ID", "BLOCKS", "ACTIVE"}
	if multi {
		header = append([]string{"SESSION"}, header...)
	}
	rows, count := [][]string{header}, 0
	for _, s := range sessions {
		v, err := c.listedView(ctx, s.ID)
		if err != nil {
			return 0, err
		}
		count += len(v.Windows)
		for i, w := range v.Windows {
			if in.on("quiet") {
				fmt.Fprintln(in.out, w.ID)
				continue
			}
			active := ""
			if w.ID == v.Active {
				active = "*"
			}
			row := []string{fmt.Sprint(i + 1), w.Label, idColumn(in, w.ID), fmt.Sprint(len(w.blocks())), active}
			if multi {
				row = append([]string{v.Label}, row...)
			}
			rows = append(rows, row)
		}
	}
	if !in.on("quiet") {
		if err := table(in.out, rows); err != nil {
			return 0, err
		}
	}
	emptyHint(in, count == 0, "No windows.")
	return 0, nil
}

func runWindowInspect(ctx context.Context, c *client, in *invocation) (int, error) {
	t, err := c.resolveOne(ctx, "window", optionalArg(in, 1), in.str("session"), "")
	if err != nil {
		return 0, err
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	v, err := c.view(ctx, t.Session)
	if err != nil {
		return 0, err
	}
	for i, w := range v.Windows {
		if w.ID != t.Window {
			continue
		}
		if in.on("json") {
			raw, err := spliceObject(v.rawWins[i], []string{member("session_id", v.ID)}, nil)
			if err != nil {
				return 0, err
			}
			return 0, encodeJSON(in.out, raw)
		}
		blocks := w.blocks()
		fmt.Fprintf(in.out, "window: %s\nsession: %s\nlabel: %s\nactive: %t\nfocused-block: %s\nzoomed-block: %s\nblocks: %d\n\n", w.ID, v.ID, w.Label, w.ID == v.Active, dash(w.Focused), dash(w.Zoomed), len(blocks))
		rows := [][]string{{"BLOCK", "LABEL", "FLAVOR", "FOCUSED"}}
		for _, b := range blocks {
			rows = append(rows, []string{b.ID, b.Label, b.Flavor, fmt.Sprint(b.ID == w.Focused)})
		}
		return 0, table(in.out, rows)
	}
	return 0, fail(3, "window target %s not found", queryName(optionalArg(in, 1)))
}

func runWindowNew(ctx context.Context, c *client, in *invocation) (int, error) {
	opts, err := terminalOptions(in, 1)
	if err != nil {
		return 0, err
	}
	t, err := c.resolveOne(ctx, "session", in.str("session"), "", "")
	if err != nil {
		return 0, err
	}
	p := map[string]any{"session_id": t.Session, "layout": map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell", "options": opts}}}
	if len(in.args) == 1 {
		p["window_label"] = in.args[0]
	}
	if !in.on("focus") {
		p["focus"] = false
	}
	if err := c.localDirectory(ctx, in, opts); err != nil {
		return 0, err
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	var created json.RawMessage
	if err := c.rpc(ctx, "session.new_window", p, &created); err != nil {
		return 0, err
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, created)
	}
	var ids struct {
		Window string `json:"window_id"`
	}
	if err := json.Unmarshal(created, &ids); err != nil || ids.Window == "" {
		return 0, fail(4, "server omitted the created window ID")
	}
	_, err = fmt.Fprintln(in.out, ids.Window)
	return 0, err
}

func runBlockList(ctx context.Context, c *client, in *invocation) (int, error) {
	sessions, err := c.listedSessions(ctx, in)
	if err != nil {
		return 0, err
	}
	window := ""
	if in.set["window"] && !in.on("all") {
		t, err := c.resolveOne(ctx, "window", in.str("window"), in.str("session"), "")
		if err != nil {
			return 0, err
		}
		window = t.Window
		sessions = []namedSession{{t.Session, ""}}
	}
	if in.on("json") && (len(sessions) != 1 || in.on("all")) {
		return 0, usage(in.cmd, "openrex block ls --json requires one session. Pass -s SESSION")
	}
	multi := len(sessions) > 1
	header := []string{"WINDOW", "ID", "FLAVOR", "LABEL", "PLACEMENT", "OWNER"}
	if multi {
		header = append([]string{"SESSION"}, header...)
	}
	rows, count := [][]string{header}, 0
	for _, s := range sessions {
		v, err := c.listedView(ctx, s.ID)
		if err != nil {
			return 0, err
		}
		var list struct {
			Blocks []json.RawMessage `json:"blocks"`
		}
		if err := c.rpc(ctx, "session.list_blocks", map[string]string{"session_id": s.ID}, &list); err != nil {
			return 0, err
		}
		kept := []json.RawMessage{}
		for _, raw := range list.Blocks {
			var b struct {
				ID        string `json:"block_id"`
				Label     string `json:"label"`
				Flavor    string `json:"flavor"`
				Placement string `json:"placement"`
				Window    string `json:"window_id"`
				Owner     string `json:"owner"`
			}
			if err := json.Unmarshal(raw, &b); err != nil {
				return 0, fail(4, "invalid server response: %v", err)
			}
			if window != "" && b.Window != window {
				continue
			}
			kept = append(kept, raw)
			count++
			if in.on("quiet") {
				fmt.Fprintln(in.out, b.ID)
				continue
			}
			ordinal := "-"
			for i, w := range v.Windows {
				if w.ID == b.Window {
					ordinal = fmt.Sprint(i + 1)
				}
			}
			owner := "-"
			if b.Owner != "" {
				owner = idColumn(in, b.Owner)
			}
			row := []string{ordinal, idColumn(in, b.ID), b.Flavor, b.Label, b.Placement, owner}
			if multi {
				row = append([]string{v.Label}, row...)
			}
			rows = append(rows, row)
		}
		if in.on("json") {
			if err := encodeJSON(in.out, map[string][]json.RawMessage{"blocks": kept}); err != nil {
				return 0, err
			}
		}
	}
	if !in.on("quiet") && !in.on("json") {
		if err := table(in.out, rows); err != nil {
			return 0, err
		}
	}
	emptyHint(in, count == 0, "No blocks.")
	return 0, nil
}

type blockAPI struct {
	Methods map[string]struct {
		Description string `json:"description"`
		Actions     []struct {
			Name  string `json:"name"`
			Title string `json:"title"`
		} `json:"actions"`
	} `json:"methods"`
	Events map[string]json.RawMessage `json:"events"`
}

type blockDescription struct {
	Block struct {
		ID        string `json:"block_id"`
		Label     string `json:"label"`
		Creator   string `json:"creator_name"`
		Flavor    string `json:"flavor"`
		Host      string `json:"host_id"`
		Placement string `json:"placement"`
		Window    string `json:"window_id"`
		Owner     string `json:"owner"`
	} `json:"block"`
	API blockAPI `json:"api"`
	raw json.RawMessage
}

func (c *client) describe(ctx context.Context, t target) (blockDescription, error) {
	var d blockDescription
	if err := c.rpc(ctx, "session.describe_block", map[string]string{"session_id": t.Session, "block_id": t.Block}, &d.raw); err != nil {
		return d, err
	}
	if err := json.Unmarshal(d.raw, &d); err != nil {
		return d, fail(4, "invalid server response: %v", err)
	}
	return d, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func runBlockInspect(ctx context.Context, c *client, in *invocation) (int, error) {
	t, err := c.resolveOne(ctx, "block", optionalArg(in, 1), in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	d, err := c.describe(ctx, t)
	if err != nil {
		return 0, err
	}
	if in.on("json") {
		raw, err := spliceObject(d.raw, []string{member("session_id", t.Session)}, nil)
		if err != nil {
			return 0, err
		}
		return 0, encodeJSON(in.out, raw)
	}
	b := d.Block
	fmt.Fprintf(in.out, "block: %s\nsession: %s\nlabel: %s\ncreator: %s\nflavor: %s\nhost: %s\nplacement: %s\nowner: %s\nwindow: %s\nmethods: %d\nevents: %d\n",
		b.ID, t.Session, b.Label, b.Creator, b.Flavor, b.Host, b.Placement, shortOwner(b.Owner), dash(b.Window), len(d.API.Methods), len(d.API.Events))
	if len(d.API.Methods) > 0 {
		rows := [][]string{{"METHOD", "DESCRIPTION"}}
		for _, name := range sortedKeys(d.API.Methods) {
			m := d.API.Methods[name]
			rows = append(rows, []string{name, m.Description})
			for _, a := range m.Actions {
				rows = append(rows, []string{"  action " + a.Name, a.Title})
			}
		}
		fmt.Fprintln(in.out)
		if err := table(in.out, rows); err != nil {
			return 0, err
		}
	}
	if len(d.API.Events) > 0 {
		fmt.Fprintln(in.out, "\nEVENT")
		for _, name := range sortedKeys(d.API.Events) {
			fmt.Fprintln(in.out, name)
		}
	}
	return 0, nil
}

func runBlockCall(ctx context.Context, c *client, in *invocation) (int, error) {
	t, err := c.resolveOne(ctx, "block", in.str("block"), in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	d, err := c.describe(ctx, t)
	if err != nil {
		return 0, err
	}
	method := in.args[0]
	var args json.RawMessage
	if len(in.args) == 2 {
		source, text := "argument", []byte(in.args[1])
		switch {
		case in.args[1] == "-":
			source = "stdin"
			if text, err = io.ReadAll(in.stdin); err != nil {
				return 0, usage(in.cmd, "reading JSON from stdin: %v", err)
			}
		case strings.HasPrefix(in.args[1], "@"):
			path := in.args[1][1:]
			source = fmt.Sprintf("file %q", path)
			if text, err = os.ReadFile(path); err != nil {
				return 0, usage(in.cmd, "reading JSON from %s: %v", source, err)
			}
		}
		var object map[string]json.RawMessage
		if !json.Valid(text) {
			return 0, usage(in.cmd, "invalid JSON in %s", source)
		}
		if json.Unmarshal(text, &object) != nil || object == nil {
			return 0, usage(in.cmd, "JSON from %s must be an object", source)
		}
		args = json.RawMessage(text)
	}
	if _, ok := d.API.Methods[method]; !ok {
		return 0, fail(1, "block %s has no method %q; methods: %s", shortID(t.Block), method, strings.Join(sortedKeys(d.API.Methods), ", "))
	}
	p := map[string]any{"session_id": t.Session, "block_id": t.Block, "method": method}
	if args != nil {
		p["args"] = args
	}
	var result json.RawMessage
	if err := c.rpc(ctx, "block.method", p, &result); err != nil {
		return 0, err
	}
	if f, ok := in.out.(*os.File); ok {
		if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			return 0, encodeJSON(in.out, result)
		}
	}
	return 0, json.NewEncoder(in.out).Encode(result)
}

func runZoom(ctx context.Context, c *client, in *invocation) (int, error) {
	query := in.str("block")
	if len(in.args) == 1 {
		if in.set["block"] {
			return 0, usage(in.cmd, "BLOCK and --block cannot be used together")
		}
		query = in.args[0]
	}
	t, err := c.resolveOne(ctx, "block", query, in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	p := map[string]any{"session_id": t.Session, "block_id": t.Block}
	if in.on("on") {
		p["zoom"] = true
	} else if in.on("off") {
		p["zoom"] = false
	}
	return 0, c.rpc(ctx, "session.zoom_block", p, nil)
}

func runSwap(ctx context.Context, c *client, in *invocation) (int, error) {
	t, err := c.resolve(ctx, []string{"block"}, in.args, in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	if err := c.attach(ctx, t[0].Session); err != nil {
		return 0, err
	}
	return 0, c.rpc(ctx, "session.swap_blocks", map[string]string{"session_id": t[0].Session, "block_id": t[0].Block, "other_block_id": t[1].Block}, nil)
}

func runMove(ctx context.Context, c *client, in *invocation) (int, error) {
	n := len(in.args)
	word := in.args[n-2]
	placement := map[string][2]string{"right": {"horizontal", "after"}, "left": {"horizontal", "before"}, "above": {"vertical", "before"}, "below": {"vertical", "after"}}
	p, ok := placement[word]
	if !ok {
		return 0, usage(in.cmd, "second-to-last argument must be a direction word: invalid split direction %q (want right, left, above, or below)", word)
	}
	pct := in.num("ratio")
	if pct < 1 || pct > 99 {
		return 0, usage(in.cmd, "ratio must be between 1 and 99")
	}
	queries := []string{"", in.args[n-1]}
	if n == 3 {
		queries[0] = in.args[0]
	}
	t, err := c.resolve(ctx, []string{"block"}, queries, in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	for i := range t {
		if t[i].Window == "" {
			return 0, fail(3, "block target %s not found", queryName(queries[i]))
		}
	}
	if t[0].Block == t[1].Block {
		return 0, usage(in.cmd, "block and anchor are the same block")
	}
	ratio := float64(pct) / 100
	if p[1] == "after" {
		ratio = float64(100-pct) / 100
	}
	if err := c.attach(ctx, t[0].Session); err != nil {
		return 0, err
	}
	return 0, c.rpc(ctx, "session.move_block", map[string]any{"session_id": t[0].Session, "block_id": t[0].Block, "anchor_block_id": t[1].Block, "direction": p[0], "side": p[1], "ratio": ratio}, nil)
}

// shortOwner prints a block's owner as Rex's block inspect does: an
// ellipsis and the end of the client ID.
func shortOwner(id string) string {
	if id == "" {
		return "-"
	}
	return "…" + shortID(id)
}
