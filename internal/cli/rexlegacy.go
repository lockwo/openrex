package cli

import "time"

// The groups of the command tree, the terminal commands send, capture and
// wait, and the commands main hands to other packages through External.

var (
	fCwd      = flagSpec{name: "cwd", short: "c", typ: stringFlag, varname: "DIR", usage: "start the terminal in directory DIR"}
	fKeepOpen = flagSpec{name: "keep-open", typ: boolFlag, usage: "keep the terminal open after its command exits"}
	fWaitExit = flagSpec{name: "wait", typ: boolFlag, usage: "wait and return the terminal child's exit status"}
	fTarget   = flagSpec{name: "target", short: "t", typ: stringFlag, varname: "TARGET", usage: "select TARGET, a block, window or session (OpenRex only)"}
)

func sendCommand(path string) *rexCommand {
	return &rexCommand{path: path, use: lastWord(path) + " [TEXT]", short: "Send input to a terminal", args: sendArgs, run: runSend,
		long: `Send input to a terminal.

TEXT is sent exactly as given, with no newline added. Use openrex send-key enter to
press Enter afterward. If TEXT is omitted, Rex sends what it reads from stdin.

If --block is omitted, Rex uses REX_BLOCK if it names a live block. Otherwise,
it uses the focused block of the default window.`,
		examples: `openrex send 'make test'
openrex send -b logs $'\003'
printf 'y\n' | openrex send
openrex send -s build -w 2 'ls'`,
		flags: []flagSpec{{name: "block", short: "b", typ: stringFlag, varname: "BLOCK", usage: "send to block BLOCK"}, fSession, fWindow,
			{name: "enter", typ: boolFlag, usage: "press Enter after TEXT (OpenRex only)"}, fTarget}}
}

func captureCommand(path string) *rexCommand {
	return &rexCommand{path: path, use: lastWord(path), short: "Print a terminal's screen and scrollback", args: noArgs, run: runCapture,
		exclusive: [][]string{{"raw", "trim"}, {"raw", "format"}, {"raw", "unwrap"}, {"raw", "cols"}, {"raw", "rows"}},
		long: `Print the screen and scrollback of a terminal block.

When --block is omitted, Rex uses REX_BLOCK if it names a live block. Otherwise,
it uses the focused block of the default window. Text is the default format.
HTML preserves rendered styling. VT preserves terminal control sequences. Output
always ends with a newline.

A terminal keeps about 64 MiB of scrollback. That is roughly 100,000 lines of
plain text at 80 columns, and fewer in a wider terminal or with styled output.
Once the limit is reached, the oldest lines are dropped.`,
		examples: "openrex " + path + "\nopenrex " + path + " -b logs --trim > screen.txt\nopenrex " + path + " --format=html > screen.html\nopenrex " + path + " -s build -w 2",
		flags: []flagSpec{fBlock, fSession, fWindow,
			{name: "format", typ: stringFlag, varname: "FORMAT", def: "text", usage: "output FORMAT: text, html, or vt"},
			{name: "trim", typ: boolFlag, usage: "remove trailing blank lines"},
			{name: "unwrap", typ: boolFlag, usage: "join soft-wrapped lines"},
			{name: "raw", typ: boolFlag, usage: "write the terminal's retained output bytes (OpenRex only)"},
			{name: "cols", typ: intFlag, varname: "N", usage: "replay the retained output N columns wide, as text (OpenRex only)"},
			{name: "rows", typ: intFlag, varname: "N", usage: "replay the retained output N rows high, as text (OpenRex only)"},
			fTarget}}
}

// sendArgs takes at most one TEXT, which must not be empty.
func sendArgs(cmd *rexCommand, args []string) error {
	if err := maxArgs(1)(cmd, args); err != nil {
		return err
	}
	if len(args) == 1 && args[0] == "" {
		return usage(cmd, "input must not be empty")
	}
	return nil
}

func checkDuration(v string) error {
	_, err := time.ParseDuration(v)
	return err
}

func group(path, short, long string) *rexCommand {
	return &rexCommand{path: path, use: lastWord(path) + " [command]", short: short, long: long}
}

func init() {
	rexCommands = append(rexCommands,
		group("session", "Manage sessions", ""),
		group("window", "Manage windows", ""),
		group("block", "Manage blocks", ""),
		group("server", "Manage the Rex server", ""),
		group("config", "Work with Rex's config file", configLong),
		sendCommand("send"), sendCommand("block send"),
		captureCommand("capture"), captureCommand("block capture"),
		&rexCommand{path: "wait", use: "wait TARGET", short: "Wait for a block, window, or session to end", args: exactArgs(1), run: runWait,
			long: `Wait for a block, window, or session to end.

Targets may be IDs, labels, ID suffixes, or a window's one-based position. If a
target matches more than one resource, use a full ID.

For a terminal block, wait returns the child process's exit status. It does not
wait for the block itself to close, so it also works with terminals created with
--keep-open.

If a terminal closes before reporting a child exit, wait returns 1. A block that
closes just as wait starts also returns 1, because Rex can no longer tell what
kind of block it was. A target that was already closed when wait started is
reported as not found, with status 3.

If Rex cannot determine a terminal child's exit status, wait returns 1. Statuses
above 255 are reduced modulo 256 to match shell behavior. A child's status is
returned even when it matches one Rex uses for its own errors, such as 2 for a
bad command line. With --json, a bad command line writes nothing to stdout,
while a child's exit writes its payload.

Waiting for any other block, a window, or a session succeeds when that resource
closes or is destroyed.

By default, wait runs until the target ends or the server disconnects. Use --for
to limit the wait. The global --timeout still limits connections and individual
API requests, but it does not limit event delivery. With --json, the command
writes the payload that ended the wait as one line of JSON.`,
			examples: `openrex wait c2a9f3
openrex wait build
openrex wait 2 -s work
openrex wait --for 10m $B || echo timed out`,
			flags: []flagSpec{fSession, fWindow, {name: "for", typ: stringFlag, varname: "DURATION", usage: "give up after DURATION", check: checkDuration}, fJSON("the terminating payload")}},

		&rexCommand{path: "do", use: "do (ACTION | SCRIPT | -e CODE) [KEY=VALUE...]", short: "Perform an action or run a Lua script", external: "do",
			long: `Perform an action or run a Lua script.

You can run

- a custom action defined using rex.action from your init.lua.

- an action provided by a client. These will contain a dot. Use the -C flag (or
  REX_CLIENT) to target the specific client.

- a block action or method. These will start with a block creator's name such as
  com.superlogical.terminal.reset. Run "openrex actions" to list them.

- a lua script by providing its path. (Or use - to read the script from stdin,
  or -e to provide code directly.)

Lua scripting is extremely powerful. See the documentation at
https://www.superlogical.com/openrex/docs/automate/lua-scripts for what is possible.

You can provide arguments to actions and scripts. Arguments are KEY=VALUE pairs
typed against the action's schema. Use --args to pass a JSON object instead, or
@FILE to read one, or - for stdin. A script reads its arguments from rex.args.
Scripts have no schema, so each value's type comes from how it is written: n=2
is a number and name=x is a string.`,
			examples: `openrex do dev_layout branch=main
openrex -C studio do pane.split direction=right
openrex do com.superlogical.terminal.reset
openrex -C studio do client.tab.goto index=2 --json
openrex do ./layout.lua branch=main
openrex do - < script.lua
openrex do -e 'return rex.call("session.list")' --json
openrex do notify.lua --args '{"title":"done"}'
openrex do watch.lua --all --for 10m
openrex do ~/.config/rex/init.lua --action dev_layout branch=main`,
			flags: []flagSpec{
				{name: "args", typ: stringFlag, varname: "JSON", usage: "pass the arguments as a JSON object (@FILE, or - for stdin)"},
				fSession,
				{name: "block", short: "b", typ: stringFlag, varname: "BLOCK", usage: "apply the action to BLOCK (default: the focused block)"},
				{name: "origin", typ: stringFlag, varname: "ORIGIN", def: "cli", usage: "report the origin as ORIGIN: key, palette, api, or cli"},
				{name: "eval", short: "e", typ: stringFlag, varname: "CODE", usage: "run CODE as a Lua script"},
				{name: "action", short: "a", typ: stringFlag, varname: "NAME", usage: "run the action NAME that the script defines"},
				{name: "all", typ: boolFlag, usage: "listen for events from every session"},
				{name: "for", typ: stringFlag, varname: "DURATION", usage: "stop listening for events after DURATION"},
				{name: "fail-fast", typ: boolFlag, usage: "exit at the first rex.on handler that fails"},
				{name: "json", typ: boolFlag, usage: "print the result as JSON"}}},
		&rexCommand{path: "events", use: "events", short: "Stream server events", external: "events",
			long: `Stream server events as they occur.

Without --session, events follows session creation, removal, state changes, and
server connectivity for the whole server. Use --session to follow one session,
including custom events emitted by its blocks. Use --all to follow every server
event, including clients joining, leaving, and changing.

The default format writes one human-readable line per event. With --json, each
line contains the same event JSON object sent by the server, compacted onto one
line. Output is flushed after every event so pipelines can process events as
they arrive.

The command runs until interrupted or the server disconnects. --timeout limits
connecting and starting event delivery. It does not limit how long events
are streamed.`,
			examples: `openrex events
openrex events -s build
openrex events --all
openrex events --json | jq -c 'select(.type == "session_created")'`,
			flags: []flagSpec{fSession,
				{name: "all", typ: boolFlag, usage: "follow every server event, including clients joining, leaving, and changing"},
				{name: "json", typ: boolFlag, usage: "output events as newline-delimited JSON"},
				{name: "after", typ: intFlag, varname: "SEQ", usage: "resume after event sequence number SEQ (OpenRex only)"}}},
		&rexCommand{path: "api", use: "api [command]", short: "Inspect and call the server API", external: "api",
			long: `Inspect and call methods exposed by the server's control API.

Use call to run a method by name. Use list to discover the methods exposed by
the connected server, including methods provided by block creators. Use describe
to read one method's schemas, examples, and validation rules.`,
			examples: `openrex api call server.status
openrex api call -s work session.view
openrex api list
openrex api describe session.new_split`},
		&rexCommand{path: "api call", use: "call METHOD [ARGS]", short: "Call a server API method", external: "api",
			flags: []flagSpec{fSession},
			long: `Call one method exposed by the server's control API.

METHOD is the API method name, such as server.status. ARGS must be a JSON object.
Pass the object directly, use @path to read it from a file, or use - to read it
from stdin. When ARGS is omitted, the request sends no arguments.

Methods that take a session_id require the connection to attach to that session.
Use --session to resolve a session by ID or label and attach before the request.
The command adds session_id to ARGS when it is missing. If ARGS already contains
session_id, the value is preserved and must match the selected session. Without
--session, a top-level session_id in ARGS is used for the attachment.

Method results are JSON. Output written to a terminal uses two-space indentation.
Redirected output stays on one line for use in scripts.`,
			examples: `openrex api call server.status
openrex api call -s work session.view | jq '.windows | length'
openrex api call session.create @layout.json
echo '{"label":"x"}' | openrex api call session.create -`},
		&rexCommand{path: "api list", use: "list", aliases: []string{"ls"}, short: "List server API methods", external: "api",
			long: `List methods exposed by the connected server.

The default output has separate tables for regular API methods and methods
provided by block creators. Use --quiet to print only method names, one per line.
Use --json to print the complete help document returned by the server.`,
			flags: []flagSpec{{name: "quiet", short: "q", typ: boolFlag, usage: "print method names only"}, fJSON("the API help document")}},
		&rexCommand{path: "api describe", use: "describe METHOD", short: "Describe a server API method", external: "api",
			long: `Describe one method exposed by the connected server.

The default output includes the method's description and any available schemas,
examples, and validation rules. Use --json to print the method's entry from the
server's help document.`,
			flags: []flagSpec{fJSON("the method description")}},
		&rexCommand{path: "help", use: "help [command]", short: "Help about any command",
			long: `Help provides help for any command in the application.
Simply type openrex help [path to command] for full details.`,
			run: nil},
		&rexCommand{path: "__internal", use: "__internal", external: "__internal", hidden: true},
	)
}
