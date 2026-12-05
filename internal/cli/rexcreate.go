package cli

// new, run, split and send-key, with the grammar and requests of the stock
// CLI: the new block is placed with session.create, session.new_window or
// session.new_split, and keys go through client.key, encoded for a US
// layout as the stock CLI encodes them.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/lockwo/openrex/internal/config"
	"github.com/lockwo/openrex/internal/hostid"
)

var (
	fShell       = flagSpec{name: "shell", typ: stringFlag, varname: "SHELL", usage: "run COMMAND through SHELL's login environment (none starts it directly)"}
	fInteractive = flagSpec{name: "interactive", typ: boolFlag, usage: "also read the shell's interactive startup files, such as ~/.zshrc"}
	fEnv         = flagSpec{name: "env", typ: arrayFlag, varname: "NAME", usage: "set NAME=VALUE, or copy NAME from this shell (repeatable, saved with the terminal, not for secrets)"}
	fFocus       = flagSpec{name: "focus", typ: boolFlag, def: "true", usage: "focus the new block"}
)

// directionCheck validates --split's direction word, as the stock CLI's does.
func directionCheck(value string) error {
	switch value {
	case "right", "left", "above", "below":
		return nil
	}
	return fmt.Errorf("invalid split direction %q (want right, left, above, or below)", value)
}

// ratioCheck limits a split's ratio, as the stock CLI's does.
func ratioCheck(value string) error {
	if n, err := strconv.Atoi(value); err != nil || n < 1 || n > 99 {
		return fmt.Errorf("ratio must be between 1 and 99")
	}
	return nil
}

func creationCmd(path, use, short, long, examples string, flags []flagSpec, run func(context.Context, *client, *invocation) (int, error)) *rexCommand {
	return &rexCommand{path: path, use: use, short: short, long: long, examples: examples, flags: flags, dash: true, run: run}
}

func init() {
	splitFlags := []flagSpec{
		{name: "split", typ: stringFlag, varname: "DIRECTION", def: "right", check: directionCheck, usage: "place the new block in DIRECTION relative to the anchor (right, left, above, or below)"},
		{name: "ratio", typ: intFlag, varname: "PCT", def: "50", check: ratioCheck, usage: "give the new block PCT percent of the split"},
		{name: "block", short: "b", typ: stringFlag, varname: "BLOCK", usage: "use BLOCK as the split anchor (defaults to focused)"},
		fSession, fWindow, fCwd, fKeepOpen, fShell, fInteractive, fEnv,
		{name: "label", typ: stringFlag, varname: "TEXT", usage: "set the new block label to TEXT"},
		fFocus, fJSON("the creation result"), fWaitExit,
	}
	newFlags := []flagSpec{fCwd, fKeepOpen, fShell, fInteractive, fEnv,
		{name: "window", typ: stringFlag, varname: "LABEL", usage: "label the first window LABEL"},
		fJSON("the created session")}
	sendKey := func(path string) *rexCommand {
		return &rexCommand{path: path, use: lastWord(path) + " KEY...", short: "Send key presses to a terminal",
			long: `Send key presses to a terminal

Each KEY uses Rex's key binding syntax. Join modifiers with +, as in ctrl+c or
shift+left. A bracketed name such as [Slash] selects a physical key. By default,
Rex sends a press followed by a release for each key. Use --action to send one
action instead.

Rex interprets printable keys using a US keyboard layout because send-key does
not receive physical keyboard input. The generated text and physical key may
differ on other layouts. Use openrex send when exact text matters.`,
			examples: "openrex send-key enter\nopenrex send-key ctrl+c\nopenrex send 'make test' && openrex send-key enter\nopenrex send-key -b logs ctrl+c\nopenrex send-key shift+left shift+left\nopenrex send-key --action release ctrl+[KeyQ]",
			flags: []flagSpec{{name: "block", short: "b", typ: stringFlag, varname: "BLOCK", usage: "send to block BLOCK"}, fSession, fWindow,
				{name: "action", typ: stringFlag, varname: "ACTION", check: func(v string) error {
					switch v {
					case "press", "release", "repeat":
						return nil
					}
					return fmt.Errorf("unknown key action %q", v)
				}, usage: "send one ACTION for each key: press, release, or repeat"}},
			args: minArgs(1), run: runSendKey}
	}
	rexCommands = append(rexCommands,
		&rexCommand{path: "new", use: "new [LABEL] [-- COMMAND...] [flags]", short: "Create a session",
			long: `Create a session with one window that holds one terminal, and print the session's ID.

The terminal runs your shell, or COMMAND if one is given after --. COMMAND runs through your login shell's environment but not its interactive configuration. Use --interactive to read that configuration too, --shell to pick another shell, or --shell=none to start COMMAND directly.`,
			examples: "openrex new\nopenrex new work\nopenrex new build --cwd ~/src/app -- make",
			flags:    newFlags, dash: true, run: runSessionNew},
		&rexCommand{path: "session new", use: "new [LABEL] [-- COMMAND...] [flags]", short: "Create a session",
			long: `Create a session with one window that holds one terminal, and print the session's ID.

The terminal runs your shell, or COMMAND if one is given after --. COMMAND runs through your login shell's environment but not its interactive configuration. Use --interactive to read that configuration too, --shell to pick another shell, or --shell=none to start COMMAND directly.`,
			examples: "openrex new\nopenrex new work\nopenrex new build --cwd ~/src/app -- make",
			flags:    newFlags, dash: true, run: runSessionNew},
		&rexCommand{path: "run", use: "run [flags] -- COMMAND...", short: "Run a command in a new block",
			long: `Run a command in a new terminal block.

A COMMAND runs through your login shell's environment but not its interactive
configuration. Use --interactive to read that configuration too, --shell to
pick another shell, or --shell=none to start COMMAND directly.

By default, Rex places the block in a new window. Use --split to place it beside
an existing block. Use --focus=false to preserve the active window. With --wait,
Rex writes the creation result, then waits and returns the terminal child's exit
status, even when it matches one Rex uses for its own errors, such as 2 for a bad
command line. A bad command line stops Rex before it writes the creation result.`,
			examples: "openrex run -- htop\nopenrex run --wait -- go test ./...\nopenrex run --split=below --ratio 30 -- tail -f app.log\nopenrex run -b editor --split=left -- lazygit\nopenrex run -s build -- make\nopenrex run --interactive -- opencode\nopenrex run --shell=none -- /opt/tool/bin/x",
			flags: []flagSpec{
				{name: "split", typ: stringFlag, varname: "DIRECTION", check: directionCheck, usage: "place the new block in DIRECTION relative to the anchor (right, left, above, or below)"},
				{name: "ratio", typ: intFlag, varname: "PCT", def: "50", check: ratioCheck, usage: "give the new block PCT percent of the split"},
				{name: "block", short: "b", typ: stringFlag, varname: "BLOCK", usage: "use BLOCK as the split anchor (defaults to focused)"},
				fSession, fWindow, fCwd, fKeepOpen, fShell, fInteractive, fEnv,
				{name: "label", typ: stringFlag, varname: "TEXT", usage: "set the new block label to TEXT"},
				fFocus, fJSON("the creation result"), fWaitExit,
			}, dash: true, run: runRun},
		&rexCommand{path: "split", use: "split [flags] [-- COMMAND...]", short: "Split the focused block",
			long: `Create a terminal block for a shell or command.

A COMMAND runs through your login shell's environment but not its interactive
configuration. Use --interactive to read that configuration too, --shell to
pick another shell, or --shell=none to start COMMAND directly.

By default, Rex splits the focused block and places the new block on its right.
Use -b BLOCK to select another anchor or --split to choose another direction.
Use --focus=false to preserve the current focus. With --wait, Rex writes the
creation result, then waits and returns the terminal child's exit status, even
when it matches one Rex uses for its own errors, such as 2 for a bad command
line. A bad command line stops Rex before it writes the creation result. Use openrex
run to place the block in a new window.`,
			examples: "openrex split\nopenrex split --split=below\nopenrex split -b editor --split=left -- lazygit\nopenrex split --wait -- make\nopenrex split -- htop",
			flags:    splitFlags, dash: true, run: runSplit},
		sendKey("send-key"), sendKey("block send-key"),
	)
}

// terminalOptions builds the options of a new shell block from the shared
// creation flags, with the stock CLI's checks. maxArgs words are allowed
// before -- (the session label of new).
func terminalOptions(in *invocation, maxArgs int) (map[string]any, error) {
	if len(in.args) > maxArgs {
		return nil, usage(in.cmd, "command arguments must follow --")
	}
	if in.set["shell"] && len(in.argv) == 0 {
		return nil, usage(in.cmd, "--shell requires a command after --")
	}
	if in.on("interactive") && (in.str("shell") == "none" || len(in.argv) == 0) {
		return nil, usage(in.cmd, "--interactive requires a command run through a shell")
	}
	if len(in.argv) > 0 && in.argv[0] == "" {
		return nil, usage(in.cmd, "program cannot be empty")
	}
	opts := map[string]any{}
	if in.set["shell"] {
		opts["shell"] = in.str("shell")
	}
	if len(in.argv) > 0 {
		opts["command"] = in.argv
	}
	if in.str("shell") == "none" {
		opts["login"] = false
	}
	if in.on("interactive") {
		opts["interactive"] = true
	}
	if in.set["cwd"] {
		opts["cwd"] = in.str("cwd")
	}
	if envs := in.arrays["env"]; len(envs) > 0 {
		env := map[string]any{}
		for _, e := range envs {
			if name, value, ok := strings.Cut(e, "="); ok {
				if name == "" {
					return nil, usage(in.cmd, "--env: environment variable %q has no name", e)
				}
				env[name] = value
			} else if value, ok := os.LookupEnv(e); ok {
				env[e] = value
			} else {
				env[e] = nil
			}
		}
		opts["env"] = env
	}
	if in.on("keep-open") {
		opts["exit"] = map[string]bool{"on_completion": false}
	}
	return opts, nil
}

func shellLayout(opts map[string]any, label string) map[string]any {
	block := map[string]any{"flavor": "com.superlogical.terminal.shell", "options": opts}
	if label != "" {
		block["label"] = label
	}
	return map[string]any{"block": block}
}

// placement is how a command places the new block.
type placement int

const (
	placeWindow placement = iota // a new window
	placeSplit                   // beside an anchor block
)

// createOptions gathers the placement-independent pieces of run and split.
func createOptions(in *invocation, needCommand bool, defaultSplit string) (map[string]any, placement, error) {
	opts, err := terminalOptions(in, 0)
	if err != nil {
		return nil, 0, err
	}
	if needCommand && len(in.argv) == 0 {
		return nil, 0, usage(in.cmd, "command is required after --")
	}
	where := placeWindow
	if in.set["split"] || defaultSplit != "" {
		if !in.set["split"] {
			in.values["split"] = defaultSplit
		}
		where = placeSplit
	} else {
		if in.set["block"] {
			return nil, 0, usage(in.cmd, "--block requires --split")
		}
		if in.set["window"] {
			return nil, 0, usage(in.cmd, "--window requires --split")
		}
	}
	return opts, where, nil
}

func splitSide(direction string) (axis, side string) {
	if direction == "left" || direction == "above" {
		side = "before"
	} else {
		side = "after"
	}
	if direction == "left" || direction == "right" {
		axis = "horizontal"
	} else {
		axis = "vertical"
	}
	return axis, side
}

// createAndReport sends the placement request and writes the result, then
// waits for the child with --wait. opts are the new terminal's options.
func createAndReport(ctx context.Context, c *client, in *invocation, method string, p, opts map[string]any) (int, error) {
	if err := c.localDirectory(ctx, in, opts); err != nil {
		return 0, err
	}
	if sid, _ := p["session_id"].(string); sid != "" {
		if err := c.attach(ctx, sid); err != nil {
			return 0, err
		}
	}
	var created json.RawMessage
	if err := c.rpc(ctx, method, p, &created); err != nil {
		return 0, err
	}
	var ids struct {
		Session string   `json:"session_id"`
		Window  string   `json:"window_id"`
		Blocks  []string `json:"block_ids"`
	}
	if err := json.Unmarshal(created, &ids); err != nil {
		return 0, fail(4, "server omitted the creation result")
	}
	blockID := ""
	if len(ids.Blocks) > 0 {
		blockID = ids.Blocks[0]
	}
	if in.on("json") {
		if err := encodeJSON(in.out, created); err != nil {
			return 0, err
		}
	} else {
		id := ids.Session
		switch method {
		case "session.new_window":
			id = ids.Window
			if in.cmd.path == "run" {
				id = blockID
			}
		case "session.new_split":
			id = blockID
		}
		if id == "" {
			return 0, fail(4, "server omitted the created IDs")
		}
		if _, err := fmt.Fprintln(in.out, id); err != nil {
			return 0, err
		}
	}
	if in.on("wait") {
		if blockID == "" {
			return 0, fail(4, "server omitted the created block ID")
		}
		sid, _ := p["session_id"].(string)
		if sid == "" {
			sid = ids.Session
		}
		exit, err := c.waitChild(ctx, target{Kind: "block", Session: sid, Block: blockID})
		if err != nil {
			return 0, err
		}
		return 0, exit.failure()
	}
	return 0, nil
}

func runSessionNew(ctx context.Context, c *client, in *invocation) (int, error) {
	opts, err := terminalOptions(in, 1)
	if err != nil {
		return 0, err
	}
	label := ""
	if len(in.args) == 1 {
		label = in.args[0]
	}
	w := map[string]any{"layout": shellLayout(opts, "")}
	if in.set["window"] {
		w["window_label"] = in.str("window")
	}
	p := map[string]any{"initial_windows": []any{w}}
	if label != "" {
		p["label"] = label
	}
	return createAndReport(ctx, c, in, "session.create", p, opts)
}

func runRun(ctx context.Context, c *client, in *invocation) (int, error) {
	opts, where, err := createOptions(in, true, "")
	if err != nil {
		return 0, err
	}
	if where == placeSplit {
		return placeSplitBlock(ctx, c, in, opts)
	}
	t, err := c.resolveOne(ctx, "session", in.str("session"), "", "")
	if err != nil {
		return 0, err
	}
	p := map[string]any{"session_id": t.Session, "layout": shellLayout(opts, in.str("label"))}
	if in.on("focus") {
		p["focus"] = true
	}
	return createAndReport(ctx, c, in, "session.new_window", p, opts)
}

func runSplit(ctx context.Context, c *client, in *invocation) (int, error) {
	opts, err := terminalOptions(in, 0)
	if err != nil {
		return 0, err
	}
	return placeSplitBlock(ctx, c, in, opts)
}

func placeSplitBlock(ctx context.Context, c *client, in *invocation, opts map[string]any) (int, error) {
	t, err := c.resolveOne(ctx, "block", in.str("block"), in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	axis, side := splitSide(in.str("split"))
	p := map[string]any{"session_id": t.Session, "anchor_id": t.Block, "direction": axis, "side": side,
		"ratio": float64(in.num("ratio")) / 100, "layout": shellLayout(opts, in.str("label"))}
	if in.cmd.path == "split" || in.on("focus") {
		p["focus"] = true
	}
	return createAndReport(ctx, c, in, "session.new_split", p, opts)
}

// localDirectory starts a new terminal in the directory the command runs
// in, unless --cwd says otherwise, when the server is this machine, as
// Rex's CLI does: the server reports the host ID that this machine's state
// directory holds, which is made on first use, --cwd or not.
func (c *client) localDirectory(ctx context.Context, in *invocation, opts map[string]any) error {
	var status struct {
		HostID string `json:"host_id"`
	}
	if err := c.rpc(ctx, "server.status", nil, &status); err != nil {
		return err
	}
	if status.HostID == "" {
		return nil
	}
	dir, err := defaultStateDir()
	if err != nil {
		return nil
	}
	if id, err := hostid.ID(dir); err != nil || id != status.HostID || in.set["cwd"] {
		return nil
	}
	if wd, err := os.Getwd(); err == nil {
		opts["cwd"] = wd
	}
	return nil
}

// runSendKey encodes each key as the stock CLI does, for a US layout, and
// sends press and release (or one --action) through client.key.
func runSendKey(ctx context.Context, c *client, in *invocation) (int, error) {
	events := make([]keyStroke, 0, 2*len(in.args))
	action := in.str("action")
	for _, spec := range in.args {
		stroke, err := encodeKey(spec)
		if err != nil {
			return 0, usage(in.cmd, "invalid key %q: %v", spec, err)
		}
		switch action {
		case "":
			stroke.Action = "press"
			events = append(events, stroke)
			stroke.Action, stroke.Text, stroke.ConsumedMods = "release", "", ""
			events = append(events, stroke)
		default:
			stroke.Action = action
			if action != "press" {
				stroke.Text, stroke.ConsumedMods = "", ""
			}
			events = append(events, stroke)
		}
	}
	t, err := c.resolveOne(ctx, "block", in.str("block"), in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	var describe json.RawMessage
	if err := c.rpc(ctx, "session.describe_block", map[string]string{"session_id": t.Session, "block_id": t.Block}, &describe); err != nil {
		return 0, err
	}
	for _, stroke := range events {
		if err := c.rpc(ctx, "client.key", map[string]any{"session_id": t.Session, "key": stroke, "block_id": t.Block}, nil); err != nil {
			return 0, err
		}
	}
	return 0, nil
}

// keyStroke is client.key's key object, with its fields in the stock CLI's
// order.
type keyStroke struct {
	Key           string `json:"key"`
	Mods          string `json:"mods"`
	ConsumedMods  string `json:"consumed_mods"`
	Text          string `json:"text"`
	UnshiftedCode int    `json:"unshifted_codepoint"`
	Composing     bool   `json:"composing"`
	Action        string `json:"action"`
}

// usLayout names each printable US key by its terminfo-style name, its
// shifted text, and whether shift is consumed to produce that text.
type usKey struct {
	name    string
	text    string // unshifted text (the character itself)
	shifted string
}

var usKeys = map[rune]usKey{
	' ':  {"space", " ", " "},
	'-':  {"minus", "-", "_"},
	'=':  {"equal", "=", "+"},
	'[':  {"bracket_left", "[", "{"},
	']':  {"bracket_right", "]", "}"},
	'\\': {"backslash", "\\", "|"},
	';':  {"semicolon", ";", ":"},
	'\'': {"quote", "'", "\""},
	'`':  {"backquote", "`", "~"},
	',':  {"comma", ",", "<"},
	'.':  {"period", ".", ">"},
	'/':  {"slash", "/", "?"},
}

var shiftedDigits = map[rune]rune{
	'1': '!', '2': '@', '3': '#', '4': '$', '5': '%',
	'6': '^', '7': '&', '8': '*', '9': '(', '0': ')',
}

// physicalCodes names a W3C KeyboardEvent code as client.key does, or reports
// whether the code has no name of its own.
var physicalCodes = map[string]string{
	"Escape": "escape", "Tab": "tab", "Backspace": "backspace", "Delete": "delete", "Insert": "insert",
	"Home": "home", "End": "end", "PageUp": "page_up", "PageDown": "page_down", "Space": "space", "Enter": "enter",
	"CapsLock": "caps_lock", "Pause": "pause",
	"ArrowLeft": "arrow_left", "ArrowRight": "arrow_right", "ArrowUp": "arrow_up", "ArrowDown": "arrow_down",
	"Minus": "minus", "Equal": "equal", "BracketLeft": "bracket_left", "BracketRight": "bracket_right",
	"Backslash": "backslash", "Semicolon": "semicolon", "Quote": "quote", "Backquote": "backquote",
	"Comma": "comma", "Period": "period", "Slash": "slash",
	"IntlBackslash": "intl_backslash", "IntlYen": "intl_yen", "IntlRo": "intl_ro",
	"NumpadAdd": "numpad_add", "NumpadSubtract": "numpad_subtract", "NumpadMultiply": "numpad_multiply",
	"NumpadDivide": "numpad_divide", "NumpadDecimal": "numpad_decimal", "NumpadEqual": "numpad_equal",
	"NumpadComma": "numpad_comma", "NumpadEnter": "numpad_enter",
}

// encodeKey turns one stock send-key argument into the key object client.key
// carries. Binding syntax is config.ParseKey's; the encoding is the stock
// CLI's US-layout mapping.
func encodeKey(spec string) (keyStroke, error) {
	canonical, err := config.ParseKey(spec)
	if err != nil {
		return keyStroke{}, err
	}
	mods, key := splitMods(canonical)
	stroke := keyStroke{}
	order := []string{"shift", "ctrl", "alt", "super"}
	for _, m := range order {
		if mods[m] {
			if stroke.Mods != "" {
				stroke.Mods += "+"
			}
			stroke.Mods += m
		}
	}
	text := ""
	code := 0
	consumeShift := false
	name := ""
	switch {
	case strings.HasPrefix(key, "[") && strings.HasSuffix(key, "]"):
		// A physical key: named by position, typed as its US-layout character.
		codeName := key[1 : len(key)-1]
		name = physicalCodes[codeName]
		r, n := physicalRune(codeName)
		if name == "" && strings.HasPrefix(codeName, "Key") {
			name = "key_" + strings.ToLower(codeName[3:])
			r, n = rune(codeName[3]+'a'-'A'), 1
		}
		if name == "" && strings.HasPrefix(codeName, "Digit") {
			name = "digit_" + codeName[5:]
			r, n = rune(codeName[5]), 1
		}
		if name == "" && strings.HasPrefix(codeName, "Numpad") && len(codeName) == len("Numpad0") {
			name = "numpad_" + codeName[6:]
		}
		if name == "" && strings.HasPrefix(codeName, "F") {
			name = strings.ToLower(codeName)
		}
		_ = n
		if r != 0 {
			text, code = string(r), int(r)
		}
		if mods["shift"] && r != 0 {
			text, consumeShift = shiftedText(r)
		}
	case len(key) == 1:
		r := rune(key[0])
		switch {
		case r >= 'a' && r <= 'z':
			name = "key_" + key
			text, code = key, int(r)
		case r >= '0' && r <= '9':
			name = "digit_" + key
			text, code = key, int(r)
		case r == '+' || r == '>':
			// No physical key produces these unshifted, so the key is unnamed.
			name = "unidentified"
			text, code = key, int(r)
		default:
			k := usKeys[r]
			name, text, code = k.name, k.text, int(r)
		}
		if mods["shift"] {
			text, consumeShift = shiftedText(r)
		}
	case strings.HasPrefix(key, "f"):
		name = key // f1 .. f25
	default:
		names := map[string]string{"esc": "escape", "enter": "enter", "tab": "tab", "space": "space",
			"backspace": "backspace", "delete": "delete", "insert": "insert",
			"left": "arrow_left", "right": "arrow_right", "up": "arrow_up", "down": "arrow_down",
			"home": "home", "end": "end", "pageup": "page_up", "pagedown": "page_down",
			"plus": "unidentified", "bracketleft": "bracket_left", "bracketright": "bracket_right"}
		name = names[key]
		switch key {
		case "space":
			text, code = " ", 32
			if mods["shift"] {
				consumeShift = true
			}
		case "plus":
			text, code = "+", '+'
			if mods["shift"] {
				consumeShift = true
			}
		case "bracketleft":
			text, code = "[", '['
			if mods["shift"] {
				text, consumeShift = "{", true
			}
		case "bracketright":
			text, code = "]", ']'
			if mods["shift"] {
				text, consumeShift = "}", true
			}
		}
	}
	if name == "" {
		return keyStroke{}, fmt.Errorf("unknown key %q", key)
	}
	// Text accompanies a press only when no modifier but shift is down.
	if mods["ctrl"] || mods["alt"] || mods["super"] {
		text, consumeShift = "", false
	}
	stroke.Key, stroke.Text, stroke.UnshiftedCode = name, text, code
	if consumeShift {
		stroke.ConsumedMods = "shift"
	}
	return stroke, nil
}

func physicalRune(code string) (rune, int) {
	switch code {
	case "Minus":
		return '-', 1
	case "Equal":
		return '=', 1
	case "BracketLeft":
		return '[', 1
	case "BracketRight":
		return ']', 1
	case "Backslash":
		return '\\', 1
	case "Semicolon":
		return ';', 1
	case "Quote":
		return '\'', 1
	case "Backquote":
		return '`', 1
	case "Comma":
		return ',', 1
	case "Period":
		return '.', 1
	case "Slash":
		return '/', 1
	case "Space":
		return ' ', 1
	}
	return 0, 0
}

// shiftedText returns what shift types over an unshifted US key, and whether
// shift is consumed doing it.
func shiftedText(r rune) (string, bool) {
	switch {
	case r >= 'a' && r <= 'z':
		return strings.ToUpper(string(r)), true
	case r >= '0' && r <= '9':
		return string(shiftedDigits[r]), true
	case r == ' ':
		return " ", true
	case r == '+' || r == '>':
		return string(r), true
	}
	if k, ok := usKeys[r]; ok {
		return k.shifted, true
	}
	return "", false
}

// splitMods separates a canonical binding's modifiers from its key. The key
// is the part after the last modifier; + alone is the + key.
func splitMods(canonical string) (map[string]bool, string) {
	mods := map[string]bool{}
	key := canonical
	if i := strings.LastIndex(canonical, "+"); i >= 0 {
		key = canonical[i+1:]
		if key == "" {
			key = "+"
		}
		for _, m := range strings.Split(canonical[:i], "+") {
			if m == "cmd" {
				m = "super"
			}
			mods[m] = true
		}
	}
	return mods, key
}
