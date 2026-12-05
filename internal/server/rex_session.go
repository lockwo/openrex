package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/rextypes/term"
	rterminal "github.com/lockwo/openrex/internal/rextypes/terminal"
)

// ErrRexMethod distinguishes unimplemented methods from invalid requests.
// Wrapped with the method's name, it reads as Rex's server words it.
var ErrRexMethod = errors.New("netapi: no handler")

func rexDecode(raw json.RawMessage, dst any) error {
	return rexDecodeLoose(raw, dst)
}

// rexDecodeLoose is rexDecode for requests whose unknown keys Rex ignores,
// at any depth: session creation and the layouts that place blocks.
func rexDecodeLoose(raw json.RawMessage, dst any) error {
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	} else if raw[0] != '{' {
		return &fault{400, "Rex request payload must be an object"}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	err := d.Decode(dst)
	if err == nil && d.Decode(new(json.RawMessage)) != io.EOF {
		err = errors.New("expected a single JSON value")
	}
	if err != nil {
		return &fault{400, "invalid or unsupported Rex request: " + err.Error()}
	}
	return nil
}

func rexDefaultLabel(kind, id string) string {
	return kind + " " + id[max(0, len(id)-8):]
}

func (se *session) windowIndex(id string) int {
	return slices.IndexFunc(se.Windows, func(w window) bool { return w.ID == id })
}

func (se *session) activeWindow() int {
	if i := se.windowIndex(se.ActiveWindow); i >= 0 {
		return i
	}
	if len(se.Windows) != 0 {
		return 0
	}
	return -1
}

func (w *window) focusedBlock() string {
	if w.Focus != "" {
		return w.Focus
	}
	if len(w.Blocks) > 0 {
		return w.Blocks[0].ID
	}
	return ""
}

func (s *Server) emitViewChanged(se *session) {
	s.Events.Emit("session.view_changed", se.ID, "", map[string]int64{"revision": se.Revision})
}

type rexSessionID struct {
	SessionID string `json:"session_id"`
}

func (p rexSessionID) required() error {
	if p.SessionID == "" {
		return &fault{400, "session_id is required"}
	}
	return nil
}

// ListSessionsInput names session.list's input in decoding errors.
type ListSessionsInput struct{}

// rexCall operates on the same topology and PTYs as the HTTP API. Attachment
// membership and event sequencing belong to the calling control connection.
func (s *Server) rexCall(ctx context.Context, clientID, name string, raw json.RawMessage) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	caller := callerOf(ctx, clientID)
	if name == "block.method" || rexBlockCreatorOf(name) != "" {
		var err error
		if raw, err = s.rexBlockCallArgs(name, raw); err != nil {
			return nil, err
		}
	}
	if v, handled, err := s.rexAuxCall(ctx, caller, name, raw); handled {
		return v, err
	}
	if method, ok := strings.CutPrefix(name, "com.superlogical.terminal."); ok {
		var args struct {
			SessionID string          `json:"session_id"`
			BlockID   string          `json:"block_id"`
			Args      json.RawMessage `json:"args"`
		}
		if err := rexDecode(raw, &args); err != nil {
			return nil, err
		}
		term, _, _, err := s.rexBlock(rexBlockRef{SessionID: args.SessionID, BlockID: args.BlockID}, false)
		if err != nil {
			return nil, err
		}
		return term.rexMethod(ctx, method, args.Args)
	}
	switch name {
	case "server.version":
		if err := rexNetapiStruct(name, raw, &apitypes.VersionInput{}); err != nil {
			return nil, err
		}
		return serverVersion(), nil
	case "server.stop":
		// Rex keeps server.stop to its local socket: here, to the owner
		// over loopback.
		if err := localOnly(ctx, name); err != nil {
			return nil, err
		}
		return s.rexHTTPStop(raw, httpCaller(ctx))
	case "hosts.list":
		return s.rexHostsList()
	case "hosts.put":
		return s.rexHostsPut(raw)
	case "hosts.remove":
		return s.rexHostsRemove(raw)
	case "server.tailscale.enable", "server.tailscale.disable", "server.tailscale.login", "server.tailscale.logout", "server.tailscale.rename":
		return s.rexTailscale(ctx, name, raw)
	case "server.pairing.open", "server.pairing.close", "server.pairing.confirm", "server.pairing.reject", "server.pairing.remove":
		return s.rexPairing(ctx, name, raw)
	case "server.apple.privacy_status", "server.apple.grant_file_access":
		return s.rexApple(ctx, name, raw)
	case "session.list":
		if err := rexNetapiStruct(name, raw, &ListSessionsInput{}); err != nil {
			return nil, err
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.closed {
			return nil, unavailable
		}
		list := make([]sessionHead, len(s.tree.Sessions))
		for i, se := range s.tree.Sessions {
			list[i] = se.sessionHead
		}
		return map[string][]sessionHead{"sessions": list}, nil
	case "session.create":
		return s.rexCreate(caller, raw)
	case "session.new_window":
		return s.rexNewWindow(caller, raw)
	case "session.new_split":
		return s.rexNewSplit(caller, raw)
	case "session.resize_pane":
		return s.rexResize(raw)
	case "session.focus_block":
		return s.rexFocusBlock(raw)
	case "session.focus_direction":
		return s.rexFocusDirection(raw)
	case "session.focus_next_pane":
		return s.rexFocusNextPane(raw)
	case "session.focus_previous_pane":
		return s.rexFocusPreviousPane(raw)
	case "session.focus_window":
		return s.rexFocusWindow(raw)
	case "session.focus_next_window":
		return s.rexFocusNextWindow(raw)
	case "session.focus_previous_window":
		return s.rexFocusPreviousWindow(raw)
	case "session.move_window":
		return s.rexMoveWindow(raw)
	case "session.transfer_window":
		return s.rexTransferWindow(caller, raw)
	case "session.close_window":
		return s.rexCloseWindow(caller, raw)
	case "session.new_layer":
		return s.rexNewLayer(caller, raw)
	case "session.close_layer":
		return s.rexCloseLayer(raw)
	case "session.raise_layer", "session.lower_layer":
		return s.rexRaiseLayer(name, raw)
	case "session.resize_layer":
		return s.rexResizeLayer(raw)
	case "session.set_layer_state":
		return s.rexSetLayerState(raw)
	case "session.float_block":
		return s.rexFloatBlock(raw)
	case "session.zoom_block":
		return s.rexZoomBlock(raw)
	case "session.swap_blocks":
		return s.rexSwapBlocks(raw)
	case "session.move_block":
		return s.rexMoveBlock(raw)
	case "session.detach_block":
		return s.rexDetachBlock(raw)
	case "session.new_block":
		return s.rexNewBlock(caller, raw)
	case "session.list_blocks":
		return s.rexListBlocks(raw)
	case "session.move":
		return s.rexMove(raw)
	case "session.help":
		return s.rexSessionHelp(raw)
	case "target.complete":
		return s.rexComplete(ctx, raw)
	case "focus_history.reverse":
		return s.RexReverse(ctx, raw, nil)
	case "session.set_label", "session.set_block_label", "session.set_window_label":
		return s.rexRename(name, raw)
	case "session.destroy":
		return s.rexDestroy(caller, raw)
	case "client.undo_close":
		return s.rexUndoClose(caller, raw)
	case "server.config_reload":
		if err := rexNetapiStruct(name, raw, &apitypes.ServerConfigReloadInput{}); err != nil {
			return nil, err
		}
		return s.rexConfigReload(ctx)
	case "client.keymap":
		return s.rexClientKeymap(caller, raw)
	case "client.action":
		return s.rexClientAction(ctx, caller, raw)
	case "client.perform":
		return s.rexClientPerform(ctx, caller, raw)
	case "client.reply":
		return s.rexClientReply(caller, raw)
	case "client.set_script":
		return s.rexClientSetScript(caller, raw)
	case "client.key":
		return s.rexClientKey(ctx, caller, raw)
	case "client.inspect":
		return s.rexClientInspect(raw)
	case "session.own_block", "session.disown_block":
		return s.rexOwnBlocks(caller, name, raw)
	case "block_creator.list":
		return s.rexBlockCreators(raw)
	case "session.view":
		sid, _, err := rexNetapiSession(name, raw)
		if err != nil {
			return nil, err
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.closed {
			return nil, unavailable
		}
		i := s.tree.findSession(sid)
		if i < 0 {
			return nil, &sessionError{"session " + sid + " not found"}
		}
		return s.rexView(&s.tree.Sessions[i]), nil
	case "session.detach":
		var p apitypes.SessionDetachInput
		if err := rexNetapiStruct(name, raw, &p); err != nil {
			return nil, err
		}
		if p.SessionID.String() == "" {
			return nil, &fault{400, "decoding session.detach input: session_id is required"}
		}
		return struct{}{}, nil
	case "session.attach":
		var p apitypes.SessionAttachInput
		if err := rexNetapiStruct(name, raw, &p); err != nil {
			return nil, err
		}
		sid := rexShownID("session", p.SessionID.String())
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.closed {
			return nil, unavailable
		}
		i := s.tree.findSession(sid)
		if i < 0 {
			return nil, &sessionError{"session " + sid + " not found"}
		}
		return map[string]any{"client_id": clientID, "view": s.rexView(&s.tree.Sessions[i])}, nil
	default:
		v, handled, err := s.rexTerminalCall(ctx, name, raw)
		if handled {
			return v, err
		}
		return nil, fmt.Errorf("%w for method %q", ErrRexMethod, name)
	}
}

// ShellOptions are the terminal creator's options. Rex names the type in
// decoding errors, so this one carries the same name.
type ShellOptions struct {
	CWD          string               `json:"cwd"`
	Shell        string               `json:"shell"`
	Command      []string             `json:"command"`
	Args         []string             `json:"args"`
	Login        *bool                `json:"login"`
	Interactive  bool                 `json:"interactive"`
	PathPrepend  []string             `json:"path_prepend"`
	Env          rterminal.EnvVars    `json:"env"`
	Size         *rterminal.ResizeReq `json:"size"`
	Theme        *term.DefaultColors  `json:"theme"`
	InitialInput string               `json:"initial_input"`
	Exit         *exitOptions         `json:"exit"`
	// vars is Env checked: each variable's value, nil to remove it.
	vars map[string]*string
}

// shellFlavor is the terminal creator's only flavor.
const shellFlavor = "com.superlogical.terminal.shell"

// shellLaunch is what the terminal creator starts for a block with these
// options. label is already trimmed and checked; empty means "shell".
func shellLaunch(label string, options json.RawMessage) (launch, error) {
	var p launch
	// The creator ignores option keys it doesn't know, as Rex's does.
	var o ShellOptions
	if len(options) != 0 {
		if err := json.Unmarshal(options, &o); err != nil {
			return p, &fault{400, fmt.Sprintf("creating %q: decoding flavor options: %s", shellFlavor, strings.ReplaceAll(err.Error(), "server.ShellOptions", "terminal.ShellOptions"))}
		}
	}
	size, err := o.validate()
	if err == nil {
		p.Argv, p.program, p.Shell, p.viaLogin, err = o.start()
	}
	if err != nil {
		f := err.(*fault)
		return p, &fault{f.code, fmt.Sprintf("creating %q: %s", shellFlavor, f.message)}
	}
	if label == "" {
		label = "shell"
	}
	p.BlockLabel, p.CWD, p.Exit, p.Env, p.size, p.input, p.restart = label, o.CWD, o.Exit, o.launchVars(), size, o.InitialInput, o.restart()
	// Rex sets the theme once the program has started, so a bad color
	// fails the creation only then.
	if o.Theme != nil {
		if p.theme, err = themeOf(o.Theme); err != nil {
			p.themeErr = &codedFault{500, "internal", "creating terminal: setting terminal default colors: " + err.Error()}
		}
	}
	return p, nil
}

// validate checks the options as Rex does before it starts anything, and
// returns the starting size they ask for. Rex's deprecated args start
// shell directly, as a command with no shell would.
func (o *ShellOptions) validate() (termSize, error) {
	var size termSize
	invalid := func(format string, a ...any) error {
		return &fault{400, "validating shell options: " + fmt.Sprintf(format, a...)}
	}
	if len(o.Args) > 0 {
		if len(o.Command) > 0 {
			return size, invalid("command and args are mutually exclusive")
		}
		shell := o.Shell
		if shell == "" {
			shell = defaultShell()
		}
		o.Command, o.Shell, o.Args = append([]string{shell}, o.Args...), "none", nil
	}
	if o.Interactive && (len(o.Command) == 0 || o.Shell == "none") {
		return size, invalid("interactive applies only to a command run through a shell")
	}
	if err := o.checkEnv(); err != nil {
		return size, invalid("%s", err)
	}
	if s := o.Size; s != nil {
		switch {
		case s.Columns < 1 || s.Columns > 65535:
			return size, invalid("columns must be between 1 and 65535")
		case s.Rows < 1 || s.Rows > 65535:
			return size, invalid("rows must be between 1 and 65535")
		case (s.CellWidthPx == nil) != (s.CellHeightPx == nil):
			return size, invalid("cell_width_px and cell_height_px must be provided together")
		case s.CellWidthPx != nil && (*s.CellWidthPx == 0 || *s.CellHeightPx == 0):
			return size, invalid("cell pixel metrics must be nonzero")
		case s.CellWidthPx != nil && (*s.CellWidthPx > 65535 || *s.CellHeightPx > 65535):
			return size, invalid("cell pixel metrics must be at most 65535")
		}
		size.cols, size.rows = int(s.Columns), int(s.Rows)
		if s.CellWidthPx != nil {
			size.cellW, size.cellH = int(*s.CellWidthPx), int(*s.CellHeightPx)
		}
		if !size.fits() {
			return size, &fault{400, "terminal dimensions exceed supported bounds"}
		}
	}
	return size, nil
}

// checkEnv reads env as Rex does, variable by variable in name order: a
// string sets one, a number sets it to its decimal text, and null or false
// removes it.
func (o *ShellOptions) checkEnv() error {
	if len(o.Env) == 0 {
		return nil
	}
	o.vars = make(map[string]*string, len(o.Env))
	names := make([]string, 0, len(o.Env))
	for k := range o.Env {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		switch {
		case k == "":
			return errors.New("env has a variable with an empty name")
		case strings.Contains(k, "="):
			return fmt.Errorf("env variable name %q must not contain =", k)
		case strings.Contains(k, "\x00"):
			return fmt.Errorf("env variable name %q must not contain a NUL byte", k)
		}
		raw := bytes.TrimSpace(o.Env[k])
		var v *string
		switch {
		case string(raw) == "null" || string(raw) == "false":
		case len(raw) > 0 && raw[0] == '"':
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return err
			}
			if strings.Contains(s, "\x00") {
				return fmt.Errorf("env %s value must not contain a NUL byte", k)
			}
			v = &s
		case len(raw) > 0 && (raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9'):
			f, err := strconv.ParseFloat(string(raw), 64)
			if err != nil {
				return err
			}
			s := envNumber(f)
			v = &s
		default:
			got := "true"
			switch raw[0] {
			case '{':
				got = "an object"
			case '[':
				got = "an array"
			}
			return fmt.Errorf("env %s must be a string, a number, or null or false to remove it, got %s", k, got)
		}
		o.vars[k] = v
	}
	return nil
}

// envNumber is a number's decimal text as Rex writes an env value: whole
// numbers in full, others in the shortest form that reads back the same.
func envNumber(f float64) string {
	if f == math.Trunc(f) {
		if f == 0 {
			return "0"
		}
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// launchVars are the variables the program starts with: vars, with
// path_prepend in front of PATH.
func (o *ShellOptions) launchVars() map[string]*string {
	if len(o.PathPrepend) == 0 {
		return o.vars
	}
	path := strings.Join(o.PathPrepend, string(filepath.ListSeparator))
	if base, set := basePath(o.vars); set {
		path += string(filepath.ListSeparator) + base
	}
	vars := make(map[string]*string, len(o.vars)+1)
	for k, v := range o.vars {
		vars[k] = v
	}
	vars["PATH"] = &path
	return vars
}

// restart is what a restored terminal starts: Rex keeps a block's options
// but not its command, and so not args, interactive or shell=none, which
// only apply to one. Nor does it keep path_prepend or initial_input. It
// keeps the theme.
func (o ShellOptions) restart() ShellOptions {
	r := ShellOptions{Shell: o.Shell, Login: o.Login, Theme: o.Theme, vars: o.vars}
	if r.Shell == "none" {
		r.Shell = ""
	}
	return r
}

// start is how the options start a terminal: a command (argv), or with
// none the account's shell or shell, through login(1). program is the file
// argv runs when argv[0] only names it. viaLogin marks a direct command
// Rex starts through login(1). A program named without a slash must be on
// the terminal's PATH; one with a slash is left for starting it to fail.
func (o ShellOptions) start() (argv []string, program, shell string, viaLogin bool, err error) {
	argv = o.Command
	login := o.Login == nil || *o.Login
	path, _ := terminalPath(o.launchVars())
	switch {
	case o.Shell == "none" && len(argv) > 0:
		name, err := lookPath(argv[0], path)
		if err != nil {
			return nil, "", "", false, err
		}
		if !login {
			return argv, name, "", false, nil
		}
		// Rex starts a direct command through login(1) unless login is
		// false.
		if !filepath.IsAbs(name) {
			name = filepath.Join(terminalDir(o.CWD), name)
		}
		argv, program, viaLogin = loginStart(name, argv[1:])
		return argv, program, "", viaLogin, nil
	case len(argv) == 0 && o.Login == nil && !o.Interactive && o.Shell != "":
		// Rex starts another account shell as it starts the account's: a
		// login shell, through login(1) on macOS.
		shell, err = lookPath(o.Shell, path)
		return nil, "", shell, false, err
	case len(argv) != 0 || o.Shell != "" || o.Login != nil || o.Interactive:
		if shell = o.Shell; shell == "" {
			shell = defaultShell()
		}
		if shell, err = lookPath(shell, path); err != nil {
			return nil, "", "", false, err
		}
		if len(argv) == 0 {
			// With login, Rex starts the shell through login(1) as it
			// starts the account's.
			if login {
				return nil, "", shell, false, nil
			}
			return []string{shell}, "", "", false, nil
		}
		if wrapped := shellCommandArgv(shell, login, o.Interactive, argv); wrapped != nil {
			return wrapped, "", "", false, nil
		}
		// A shell of no kind Rex knows doesn't run the command: it
		// starts by itself.
		name, err := lookPath(argv[0], path)
		return argv, name, "", false, err
	}
	return nil, "", "", false, nil
}

// SetLabelInput names session.set_label's input in decoding errors.
type SetLabelInput struct {
	Label apitypes.Label `json:"label"`
}

// SetWindowLabelInput names session.set_window_label's input in decoding
// errors.
type SetWindowLabelInput struct {
	Label apitypes.Label `json:"label"`
}

// SetBlockLabelInput names session.set_block_label's input in decoding
// errors.
type SetBlockLabelInput struct {
	Label apitypes.Label `json:"label"`
}

func (s *Server) rexRename(name string, raw json.RawMessage) (any, error) {
	sid, keys, err := rexNetapiSession(name, raw)
	if err != nil {
		return nil, err
	}
	var wid, bid string
	var label apitypes.Label
	var required []string
	switch name {
	case "session.set_window_label":
		required = []string{"window_id"}
		var p SetWindowLabelInput
		if err := rexInputDecode(raw, &p); err != nil {
			return nil, err
		}
		label = p.Label
		if wid, err = rexInputStringID(keys, "window_id", "window"); err != nil {
			return nil, err
		}
	case "session.set_block_label":
		var p SetBlockLabelInput
		if err := rexInputDecode(raw, &p); err != nil {
			return nil, err
		}
		label = p.Label
		if bid, err = rexInputStringID(keys, "block_id", "block"); err != nil {
			return nil, err
		}
	default:
		var p SetLabelInput
		if err := rexInputDecode(raw, &p); err != nil {
			return nil, err
		}
		label = p.Label
	}
	if err := rexSchema(keys, required, map[string]string{"label": "string"}); err != nil {
		return nil, err
	}
	switch name {
	case "session.set_window_label":
		if wid == "" {
			return nil, rexInputRequired("window_id")
		}
	case "session.set_block_label":
		if bid == "" {
			return nil, rexInputRequired("block_id")
		}
	}
	l := strings.TrimSpace(string(label))
	if err := rexLabelCheck(l); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, unavailable
	}
	i := s.tree.findSession(sid)
	if i < 0 {
		return nil, missingSession(sid)
	}
	j, k := -1, -1
	se := &s.tree.Sessions[i]
	current, def := se.Label, se.sessionDefault()
	if wid != "" {
		j = se.windowIndex(wid)
		if j < 0 {
			return nil, &fault{404, "window " + wid + " not found"}
		}
		current, def = se.Windows[j].Label, rexDefaultLabel("Window", wid)
	} else if bid != "" {
		var si int
		si, j, k = s.tree.findBlock(bid)
		if si != i {
			return s.rexRenameDetachedLocked(i, bid, l)
		}
		// Not "shell": Rex derives a renamed block's default from its ID.
		current, def = se.Windows[j].Blocks[k].Label, rexDefaultLabel("Block", bid)
	}
	if l == "" {
		l = def
	}
	if current != l {
		next := s.tree.branch(i, j)
		se = &next.Sessions[i]
		switch {
		case bid != "":
			se.Windows[j].Blocks[k].Label = l
		case wid != "":
			se.Windows[j].Label = l
		default:
			se.Label = l
		}
		se.Revision++
		if err := s.save(next); err != nil {
			return nil, err
		}
		s.tree = next
		switch {
		case wid != "":
			s.Events.Emit("window.label_changed", se.ID, "", se.Windows[j].windowHead)
		case bid == "":
			s.Events.Emit("session.label_changed", se.ID, "", struct {
				Label string `json:"label"`
			}{se.Label})
		}
		s.emitViewChanged(se)
	}
	return map[string]int64{"revision": se.Revision}, nil
}

// rexRenameDetachedLocked renames a detached block of session i. A detached
// block isn't part of the view, so the revision stays and no event goes
// out.
func (s *Server) rexRenameDetachedLocked(i int, bid, label string) (any, error) {
	se := &s.tree.Sessions[i]
	d := se.detachedIndex(bid)
	if d < 0 {
		return nil, noBlock
	}
	if label == "" {
		label = rexDefaultLabel("Block", bid)
	}
	if se.Detached[d].Label != label {
		next := s.tree.branch(i, -1)
		ns := &next.Sessions[i]
		ns.Detached = slices.Clone(ns.Detached)
		ns.Detached[d].Label = label
		if err := s.save(next); err != nil {
			return nil, err
		}
		s.tree = next
		se = ns
	}
	return map[string]int64{"revision": se.Revision}, nil
}

type rexResizeSpec struct {
	rexSessionID
	Before    string  `json:"before_block_id"`
	After     string  `json:"after_block_id"`
	Direction string  `json:"direction"`
	Ratio     float64 `json:"ratio"`
	found     bool    // resize met the split between Before and After
}

// The common ancestor of two leaves is the only split whose opposite
// children contain those leaves. Copy it and its ancestors, not its siblings.
func (r *rexResizeSpec) resize(n *pane) (node *pane, before, after bool) {
	if n.BlockID != "" {
		return n, n.BlockID == r.Before, n.BlockID == r.After
	}
	left, lb, la := r.resize(n.First)
	if lb && la {
		if left != n.First {
			next := *n
			next.First = left
			return &next, true, true
		}
		return n, true, true
	}
	right, rb, ra := r.resize(n.Second)
	if right != n.Second {
		next := *n
		next.Second = right
		return &next, true, true
	}
	if lb && ra && n.Direction == r.Direction {
		r.found = true
		if n.Ratio == r.Ratio {
			return n, true, true
		}
		next := *n
		next.Ratio = r.Ratio
		return &next, true, true
	}
	return n, lb || rb, la || ra
}

// ResizePaneInput names session.resize_pane's arguments in decoding errors.
type ResizePaneInput struct {
	SessionID string            `json:"session_id"`
	Direction rexSplitDirection `json:"direction"`
	Before    *rexText          `json:"before_block_id"`
	After     *rexText          `json:"after_block_id"`
	Ratio     float64           `json:"ratio"`
}

// rexSplitDirection is a split's direction argument, checked as it
// decodes.
type rexSplitDirection string

func (d *rexSplitDirection) UnmarshalJSON(b []byte) error {
	var s string
	if string(b) != "null" {
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
	}
	if s != "horizontal" && s != "vertical" {
		return fmt.Errorf("unknown split direction %q", s)
	}
	*d = rexSplitDirection(s)
	return nil
}

func (s *Server) rexResize(raw json.RawMessage) (any, error) {
	var in ResizePaneInput
	if _, err := rexSessionArgs("session.resize_pane", raw, &in); err != nil {
		return nil, err
	}
	before, err := rexRequiredID("block", "before_block_id", in.Before)
	if err != nil {
		return nil, err
	}
	after, err := rexRequiredID("block", "after_block_id", in.After)
	if err != nil {
		return nil, err
	}
	if before == after {
		return nil, &fault{400, "input: validating: before_block_id and after_block_id must differ"}
	}
	if !(in.Ratio > 0 && in.Ratio < 1) {
		return nil, &fault{400, "input: validating: ratio must be finite, greater than 0, and less than 1"}
	}
	r := rexResizeSpec{Before: before, After: after, Ratio: in.Ratio, Direction: "right"}
	r.SessionID = in.SessionID
	if in.Direction == "vertical" {
		r.Direction = "below"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, unavailable
	}
	i := s.tree.findSession(r.SessionID)
	if i < 0 {
		return nil, noSession
	}
	firstSession, j, _ := s.tree.findBlock(r.Before)
	if firstSession != i {
		return nil, notPlaced(r.Before)
	}
	secondSession, other, _ := s.tree.findBlock(r.After)
	if secondSession != i {
		return nil, notPlaced(r.After)
	}
	if j != other {
		return nil, &fault{400, "blocks " + r.Before + " and " + r.After + " are not in the same window"}
	}
	w := &s.tree.Sessions[i].Windows[j]
	li := w.layerOf(r.Before)
	if li != w.layerOf(r.After) {
		return nil, &fault{400, "blocks " + r.Before + " and " + r.After + " are not in the same layer"}
	}
	root := w.layout(li)
	resized, _, _ := r.resize(root)
	if !r.found {
		return nil, &fault{400, fmt.Sprintf("no %s split has block %s before it and block %s after it", in.Direction, r.Before, r.After)}
	}
	if resized == root {
		// Like Rex, a split already at the ratio stays as it is: same
		// revision, no event.
		return map[string]int64{"revision": s.tree.Sessions[i].Revision}, nil
	}
	next := s.tree.branch(i, -1)
	se := &next.Sessions[i]
	se.Windows[j].setLayout(li, resized)
	se.Revision++
	if err := s.save(next); err != nil {
		return nil, err
	}
	s.tree = next
	s.emitViewChanged(se)
	return map[string]int64{"revision": se.Revision}, nil
}

type rexRect [4]float64 // x, y, width, height, in normalized layer coordinates

// BlockMethodInput names the input of block.method, and of a block method
// called by name, in decoding errors.
type BlockMethodInput struct {
	SessionID apitypes.SessionID `json:"session_id"`
	BlockID   apitypes.BlockID   `json:"block_id"`
	Method    string             `json:"method"`
	Args      json.RawMessage    `json:"args"`
}

// rexBlockCreatorOf is the creator whose method name calls, such as
// com.superlogical.terminal for com.superlogical.terminal.write, or "".
func rexBlockCreatorOf(name string) string {
	for _, t := range blockTypeList() {
		if strings.HasPrefix(name, t.creator+".") {
			return t.creator
		}
	}
	return ""
}

// RexRequestName names a control request the way Rex's API history does:
// a block.method call that reaches a block is named after the block's
// creator and the method, such as com.superlogical.terminal.modes. Every
// other request, and a block.method call that names no block, keeps its
// method name.
func (s *Server) RexRequestName(method string, raw json.RawMessage) string {
	if method != "block.method" {
		return method
	}
	canon, err := s.rexBlockCallArgs(method, raw)
	if err != nil {
		return method
	}
	var in struct {
		SessionID string `json:"session_id"`
		BlockID   string `json:"block_id"`
		Method    string `json:"method"`
	}
	if json.Unmarshal(canon, &in) != nil {
		return method
	}
	s.mu.RLock()
	b, _, ok := s.blockRecordLocked(in.SessionID, in.BlockID)
	s.mu.RUnlock()
	if !ok {
		return method
	}
	return b.creator() + "." + in.Method
}

// rexBlockCallArgs decodes a block method call as Rex does: the netapi
// phase, then the block, its session and the method. It returns the call's
// payload with canonical IDs.
func (s *Server) rexBlockCallArgs(name string, raw json.RawMessage) (json.RawMessage, error) {
	var in BlockMethodInput
	if err := rexNetapiStruct(name, raw, &in); err != nil {
		return nil, err
	}
	bid := in.BlockID.String()
	if bid == "" {
		return nil, &fault{400, "block_id is required"}
	}
	sid := rexShownID("session", in.SessionID.String())
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, unavailable
	}
	if s.tree.findSession(sid) < 0 {
		s.mu.RUnlock()
		return nil, &sessionError{"session " + sid + " not found"}
	}
	b, _, ok := s.blockRecordLocked(sid, bid)
	s.mu.RUnlock()
	if !ok {
		return nil, &fault{404, "block not found: " + bid}
	}
	creator := b.creator()
	if name == "block.method" {
		if _, ok := blockAPI(creator).methods[in.Method]; !ok && !strings.HasPrefix(in.Method, "openrex.") {
			return nil, coded("method_not_found", fmt.Sprintf("method not found: %q", in.Method))
		}
	} else if want := rexBlockCreatorOf(name); want != creator {
		return nil, &fault{409, fmt.Sprintf("%s is for %s blocks, but block %s is a %s block", name, want, bid, creator)}
	}
	out := map[string]any{"session_id": sid, "block_id": bid, "method": in.Method}
	if in.Args != nil {
		out["args"] = in.Args
	}
	return json.Marshal(out)
}
