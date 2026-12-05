package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/lockwo/openrex/internal/config"
	"github.com/lockwo/openrex/internal/resume"
)

const configLong = `Rex reads one configuration file per account, init.lua. It binds keys with rex.bind and takes them away with rex.unbind.

The file is REX_CONFIG when that variable is set. Otherwise it is rex/init.lua in the account's configuration directory, which is $XDG_CONFIG_HOME/rex or ~/.config/rex on macOS and Linux, and %AppData%\rex on Windows.`

var configCommands = []*rexCommand{
	{path: "config check", use: "check [PATH]", short: "Load the config file and report what it found",
		long: `Load the config file and report what it found. Without PATH, the account's own init.lua is used.

The report covers:

  - where the file is, and whether it exists
  - how many keys it binds and unbinds
  - how many modes it uses and actions it defines
  - the settings in force, and where each came from
  - the Program Resume trust rules in force
  - the errors and warnings from loading it

This command only loads the file. It cannot find some mistakes, such as binding an action that neither this file nor the client has, or unbinding a key that nothing was bound to. Those depend on which client is asking, and "openrex keymap" reports them.

The file is loaded by this openrex binary, so it is checked against the functions and fields this version of Rex knows. A server running a different version may read it differently. "openrex keymap" asks the running server instead.

A trust rule names a command that Rex may start again by itself after a restart. Each rule shows its command, the directories it is limited to if it has any, how many flags of the original command it keeps and drops, and whether it resumes a program that sends no report. When the file changed part of a rule, the line that changed it is shown next to that part. Rules that are not in force are listed last, each with the line that left it out.

The exit status is 1 if the report includes an error.`,
		flags: []flagSpec{{name: "json", typ: boolFlag, usage: "output the result as JSON"}}, args: maxArgs(1), offline: true, run: runConfigCheck},
	{path: "config reload", use: "reload", short: "Make the server read the config file again",
		long: `Make the server read the config file again and tell every client connected to it that their keys may have changed.

The output includes a generation, which counts the times this server has read the file, including reads that failed. A client compares it with the last one it saw to tell whether its keymap is out of date.

If a read fails, the server keeps the keys from the last one that worked. This command reports only problems in the file itself. To find problems that depend on a client's own bindings, use "openrex keymap".

Run this on the server's own machine. It uses the server's local socket, and a remote caller is refused.

The exit status is 1 if any problem is an error.`,
		flags: []flagSpec{{name: "json", typ: boolFlag, usage: "output the result as JSON"}}, args: noArgs, run: runConfigReload},
	{path: "keymap", use: "keymap", short: "Show what each key does",
		long: `Show what each key does, as the server resolves it. The server combines three layers. The shortcuts recorded in the client's own settings come first, then the config file's bindings, then the bindings the client ships with.

Without --request, this command sends no bindings or actions of its own. The output is then the config file's bindings alone, and a binding that names an action is not checked against any client's list of actions. Pass a client's own request to see the keymap that client receives. If that request sets server_actions, the output lists the same actions the client receives.

Bindings are listed with the top of each key's stack first, which is the order a client tries them in. A binding in a mode is listed as the config file writes it, such as resize/left, and applies only while a client has that mode active. When there are modes, a table of them follows the bindings. The exit status is 1 if any problem is an error.

Examples:
  openrex keymap
  openrex keymap --request client.json
  openrex keymap --json | jq '.bindings[] | select(.keys[0] == "cmd+d")'`,
		flags: []flagSpec{{name: "request", typ: stringFlag, varname: "FILE", usage: `send the client.keymap request in FILE ("-" reads stdin)`}, {name: "json", typ: boolFlag, usage: "output the response as JSON"}},
		args:  noArgs, run: runKeymap},
	{path: "actions", use: "actions", short: "List the actions a client or the server offers",
		long: `List the actions that a client or the server offers.

With -C or REX_CLIENT, this lists the actions that client offers, as it most
recently reported them to the server. Otherwise it lists the actions the server
offers: those that init.lua defines with rex.action, followed by those of every
block type. A key binding can name any action in either list.

The ARGS column lists each action's arguments. An argument followed by ? is
optional.

Examples:
  openrex actions
  openrex -C studio actions
  openrex actions --json`,
		flags: []flagSpec{{name: "json", typ: boolFlag, usage: "output actions as JSON"}}, args: noArgs, run: runActions},
}

var errConfigErrors = fail(1, "the configuration has errors")

func writeDiagnostics(out io.Writer, ds []config.Diagnostic) error {
	for _, d := range ds {
		var err error
		if d.Source != "" {
			_, err = fmt.Fprintf(out, "%s %s: %s\n", d.Severity, d.Source, d.Message)
		} else {
			_, err = fmt.Fprintf(out, "%s: %s\n", d.Severity, d.Message)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func diagnosticsResult(ds []config.Diagnostic) (int, error) {
	if config.HasErrors(ds) {
		return 0, errConfigErrors
	}
	return 0, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func runConfigCheck(_ context.Context, _ *client, in *invocation) (int, error) {
	path := config.Path()
	if len(in.args) == 1 {
		abs, err := filepath.Abs(in.args[0])
		if err != nil {
			return 0, err
		}
		path = abs
	}
	st := config.Load(path, config.Check)
	defer st.Close()
	modes := map[string]bool{}
	for _, m := range st.Layer.Modes {
		modes[m.Name] = true
	}
	for _, b := range st.Layer.Bindings {
		if b.Mode != "" {
			modes[b.Mode] = true
		}
	}
	for _, r := range st.Layer.Removals {
		if r.Mode != "" {
			modes[r.Mode] = true
		}
	}
	actions := make([]config.Action, len(st.Actions))
	for i, a := range st.Actions {
		actions[i] = *a
	}
	diags := st.Diagnostics
	if diags == nil {
		diags = []config.Diagnostic{}
	}
	rules := st.ResumeRules()
	settings := rules.Settings()
	if settings == nil {
		settings = []resume.SettingInfo{}
	}
	removed := rules.RemovedSettings()
	if removed == nil {
		removed = []resume.Removed{}
	}
	omitted := rules.Omitted
	if omitted == nil {
		omitted = []resume.Omitted{}
	}
	if in.on("json") {
		if err := encodeJSON(in.out, struct {
			Path               string               `json:"path"`
			Exists             bool                 `json:"exists"`
			Bindings           int                  `json:"bindings"`
			Removals           int                  `json:"removals"`
			Modes              int                  `json:"modes"`
			Actions            []config.Action      `json:"actions"`
			Settings           []resume.SettingInfo `json:"settings"`
			RemovedSettings    []resume.Removed     `json:"removed_settings"`
			SettingsIncomplete bool                 `json:"settings_incomplete"`
			ResumeRules        []resume.RuleInfo    `json:"resume_rules"`
			ResumeOmitted      []resume.Omitted     `json:"resume_rules_omitted"`
			Diagnostics        []config.Diagnostic  `json:"diagnostics"`
		}{st.Path, st.Exists, len(st.Layer.Bindings), len(st.Layer.Removals), len(modes), actions, settings, removed, st.Failed, rules.RuleInfos(), omitted, diags}); err != nil {
			return 0, err
		}
		return diagnosticsResult(diags)
	}
	var b strings.Builder
	// Only settings other than the rules count here; the rules follow.
	var plain []string
	if v, set, src := rules.DefaultsSetting(); set {
		plain = append(plain, fmt.Sprintf("  resume.defaults = %t (%s)\n", v, src))
	}
	fmt.Fprintf(&b, "path: %s\nexists: %s\nbindings: %d\nremovals: %d\nmodes: %d\nactions: %d\nsettings: %d\n", st.Path, yesNo(st.Exists), len(st.Layer.Bindings), len(st.Layer.Removals), len(modes), len(actions), len(plain))
	for _, l := range plain {
		b.WriteString(l)
	}
	if st.Failed {
		b.WriteString("  The file failed before it finished, so only the settings it made before that are shown.\n")
	}
	b.WriteString(rules.Describe())
	if _, err := io.WriteString(in.out, b.String()); err != nil {
		return 0, err
	}
	if err := writeDiagnostics(in.out, diags); err != nil {
		return 0, err
	}
	return diagnosticsResult(diags)
}

func runConfigReload(ctx context.Context, c *client, in *invocation) (int, error) {
	var res struct {
		Generation  int                 `json:"generation"`
		Diagnostics []config.Diagnostic `json:"diagnostics"`
	}
	if err := c.rpc(ctx, "server.config_reload", map[string]any{}, &res); err != nil {
		return 0, err
	}
	if res.Diagnostics == nil {
		res.Diagnostics = []config.Diagnostic{}
	}
	if in.on("json") {
		if err := encodeJSON(in.out, res); err != nil {
			return 0, err
		}
		return diagnosticsResult(res.Diagnostics)
	}
	if _, err := fmt.Fprintf(in.out, "generation: %d\n", res.Generation); err != nil {
		return 0, err
	}
	if err := writeDiagnostics(in.out, res.Diagnostics); err != nil {
		return 0, err
	}
	return diagnosticsResult(res.Diagnostics)
}

// keymapRequest reads --request: a file, or standard input for "-".
func keymapRequest(in *invocation) (json.RawMessage, error) {
	name := in.str("request")
	if name == "" {
		return json.RawMessage(`{}`), nil
	}
	var b []byte
	var err error
	what := name
	if name == "-" {
		what = "standard input"
		b, err = io.ReadAll(in.stdin)
	} else {
		b, err = os.ReadFile(name)
	}
	if err != nil {
		return nil, fail(1, "reading the request: %v", err)
	}
	if !json.Valid(b) {
		return nil, fail(1, "decoding the request: %s is not valid JSON", what)
	}
	return b, nil
}

func runKeymap(ctx context.Context, c *client, in *invocation) (int, error) {
	req, err := keymapRequest(in)
	if err != nil {
		return 0, err
	}
	var raw json.RawMessage
	if err := c.rpc(ctx, "client.keymap", req, &raw); err != nil {
		return 0, err
	}
	var km struct {
		Bindings []struct {
			Keys   []string        `json:"keys"`
			Action string          `json:"action"`
			Args   json.RawMessage `json:"args"`
			Source string          `json:"source"`
			Mode   string          `json:"mode"`
		} `json:"bindings"`
		Diagnostics []config.Diagnostic `json:"diagnostics"`
		Modes       []config.ModeInfo   `json:"modes"`
		Config      struct {
			Path       string `json:"path"`
			Exists     bool   `json:"exists"`
			Generation int    `json:"generation"`
			Instance   string `json:"instance_id"`
			Hash       string `json:"hash"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &km); err != nil {
		return 0, fail(1, "decoding the keymap: %v", err)
	}
	if in.on("json") {
		var b bytes.Buffer
		if err := json.Indent(&b, raw, "", "  "); err != nil {
			return 0, err
		}
		b.WriteByte('\n')
		if _, err := in.out.Write(b.Bytes()); err != nil {
			return 0, err
		}
		return diagnosticsResult(km.Diagnostics)
	}
	rows := [][]string{{"KEY", "ACTION", "ARGS", "SOURCE"}}
	for _, b := range km.Bindings {
		key := config.JoinKeys(b.Keys)
		if b.Mode != "" {
			key = b.Mode + "/" + key
		}
		args := "-"
		if len(b.Args) > 0 {
			var compact bytes.Buffer
			if json.Compact(&compact, b.Args) == nil {
				args = compact.String()
			}
		}
		rows = append(rows, []string{key, b.Action, args, b.Source})
	}
	if err := table(in.out, rows); err != nil {
		return 0, err
	}
	if len(km.Modes) > 0 {
		rows = [][]string{{"MODE", "EXCLUSIVE", "BLOCKED"}}
		for _, m := range km.Modes {
			blocked := make([]string, len(m.Blocked))
			for i, k := range m.Blocked {
				blocked[i] = config.JoinKeys(k)
			}
			list := strings.Join(blocked, ", ")
			if list == "" {
				list = "-"
			}
			rows = append(rows, []string{m.Name, yesNo(m.Exclusive), list})
		}
		fmt.Fprintln(in.out)
		if err := table(in.out, rows); err != nil {
			return 0, err
		}
	}
	hash := km.Config.Hash
	if hash == "" {
		hash = "-"
	}
	if _, err := fmt.Fprintf(in.out, "\nconfig: %s (exists: %s, generation: %d)\ninstance: %s\nhash: %s\n", km.Config.Path, yesNo(km.Config.Exists), km.Config.Generation, km.Config.Instance, hash); err != nil {
		return 0, err
	}
	if err := writeDiagnostics(in.out, km.Diagnostics); err != nil {
		return 0, err
	}
	return diagnosticsResult(km.Diagnostics)
}

func runActions(ctx context.Context, c *client, in *invocation) (int, error) {
	var actions []config.Action
	if query := os.Getenv("REX_CLIENT"); query != "" {
		targets, err := c.resolve(ctx, []string{"client"}, []string{query}, "", "")
		if err != nil {
			return 0, err
		}
		var res struct {
			Actions []config.Action `json:"actions"`
		}
		if err := c.rpc(ctx, "client.inspect", map[string]any{"client_id": targets[0].Client}, &res); err != nil {
			return 0, err
		}
		actions = res.Actions
	} else {
		var res struct {
			Actions []config.Action `json:"actions"`
		}
		if err := c.rpc(ctx, "client.keymap", map[string]any{"server_actions": "all"}, &res); err != nil {
			return 0, err
		}
		actions = res.Actions
	}
	if actions == nil {
		actions = []config.Action{}
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, struct {
			Actions []config.Action `json:"actions"`
		}{actions})
	}
	if len(actions) == 0 {
		return 0, nil
	}
	rows := [][]string{{"NAME", "TITLE", "ARGS"}}
	for _, a := range actions {
		rows = append(rows, []string{a.Name, a.Title, config.ArgNames(a.Args)})
	}
	return 0, table(in.out, rows)
}
