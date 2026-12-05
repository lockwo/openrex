package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Coding agents that openrex skill sets up: where each reads skills, where
// it keeps hooks, and how to tell it is installed.
type agent struct {
	id, name     string
	bin          string // program on PATH
	dirEnv, dir  string // config directory: the variable, else this below home
	sharedSkills bool   // reads ~/.agents/skills rather than its own directory
	hookFile     string // below the config directory; empty: no command hooks
	statusMsg    bool
}

var agents = []agent{
	{id: "claude", name: "Claude Code", bin: "claude", dirEnv: "CLAUDE_CONFIG_DIR", dir: ".claude", hookFile: "settings.json"},
	{id: "codex", name: "Codex", bin: "codex", dirEnv: "CODEX_HOME", dir: ".codex", sharedSkills: true, hookFile: "hooks.json", statusMsg: true},
	{id: "opencode", name: "OpenCode", bin: "opencode", dir: filepath.Join(".config", "opencode"), sharedSkills: true},
	{id: "pi", name: "Pi", bin: "pi", dir: ".pi", sharedSkills: true},
}

const (
	skillName   = "openrex"
	skillMarker = `<!-- Installed by "openrex skill setup". Remove it with "openrex skill remove". -->`
	hookMarker  = "openrex __internal session-start"
)

func init() {
	fAgent := flagSpec{name: "agent", typ: arrayFlag, varname: "AGENT", usage: "use only AGENT, which is claude, codex, opencode or pi (repeatable)", check: func(v string) error {
		for _, a := range agents {
			if a.id == v {
				return nil
			}
		}
		return fmt.Errorf("unknown agent %q (want claude, codex, opencode or pi)", v)
	}}
	fDry := flagSpec{name: "dry-run", typ: boolFlag, usage: "report what would change without changing anything"}
	rexCommands = append(rexCommands,
		group("skill", "Set up agents to use Rex", `Set up agents such as Claude Code and Codex to use Rex.

This installs two things into each agent: a skill to teach an agent how to
use Rex, and a hook (if the agent supports it), to tell the agent at the
start of each session the context of its Rex environment.

Both get their behavior and content from the openrex CLI, so updating Rex 
automatically updates the skill in most cases.

All the subcommands are idempotent, or safe to run multiple times.`),
		&rexCommand{path: "skill status", use: "status", short: "Report whether Rex's skill and hooks are installed", offline: true, args: noArgs,
			long: `Report, for each agent Rex knows, whether the agent was found on this machine and whether Rex's skill and hooks are installed in it. Nothing is changed.

Each item is reported as one of:

  current      installed and up to date
  outdated     installed by an older Rex, or edited since
  missing      not installed
  foreign      a file of the same name that Rex did not install
  unreadable   the file could not be read
  unsupported  the agent cannot hold the item here`,
			flags: []flagSpec{{name: "project", typ: boolFlag, usage: "report on the current repository instead of your account"}, {name: "json", typ: boolFlag, usage: "print the report as JSON"}},
			run:   runSkillStatus},
		&rexCommand{path: "skill setup", use: "setup", short: "Install Rex's skill and hooks into agents", offline: true, args: noArgs,
			long: `Install Rex's skill and hooks into the agents found on this machine, or into the agents named with --agent. If no agent is found, the skill alone goes into the shared ~/.agents/skills directory that most agents read.

The skill goes into each agent's skill directory. Some agents share a directory, and it is written once. Hooks are added to each agent's settings file, and the rest of the file is left as it was. Some agents ask you to approve a new hook before they run it, and the output says how.

Each agent's files go into the config directory that its environment variable names, such as CLAUDE_CONFIG_DIR for Claude Code or CODEX_HOME for Codex, or into the agent's default directory when the variable is not set. If you use more than one config directory for an agent, run setup once for each, with the variable set to that directory. Running setup again is safe, and updates anything an older Rex installed.

Pass --session-naming to have agents name the session after their task. A first setup leaves it off. When you run setup again without the flag, each agent keeps the choice it was set up with, and a newly added agent follows the agents already set up if they agree. Pass --session-naming or --session-naming=false to set the choice for every agent at once.

If a skill named openrex is already installed and Rex did not install it, it is left alone and reported as a conflict. Use --force to replace it.`,
			flags: []flagSpec{fAgent, {name: "project", typ: boolFlag, usage: "set up the current repository instead of your account"}, fDry,
				{name: "force", typ: boolFlag, usage: "replace a skill named openrex that Rex did not install"},
				{name: "session-naming", typ: boolFlag, usage: "tell agents to name the session after their task (omit to keep the installed choice)"},
				{name: "json", typ: boolFlag, usage: "print the result as JSON"}},
			run: runSkillSetup},
		&rexCommand{path: "skill remove", use: "remove", short: "Remove Rex's skill and hooks from agents", offline: true, args: noArgs,
			long: `Remove Rex's skill and hooks from every agent Rex knows, or from the agents named with --agent. Agents that are no longer installed are included, so nothing Rex installed is left behind.

Only files and hooks that Rex installed are removed, including older copies of the skill in other directories the agent reads. Other skills, hooks and settings are left as they were.`,
			flags: []flagSpec{fAgent, {name: "project", typ: boolFlag, usage: "remove from the current repository instead of your account"}, fDry, {name: "json", typ: boolFlag, usage: "print the result as JSON"}},
			run:   runSkillRemove},
		&rexCommand{path: "skill show", use: "show", short: "Print the guide that Rex's skill gives agents", offline: true, args: noArgs,
			long: `Print the guide that Rex's skill gives agents.

An agent with the skill installed reads the guide through the skill. An agent without it can run this command to read the same guide.`,
			run: func(_ context.Context, _ *client, in *invocation) (int, error) {
				_, err := io.WriteString(in.out, skillGuide(false))
				return 0, err
			}},
	)
}

// skillScope is where skills and hooks go: the account or a repository.
type skillScope struct {
	project bool
	home    string // the account's home, for display
	root    string // the repository, with --project
}

func newSkillScope(in *invocation) (skillScope, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return skillScope{}, err
	}
	s := skillScope{project: in.on("project"), home: home}
	if s.project {
		out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
		if err == nil {
			s.root = strings.TrimSpace(string(out))
		} else if s.root, err = os.Getwd(); err != nil {
			return s, err
		}
	}
	return s, nil
}

func (s skillScope) name() string {
	if s.project {
		return "project"
	}
	return "user"
}

func (s skillScope) configDir(a agent) string {
	if s.project {
		return filepath.Join(s.root, "."+strings.TrimPrefix(filepath.Base(a.dir), "."))
	}
	if a.dirEnv != "" {
		if v := os.Getenv(a.dirEnv); v != "" {
			return v
		}
	}
	return filepath.Join(s.home, a.dir)
}

func (s skillScope) skillDir(a agent) string {
	if a.sharedSkills {
		base := s.home
		if s.project {
			base = s.root
		}
		return filepath.Join(base, ".agents", "skills", skillName)
	}
	return filepath.Join(s.configDir(a), "skills", skillName)
}

func (s skillScope) hookPath(a agent) string {
	if a.hookFile == "" {
		return ""
	}
	return filepath.Join(s.configDir(a), a.hookFile)
}

// show abbreviates the home directory as ~.
func (s skillScope) show(path string) string {
	if rest, ok := strings.CutPrefix(path, s.home+string(filepath.Separator)); ok {
		return "~/" + filepath.ToSlash(rest)
	}
	return path
}

func (s skillScope) detected(a agent) bool {
	if s.project {
		_, err := os.Stat(s.configDir(a))
		return err == nil
	}
	if _, err := exec.LookPath(a.bin); err == nil {
		return true
	}
	_, err := os.Stat(s.configDir(a))
	return err == nil
}

func skillStub(naming bool) string {
	return `---
name: ` + skillName + `
description: Use the openrex CLI to manage OpenRex sessions, open tabs, arrange panes, run commands, inspect terminal output, and control connected OpenRex clients.
metadata:
  openrex-stub: "1"
---
` + skillMarker + `

Run ` + "`openrex __internal skill --feature-session-naming=" + strconv.FormatBool(naming) + "`" + ` and follow the guide it prints. The guide comes from
the installed OpenRex CLI, so it describes the commands available in that version.

If the command fails, the installed OpenRex version predates the guide. Start with
` + "`openrex whoami --json`, then use `openrex --help` and `openrex COMMAND --help`." + `
`
}

func hookCommand(a agent, naming bool) string {
	return fmt.Sprintf("/bin/sh -c '%s --agent %s --feature-session-naming=%t 2>/dev/null || true'", hookMarker, a.id, naming)
}

func hookEntry(a agent, naming bool) map[string]any {
	h := map[string]any{"type": "command", "command": hookCommand(a, naming), "timeout": 5}
	if a.statusMsg {
		h["statusMessage"] = "Loading OpenRex terminal context"
	}
	return map[string]any{"hooks": []any{h}}
}

// The states status reports.
const (
	stateCurrent     = "current"
	stateOutdated    = "outdated"
	stateMissing     = "missing"
	stateForeign     = "foreign"
	stateUnreadable  = "unreadable"
	stateUnsupported = "unsupported"
)

func skillState(dir string, naming bool) (state string, installedNaming *bool) {
	data, err := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		if _, err := os.Stat(dir); err == nil {
			return stateForeign, nil
		}
		return stateMissing, nil
	case err != nil:
		return stateUnreadable, nil
	case !bytes.Contains(data, []byte(skillMarker)):
		return stateForeign, nil
	}
	for _, v := range []bool{false, true} {
		if bytes.Contains(data, []byte("--feature-session-naming="+strconv.FormatBool(v))) {
			installedNaming = &v
		}
	}
	if string(data) == skillStub(naming) {
		return stateCurrent, installedNaming
	}
	return stateOutdated, installedNaming
}

// settingsFile is an agent's JSON settings, kept in its key order.
type settingsFile struct {
	keys   []string
	values map[string]json.RawMessage
}

func readSettings(path string) (*settingsFile, error) {
	f := &settingsFile{values: map[string]json.RawMessage{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return f, nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("%s is not a JSON object", path)
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		if _, dup := f.values[key]; !dup {
			f.keys = append(f.keys, key)
		}
		f.values[key] = v
	}
	return f, nil
}

func (f *settingsFile) set(key string, v json.RawMessage) {
	if _, ok := f.values[key]; !ok {
		f.keys = append(f.keys, key)
	}
	f.values[key] = v
}

func (f *settingsFile) remove(key string) {
	delete(f.values, key)
	for i, k := range f.keys {
		if k == key {
			f.keys = append(f.keys[:i], f.keys[i+1:]...)
			break
		}
	}
}

func (f *settingsFile) bytes() []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range f.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		key, _ := json.Marshal(k)
		b.Write(key)
		b.WriteByte(':')
		b.Write(f.values[k])
	}
	b.WriteByte('}')
	var out bytes.Buffer
	_ = json.Indent(&out, b.Bytes(), "", "  ")
	out.WriteByte('\n')
	return out.Bytes()
}

// sessionStart holds the SessionStart hook groups of a settings file, and
// which of them are OpenRex's.
func sessionStart(f *settingsFile) (hooks map[string]json.RawMessage, groups []json.RawMessage, ours []int, err error) {
	hooks = map[string]json.RawMessage{}
	if raw, ok := f.values["hooks"]; ok {
		if err := json.Unmarshal(raw, &hooks); err != nil {
			return nil, nil, nil, errors.New("hooks is not a JSON object")
		}
	}
	if raw, ok := hooks["SessionStart"]; ok {
		if err := json.Unmarshal(raw, &groups); err != nil {
			return nil, nil, nil, errors.New("hooks.SessionStart is not a JSON array")
		}
	}
	for i, g := range groups {
		if bytes.Contains(g, []byte(hookMarker)) {
			ours = append(ours, i)
		}
	}
	return hooks, groups, ours, nil
}

func hookState(path string, a agent, naming bool) (state string, installedNaming *bool) {
	f, err := readSettings(path)
	if err != nil {
		return stateUnreadable, nil
	}
	_, groups, ours, err := sessionStart(f)
	if err != nil {
		return stateUnreadable, nil
	}
	if len(ours) == 0 {
		return stateMissing, nil
	}
	g := groups[ours[0]]
	for _, v := range []bool{false, true} {
		if bytes.Contains(g, []byte("--feature-session-naming="+strconv.FormatBool(v))) {
			installedNaming = &v
		}
	}
	want, _ := json.Marshal(hookEntry(a, naming))
	var got, wanted any
	_ = json.Unmarshal(g, &got)
	_ = json.Unmarshal(want, &wanted)
	if len(ours) == 1 && fmt.Sprint(got) == fmt.Sprint(wanted) {
		return stateCurrent, installedNaming
	}
	return stateOutdated, installedNaming
}

// writeHook adds OpenRex's hook to the settings file at path, or with
// remove takes it out. It reports whether the file changed.
func writeHook(path string, a agent, naming, remove, dry bool) (bool, error) {
	f, err := readSettings(path)
	if err != nil {
		return false, err
	}
	hooks, groups, ours, err := sessionStart(f)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	var kept []json.RawMessage
	for i, g := range groups {
		if !containsInt(ours, i) {
			kept = append(kept, g)
		}
	}
	if !remove {
		entry, _ := json.Marshal(hookEntry(a, naming))
		kept = append(kept, entry)
	}
	if len(kept) == 0 {
		delete(hooks, "SessionStart")
	} else {
		hooks["SessionStart"], _ = json.Marshal(kept)
	}
	if len(hooks) == 0 {
		f.remove("hooks")
	} else {
		raw, _ := json.Marshal(hooks)
		f.set("hooks", raw)
	}
	before, _ := os.ReadFile(path)
	after := f.bytes()
	if bytes.Equal(before, after) {
		return false, nil
	}
	if dry {
		return true, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	return true, os.WriteFile(path, after, 0o644)
}

func containsInt(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func selectedAgents(in *invocation, s skillScope, onlyDetected bool) []agent {
	var out []agent
	for _, a := range agents {
		named := in.arrays["agent"]
		if len(named) > 0 {
			for _, n := range named {
				if n == a.id {
					out = append(out, a)
				}
			}
		} else if !onlyDetected || s.detected(a) {
			out = append(out, a)
		}
	}
	return out
}

type skillItem struct {
	Kind  string `json:"kind"`
	Path  string `json:"path,omitempty"`
	State string `json:"state"`
}

func itemLine(kind, state, where string) string {
	return strings.TrimRight(fmt.Sprintf("  %-5s  %-11s  %s", kind, state, where), " ") + "\n"
}

func runSkillStatus(_ context.Context, _ *client, in *invocation) (int, error) {
	s, err := newSkillScope(in)
	if err != nil {
		return 0, err
	}
	type harness struct {
		ID       string      `json:"id"`
		Detected bool        `json:"detected"`
		Naming   bool        `json:"session_naming"`
		Items    []skillItem `json:"items"`
	}
	var report []harness
	var b strings.Builder
	for i, a := range agents {
		h := harness{ID: a.id, Detected: s.detected(a)}
		state, naming := skillState(s.skillDir(a), false)
		if naming != nil {
			h.Naming = *naming
			state, _ = skillState(s.skillDir(a), *naming)
		}
		h.Items = append(h.Items, skillItem{"skill", s.skillDir(a), state})
		if path := s.hookPath(a); path != "" {
			hs, _ := hookState(path, a, h.Naming)
			h.Items = append(h.Items, skillItem{"hook", path, hs})
		} else {
			h.Items = append(h.Items, skillItem{Kind: "hook", State: stateUnsupported})
		}
		report = append(report, h)
		found := "not found"
		if h.Detected {
			found = "found"
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s (%s)\n", a.name, found)
		for _, it := range h.Items {
			where := ""
			if it.Path != "" {
				where = s.show(it.Path)
			}
			b.WriteString(itemLine(it.Kind, it.State, where))
		}
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, map[string]any{"scope": s.name(), "harnesses": report})
	}
	_, err = io.WriteString(in.out, b.String())
	return 0, err
}

// skillStep is one change of setup or remove, as the output reports it.
type skillStep struct {
	Harnesses []string `json:"harnesses"`
	Kind      string   `json:"kind"`
	Path      string   `json:"path,omitempty"`
	Change    string   `json:"change"`
	Detail    string   `json:"detail,omitempty"`
	names     []string
}

func writeSteps(in *invocation, s skillScope, action string, steps []skillStep, notes []string) error {
	dry := in.on("dry-run")
	if in.on("json") {
		return encodeJSON(in.out, map[string]any{"dry_run": dry, "action": action, "scope": s.name(), "steps": steps})
	}
	var b strings.Builder
	if dry {
		b.WriteString("Dry run: nothing was changed. This is what would happen.\n\n")
	}
	for i, st := range steps {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(strings.Join(st.names, ", ") + "\n")
		where := st.Detail
		if st.Path != "" {
			where = s.show(st.Path)
		}
		b.WriteString(itemLine(st.Kind, st.Change, where))
	}
	for _, n := range notes {
		b.WriteString("\n" + n + "\n")
	}
	_, err := io.WriteString(in.out, b.String())
	return err
}

func runSkillSetup(_ context.Context, _ *client, in *invocation) (int, error) {
	s, err := newSkillScope(in)
	if err != nil {
		return 0, err
	}
	dry := in.on("dry-run")
	targets := selectedAgents(in, s, true)
	hooksToo := true
	if len(targets) == 0 {
		// No agent here: the shared directory serves the agents that read it.
		hooksToo = false
		for _, a := range agents {
			if a.sharedSkills {
				targets = append(targets, a)
			}
		}
	}
	// Each agent keeps its session naming choice unless the flag sets one.
	naming := map[string]bool{}
	agreed, seen := false, 0
	for _, a := range targets {
		if _, n := skillState(s.skillDir(a), false); n != nil {
			naming[a.id] = *n
			if seen == 0 || agreed == *n {
				agreed = *n
			} else {
				agreed = false
			}
			seen++
		}
	}
	for _, a := range targets {
		if in.set["session-naming"] {
			naming[a.id] = in.on("session-naming")
		} else if _, ok := naming[a.id]; !ok {
			naming[a.id] = agreed
		}
	}
	var steps []skillStep
	var failed []string
	var notes []string
	done := map[string]int{}
	for _, a := range targets {
		dir := s.skillDir(a)
		if i, ok := done[dir]; ok {
			steps[i].Harnesses = append(steps[i].Harnesses, a.id)
			steps[i].names = append(steps[i].names, a.name)
			continue
		}
		state, _ := skillState(dir, naming[a.id])
		change := map[string]string{stateCurrent: "unchanged", stateOutdated: "updated", stateMissing: "created", stateForeign: "conflict", stateUnreadable: "conflict"}[state]
		if state == stateForeign && in.on("force") {
			change = "replaced"
		}
		if change == "conflict" {
			failed = append(failed, a.name)
			notes = append(notes, s.show(dir)+" was not installed by OpenRex, so it was left alone. Run again with --force to replace it.")
		} else if change != "unchanged" && !dry {
			if change == "replaced" {
				if err := os.RemoveAll(dir); err != nil {
					return 0, err
				}
			}
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return 0, err
			}
			if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(skillStub(naming[a.id])), 0o644); err != nil {
				return 0, err
			}
		}
		done[dir] = len(steps)
		steps = append(steps, skillStep{Harnesses: []string{a.id}, names: []string{a.name}, Kind: "skill", Path: dir, Change: change})
	}
	codexHook := false
	for _, a := range targets {
		if !hooksToo {
			break
		}
		path := s.hookPath(a)
		if path == "" {
			steps = append(steps, skillStep{Harnesses: []string{a.id}, names: []string{a.name}, Kind: "hook", Change: "skipped", Detail: a.name + " has no command hooks"})
			continue
		}
		before, _ := hookState(path, a, naming[a.id])
		changed, err := writeHook(path, a, naming[a.id], false, dry)
		change := "unchanged"
		switch {
		case err != nil:
			change, failed = "failed", append(failed, a.name)
			notes = append(notes, err.Error())
		case changed && before == stateMissing:
			change = "created"
		case changed:
			change = "updated"
		}
		if change == "created" || change == "updated" {
			codexHook = codexHook || a.id == "codex"
		}
		steps = append(steps, skillStep{Harnesses: []string{a.id}, names: []string{a.name}, Kind: "hook", Path: path, Change: change})
	}
	if codexHook {
		notes = append(notes, "Codex asks before it runs a new or changed hook. Approve OpenRex's hook with /hooks in Codex. Until then, Codex skips it.")
	}
	if !dry && hooksToo {
		changed := false
		for _, st := range steps {
			changed = changed || st.Change != "unchanged" && st.Change != "skipped" && st.Change != "conflict"
		}
		if changed {
			notes = append(notes, "Start a new agent session inside OpenRex to use it.")
		}
	}
	if err := writeSteps(in, s, "install", steps, notes); err != nil {
		return 0, err
	}
	if len(failed) > 0 {
		return 0, fail(1, "could not finish for %s", strings.Join(failed, ", "))
	}
	return 0, nil
}

func runSkillRemove(_ context.Context, _ *client, in *invocation) (int, error) {
	s, err := newSkillScope(in)
	if err != nil {
		return 0, err
	}
	dry := in.on("dry-run")
	targets := selectedAgents(in, s, false)
	var steps []skillStep
	done := map[string]int{}
	for _, a := range targets {
		dir := s.skillDir(a)
		if i, ok := done[dir]; ok {
			steps[i].Harnesses = append(steps[i].Harnesses, a.id)
			steps[i].names = append(steps[i].names, a.name)
			continue
		}
		state, _ := skillState(dir, false)
		change := "unchanged"
		if state == stateCurrent || state == stateOutdated {
			change = "removed"
			if !dry {
				if err := os.RemoveAll(dir); err != nil {
					return 0, err
				}
			}
		} else if state == stateForeign {
			change = "skipped"
		}
		done[dir] = len(steps)
		steps = append(steps, skillStep{Harnesses: []string{a.id}, names: []string{a.name}, Kind: "skill", Path: dir, Change: change})
	}
	for _, a := range targets {
		path := s.hookPath(a)
		if path == "" {
			steps = append(steps, skillStep{Harnesses: []string{a.id}, names: []string{a.name}, Kind: "hook", Change: "skipped", Detail: a.name + " has no command hooks"})
			continue
		}
		change := "unchanged"
		if st, _ := hookState(path, a, false); st == stateCurrent || st == stateOutdated {
			changed, err := writeHook(path, a, false, true, dry)
			if err != nil {
				return 0, err
			}
			if changed {
				change = "removed"
			}
		}
		steps = append(steps, skillStep{Harnesses: []string{a.id}, names: []string{a.name}, Kind: "hook", Path: path, Change: change})
	}
	return 0, writeSteps(in, s, "remove", steps, nil)
}

// RunInternal answers the hidden commands the skill and its hook run. It
// reports false for commands it does not know.
func RunInternal(args []string, out io.Writer) (int, bool) {
	if len(args) == 0 {
		return 0, false
	}
	naming := false
	for _, a := range args[1:] {
		if v, ok := strings.CutPrefix(a, "--feature-session-naming="); ok {
			naming, _ = strconv.ParseBool(v)
		}
	}
	switch args[0] {
	case "skill":
		_, _ = io.WriteString(out, skillGuide(naming))
		return 0, true
	case "session-start":
		if block := os.Getenv("REX_BLOCK"); block != "" {
			_, _ = io.WriteString(out, sessionContext(block, naming))
		}
		return 0, true
	}
	return 0, false
}

func sessionContext(block string, naming bool) string {
	var b strings.Builder
	b.WriteString("You're running in an OpenRex terminal.\n\n```text\nREX_BLOCK=" + block + "\n```\n\n")
	b.WriteString(`REX_BLOCK names your terminal pane and is set in your shell.

openrex commands work within the session that holds your pane unless you pass
-s or set REX_SESSION. A full block ID works anywhere a session goes: OpenRex
uses the session that holds that block.

If a target can't be found, or you need your session or window ID, run
` + "`openrex whoami --json`" + `.

Use the ` + "`openrex`" + ` command to create sessions, open tabs, split panes, run
commands, and read terminal output. In the CLI, a tab is a window and a pane is
a block. To work on the user's other machines, use ` + "`openrex hosts`" + ` and
` + "`openrex -S HOST`" + `.

The openrex skill gives instructions and examples for OpenRex tasks. If it isn't
installed, run ` + "`openrex skill show`" + ` to read the same guide.
`)
	if naming {
		b.WriteString("\nName this session after your task once you know it, as the guide describes.\n")
	}
	return b.String()
}

func skillGuide(naming bool) string {
	g := "# OpenRex\n\nManage sessions, arrange panes, and run commands with the openrex command-line tool.\n\n" +
		"## Where you are\n\n" +
		"OpenRex sets `REX_BLOCK` in every terminal it opens. It names your pane.\n\n" +
		"- Commands work in your session unless you pass `-s`.\n" +
		"- Pass `-b \"$REX_BLOCK\"` to act on your own pane, for example to split beside it.\n" +
		"- `openrex events` and `openrex client ls` cover every session unless `-s` names one. A pane's full ID also names its session, so `-s \"$REX_BLOCK\"` works.\n" +
		"- If `REX_BLOCK` isn't set, run `openrex whoami --json`, then `openrex ls --json`, and ask the user which session to use when more than one fits.\n\n" +
		"The user may be looking at another session or pane. \"Here\" means your pane. \"The focused pane\" means the `focused_block_id` of the window whose `window_id` is the session's `active_window_id` in `openrex session inspect SESSION --json`.\n\n" +
		"Don't stop the server or kill OpenRex processes unless the user asks.\n\n" +
		"## Common tasks\n\n" +
		"```sh\n" +
		"openrex ls                                   # sessions\n" +
		"openrex window ls --json                     # tabs of your session\n" +
		"openrex block ls -A                          # panes of every session\n" +
		"openrex window new Logs -- tail -f app.log   # a tab running a command\n" +
		"openrex split -b \"$REX_BLOCK\" --split=below -- make test\n" +
		"openrex run --wait -- go test ./...          # run and return the exit status\n" +
		"openrex send -b BLOCK 'ls -la' && openrex send-key -b BLOCK enter\n" +
		"openrex capture -b BLOCK --trim              # read a pane's screen and scrollback\n" +
		"openrex wait BLOCK                           # wait for a pane's program to end\n" +
		"openrex focus BLOCK                          # show a pane to the user\n" +
		"openrex block close BLOCK                    # close a pane\n" +
		"```\n\n" +
		"Targets are full IDs, labels, one-based window positions, or ID suffixes of at least four characters. Give new tabs and panes labels (`--label`, window labels) so you can find them again.\n\n" +
		"## Reading output\n\n" +
		"`openrex capture` prints text by default. Use `--format=vt` to keep escape sequences. Prefer `openrex run --wait` or `openrex wait` over polling a screen for a prompt.\n\n" +
		"## Scripting\n\n" +
		"`openrex api list` lists the server's methods and `openrex api describe METHOD` shows one. `openrex api call METHOD JSON` calls it. `openrex do` runs a Lua script or an action. `openrex events --json` streams events.\n\n" +
		"## More\n\n" +
		"`openrex --help` and `openrex COMMAND --help` describe every command and flag.\n"
	if naming {
		g += "\n## Name the session\n\nOnce you know your task, name the session after it in a few words: `openrex session rename \"$(openrex whoami --json | jq -r .session_id)\" LABEL`. Rename it again if the task changes.\n"
	}
	return g
}
