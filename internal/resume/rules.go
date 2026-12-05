package resume

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// A rule's setting is a table that init.lua writes with rex.set. In Go it
// is a tree of nil, bool, float64, string, []any (a Lua sequence) and
// map[string]any (any other table, integer keys written in decimal). A
// rex.match value is a table, such as { match = "uuid", prefix = "T-" },
// and Go callers may give a Matcher in its place.

// Matcher is a rex.match value in a rule's command.
type Matcher struct {
	Kind   string // uuid, id, name, any or under
	Prefix string
	Dir    string
}

func (m Matcher) MarshalJSON() ([]byte, error) {
	o := map[string]any{"match": m.Kind}
	if m.Prefix != "" {
		o["prefix"] = m.Prefix
	}
	if m.Kind == "under" {
		o["dir"] = m.Dir
	}
	return json.Marshal(o)
}

// matcherOf reads a rex.match table, or says what is wrong with it, in
// Rex's order: the kind, a call's stray arguments, then the members.
func matcherOf(x map[string]any) (Matcher, string) {
	kind, ok := x["match"].(string)
	if !ok {
		return Matcher{}, "a table here must be a rex.match matcher"
	}
	m := Matcher{Kind: kind}
	allowed := []string{"match"}
	switch kind {
	case "uuid", "id", "name":
		if _, ok := x["args"]; ok {
			return m, fmt.Sprintf(`rex.match.%s takes one table of options, such as { prefix = "T-" }`, kind)
		}
		allowed = append(allowed, "prefix")
	case "any":
	case "under":
		dir, _ := x["dir"].(string)
		if dir == "" {
			return m, "rex.match.under needs a directory"
		}
		m.Dir = dir
		allowed = append(allowed, "dir")
	default:
		return m, fmt.Sprintf("unknown matcher %q (the rule may be written for a newer Rex)", kind)
	}
	keys := make([]string, 0, len(x))
	for k := range x {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !slices.Contains(allowed, k) {
			return m, fmt.Sprintf("rex.match.%s has unknown member %q (the rule may be written for a newer Rex)", kind, k)
		}
	}
	if p, ok := x["prefix"]; ok {
		s, _ := p.(string)
		if s == "" {
			return m, fmt.Sprintf("rex.match.%s: prefix must be a non-empty string", kind)
		}
		m.Prefix = s
	}
	return m, ""
}

type action uint8

const (
	keep action = iota + 1
	drop
	refuse
)

var actionNames = []string{"", "keep", "drop", "refuse"}

func (a action) String() string { return actionNames[a] }

type values uint8

const (
	valuesNone values = iota
	valuesOne
	valuesOptional
	valuesMany
)

type flagSpec struct {
	act  action
	vals values
}

type element struct {
	words []string // literal alternatives, when m.Kind is empty
	m     Matcher
}

// Rule is one compiled trust rule.
type Rule struct {
	Name     string
	command  []element
	flags    map[string]flagSpec
	hasFlags bool
	dirs     []string // as written, ~ included
	dirList  bool     // dir was written as a list
	dirAny   bool     // dir = false
	except   []string
	hasExcpt bool
	env      map[string]action
	detect   bool
	run      []string
}

//go:embed builtin.json
var builtinJSON []byte

// builtins are the settings values of the rules Rex ships.
var builtins = func() map[string]map[string]any {
	var m map[string]map[string]any
	if err := json.Unmarshal(builtinJSON, &m); err != nil {
		panic(err)
	}
	return m
}()

// BuiltinNames lists the rules Rex ships, sorted.
func BuiltinNames() []string {
	names := make([]string, 0, len(builtins))
	for n := range builtins {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func copyValue(v any) any {
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = copyValue(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = copyValue(e)
		}
		return out
	}
	return v
}

// ruleErr is a mistake that leaves a rule out. member names the part of
// the rule it is in, such as dir or flags.--model, for finding the line.
type ruleErr struct {
	member, msg string
}

func typeOf(v any) string {
	switch v.(type) {
	case nil:
		return "nil"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case Matcher:
		return "matcher"
	}
	return "table"
}

// list returns a table's sequence. A table with other keys is not a list.
func list(v any) ([]any, bool) {
	switch x := v.(type) {
	case []any:
		return x, true
	case map[string]any:
		return nil, len(x) == 0
	}
	return nil, false
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			c := prev[j-1]
			if a[i-1] != b[j-1] {
				c++
			}
			cur[j] = min(c, prev[j]+1, cur[j-1]+1)
		}
		prev = cur
	}
	return prev[len(b)]
}

var aliases = map[string]string{"cmd": "command", "directory": "dir", "dirs": "dir", "value": "values"}

// suggest finds the known word a mistyped one most likely means.
func suggest(word string, known []string) string {
	w := strings.ToLower(word)
	if a, ok := aliases[w]; ok && slices.Contains(known, a) {
		return a
	}
	limit := 1
	if len(w) > 4 {
		limit = 2
	}
	best, bestD := "", limit+1
	for _, k := range known {
		if d := editDistance(w, k); d < bestD {
			best, bestD = k, d
		}
	}
	return best
}

func unknownHint(word string, known []string, newer bool) string {
	if s := suggest(word, known); s != "" {
		return fmt.Sprintf(" (did you mean %q?)", s)
	}
	if newer {
		return " (the rule may be written for a newer Rex)"
	}
	return ""
}

var ruleMembers = []string{"command", "detect", "dir", "env", "except", "flags", "run"}

func decodeRule(name string, v map[string]any) (*Rule, *ruleErr) {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !slices.Contains(ruleMembers, k) {
			return nil, &ruleErr{k, fmt.Sprintf("unknown member %q%s", k, unknownHint(k, ruleMembers, true))}
		}
	}
	r := &Rule{Name: name}
	cmd, ok := v["command"]
	if !ok {
		return nil, &ruleErr{"command", "command is missing"}
	}
	if e := r.decodeCommand(cmd); e != nil {
		return nil, e
	}
	if d, ok := v["dir"]; ok {
		if e := r.decodeDir(d); e != nil {
			return nil, e
		}
	}
	if x, ok := v["except"]; ok {
		if e := r.decodeExcept(x); e != nil {
			return nil, e
		}
	}
	if f, ok := v["flags"]; ok {
		if e := r.decodeFlags(f); e != nil {
			return nil, e
		}
	}
	if env, ok := v["env"]; ok {
		if e := r.decodeEnv(env); e != nil {
			return nil, e
		}
	}
	if d, ok := v["detect"]; ok {
		b, ok := d.(bool)
		if !ok {
			return nil, &ruleErr{"detect", "detect: must be true or false"}
		}
		r.detect = b
	}
	if run, ok := v["run"]; ok {
		items, ok := list(run)
		if !ok || len(items) == 0 {
			return nil, &ruleErr{"run", "run: must be a list of words, the program first"}
		}
		for i, it := range items {
			s, ok := it.(string)
			if !ok || s == "" {
				return nil, &ruleErr{"run", fmt.Sprintf("run: element %d: must be a word, got %s", i+1, typeOf(it))}
			}
			r.run = append(r.run, s)
		}
	}
	if r.hasExcpt && !r.hasFlags {
		return nil, &ruleErr{"except", "except needs flags, because Rex finds the first plain argument by skipping the flags that the rule lists and their values. Give the rule flags, or leave except out"}
	}
	if r.run != nil && !r.detect {
		return nil, &ruleErr{"run", "run needs detect = true, because Rex starts run only in place of a program it detected. Set detect = true, or remove run"}
	}
	if !r.detect {
		for i, e := range r.command {
			if e.m.Kind == "any" {
				return nil, &ruleErr{"command", fmt.Sprintf("command element %d: rex.match.any needs detect = true, because a program that reports could put anything in its place", i+1)}
			}
		}
	}
	return r, nil
}

func absOrHome(p string) bool {
	return filepath.IsAbs(p) || p == "~" || strings.HasPrefix(p, "~/")
}

func (r *Rule) decodeCommand(v any) *ruleErr {
	items, ok := list(v)
	if !ok || len(items) == 0 {
		return &ruleErr{"command", "command: must be a list with at least one element"}
	}
	for i, it := range items {
		var e element
		switch x := it.(type) {
		case string:
			if x == "" {
				return &ruleErr{"command", fmt.Sprintf("command: element %d: must not be empty", i+1)}
			}
			e.words = []string{x}
		case Matcher:
			e.m = x
		case []any:
			for _, w := range x {
				s, ok := w.(string)
				if !ok || s == "" {
					return &ruleErr{"command", fmt.Sprintf("command: element %d: a list of words may hold only words", i+1)}
				}
				e.words = append(e.words, s)
			}
			if len(e.words) == 0 {
				return &ruleErr{"command", fmt.Sprintf("command: element %d: a list of words may hold only words", i+1)}
			}
		case map[string]any:
			m, problem := matcherOf(x)
			if problem != "" {
				return &ruleErr{"command", fmt.Sprintf("command: element %d: %s", i+1, problem)}
			}
			e.m = m
		default:
			return &ruleErr{"command", fmt.Sprintf("command: element %d: must be a word, a list of words, or a rex.match value, got %s", i+1, typeOf(it))}
		}
		if i == 0 && e.m.Kind != "" {
			return &ruleErr{"command", "command element 1: must be the program's name or full path, not a rex.match value"}
		}
		if e.m.Kind == "under" && !absOrHome(e.m.Dir) {
			return &ruleErr{"command", fmt.Sprintf("command element %d: rex.match.under: %q must be absolute or start with ~", i+1, e.m.Dir)}
		}
		r.command = append(r.command, e)
	}
	return nil
}

func (r *Rule) decodeDir(v any) *ruleErr {
	const bad = "dir: must be a path, a list of paths, or false for any directory"
	switch x := v.(type) {
	case bool:
		if x {
			return &ruleErr{"dir", bad}
		}
		r.dirAny = true
		return nil
	case string:
		r.dirs = []string{x}
	default:
		items, ok := list(v)
		if !ok || len(items) == 0 {
			return &ruleErr{"dir", bad}
		}
		r.dirList = true
		for _, it := range items {
			s, ok := it.(string)
			if !ok {
				return &ruleErr{"dir", bad}
			}
			r.dirs = append(r.dirs, s)
		}
	}
	for _, d := range r.dirs {
		if !absOrHome(d) {
			return &ruleErr{"dir", fmt.Sprintf("dir: %q must be absolute or start with ~", d)}
		}
	}
	return nil
}

func (r *Rule) decodeExcept(v any) *ruleErr {
	r.hasExcpt = true
	switch x := v.(type) {
	case bool:
		if x {
			return &ruleErr{"except", "except: must be a word, a list of words, or false"}
		}
		r.except = nil
		return nil
	case string:
		r.except = []string{x}
	default:
		items, ok := list(v)
		if !ok {
			return &ruleErr{"except", "except: must be a word, a list of words, or false"}
		}
		for _, it := range items {
			s, ok := it.(string)
			if !ok {
				return &ruleErr{"except", "except: must be a word, a list of words, or false"}
			}
			r.except = append(r.except, s)
		}
	}
	for _, w := range r.except {
		switch {
		case w == "":
			return &ruleErr{"except", "except: a word can't be empty"}
		case strings.HasPrefix(w, "-"):
			return &ruleErr{"except", fmt.Sprintf("except: %q: a flag is never a plain argument, so it never matches. To refuse a launch line with this flag, leave the flag out of flags, or set it to \"refuse\"", w)}
		case strings.ContainsAny(w, " \t"):
			return &ruleErr{"except", fmt.Sprintf("except: %q: a word can't hold a space", w)}
		}
	}
	return nil
}

func decodeAction(name string, v any) (action, *ruleErr) {
	member := "flags." + name
	switch x := v.(type) {
	case bool:
		if !x {
			return refuse, nil
		}
	case string:
		switch x {
		case "keep":
			return keep, nil
		case "drop":
			return drop, nil
		case "refuse":
			return refuse, nil
		}
		return 0, &ruleErr{member, fmt.Sprintf("flags: %q: unknown action %q%s", name, x, unknownHint(x, []string{"keep", "drop", "refuse"}, false))}
	}
	return 0, &ruleErr{member, fmt.Sprintf("flags: %q: must be \"keep\", \"drop\", \"refuse\" or a table, got %s", name, typeOf(v))}
}

func decodeValues(name string, v any) (values, *ruleErr) {
	member := "flags." + name
	switch x := v.(type) {
	case float64:
		if x == 1 {
			return valuesOne, nil
		}
		hint := ""
		if x == 0 {
			hint = ` (did you mean "none"?)`
		} else if x > 1 && x == float64(int(x)) {
			hint = ` (did you mean "many"?)`
		}
		return 0, &ruleErr{member, fmt.Sprintf("flags: %q: unknown values %s%s", name, strconv.FormatFloat(x, 'g', -1, 64), hint)}
	case string:
		switch x {
		case "none":
			return valuesNone, nil
		case "optional":
			return valuesOptional, nil
		case "many":
			return valuesMany, nil
		}
		hint := unknownHint(x, []string{"none", "optional", "many"}, false)
		if _, err := strconv.Atoi(x); err == nil {
			hint = fmt.Sprintf(" (did you mean the number %s, without quotes?)", x)
		}
		return 0, &ruleErr{member, fmt.Sprintf("flags: %q: unknown values %q%s", name, x, hint)}
	}
	return 0, &ruleErr{member, fmt.Sprintf("flags: %q: values must be 1, \"none\", \"optional\" or \"many\", got %s", name, typeOf(v))}
}

func decodeFlag(name string, v any) (flagSpec, *ruleErr) {
	t, ok := v.(map[string]any)
	if !ok {
		if items, isList := v.([]any); isList {
			t = map[string]any{}
			for i, it := range items {
				t[strconv.Itoa(i+1)] = it
			}
		} else {
			a, e := decodeAction(name, v)
			return flagSpec{act: a}, e
		}
	}
	var f flagSpec
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	known := []string{"action", "values"}
	for _, k := range keys {
		if k != "1" && !slices.Contains(known, k) {
			return f, &ruleErr{"flags." + name, fmt.Sprintf("flags: %q: unknown member %q%s", name, k, unknownHint(k, known, false))}
		}
	}
	a, hasA := t["1"]
	if named, ok := t["action"]; ok {
		if hasA {
			return f, &ruleErr{"flags." + name, fmt.Sprintf("flags: %q: gives its action twice", name)}
		}
		a, hasA = named, true
	}
	if !hasA {
		return f, &ruleErr{"flags." + name, fmt.Sprintf("flags: %q: the table needs an action, such as { \"keep\", values = 1 }", name)}
	}
	var e *ruleErr
	if f.act, e = decodeAction(name, a); e != nil {
		return f, e
	}
	if vals, ok := t["values"]; ok {
		if f.vals, e = decodeValues(name, vals); e != nil {
			return f, e
		}
	}
	return f, nil
}

func (r *Rule) decodeFlags(v any) *ruleErr {
	t, ok := v.(map[string]any)
	if !ok {
		if items, isList := v.([]any); !isList || len(items) != 0 {
			return &ruleErr{"flags", "flags: must be a table keyed by flag name"}
		}
		t = map[string]any{}
	}
	r.hasFlags = true
	r.flags = map[string]flagSpec{}
	names := make([]string, 0, len(t))
	for k := range t {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		if !strings.HasPrefix(name, "-") || name == "-" || name == "--" || strings.ContainsAny(name, "= \t") {
			return &ruleErr{"flags." + name, fmt.Sprintf("flags: %q: a flag's name starts with - and has no = or space", name)}
		}
		f, e := decodeFlag(name, t[name])
		if e != nil {
			return e
		}
		if f.act == refuse {
			continue
		}
		r.flags[name] = f
	}
	return nil
}

func validEnvName(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func (r *Rule) decodeEnv(v any) *ruleErr {
	t, ok := v.(map[string]any)
	if !ok {
		if items, isList := v.([]any); !isList || len(items) != 0 {
			return &ruleErr{"env", "env: must be a table keyed by variable name"}
		}
		t = map[string]any{}
	}
	r.env = map[string]action{}
	for name, a := range t {
		if !validEnvName(name) {
			return &ruleErr{"env." + name, fmt.Sprintf("env: %q: a variable name may contain only ASCII letters, digits and underscores, and may not start with a digit", name)}
		}
		s, _ := a.(string)
		switch s {
		case "keep":
			r.env[name] = keep
		case "drop":
			r.env[name] = drop
		default:
			return &ruleErr{"env." + name, fmt.Sprintf("env: %q: must be \"keep\" or \"drop\"", name)}
		}
	}
	return nil
}

// KeptEnv lists the variables a resumed program gets from the one that
// reported, sorted.
func (r *Rule) KeptEnv() []string {
	var out []string
	for n, a := range r.env {
		if a == keep {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// Detect reports whether the rule resumes a program that sends no report.
func (r *Rule) Detect() bool { return r.detect }

// encode is the rule as config check --json shows it.
func (r *Rule) encode() map[string]any {
	out := map[string]any{}
	var cmd []any
	for _, e := range r.command {
		switch {
		case e.m.Kind != "":
			cmd = append(cmd, e.m)
		case len(e.words) == 1:
			cmd = append(cmd, e.words[0])
		default:
			ws := make([]any, len(e.words))
			for i, w := range e.words {
				ws[i] = w
			}
			cmd = append(cmd, ws)
		}
	}
	out["command"] = cmd
	if r.detect {
		out["detect"] = true
	}
	if len(r.dirs) == 1 && !r.dirList {
		out["dir"] = r.dirs[0]
	} else if len(r.dirs) > 0 {
		out["dir"] = r.dirs
	}
	if len(r.env) > 0 {
		env := map[string]string{}
		for n, a := range r.env {
			env[n] = a.String()
		}
		out["env"] = env
	}
	if len(r.except) > 0 {
		out["except"] = r.except
	}
	if r.hasFlags {
		flags := map[string]any{}
		for n, f := range r.flags {
			if f.vals == valuesNone {
				flags[n] = f.act.String()
				continue
			}
			var vals any = valueNames[f.vals]
			if f.vals == valuesOne {
				vals = 1
			}
			flags[n] = map[string]any{"1": f.act.String(), "values": vals}
		}
		out["flags"] = flags
	}
	if r.run != nil {
		out["run"] = r.run
	}
	return out
}

var valueNames = []string{"none", "1", "optional", "many"}

func (e element) describe() string {
	if e.m.Kind == "" {
		if len(e.words) > 1 {
			return "<one of " + strings.Join(e.words, ", ") + ">"
		}
		w := e.words[0]
		if strings.ContainsAny(w, " \t\"") {
			return strconv.Quote(w)
		}
		return w
	}
	switch e.m.Kind {
	case "any":
		return "<any argument>"
	case "under":
		return "<path under " + e.m.Dir + ">"
	}
	return e.m.Prefix + "<" + e.m.Kind + ">"
}

func (r *Rule) describeCommand() string {
	parts := make([]string, len(r.command))
	for i, e := range r.command {
		parts[i] = e.describe()
	}
	return strings.Join(parts, " ")
}

func (r *Rule) countFlags() (kept, dropped int) {
	for _, f := range r.flags {
		if f.act == keep {
			kept++
		} else if f.act == drop {
			dropped++
		}
	}
	return
}

func (r *Rule) describeFlags() string {
	if len(r.flags) == 0 {
		return "none may be given"
	}
	k, d := r.countFlags()
	var parts []string
	if k > 0 {
		parts = append(parts, fmt.Sprintf("%d kept", k))
	}
	if d > 0 {
		parts = append(parts, fmt.Sprintf("%d dropped", d))
	}
	return strings.Join(parts, ", ")
}

func valuesPhrase(v values) string {
	switch v {
	case valuesOne:
		return ", takes 1 value"
	case valuesOptional:
		return ", takes an optional value"
	case valuesMany:
		return ", takes any number of values"
	}
	return ""
}
