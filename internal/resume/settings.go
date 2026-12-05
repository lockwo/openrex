package resume

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Settings collects what one load of init.lua sets under resume. The rules
// Rex ships start as default values that rex.set changes or replaces.
type Settings struct {
	home        string
	defaults    *bool
	defaultsSrc string
	entries     map[string]*entry
	order       []string // setting keys in the order they were first set
	removed     []Removed
}

type member struct {
	key, source string
	removed     bool
}

type entry struct {
	name    string
	value   map[string]any
	source  string // "default", or the line that set the whole rule
	builtin bool   // value is the rule Rex ships, changed by members
	whole   bool
	// created is set when a member line made the rule; afterRemoval when
	// that came after the rule Rex ships was removed with false.
	created, afterRemoval bool
	members               []member // ordered by the last line that set each
}

// Removed is a rule that a line set to false.
type Removed struct {
	Key    string `json:"key"`
	Source string `json:"source"`
}

// NewSettings starts from the rules Rex ships. home expands ~.
func NewSettings(home string) *Settings {
	s := &Settings{home: home, entries: map[string]*entry{}}
	for name, v := range builtins {
		s.entries[name] = &entry{name: name, value: copyValue(v).(map[string]any), source: "default", builtin: true}
	}
	return s
}

func (s *Settings) touch(key string) {
	if !slices.Contains(s.order, key) {
		s.order = append(s.order, key)
	}
}

// withoutFalse drops entries set to false from the flags and env tables of
// a whole rule, since false there removes the entry.
func withoutFalse(v map[string]any) map[string]any {
	v = copyValue(v).(map[string]any)
	for _, k := range []string{"flags", "env"} {
		if t, ok := v[k].(map[string]any); ok {
			for n, x := range t {
				if b, ok := x.(bool); ok && !b {
					delete(t, n)
				}
			}
		}
	}
	return v
}

// Set applies one rex.set of a key under resume. It returns the message of
// an error, or a warning with warn set, or nothing.
func (s *Settings) Set(key string, v any, source string) (msg string, warn bool) {
	switch {
	case key == "resume.defaults":
		b, ok := v.(bool)
		if !ok {
			return fmt.Sprintf("rex.set: %q must be a boolean, got %s", key, typeOf(v)), false
		}
		s.defaults, s.defaultsSrc = &b, source
		s.touch(key)
		return "", false
	case key == "resume.trust":
		t, ok := v.(map[string]any)
		if !ok {
			return fmt.Sprintf("rex.set: %q must be a table with one named item per entry, got %s", key, typeOf(v)), false
		}
		names := make([]string, 0, len(t))
		for n := range t {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if m, _ := s.Set(key+"."+n, t[n], source); m != "" {
				return m, false
			}
		}
		return "", false
	}
	rest, ok := strings.CutPrefix(key, "resume.trust.")
	if !ok || rest == "" {
		return fmt.Sprintf("rex.set: this version of Rex does not know the setting %q, so this line has no effect", key), true
	}
	name, path, sub := strings.Cut(rest, ".")
	ruleKey := "resume.trust." + name
	e := s.entries[name]
	if !sub {
		switch x := v.(type) {
		case bool:
			if x {
				break
			}
			if e != nil {
				delete(s.entries, name)
				s.order = slices.DeleteFunc(s.order, func(k string) bool { return k == ruleKey })
				s.removed = append(slices.DeleteFunc(s.removed, func(r Removed) bool { return r.Key == ruleKey }), Removed{ruleKey, source})
			}
			return "", false
		case map[string]any:
			s.entries[name] = &entry{name: name, value: withoutFalse(x), source: source, whole: true}
			s.removed = slices.DeleteFunc(s.removed, func(r Removed) bool { return r.Key == ruleKey })
			s.touch(ruleKey)
			return "", false
		case []any:
			if len(x) == 0 {
				s.entries[name] = &entry{name: name, value: map[string]any{}, source: source, whole: true}
				s.touch(ruleKey)
				return "", false
			}
		}
		return fmt.Sprintf("rex.set: %q must be a table, or false to remove it, got %s", key, typeOf(v)), false
	}
	if e == nil {
		e = &entry{name: name, value: map[string]any{}, source: source, created: true, afterRemoval: s.wasRemoved(name)}
		s.entries[name] = e
		s.removed = slices.DeleteFunc(s.removed, func(r Removed) bool { return r.Key == ruleKey })
	}
	s.touch(ruleKey)
	field, flag, nested := strings.Cut(path, ".")
	if nested && (field == "flags" || field == "env") {
		t, ok := e.value[field].(map[string]any)
		if !ok {
			t = map[string]any{}
			if items, isList := e.value[field].([]any); isList {
				for i, it := range items {
					t[strconv.Itoa(i+1)] = it
				}
			}
			e.value[field] = t
		}
		if b, ok := v.(bool); ok && !b {
			delete(t, flag)
		} else if old, isTable := t[flag].(map[string]any); isTable && field == "flags" && typeOf(v) == "string" {
			// A word changes only the action; the flag keeps its values.
			merged := copyValue(old).(map[string]any)
			if _, named := merged["action"]; named {
				merged["action"] = v
			} else {
				merged["1"] = v
			}
			t[flag] = merged
		} else {
			t[flag] = copyValue(v)
		}
	} else if nested {
		t, ok := e.value[field].(map[string]any)
		if !ok {
			t = map[string]any{}
			e.value[field] = t
		}
		t[flag] = copyValue(v)
	} else {
		if t, ok := v.(map[string]any); ok && (field == "flags" || field == "env") {
			v = withoutFalse(map[string]any{field: t})[field]
		}
		e.value[field] = copyValue(v)
	}
	b, isBool := v.(bool)
	e.members = slices.DeleteFunc(e.members, func(m member) bool { return m.key == key })
	if removed := isBool && !b && nested; removed {
		// Removals are listed before the parts a line set.
		i := slices.IndexFunc(e.members, func(m member) bool { return !m.removed })
		if i < 0 {
			i = len(e.members)
		}
		e.members = slices.Insert(e.members, i, member{key, source, true})
	} else {
		e.members = append(e.members, member{key, source, false})
	}
	return "", false
}

func (s *Settings) wasRemoved(name string) bool {
	for _, r := range s.removed {
		if r.Key == "resume.trust."+name {
			return true
		}
	}
	return false
}

// Omitted is a rule Rex ships, or one init.lua wrote, that is not in force.
type Omitted struct {
	Name   string `json:"name"`
	Reason string `json:"reason"` // removed, defaults_off or mistake
	Source string `json:"source"`
}

// Warning is a mistake found when the rules were compiled.
type Warning struct {
	Source  string
	Message string
}

// Policy is the set of rules in force after a load of init.lua.
type Policy struct {
	Rules      []*Rule
	Omitted    []Omitted
	Warnings   []Warning
	Incomplete bool
	home       string
	described  []described
	settings   []SettingInfo
	removed    []Removed
	defaults   *bool
	defaultSrc string
}

type described struct {
	rule    *Rule
	source  string
	builtin bool
	entry   *entry
}

// SettingInfo is one setting init.lua changed, as config check --json lists it.
type SettingInfo struct {
	Key     string       `json:"key"`
	Value   any          `json:"value"`
	Source  string       `json:"source"`
	Members []MemberInfo `json:"members,omitempty"`
}

type MemberInfo struct {
	Key     string `json:"key"`
	Removed bool   `json:"removed,omitempty"`
	Source  string `json:"source"`
}

// memberSource finds the line that set the part of a rule a mistake is in.
func (e *entry) memberSource(member string) string {
	prefix := "resume.trust." + e.name + "."
	best, bestLen := "", -1
	for _, m := range e.members {
		k := strings.TrimPrefix(m.key, prefix)
		if (k == member || strings.HasPrefix(member, k+".")) && len(k) > bestLen {
			best, bestLen = m.source, len(k)
		}
	}
	if best != "" {
		return best
	}
	if e.whole {
		return e.source
	}
	if len(e.members) > 0 {
		return e.members[len(e.members)-1].source
	}
	return e.source
}

func joinNames(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Compile turns the settings into the rules in force. incomplete is set
// when init.lua stopped with an error before its end.
func (s *Settings) Compile(incomplete bool) *Policy {
	p := &Policy{Incomplete: incomplete, home: s.home, removed: slices.Clone(s.removed), defaults: s.defaults, defaultSrc: s.defaultsSrc}
	defaultsOff := s.defaults != nil && !*s.defaults
	// Mistakes that leave a rule out come first, then those that let it
	// stay, each in the order of the rules' names.
	var lints []Warning
	warn := func(source, msg string) {
		p.Warnings = append(p.Warnings, Warning{Source: source, Message: msg})
	}
	lint := func(source, msg string) {
		lints = append(lints, Warning{Source: source, Message: msg})
	}
	names := make([]string, 0, len(s.entries))
	for n := range s.entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, r := range s.removed {
		name := strings.TrimPrefix(r.Key, "resume.trust.")
		if builtins[name] != nil && s.entries[name] == nil {
			p.Omitted = append(p.Omitted, Omitted{name, "removed", r.Source})
		}
	}
	for _, name := range names {
		e := s.entries[name]
		if e.builtin && defaultsOff {
			for _, m := range e.members {
				warn(m.source, fmt.Sprintf("setting: %s changes a rule built into Rex, but resume.defaults is false, so the rule is not in force. Set the whole rule to keep it", m.key))
			}
			p.Omitted = append(p.Omitted, Omitted{name, "defaults_off", s.defaultsSrc})
			continue
		}
		r, err := decodeRule(name, e.value)
		if err != nil {
			src := e.memberSource(err.member)
			msg := fmt.Sprintf("setting: resume.trust.%s: %s, so this rule is ignored", name, err.msg)
			if field, _, _ := strings.Cut(err.member, "."); e.created && !e.builtin && !slices.Contains(ruleMembers, field) && len(e.members) > 0 {
				msg = fmt.Sprintf("setting: resume.trust.%s: a rule's name can't have a dot in it, so %s sets the member %q of a rule named %q, and this rule is ignored. Name the rule %s-%s or %s_%s", name, e.members[0].key, field, name, name, field, name, field)
			} else if err.member == "command" && err.msg == "command is missing" {
				msg += "." + missingCommandHint(e)
			}
			warn(src, msg)
			p.Omitted = append(p.Omitted, Omitted{name, "mistake", src})
			continue
		}
		p.lint(e, r, lint)
		p.Rules = append(p.Rules, r)
		p.described = append(p.described, described{rule: r, source: e.source, builtin: e.builtin, entry: e})
	}
	sort.SliceStable(p.Omitted, func(i, j int) bool { return p.Omitted[i].Name < p.Omitted[j].Name })
	p.Warnings = append(p.Warnings, lints...)
	if s.defaults != nil {
		p.settings = append(p.settings, SettingInfo{Key: "resume.defaults", Value: *s.defaults, Source: s.defaultsSrc})
	}
	for _, k := range s.order {
		e := s.entries[strings.TrimPrefix(k, "resume.trust.")]
		if e == nil || !strings.HasPrefix(k, "resume.trust.") {
			continue
		}
		info := SettingInfo{Key: k, Value: e.value, Source: e.source}
		for _, m := range e.members {
			info.Members = append(info.Members, MemberInfo{m.key, m.removed, m.source})
		}
		p.settings = append(p.settings, info)
	}
	sort.SliceStable(p.settings, func(i, j int) bool { return p.settings[i].Key < p.settings[j].Key })
	return p
}

func missingCommandHint(e *entry) string {
	var parts []string
	for k := range e.value {
		parts = append(parts, k)
	}
	sort.Strings(parts)
	key := "resume.trust." + e.name
	switch {
	case e.whole && builtins[e.name] != nil:
		return fmt.Sprintf(" This line sets the whole rule, which replaces the rule Rex ships. To change one part of it, set %s.flags.<flag> or %s.dir instead", key, key)
	case e.afterRemoval:
		return fmt.Sprintf(" An earlier line removed the rule Rex ships, with false, so this line starts a new rule with nothing but %s. To change the rule Rex ships, take out the line that sets %s to false", joinNames(parts), key)
	case e.created:
		return fmt.Sprintf(" No line sets the whole rule, so it has nothing but %s. Set the whole rule first, as in rex.set(%q, { command = { ... } })", joinNames(parts), key)
	}
	return ""
}

func (p *Policy) lint(e *entry, r *Rule, warn func(string, string)) {
	key := "resume.trust." + e.name
	if first := r.command[0]; len(first.words) > 0 {
		for _, w := range first.words {
			src := e.memberSource("command")
			switch {
			case strings.HasPrefix(w, "~"):
				full := p.expand(w)
				warn(src, fmt.Sprintf("setting: %s: command element 1: %q starts with ~, which stands for the home directory only in dir and in rex.match.under, so this rule never matches. Write the program's name, %q, or its full path, %q", key, w, filepath.Base(w), full))
			case !filepath.IsAbs(w) && strings.ContainsAny(w, `/\`):
				warn(src, fmt.Sprintf("setting: %s: command element 1: %q is a relative path, and a program reports its name or its full path, so this rule never matches. Write the program's name, %q, or its full path", key, w, filepath.Base(w)))
			}
		}
	}
	if !e.builtin {
		return
	}
	for _, m := range e.members {
		if m.key != key+".flags" {
			continue
		}
		shipped := 0
		if f, ok := builtins[e.name]["flags"].(map[string]any); ok {
			shipped = len(f)
		}
		lists := "lists no flags, and a launch line with any flag is not trusted"
		if n := len(r.flags); n > 0 {
			lists = "lists only " + plural(n, "flag") + ", and a launch line with any other flag is not trusted"
		}
		warn(m.source, fmt.Sprintf("setting: %s.flags replaces the %s of the rule Rex ships, so the rule %s. To change one flag and keep the rest, set %s.flags.<flag> instead", key, plural(shipped, "flag"), lists, key))
	}
}

// expand turns a leading ~ into the home directory.
func (p *Policy) expand(dir string) string {
	if dir == "~" {
		return p.home
	}
	if rest, ok := strings.CutPrefix(dir, "~/"); ok {
		return filepath.Join(p.home, rest)
	}
	return dir
}

// Settings lists the settings init.lua changed.
func (p *Policy) Settings() []SettingInfo { return p.settings }

// RemovedSettings lists the rules init.lua removed.
func (p *Policy) RemovedSettings() []Removed { return p.removed }

// RuleInfo is one rule in force as config check --json lists it.
type RuleInfo struct {
	Name    string         `json:"name"`
	BuiltIn bool           `json:"built_in,omitempty"`
	Source  string         `json:"source"`
	Rule    map[string]any `json:"rule"`
	KeptEnv []string       `json:"kept_env,omitempty"`
	Changes []MemberInfo   `json:"changes,omitempty"`
}

// RuleInfos lists the rules in force.
func (p *Policy) RuleInfos() []RuleInfo {
	out := []RuleInfo{}
	for _, d := range p.described {
		info := RuleInfo{Name: d.rule.Name, BuiltIn: d.builtin, Source: d.source, Rule: d.rule.encode(), KeptEnv: d.rule.KeptEnv()}
		for _, m := range d.entry.members {
			info.Changes = append(info.Changes, MemberInfo{m.key, m.removed, m.source})
		}
		out = append(out, info)
	}
	return out
}

// DefaultsSetting is resume.defaults as init.lua set it, for config check.
func (p *Policy) DefaultsSetting() (value, set bool, source string) {
	if p.defaults == nil {
		return true, false, ""
	}
	return *p.defaults, true, p.defaultSrc
}

// Describe is the text config check shows after "resume rules:".
func (p *Policy) Describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "resume rules: %d\n", len(p.Rules))
	if p.Incomplete {
		b.WriteString("  The file stopped with an error before its end, so none of these rules trusts anything until it runs to the end.\n")
	}
	for _, d := range p.described {
		d.describe(&b)
	}
	if len(p.Omitted) > 0 {
		b.WriteString("  not in force:\n")
		var off []string
		offAt := ""
		for _, o := range p.Omitted {
			if o.Reason == "defaults_off" {
				off = append(off, o.Name)
				offAt = o.Source
			}
		}
		wroteOff := false
		for _, o := range p.Omitted {
			switch o.Reason {
			case "defaults_off":
				if !wroteOff {
					fmt.Fprintf(&b, "    %s off because resume.defaults is false at %s\n", joinNames(off), offAt)
					wroteOff = true
				}
			case "removed":
				fmt.Fprintf(&b, "    %s removed at %s\n", o.Name, o.Source)
			default:
				fmt.Fprintf(&b, "    %s left out for a mistake, see the warning for %s\n", o.Name, o.Source)
			}
		}
	}
	return b.String()
}

func (d described) describe(b *strings.Builder) {
	r, e := d.rule, d.entry
	origin := d.source
	if d.builtin {
		origin = "built in"
	}
	fmt.Fprintf(b, "  %s (%s)\n", r.Name, origin)
	prefix := "resume.trust." + r.Name + "."
	at := map[string]string{}
	var changes []member
	for _, m := range e.members {
		k := strings.TrimPrefix(m.key, prefix)
		if strings.HasPrefix(k, "flags.") || strings.HasPrefix(k, "env.") {
			changes = append(changes, member{key: k, source: m.source})
		} else {
			at[k] = m.source
		}
	}
	line := func(field, text string) {
		if src := at[field]; src != "" {
			text += " (" + src + ")"
		}
		fmt.Fprintf(b, "    %s: %s\n", field, text)
	}
	line("command", r.describeCommand())
	switch {
	case len(r.dirs) > 0:
		line("dir", strings.Join(r.dirs, ", "))
	case at["dir"] != "":
		line("dir", "any directory")
	}
	if len(r.except) > 0 {
		line("except", strings.Join(r.except, ", "))
	} else if at["except"] != "" {
		line("except", "none")
	}
	if r.hasFlags {
		line("flags", r.describeFlags())
	}
	if kept := r.KeptEnv(); len(kept) > 0 {
		line("env", "keeps "+strings.Join(kept, ", "))
	}
	if r.detect {
		text := "resumes without a report"
		if !r.hasFlags {
			text += ", if started with no flags"
		}
		line("detect", text)
	} else if at["detect"] != "" {
		line("detect", "off")
	}
	if r.run != nil {
		line("run", strings.Join(r.run, " "))
	}
	for _, c := range changes {
		kind, name, _ := strings.Cut(c.key, ".")
		var state string
		if kind == "flags" {
			raw, present := e.value["flags"].(map[string]any)[name]
			f, kept := r.flags[name]
			switch {
			case kept:
				state = f.act.String() + "ped"
				if f.act == keep {
					state = "kept"
				}
				state += valuesPhrase(f.vals)
			case present && raw != nil:
				state = "refused"
			default:
				state = "removed"
			}
		} else {
			switch r.env[name] {
			case keep:
				state = "kept"
			case drop:
				state = "dropped"
			default:
				state = "removed"
			}
		}
		fmt.Fprintf(b, "      %s %s (%s)\n", name, state, c.source)
	}
}

// find returns the rule whose command the argv starts with.
func (p *Policy) find(argv []string) *Rule {
	for _, r := range p.Rules {
		if p.matchCommand(r, argv) {
			return r
		}
	}
	return nil
}

func (p *Policy) matchCommand(r *Rule, argv []string) bool {
	if len(argv) < len(r.command) {
		return false
	}
	for i, e := range r.command {
		if !p.matchElement(e, argv[i]) {
			return false
		}
	}
	return true
}

func (p *Policy) matchElement(e element, arg string) bool {
	if e.m.Kind == "" {
		return slices.Contains(e.words, arg)
	}
	rest, ok := strings.CutPrefix(arg, e.m.Prefix)
	if !ok {
		return false
	}
	switch e.m.Kind {
	case "uuid":
		return isUUID(rest)
	case "id":
		return isID(rest)
	case "name":
		return isName(rest)
	case "any":
		return rest != "" && !strings.HasPrefix(rest, "-")
	case "under":
		return p.under(e.m.Dir, rest)
	}
	return false
}

func (p *Policy) under(dir, path string) bool {
	dir = p.expand(dir)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Contains(path, "/../") {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(dir), path)
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func isID(s string) bool {
	if s == "" || len(s) > 128 {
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

func isName(s string) bool {
	if s == "" || len(s) > 255 || s[0] == '-' || s[0] == '.' || s[0] == '/' || strings.HasSuffix(s, "/") || strings.Contains(s, "..") || strings.Contains(s, "//") {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c == '_' || c == '-' || c == '.' || c == '/' || c == '@' || c == '+' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
