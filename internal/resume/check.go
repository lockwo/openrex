package resume

import (
	"path/filepath"
	"slices"
	"strings"
)

// Owner is what Rex reads about the process a report names.
type Owner struct {
	PID  int
	Name string   // file name of its executable
	Exe  string   // path of its executable
	Argv []string // its launch line, nil when it could not be read
	CWD  string
	// Wrapper is the first program between the terminal's shell and the
	// owner that is not a shell, nor the program itself.
	Wrapper string
	env     map[string]string
}

// Verdict is whether the rules in force trust a command.
type Verdict struct {
	Trusted bool
	Rule    string // the rule that named the command
	Reason  string // why it is not trusted
	Flag    string // the flag the reason is about
	Word    string // the subcommand the rule's except lists
	Command []string
	Env     map[string]string // the variables the rule keeps, from the owner
}

var shells = []string{"bash", "zsh", "fish", "nu", "sh", "ash", "dash", "ksh", "mksh", "oksh", "pdksh", "yash", "tcsh", "csh", "login"}

// IsShell reports whether a program name is a shell.
func IsShell(name string) bool {
	return slices.Contains(shells, strings.TrimPrefix(filepath.Base(name), "-"))
}

var launchers = []string{"node", "nodejs", "bun", "deno", "python", "python2", "python3", "ruby", "perl"}

func isLauncher(name string) bool {
	name = filepath.Base(name)
	if slices.Contains(launchers, name) {
		return true
	}
	return strings.HasPrefix(name, "python3.")
}

// programStart is where a launch line's own arguments begin, after the
// program and any interpreter that runs it, or -1 when the owner does not
// run the program.
func programStart(program string, o Owner) int {
	if len(o.Argv) > 0 && filepath.Base(o.Argv[0]) == program || filepath.Base(o.Exe) == program || o.Name == program {
		return 1
	}
	if isLauncher(o.Exe) || len(o.Argv) > 0 && isLauncher(o.Argv[0]) {
		for i := 1; i < len(o.Argv); i++ {
			a := o.Argv[i]
			if strings.HasPrefix(a, "-") {
				continue
			}
			if filepath.Base(a) == program {
				return i + 1
			}
			break
		}
	}
	return -1
}

// Check decides whether the rules trust a command a program reported. cwd
// is where it would be resumed.
func (p *Policy) Check(report []string, cwd string, o Owner) Verdict {
	v := Verdict{Command: report}
	if p == nil || p.Incomplete {
		v.Reason = "config_incomplete"
		return v
	}
	if o.Wrapper != "" {
		v.Reason = "wrapped"
		return v
	}
	r := p.find(report)
	if r == nil {
		v.Reason = "no_rule"
		return v
	}
	v.Rule = r.Name
	program := filepath.Base(report[0])
	start := programStart(program, o)
	if start < 0 {
		v.Reason = "program_differs"
		return v
	}
	cmd := report
	if r.hasFlags {
		if o.Argv == nil {
			v.Reason = "launch_unreadable"
			return v
		}
		rest := o.Argv[start:]
		if len(rest) >= len(r.command)-1 && p.matchCommand(r, append([]string{report[0]}, rest[:len(r.command)-1]...)) {
			rest = rest[len(r.command)-1:]
		}
		kept, reason, flag := r.scan(rest, false)
		if reason != "" {
			v.setReason(reason, flag)
			return v
		}
		cmd = append(slices.Clone(report[:len(r.command)]), kept...)
	} else if len(report) > len(r.command) {
		v.Reason = "flags_differ"
		return v
	}
	if !p.dirAllowed(r, cwd) {
		v.Reason = "dir_not_allowed"
		return v
	}
	v.Trusted, v.Command = true, cmd
	for _, name := range r.KeptEnv() {
		if val, ok := o.env[name]; ok {
			if v.Env == nil {
				v.Env = map[string]string{}
			}
			v.Env[name] = val
		}
	}
	return v
}

// CheckSaved decides at a restart whether the rules in force still trust a
// command that was trusted when it was saved.
func (p *Policy) CheckSaved(command []string, cwd string) Verdict {
	v := Verdict{Command: command}
	if p == nil || p.Incomplete {
		v.Reason = "config_incomplete"
		return v
	}
	r := p.find(command)
	if r == nil {
		v.Reason = "no_rule"
		return v
	}
	v.Rule = r.Name
	rest := command[len(r.command):]
	if !r.hasFlags {
		if len(rest) > 0 {
			v.Reason = "flags_differ"
			return v
		}
	} else if _, reason, flag := r.scan(rest, true); reason != "" {
		v.setReason(reason, flag)
		return v
	}
	if !p.dirAllowed(r, cwd) {
		v.Reason = "dir_not_allowed"
		return v
	}
	for i, e := range r.command {
		if e.m.Kind == "under" && !p.underResolved(e.m.Dir, command[i][len(e.m.Prefix):]) {
			v.Reason = "files_differ"
			return v
		}
	}
	v.Trusted = true
	return v
}

func (v *Verdict) setReason(reason, about string) {
	v.Reason = reason
	if reason == "word_excepted" {
		v.Word = about
	} else {
		v.Flag = about
	}
}

func (p *Policy) underResolved(dir, path string) bool {
	d, err := filepath.EvalSymlinks(p.expand(dir))
	if err != nil {
		return false
	}
	f, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(d, f)
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

func (p *Policy) dirAllowed(r *Rule, cwd string) bool {
	if len(r.dirs) == 0 {
		return true
	}
	for _, d := range r.dirs {
		d = filepath.Clean(p.expand(d))
		if cwd == d {
			return true
		}
		if rel, err := filepath.Rel(d, cwd); err == nil && filepath.IsLocal(rel) {
			return true
		}
	}
	return false
}

// scan reads the flags of a launch line and returns those the rule keeps,
// with their values, in order. saved scans a command Rex saved, where every
// argument must be a flag the rule keeps.
func (r *Rule) scan(args []string, saved bool) (kept []string, reason, flag string) {
	plainSeen := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if saved {
				return nil, "flags_differ", ""
			}
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			if saved {
				return nil, "flags_differ", ""
			}
			if !plainSeen && slices.Contains(r.except, a) {
				return nil, "word_excepted", a
			}
			plainSeen = true
			continue
		}
		name, hasInline := a, false
		if strings.HasPrefix(a, "--") {
			if n, _, ok := strings.Cut(a, "="); ok {
				name, hasInline = n, true
			}
		}
		f, ok := r.flags[name]
		if !ok {
			return nil, "flag_not_listed", name
		}
		if saved && f.act != keep {
			return nil, "flags_differ", name
		}
		tokens := []string{a}
		switch f.vals {
		case valuesNone:
			if hasInline {
				return nil, "flag_value", name
			}
		case valuesOne:
			if !hasInline {
				if i+1 >= len(args) {
					return nil, "flag_value", name
				}
				i++
				tokens = append(tokens, args[i])
			}
		case valuesOptional:
			if !hasInline && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				tokens = append(tokens, args[i])
			}
		case valuesMany:
			for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				tokens = append(tokens, args[i])
			}
		}
		if f.act == keep {
			kept = append(kept, tokens...)
		}
	}
	return kept, "", ""
}

// Lookup returns the rule with a name.
func (p *Policy) Lookup(name string) *Rule {
	if p == nil {
		return nil
	}
	for _, r := range p.Rules {
		if r.Name == name {
			return r
		}
	}
	return nil
}

// KeptEnvNames lists every variable some rule keeps.
func (p *Policy) KeptEnvNames() []string {
	var out []string
	if p == nil {
		return nil
	}
	for _, r := range p.Rules {
		for _, n := range r.KeptEnv() {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// CanDetect reports whether a rule resumes a program that sends no report.
func (p *Policy) CanDetect() bool {
	if p == nil || p.Incomplete {
		return false
	}
	for _, r := range p.Rules {
		if r.detect {
			return true
		}
	}
	return false
}

// namesProgram returns the rule's name for the program a launch line
// runs, matched by its first argument or the file it runs.
func (r *Rule) namesProgram(o Owner) (string, bool) {
	var first string
	if len(o.Argv) > 0 {
		first = o.Argv[0]
	}
	for _, w := range r.command[0].words {
		if w == first || w == baseName(first) || w == baseName(strings.TrimPrefix(first, "-")) || !filepath.IsAbs(w) && w == o.Name {
			return w, true
		}
	}
	return "", false
}

// Detect decides whether a rule with detect resumes a foreground program
// that sent no report. ok is false when no such rule names the program.
func (p *Policy) Detect(o Owner, cwd string) (v Verdict, ok bool) {
	if !p.CanDetect() {
		return v, false
	}
	for _, r := range p.Rules {
		if !r.detect {
			continue
		}
		name, named := r.namesProgram(o)
		if !named {
			continue
		}
		return p.detectLaunch(r, name, o.Argv, cwd, o.Wrapper), true
	}
	return v, false
}

// detectLaunch matches a launch line against a rule with detect: its words
// in order, with only listed flags before, between or after them.
func (p *Policy) detectLaunch(r *Rule, name string, argv []string, cwd, wrapper string) Verdict {
	v := Verdict{Rule: r.Name, Command: []string{name}}
	if wrapper != "" {
		v.Reason = "wrapped"
		return v
	}
	var args []string
	if len(argv) > 1 {
		args = argv[1:]
	}
	for len(args) > 0 && args[len(args)-1] == "" {
		args = args[:len(args)-1]
	}
	out := []string{name}
	pos := 1
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			v.Reason = "extra_argument"
			return v
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagName, hasInline := a, false
			if strings.HasPrefix(a, "--") {
				if n, _, ok := strings.Cut(a, "="); ok {
					flagName, hasInline = n, true
				}
			}
			f, ok := r.flags[flagName]
			if !ok {
				v.Reason, v.Flag = "flag_not_listed", flagName
				return v
			}
			tokens := []string{a}
			switch f.vals {
			case valuesNone:
				if hasInline {
					v.Reason, v.Flag = "flag_value", flagName
					return v
				}
			case valuesOne:
				if !hasInline {
					if i+1 >= len(args) {
						v.Reason, v.Flag = "flag_value", flagName
						return v
					}
					i++
					tokens = append(tokens, args[i])
				}
			case valuesOptional:
				if !hasInline && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
					tokens = append(tokens, args[i])
				}
			case valuesMany:
				for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
					tokens = append(tokens, args[i])
				}
			}
			if f.act == keep {
				out = append(out, tokens...)
			}
			continue
		}
		if pos >= len(r.command) || !p.matchDetected(r.command[pos], a, cwd) {
			v.Reason = "extra_argument"
			return v
		}
		out = append(out, a)
		pos++
	}
	if pos < len(r.command) {
		v.Reason = "extra_argument"
		return v
	}
	if !p.dirAllowed(r, cwd) {
		v.Reason = "dir_not_allowed"
		return v
	}
	if r.run != nil {
		out = slices.Clone(r.run)
	}
	v.Trusted, v.Command = true, out
	return v
}

func (p *Policy) matchDetected(e element, arg, cwd string) bool {
	if e.m.Kind == "under" && !filepath.IsAbs(arg) {
		rest, ok := strings.CutPrefix(arg, e.m.Prefix)
		return ok && rest != "" && p.under(e.m.Dir, filepath.Join(cwd, rest))
	}
	return p.matchElement(e, arg)
}

// CheckSavedDetected decides at a restart whether the rules in force still
// resume a detected program.
func (p *Policy) CheckSavedDetected(rule string, command []string, cwd string) Verdict {
	v := Verdict{Command: command}
	if p == nil || p.Incomplete {
		v.Reason = "config_incomplete"
		return v
	}
	r := p.Lookup(rule)
	if r == nil || !r.detect {
		v.Reason = "no_rule"
		return v
	}
	if r.run != nil {
		if !slices.Equal(r.run, command) {
			v.Rule, v.Reason = r.Name, "flags_differ"
			return v
		}
		v.Rule, v.Trusted = r.Name, true
		return v
	}
	name, named := r.namesProgram(Owner{Argv: command})
	if !named {
		v.Reason = "no_rule"
		return v
	}
	got := p.detectLaunch(r, name, command, cwd, "")
	got.Command = command
	return got
}
