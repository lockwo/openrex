package cli

import (
	"context"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/lockwo/openrex/internal/clicolor"
)

// The Rex command tree uses cobra and pflag conventions. These types
// reproduce their observable grammar: flag syntax, argument validators,
// flag groups, error texts and the usage trailer printed with exit status 2.

type flagType int

const (
	boolFlag flagType = iota
	stringFlag
	intFlag
	arrayFlag
	countFlag // -v, -vv, --verbose=3
)

type flagSpec struct {
	name, short string
	typ         flagType
	varname     string
	def         string
	usage       string
	check       func(value string) error // rejects a value, as a pflag Value's Set does
	hidden      bool                     // accepted, but left out of help and completion
}

type rexCommand struct {
	path, use, short, long string
	examples               string   // one command per line, shown under Examples:
	aliases                []string // other names for the last word of path
	hidden                 bool     // left out of help listings and completion
	sortFlags              bool     // help lists the options by name, help among them
	flags                  []flagSpec
	args                   func(cmd *rexCommand, args []string) error
	oneRequired, exclusive [][]string
	dash                   bool // accepts -- COMMAND...
	offline                bool // does not contact the server
	external               string
	// external names the External handler that runs the command. It is
	// given the arguments after the command's first word.
	run func(ctx context.Context, c *client, in *invocation) (int, error)
}

type invocation struct {
	cmd    *rexCommand
	values map[string]string
	arrays map[string][]string
	set    map[string]bool
	args   []string
	argv   []string // after --
	dashed bool
	out    io.Writer
	stderr io.Writer
	stdin  io.Reader
}

func (in *invocation) str(name string) string { return in.values[name] }
func (in *invocation) on(name string) bool    { return in.values[name] == "true" }
func (in *invocation) num(name string) int    { n, _ := strconv.Atoi(in.values[name]); return n }

// usageError is an invalid command line. It prints the command's usage and
// exits with status 2.
type usageError struct {
	cmd     *rexCommand
	message string
}

func (e *usageError) Error() string { return e.message }

// writeTrailer writes the command's usage line and how to get its help.
func (e *usageError) writeTrailer(w io.Writer) {
	clicolor.Trailer(w, "openrex "+e.cmd.useLine(), strings.TrimSpace("openrex "+e.cmd.path))
}
func usage(cmd *rexCommand, format string, values ...any) error {
	return &usageError{cmd, fmt.Sprintf(format, values...)}
}

func (cmd *rexCommand) useLine() string {
	use := cmd.use
	if !strings.Contains(use, "[command]") && len(cmd.children()) > 0 {
		use += " [command]"
	}
	if !strings.Contains(use, "[flags]") {
		use += " [flags]"
	}
	if i := strings.LastIndex(cmd.path, " "); i >= 0 {
		return cmd.path[:i] + " " + use
	}
	return use
}

// lookup finds a flag of the command, or else one of the global flags that
// every command accepts.
func (cmd *rexCommand) lookup(name string) *flagSpec {
	for _, set := range [][]flagSpec{cmd.flags, globalFlags} {
		for i := range set {
			if set[i].name == name {
				return &set[i]
			}
		}
	}
	return nil
}
func (cmd *rexCommand) lookupShort(short string) *flagSpec {
	for _, set := range [][]flagSpec{cmd.flags, globalFlags} {
		for i := range set {
			if set[i].short == short {
				return &set[i]
			}
		}
	}
	return nil
}

func flagDisplay(f *flagSpec) string {
	if f.short != "" {
		return "-" + f.short + ", --" + f.name
	}
	return "--" + f.name
}

func (in *invocation) assign(f *flagSpec, value string) error {
	switch f.typ {
	case boolFlag:
		b, err := strconv.ParseBool(value)
		if err != nil {
			return usage(in.cmd, "invalid argument %q for %q flag: %v", value, flagDisplay(f), err)
		}
		value = strconv.FormatBool(b)
	case intFlag:
		n, err := strconv.ParseInt(value, 0, 64)
		if err != nil {
			return usage(in.cmd, "invalid argument %q for %q flag: %v", value, flagDisplay(f), err)
		}
		value = strconv.FormatInt(n, 10)
	case arrayFlag:
		in.arrays[f.name] = append(in.arrays[f.name], value)
	case countFlag:
		if value == "+1" {
			value = strconv.Itoa(in.num(f.name) + 1)
		} else if n, err := strconv.Atoi(value); err != nil {
			return usage(in.cmd, "invalid argument %q for %q flag: %v", value, flagDisplay(f), err)
		} else {
			value = strconv.Itoa(n)
		}
	}
	if f.check != nil {
		if err := f.check(value); err != nil {
			return usage(in.cmd, "invalid argument %q for %q flag: %v", value, flagDisplay(f), err)
		}
	}
	in.values[f.name] = value
	if f.name == "color" {
		clicolor.Mode = value
	}
	in.set[f.name] = true
	return nil
}

// parseRex follows pflag: flags may appear anywhere before --, a bool flag
// takes a value only after =, and shorthand flags may be combined.
func parseRex(cmd *rexCommand, args []string) (*invocation, bool, error) {
	in := &invocation{cmd: cmd, values: map[string]string{}, arrays: map[string][]string{}, set: map[string]bool{}}
	for _, set := range [][]flagSpec{globalFlags, cmd.flags} {
		for _, f := range set {
			if f.def != "" {
				in.values[f.name] = f.def
			}
		}
	}
	help := false
	var err error
	for len(args) > 0 {
		a := args[0]
		args = args[1:]
		switch {
		case a == "--":
			in.dashed = true
			in.argv = args
			args = nil
		case strings.HasPrefix(a, "--") && len(a) > 2:
			name, value, inline := strings.Cut(a[2:], "=")
			if name == "help" {
				if help, err = helpValue(cmd, value, inline); err != nil {
					return nil, false, err
				}
				continue
			}
			f := cmd.lookup(name)
			if f == nil {
				return nil, false, usage(cmd, "unknown flag: --%s", name)
			}
			if !inline {
				if f.typ == boolFlag {
					value = "true"
				} else if f.typ == countFlag {
					value = "+1"
				} else if len(args) == 0 {
					return nil, false, usage(cmd, "flag needs an argument: --%s", name)
				} else {
					value, args = args[0], args[1:]
				}
			}
			if err := in.assign(f, value); err != nil {
				return nil, false, err
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			shorts := a[1:]
			for len(shorts) > 0 {
				s := shorts[:1]
				shorts = shorts[1:]
				if s == "h" {
					value, inline := strings.CutPrefix(shorts, "=")
					if inline {
						shorts = ""
					}
					if help, err = helpValue(cmd, value, inline); err != nil {
						return nil, false, err
					}
					continue
				}
				f := cmd.lookupShort(s)
				if f == nil {
					return nil, false, usage(cmd, "unknown shorthand flag: %q in -%s", s[0], s+shorts)
				}
				var value string
				switch {
				case strings.HasPrefix(shorts, "="):
					value, shorts = shorts[1:], ""
				case f.typ == boolFlag:
					value = "true"
				case f.typ == countFlag:
					value = "+1"
				case shorts != "":
					value, shorts = shorts, ""
				case len(args) > 0:
					value, args = args[0], args[1:]
				default:
					return nil, false, usage(cmd, "flag needs an argument: %q in -%s", s[0], s)
				}
				if err := in.assign(f, value); err != nil {
					return nil, false, err
				}
			}
		default:
			in.args = append(in.args, a)
		}
	}
	if help {
		return in, true, nil
	}
	all := in.args
	if in.dashed && !cmd.dash {
		all = append(slices.Clone(in.args), in.argv...)
		in.args, in.argv = all, nil
	}
	if cmd.args != nil {
		if err := cmd.args(cmd, all); err != nil {
			return nil, false, err
		}
	}
	for _, group := range cmd.oneRequired {
		if !slices.ContainsFunc(group, func(n string) bool { return in.set[n] }) {
			return nil, false, usage(cmd, "at least one of the flags in the group [%s] is required", strings.Join(group, " "))
		}
	}
	for _, group := range cmd.exclusive {
		var set []string
		for _, n := range group {
			if in.set[n] {
				set = append(set, n)
			}
		}
		if len(set) > 1 {
			sort.Strings(set)
			return nil, false, usage(cmd, "if any flags in the group [%s] are set none of the others can be; [%s] were all set", strings.Join(group, " "), strings.Join(set, " "))
		}
	}
	return in, false, nil
}

// helpValue reads -h or --help as Cobra's boolean help flag: bare, it turns
// help on, and with =VALUE it takes VALUE.
func helpValue(cmd *rexCommand, value string, inline bool) (bool, error) {
	if !inline {
		return true, nil
	}
	b, err := strconv.ParseBool(value)
	if err != nil {
		return false, usage(cmd, "invalid argument %q for \"-h, --help\" flag: %v", value, err)
	}
	return b, nil
}

// Cobra's positional argument validators.
func noArgs(cmd *rexCommand, args []string) error {
	if len(args) > 0 {
		return usage(cmd, "unknown command %q for \"openrex %s\"", args[0], cmd.path)
	}
	return nil
}
func maxArgs(n int) func(*rexCommand, []string) error {
	return func(cmd *rexCommand, args []string) error {
		if len(args) > n {
			return usage(cmd, "accepts at most %d arg(s), received %d", n, len(args))
		}
		return nil
	}
}
func exactArgs(n int) func(*rexCommand, []string) error {
	return func(cmd *rexCommand, args []string) error {
		if len(args) != n {
			return usage(cmd, "accepts %d arg(s), received %d", n, len(args))
		}
		return nil
	}
}
func minArgs(n int) func(*rexCommand, []string) error {
	return func(cmd *rexCommand, args []string) error {
		if len(args) < n {
			return usage(cmd, "requires at least %d arg(s), only received %d", n, len(args))
		}
		return nil
	}
}
func rangeArgs(lo, hi int) func(*rexCommand, []string) error {
	return func(cmd *rexCommand, args []string) error {
		if len(args) < lo || len(args) > hi {
			return usage(cmd, "accepts between %d and %d arg(s), received %d", lo, hi, len(args))
		}
		return nil
	}
}

// table prints aligned columns separated by two spaces, without padding the
// last cell of a row, as the Rex CLI does.
func table(out io.Writer, rows [][]string) error {
	var widths []int
	for _, r := range rows {
		for i, cell := range r {
			if i >= len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], utf8.RuneCountInString(cell))
		}
	}
	var b strings.Builder
	for _, r := range rows {
		var line strings.Builder
		for i, cell := range r {
			line.WriteString(cell)
			if i < len(r)-1 {
				line.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell)+2))
			}
		}
		b.WriteString(strings.TrimRight(line.String(), " "))
		b.WriteByte('\n')
	}
	_, err := io.WriteString(out, b.String())
	return err
}
