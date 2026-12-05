package cli

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/lockwo/openrex/internal/clicolor"
	"github.com/lockwo/openrex/internal/transport"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Global flags, accepted by every command before or after its name. Their
// order here is the order of the Global options section.
var globalFlags = []flagSpec{
	{name: "server", short: "S", typ: stringFlag, varname: "SERVER", usage: "connect to SERVER, a host's label or a server address (a value with a port is always an address)"},
	{name: "client", short: "C", typ: stringFlag, varname: "CLIENT", usage: "act on client CLIENT, given as a label or ID"},
	{name: "autostart", typ: boolFlag, def: "true", usage: "start a missing local server"},
	{name: "timeout", typ: stringFlag, varname: "DURATION", def: "10s", usage: "limit each connection and nonstreaming request to DURATION", check: func(v string) error {
		_, err := time.ParseDuration(v)
		return err
	}},
	{name: "color", typ: stringFlag, varname: "WHEN", def: "auto", usage: "set color WHEN to auto, always, or never", check: func(v string) error {
		if v != "auto" && v != "always" && v != "never" {
			return fmt.Errorf("invalid color mode %q (want auto, always, or never)", v)
		}
		return nil
	}},
	{name: "verbose", short: "v", typ: countFlag, varname: "count", usage: "increase diagnostic verbosity (repeatable)"},
}

// Settings the global flags make for this invocation.
var (
	autostart      = true
	requestTimeout = 10 * time.Second
	// explicitServer is set when -S chose the server.
	explicitServer bool
)

// External runs the commands that live outside this package, keyed by a
// command's external name. main fills it in.
var External = map[string]func(args []string, stdin io.Reader, stdout, stderr io.Writer) int{}

// rootCommand is the program itself. Its help lists commands by section.
var rootCommand = &rexCommand{path: "", use: "[command]", short: "The multiplexer for all work."}

// rootSections lists the commands of the program's help, in Rex's order.
// A path that is not registered is left out.
var rootSections = []struct {
	title string
	paths []string
}{
	{"Common commands", []string{"new", "ls", "run", "split", "do", "send", "send-key", "capture", "kill", "open", "cp", "forward"}},
	{"Layout", []string{"focus", "zoom", "move", "swap", "resize"}},
	{"Resources", []string{"session", "window", "block", "client"}},
	{"Automation", []string{"events", "wait", "api", "actions"}},
	{"Server", []string{"server", "config", "keymap", "login-server", "hosts", "whoami", "token"}},
	{"Other", []string{"completion", "terminfo", "skill", "help", "version"}},
}

// groupOrder fixes the order of a group's commands where registration
// order differs from Rex's. Commands not named follow in registration order.
var groupOrder = map[string][]string{
	"session":  {"new", "ls", "inspect", "rename", "move", "kill"},
	"window":   {"new", "ls", "inspect", "focus", "move", "rename", "close"},
	"block":    {"new", "ls", "inspect", "focus", "types", "send", "send-key", "capture", "zoom", "move", "swap", "stream", "call", "rename", "close"},
	"server":   {"run", "start", "status", "logs", "tailscale", "stop", "install", "uninstall"},
	"api":      {"call", "list", "describe"},
	"client":   {"ls", "inspect"},
	"terminfo": {"status", "setup", "remove", "show", "host"},
}

func parentPath(path string) string {
	if i := strings.LastIndex(path, " "); i >= 0 {
		return path[:i]
	}
	return ""
}

func lastWord(path string) string { return path[strings.LastIndex(path, " ")+1:] }

// names are the command's name and aliases. Every ls also answers to list.
func (cmd *rexCommand) names() []string {
	names := append([]string{lastWord(cmd.path)}, cmd.aliases...)
	if names[0] == "ls" && !slices.Contains(names, "list") {
		names = append(names, "list")
	}
	return names
}

// children lists the visible subcommands of cmd in help order.
func (cmd *rexCommand) children() []*rexCommand {
	var kids []*rexCommand
	for _, c := range rexCommands {
		if c.path != "" && parentPath(c.path) == cmd.path && !c.hidden && c != cmd {
			kids = append(kids, c)
		}
	}
	order := groupOrder[cmd.path]
	if cmd == rootCommand {
		for _, section := range rootSections {
			order = append(order, section.paths...)
		}
	}
	if order != nil {
		rank := func(c *rexCommand) int {
			if i := slices.Index(order, lastWord(c.path)); i >= 0 {
				return i
			}
			return len(order)
		}
		slices.SortStableFunc(kids, func(a, b *rexCommand) int { return rank(a) - rank(b) })
	}
	return kids
}

func command(path string) *rexCommand {
	if path == "" {
		return rootCommand
	}
	for _, c := range rexCommands {
		if c.path == path {
			return c
		}
	}
	return nil
}

// findRex returns the deepest command named by the leading words of args
// and the arguments after them, or nil if the first word names nothing.
func findRex(args []string) (*rexCommand, []string) {
	var found *rexCommand
	parent := ""
	i := 0
	for ; i < len(args); i++ {
		var next *rexCommand
		for _, c := range rexCommands {
			if c.path != "" && parentPath(c.path) == parent && slices.Contains(c.names(), args[i]) {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		found, parent = next, next.path
	}
	return found, args[i:]
}

func groupError(cmd *rexCommand, args []string) error {
	return usage(cmd, "unknown command %q for \"openrex %s\"", args[0], cmd.path)
}

// help prints a command's help in Rex's layout: description, examples,
// usage, subcommands, options and the global options.
func (cmd *rexCommand) help(out io.Writer) error {
	on := clicolor.Enabled(out)
	if cmd == rootCommand {
		return rootHelp(out, on)
	}
	var b bytes.Buffer
	text := cmd.long
	if text == "" {
		text = cmd.short
	}
	// A long text that ends in a newline keeps it, which leaves a blank
	// line before the next section, as Rex's pages do.
	b.WriteString(text)
	if cmd.examples != "" {
		b.WriteString("\n\nExamples:\n")
		for _, line := range strings.Split(strings.TrimRight(cmd.examples, "\n"), "\n") {
			b.WriteString("  " + line + "\n")
		}
		b.Truncate(b.Len() - 1)
	}
	b.WriteString("\n\n" + clicolor.Bold("Usage:", on) + "\n  openrex " + cmd.useLine())
	if kids := cmd.children(); len(kids) > 0 {
		b.WriteString("\n\n" + clicolor.Bold("Commands:", on) + "\n")
		rows := make([][2]string, len(kids))
		for i, k := range kids {
			rows[i] = [2]string{strings.Join(k.names(), ", "), k.short}
		}
		writeCommands(&b, rows, on)
		b.Truncate(b.Len() - 1)
	}
	flags := slices.Clone(cmd.flags)
	if !slices.ContainsFunc(flags, func(f flagSpec) bool { return f.name == "help" }) {
		flags = append(flags, helpFlag(cmd))
	}
	if cmd.sortFlags {
		slices.SortStableFunc(flags, func(a, b flagSpec) int { return strings.Compare(a.name, b.name) })
	}
	b.WriteString("\n\n" + clicolor.Bold("Options:", on) + "\n")
	writeFlags(&b, flags, on)
	b.WriteString("\n" + clicolor.Bold("Global options:", on) + "\n")
	writeFlags(&b, globalFlags, on)
	_, err := io.WriteString(out, b.String())
	return err
}

func helpFlag(cmd *rexCommand) flagSpec {
	name := lastWord(cmd.path)
	if cmd == rootCommand {
		name = "openrex"
	}
	return flagSpec{name: "help", short: "h", typ: boolFlag, usage: "help for " + name}
}

// writeCommands lists commands with their summaries, aligned in two
// columns, the names in cyan when on.
func writeCommands(b io.Writer, rows [][2]string, on bool) {
	width := 0
	for _, r := range rows {
		width = max(width, utf8.RuneCountInString(r[0]))
	}
	for _, r := range rows {
		line := "  " + clicolor.Cyan(r[0], on)
		if r[1] != "" {
			line += strings.Repeat(" ", width-utf8.RuneCountInString(r[0])+2) + r[1]
		}
		fmt.Fprintln(b, line)
	}
}

// writeFlags prints flags as pflag does, aligned in two columns, with
// defaults other than false, 0 and the empty string, the flags in cyan
// when on.
func writeFlags(b io.Writer, flags []flagSpec, on bool) {
	var shown []flagSpec
	for _, f := range flags {
		if !f.hidden {
			shown = append(shown, f)
		}
	}
	lines := make([]string, len(shown))
	width := 0
	for i, f := range shown {
		line := "      --" + f.name
		if f.short != "" {
			line = "  -" + f.short + ", --" + f.name
		}
		if f.varname != "" {
			line += " " + f.varname
		}
		lines[i] = line
		width = max(width, utf8.RuneCountInString(line))
	}
	for i, f := range shown {
		u := f.usage
		if f.def != "" && f.def != "false" && f.def != "0" {
			u += " (default " + f.def + ")"
		}
		fmt.Fprintf(b, "%s%s  %s\n", clicolor.Cyan(lines[i], on), strings.Repeat(" ", width-utf8.RuneCountInString(lines[i])), u)
	}
}

func rootHelp(out io.Writer, on bool) error {
	var b strings.Builder
	b.WriteString("The multiplexer for all work.\n\n" + clicolor.Bold("Usage:", on) + "\n  openrex [command] [flags]\n")
	for _, section := range rootSections {
		var rows [][2]string
		for _, path := range section.paths {
			if c := command(path); c != nil && !c.hidden {
				rows = append(rows, [2]string{strings.Join(c.names(), ", "), c.short})
			}
		}
		if len(rows) > 0 {
			b.WriteString("\n" + clicolor.Bold(section.title+":", on) + "\n")
			writeCommands(&b, rows, on)
		}
	}
	flags := append(slices.Clone(globalFlags), helpFlag(rootCommand))
	slices.SortFunc(flags, func(a, b flagSpec) int { return strings.Compare(a.name, b.name) })
	b.WriteString("\n" + clicolor.Bold("Options:", on) + "\n")
	writeFlags(&b, flags, on)
	_, err := io.WriteString(out, b.String())
	return err
}

// leadingGlobals counts the global flags, with their values, that come
// before the command's name. An unknown flag there is an error of the
// program itself, as in Rex. Legacy --json stops the scan.
func leadingGlobals(args []string) (int, error) {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--json" || a == "--" || !strings.HasPrefix(a, "-") || a == "-" {
			return i, nil
		}
		var f *flagSpec
		inline := false
		if name, ok := strings.CutPrefix(a, "--"); ok {
			name, _, inline = strings.Cut(name, "=")
			if name == "help" {
				i++
				continue
			}
			if f = rootCommand.lookup(name); f == nil {
				return 0, usage(rootCommand, "unknown flag: --%s", name)
			}
		} else {
			shorts := a[1:]
			for j := range len(shorts) {
				s := shorts[j : j+1]
				if s == "h" {
					continue
				}
				if f = rootCommand.lookupShort(s); f == nil {
					return 0, usage(rootCommand, "unknown shorthand flag: %q in -%s", s[0], shorts[j:])
				}
				if f.typ != boolFlag && f.typ != countFlag {
					inline = j+1 < len(shorts)
					break
				}
				f = nil
			}
		}
		i++
		if f != nil && f.typ != boolFlag && f.typ != countFlag && !inline {
			if i == len(args) {
				return 0, nil // parseRex reports the missing value
			}
			i++
		}
	}
	return i, nil
}

// wantsHelp reports whether arguments a command parses itself ask for help.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

// noteColor applies the --color flags among arguments no command parses,
// as the help command's, in order, so the last valid one wins.
func noteColor(args []string) {
	for i, a := range args {
		if a == "--" {
			return
		}
		value, ok := strings.CutPrefix(a, "--color=")
		if !ok && a == "--color" && i+1 < len(args) {
			value, ok = args[i+1], true
		}
		if ok && (value == "auto" || value == "always" || value == "never") {
			clicolor.Mode = value
		}
	}
}

// splitGlobals separates the global flags among an external command's
// arguments, which Rex accepts anywhere before --, from the command's
// own. A flag of the command's own shadows a global one of that name, and
// the value of a flag that takes one stays with its flag.
func splitGlobals(cmd *rexCommand, args []string) (globals, own []string) {
	ownFlag := func(name, short string) *flagSpec {
		for i := range cmd.flags {
			if name != "" && cmd.flags[i].name == name || short != "" && cmd.flags[i].short == short {
				return &cmd.flags[i]
			}
		}
		return nil
	}
	global := func(name, short string) *flagSpec {
		for i := range globalFlags {
			if name != "" && globalFlags[i].name == name || short != "" && globalFlags[i].short == short {
				return &globalFlags[i]
			}
		}
		return nil
	}
	takesValue := func(f *flagSpec) bool { return f.typ != boolFlag && f.typ != countFlag }
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return globals, append(own, args[i:]...)
		}
		var name, short string
		inline := false
		switch {
		case strings.HasPrefix(a, "--") && len(a) > 2:
			name, _, inline = strings.Cut(a[2:], "=")
		case strings.HasPrefix(a, "-") && len(a) > 1:
			short, inline = a[1:2], len(a) > 2
		default:
			own = append(own, a)
			continue
		}
		f, dest := ownFlag(name, short), &own
		if f == nil {
			if f = global(name, short); f != nil {
				dest = &globals
			}
		}
		*dest = append(*dest, a)
		if f != nil && takesValue(f) && !inline && i+1 < len(args) {
			i++
			*dest = append(*dest, args[i])
		}
	}
	return globals, own
}

// localOnly commands act on this machine, so -S cannot redirect them. Rex
// takes -S with every server command: run and install ignore it, and the
// others act on the server it names when it is a socket of this machine.
func localOnly(cmd *rexCommand) bool { return cmd.path == "token" }

// applyGlobals puts the global flags of an invocation into effect.
func applyGlobals(cmd *rexCommand, in *invocation) error {
	serverChoice, explicitServer = "", false
	if in.set["server"] {
		if localOnly(cmd) {
			return fail(2, "-S selects a client connection, not a local administrative command")
		}
		// -S does not change which servers the hosts and home commands
		// talk to.
		if group, _, _ := strings.Cut(cmd.path, " "); group != "hosts" && group != "home" {
			value := in.str("server")
			if !transport.IsLabel(value) {
				if _, err := transport.Parse(value); err != nil {
					return usage(cmd, "%v", err)
				}
			}
			serverChoice, explicitServer = value, true
		}
	}
	if in.set["client"] {
		if err := os.Setenv("REX_CLIENT", in.str("client")); err != nil {
			return err
		}
	}
	autostart = in.on("autostart")
	d, err := time.ParseDuration(in.str("timeout"))
	if err != nil {
		return errors.New("invalid --timeout")
	}
	requestTimeout = d
	return nil
}
