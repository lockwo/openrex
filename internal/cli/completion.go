package cli

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

func completionScript(shell, short, long string, gen func(io.StringWriter)) *rexCommand {
	return &rexCommand{path: "completion " + shell, use: shell, short: short, long: long, offline: true, args: noArgs,
		run: func(_ context.Context, _ *client, in *invocation) (int, error) {
			var b strings.Builder
			gen(&b)
			_, err := io.WriteString(in.out, b.String())
			return 0, err
		}}
}

func init() {
	rexCommands = append(rexCommands,
		group("completion", "Generate shell completion", "Generate shell completion scripts for Rex."),
		completionScript("bash", "Generate Bash completion", "Print a Bash completion script. Load it with source <(openrex completion bash), or save it in a bash-completion directory.",
			func(b io.StringWriter) { genBashComp(b, "openrex", true) }),
		completionScript("zsh", "Generate Zsh completion", `Print a Zsh completion script. Install it with openrex completion zsh > "${fpath[1]}/_rex".`,
			func(b io.StringWriter) { genZshComp(b, "openrex", true) }),
		completionScript("fish", "Generate Fish completion", "Print a Fish completion script. Install it with openrex completion fish > ~/.config/fish/completions/openrex.fish.",
			func(b io.StringWriter) { genFishComp(b, "openrex", true) }),
		completionScript("powershell", "Generate PowerShell completion", "Print a PowerShell completion script. Add it to your PowerShell profile.",
			func(b io.StringWriter) { genPowerShellComp(b, "openrex", true) }),
		completionScript("nu", "Generate Nushell completion", "Print a Nushell completion script. Add it to your config.nu.",
			func(b io.StringWriter) { writeString(b, nuCompletion) }),
		&rexCommand{path: ShellCompRequestCmd, use: ShellCompRequestCmd + " [command-line]", aliases: []string{ShellCompNoDescRequestCmd}, hidden: true, offline: true,
			short: "Request shell completion choices for the specified command-line", run: nil},
	)
}

// nuCompletion asks openrex __complete for candidates, as the other shells'
// scripts do, and hands Nushell records of value and description.
const nuCompletion = `# Add this to config.nu to complete OpenRex commands.
let openrex_completer = {|place|
    # Nushell 0.116 and later pass a record that keeps the words in
    # place.command. Earlier releases pass the word list itself.
    let spans = if ($place | describe | str starts-with "list") {
        $place
    } else {
        $place.command
    }

    if (($spans | is-empty) or $spans.0 != "openrex") {
        null
    } else {
        # The final span is the word being completed, empty after a space,
        # which is what __complete expects.
        let args = ($spans | skip 1)
        let result = (^openrex __complete ...$args | complete)
        let lines = ($result.stdout | lines)
        let directive = ($lines | last | str replace ':' '' | into int)

        # Bit 1 reports an error. The last line is the directive itself.
        if ($directive bit-and 1) != 0 {
            []
        } else {
            $lines
            | drop 1
            | each {|line|
                let fields = ($line | split row "\t")
                {
                    value: ($fields | first)
                    description: ($fields | get -o 1 | default "")
                }
            }
        }
    }
}

$env.config.completions.external = {
    enable: true
    completer: $openrex_completer
}
`

var directiveNames = []string{"ShellCompDirectiveError", "ShellCompDirectiveNoSpace", "ShellCompDirectiveNoFileComp", "ShellCompDirectiveFilterFileExt", "ShellCompDirectiveFilterDirs", "ShellCompDirectiveKeepOrder"}

func directiveName(d int) string {
	if d == 0 {
		return "ShellCompDirectiveDefault"
	}
	var names []string
	for i, n := range directiveNames {
		if d&(1<<i) != 0 {
			names = append(names, n)
		}
	}
	return strings.Join(names, ", ")
}

// takesValue reports whether a flag consumes the next word.
func (f *flagSpec) takesValue() bool { return f.typ != boolFlag && f.typ != countFlag }

// quotedUsage is a flag's usage as pflag holds it, with the value name in
// backquotes, which completion descriptions show.
func (f *flagSpec) quotedUsage() string {
	if f.varname == "" || strings.ToUpper(f.varname) != f.varname {
		return f.usage
	}
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(f.varname) + `\b`)
	if loc := re.FindStringIndex(f.usage); loc != nil {
		return f.usage[:loc[0]] + "`" + f.varname + "`" + f.usage[loc[1]:]
	}
	return f.usage
}

// complete answers __complete: the candidates for the last word of args,
// one per line, then the directive, the protocol Cobra's scripts speak.
func complete(args []string, descriptions bool, out, stderr io.Writer) int {
	if len(args) == 0 {
		args = []string{""}
	}
	words, toComplete := args[:len(args)-1], args[len(args)-1]
	cmd, set, positional, dashed := rootCommand, map[string]bool{}, false, false
	var pending *flagSpec // a flag still waiting for its value
	for _, w := range words {
		switch {
		case pending != nil:
			pending = nil
		case dashed:
		case w == "--":
			dashed = true
		case strings.HasPrefix(w, "--") && len(w) > 2:
			name, _, inline := strings.Cut(w[2:], "=")
			if f := cmd.lookup(name); f != nil {
				set[f.name] = true
				if f.takesValue() && !inline {
					pending = f
				}
			}
		case strings.HasPrefix(w, "-") && len(w) > 1:
			shorts := w[1:]
			for i := range len(shorts) {
				f := cmd.lookupShort(shorts[i : i+1])
				if f == nil {
					break
				}
				set[f.name] = true
				if f.takesValue() {
					if i == len(shorts)-1 {
						pending = f
					}
					break
				}
			}
		default:
			if !positional {
				if next, _ := findChild(cmd, w); next != nil {
					cmd = next
					continue
				}
			}
			positional = true
		}
	}
	var candidates []string
	directive := ShellCompDirectiveDefault
	add := func(name, desc string) {
		if descriptions && desc != "" {
			name += "\t" + strings.SplitN(desc, "\n", 2)[0]
		}
		candidates = append(candidates, name)
	}
	switch {
	case pending != nil || dashed:
	case strings.HasPrefix(toComplete, "-") && !strings.Contains(toComplete, "="):
		directive = ShellCompDirectiveNoFileComp
		flags := slices.Clone(globalFlags)
		slices.SortFunc(flags, func(a, b flagSpec) int { return strings.Compare(a.name, b.name) })
		local := append(slices.Clone(cmd.flags), helpFlag(cmd))
		if cmd == rootCommand {
			flags, local = nil, append(flags, local...)
		}
		for _, f := range append(flags, local...) {
			if f.hidden || set[f.name] && f.typ != arrayFlag {
				continue
			}
			if strings.HasPrefix("--"+f.name, toComplete) {
				add("--"+f.name, f.quotedUsage())
			}
			if f.short != "" && strings.HasPrefix("-"+f.short, toComplete) {
				add("-"+f.short, f.quotedUsage())
			}
		}
	case strings.HasPrefix(toComplete, "-"):
	case !positional && len(cmd.children()) > 0:
		directive = ShellCompDirectiveNoFileComp
		kids := cmd.children()
		if cmd == rootCommand {
			// Cobra adds its help command last.
			if i := slices.IndexFunc(kids, func(k *rexCommand) bool { return k.path == "help" }); i >= 0 {
				kids = append(append(kids[:i:i], kids[i+1:]...), kids[i])
			}
		}
		for _, k := range kids {
			if name := lastWord(k.path); strings.HasPrefix(name, toComplete) {
				add(name, k.short)
			}
		}
	}
	for _, c := range candidates {
		fmt.Fprintln(out, c)
	}
	fmt.Fprintf(out, ":%d\n", directive)
	fmt.Fprintf(stderr, "Completion ended with directive: %s\n", directiveName(directive))
	return 0
}

// findChild finds the subcommand of cmd named word, or by an alias.
func findChild(cmd *rexCommand, word string) (*rexCommand, bool) {
	for _, c := range rexCommands {
		if c.path != "" && parentPath(c.path) == cmd.path && slices.Contains(c.names(), word) {
			return c, true
		}
	}
	return nil, false
}
