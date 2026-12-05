// Package clicolor styles the command line's errors and help pages as Rex
// does: red "Error:", bold headings and cyan names, when color is on.
package clicolor

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// Mode is the --color setting of this invocation: auto, always or never.
// The command line parser sets it as it reads the flag, so a bad command
// line is styled by the flags read before the error.
var Mode = "auto"

const (
	bold = "\x1b[1m"
	red  = "\x1b[1;31m"
	cyan = "\x1b[36m"
	off  = "\x1b[0m"
)

// Enabled reports whether text written to w is styled: always or never as
// Mode says, and otherwise when w is a terminal and NO_COLOR is unset or
// empty.
func Enabled(w io.Writer) bool {
	switch Mode {
	case "always":
		return true
	case "never":
		return false
	}
	return os.Getenv("NO_COLOR") == "" && IsTerminal(w)
}

// IsTerminal reports whether w is a terminal.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// Bold returns s in bold when on.
func Bold(s string, on bool) string { return wrap(bold, s, on) }

// Cyan returns s in cyan when on.
func Cyan(s string, on bool) string { return wrap(cyan, s, on) }

func wrap(style, s string, on bool) string {
	if !on {
		return s
	}
	return style + s + off
}

// Error writes "Error: " and err on a line of w.
func Error(w io.Writer, err any) {
	fmt.Fprintln(w, wrap(red, "Error:", Enabled(w)), err)
}

// Trailer writes the usage trailer of a bad command line: the usage line
// of the command and how to get its help.
func Trailer(w io.Writer, useLine, command string) {
	on := Enabled(w)
	fmt.Fprintf(w, "\n%s\n  %s\n\nRun %s for more information.\n", Bold("Usage:", on), useLine, Cyan(`"`+command+` --help"`, on))
}
