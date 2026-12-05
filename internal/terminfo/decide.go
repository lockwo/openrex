package terminfo

import (
	"fmt"
	"os"
	"runtime"
)

// Decision is the TERM a new terminal is given, and why.
type Decision struct {
	Term, Reason string
	// Mode is REX_TERM as it was found, "" when unset.
	Mode string
	// Entry is the entry's file, "" when no database has it. Searched
	// lists the databases looked in.
	Entry    string
	Searched []string
	// Guard is what ssh would do with the name. It is examined only when
	// the entry is installed.
	Guard *Guard
	// AutoTerm and AutoReason are what the automatic rule decides, which
	// REX_TERM overrides.
	AutoTerm, AutoReason string
}

// Decide applies Rex's rule for the environment this process runs in:
// REX_TERM names the entry when set to anything but "auto", and otherwise
// a terminal claims xterm-rex where the entry is installed and ssh would
// not carry the name to a host without it.
func Decide() Decision {
	d := Decision{Mode: os.Getenv("REX_TERM")}
	d.AutoTerm, d.AutoReason = d.automatic()
	d.Term, d.Reason = d.AutoTerm, d.AutoReason
	if d.Mode != "" && d.Mode != "auto" {
		if err := validateName(d.Mode); err != nil {
			d.Term, d.Reason = Fallback, fmt.Sprintf("%s is not a usable entry name: %s", "REX_TERM", err)
		} else {
			d.Term, d.Reason = d.Mode, "REX_TERM names this entry"
		}
	}
	return d
}

func (d *Decision) automatic() (string, string) {
	if runtime.GOOS == "windows" {
		return Fallback, "a Windows child talks to ConPTY, whose capabilities are not the emulator's"
	}
	home, _ := os.UserHomeDir()
	d.Entry, d.Searched = lookup(home, os.Getenv)
	if d.Entry == "" {
		return Fallback, fmt.Sprintf("the %s entry is not installed on this host", Name)
	}
	g := probeGuard()
	d.Guard = &g
	switch {
	case g.Satisfied():
		return Name, fmt.Sprintf("the entry is installed and the ssh guard is %s", g)
	case g.State == "ssh-too-old":
		return Fallback, "this ssh client is too old to obey the guard"
	}
	return Fallback, "ssh would carry the name to hosts that lack the entry"
}

// EntryHomeOnly reports whether the entry is found only under the account's
// home directory, which programs run through sudo and su do not search.
// macOS's sudo keeps HOME, so there it never matters.
func (d Decision) EntryHomeOnly() bool {
	if d.Entry == "" || runtime.GOOS == "darwin" {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil || !within(d.Entry, DefaultDir(home)) {
		return false
	}
	for _, dir := range defaultDirs {
		if IsInstalled(dir) {
			return false
		}
	}
	return true
}
