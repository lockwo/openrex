// Package terminfo carries Rex's terminal type, xterm-rex: its terminfo
// source and compiled entry, where programs look for it, and the rule that
// decides which TERM a new terminal is given.
//
// The entry's capabilities are Ghostty's own entry (src/terminfo/ghostty.zig
// at commit 36ec90a07fcb58e3033296c06c82438bf30d2e42) plus the Rex-only Pst
// capability. Ghostty is MIT licensed; its notice is in LICENSE-ghostty.
package terminfo

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

//go:generate sh -c "d=$(mktemp -d) && tic -x -o \"$d\" xterm-rex.terminfo && cp \"$d/78/xterm-rex\" xterm-rex && rm -rf \"$d\""

// Name is the terminal type a Rex terminal claims where it is safe.
const Name = "xterm-rex"

// Fallback is the terminal type a terminal keeps everywhere else.
const Fallback = "xterm-256color"

// Source is the entry's terminfo source, as "terminfo show" prints it.
//
//go:embed xterm-rex.terminfo
var Source []byte

// compiled is Source compiled by tic -x, the file programs read.
//
//go:embed xterm-rex
var compiled []byte

// defaultDirs are the system databases ncurses searches after the
// account's own.
var defaultDirs = []string{"/etc/terminfo", "/lib/terminfo", "/usr/share/terminfo", "/usr/lib/terminfo", "/usr/local/share/terminfo"}

// SystemDir is where "terminfo setup --system" installs the entry.
const SystemDir = "/usr/share/terminfo"

// DefaultDir is the account's own database, ~/.terminfo.
func DefaultDir(home string) string { return filepath.Join(home, ".terminfo") }

// entryFiles are the compiled entry's paths below a database: under both
// names, in both the letter and the hex directory layouts.
func entryFiles(dir string) []string {
	return []string{
		filepath.Join(dir, "x", Name), filepath.Join(dir, "78", Name),
		filepath.Join(dir, "r", "rex"), filepath.Join(dir, "72", "rex"),
	}
}

// IsInstalled reports whether dir holds this version of the entry.
func IsInstalled(dir string) bool {
	for _, f := range entryFiles(dir) {
		b, err := os.ReadFile(f)
		if err != nil || !bytes.Equal(b, compiled) {
			return false
		}
	}
	return true
}

// Install writes the compiled entry into the database dir.
func Install(dir string) error {
	for _, f := range entryFiles(dir) {
		if err := installEntry(f); err != nil {
			return fmt.Errorf("installing terminfo entry %s: %w", f, err)
		}
	}
	return nil
}

func installEntry(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(compiled); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// searchDirs lists the databases ncurses reads, in its order: the
// account's own, then TERMINFO_DIRS, where an empty element stands for
// the system databases, which otherwise come last.
func searchDirs(home string, getenv func(string) string) []string {
	var dirs []string
	seen := map[string]bool{}
	add := func(d ...string) {
		for _, x := range d {
			if !seen[x] {
				seen[x] = true
				dirs = append(dirs, x)
			}
		}
	}
	if home != "" {
		add(DefaultDir(home))
	}
	defaults := true
	if v := getenv("TERMINFO_DIRS"); v != "" {
		for _, d := range strings.Split(v, ":") {
			if d == "" {
				add(defaultDirs...)
				defaults = false
				continue
			}
			add(d)
		}
	}
	if defaults {
		add(defaultDirs...)
	}
	return dirs
}

// lookup finds the entry as ncurses would, returning its file and every
// database searched up to and including the one that has it.
func lookup(home string, getenv func(string) string) (string, []string) {
	var searched []string
	for _, d := range searchDirs(home, getenv) {
		searched = append(searched, d)
		for _, sub := range []string{"x", "78"} {
			p := filepath.Join(d, sub, Name)
			if _, err := os.Stat(p); err == nil {
				return p, searched
			}
		}
	}
	return "", searched
}

// validateName checks a REX_TERM value.
func validateName(name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("it is blank")
	}
	if len(name) > 64 {
		return fmt.Errorf("it is %d bytes, over the %d byte limit", len(name), 64)
	}
	if strings.Contains(name, "=") {
		return fmt.Errorf("it contains an equals sign")
	}
	for _, r := range name {
		if unicode.IsSpace(r) {
			return fmt.Errorf("it contains whitespace")
		}
		if unicode.IsControl(r) {
			return fmt.Errorf("it contains a control character")
		}
	}
	return nil
}
