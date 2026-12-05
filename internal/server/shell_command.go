package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// commandKind is the kind of shell a command runs through, which picks the
// script that starts it. Rex knows a shell by its name, or else asks it.
func commandKind(shell string) string {
	switch base := filepath.Base(shell); base {
	case "bash", "zsh", "fish", "ksh", "mksh", "dash", "yash", "nu":
		return base
	case "oksh", "pdksh":
		return "pdksh"
	case "sh", "ash":
		return "sh"
	}
	return askedKind(shell)
}

// shellKindProbe makes a shell say which it is through the variables each
// kind sets. One that says nothing, or fails, starts no command.
const shellKindProbe = `echo "rex-""shell f=$FISH_VERSION z=$ZSH_VERSION b=$BASH_VERSION k=$KSH_VERSION y=$YASH_VERSION"`

// kindsAsked remembers each shell's answer as the file is on disk. Rex asks
// again soon after a shell that did not answer.
var kindsAsked = struct {
	sync.Mutex
	m map[string]askedAnswer
}{m: map[string]askedAnswer{}}

type askedAnswer struct {
	kind  string
	until time.Time // zero for an answer that lasts
}

func fileKey(path string) (string, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", false
	}
	return fmt.Sprint(path, "\x00", fi.Size(), "\x00", fi.ModTime().UnixNano()), true
}

func askedKind(shell string) string {
	key, ok := fileKey(shell)
	if !ok {
		return ""
	}
	kindsAsked.Lock()
	defer kindsAsked.Unlock()
	if a, ok := kindsAsked.m[key]; ok && (a.until.IsZero() || time.Now().Before(a.until)) {
		return a.kind
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, shell, "-c", shellKindProbe).Output()
	kind := ""
	for line := range strings.SplitSeq(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "rex-shell "); ok {
			kind = probedKind(rest)
			break
		}
	}
	a := askedAnswer{kind: kind}
	if kind == "" {
		a.until = time.Now().Add(2 * time.Second)
	}
	kindsAsked.m[key] = a
	return kind
}

// probedKind reads "f=... z=... b=... k=... y=...", whose values can hold
// spaces, as the first kind with a version.
func probedKind(s string) string {
	fields := []struct{ mark, kind string }{{"f=", "fish"}, {" z=", "zsh"}, {" b=", "bash"}, {" k=", "ksh"}, {" y=", "yash"}}
	for i, f := range fields {
		rest, ok := strings.CutPrefix(s, f.mark)
		if i > 0 {
			_, rest, ok = strings.Cut(s, f.mark)
		}
		if !ok {
			return ""
		}
		v := rest
		if i+1 < len(fields) {
			v, _, _ = strings.Cut(rest, fields[i+1].mark)
		}
		if v != "" {
			return f.kind
		}
	}
	return ""
}

// nuRunsCommands checks, as Rex does once for each nushell, that it starts
// a program with its words unchanged.
func nuRunsCommands(shell string) bool {
	key, ok := fileKey(shell)
	if !ok {
		return false
	}
	key = "nu\x00" + key
	kindsAsked.Lock()
	defer kindsAsked.Unlock()
	if a, ok := kindsAsked.m[key]; ok {
		return a.kind == "nu"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, shell, "--no-config-file", "--no-std-lib", "--commands", nuCommand,
		"--", "/bin/echo", "rex-nu-probe", "*").Output()
	a := askedAnswer{}
	if err == nil && string(bytes.TrimRight(out, "\n")) == "rex-nu-probe *" {
		a.kind = "nu"
	}
	kindsAsked.m[key] = a
	return a.kind == "nu"
}

// shellCommandArgv runs argv through shell, of its kind, as Rex does: the
// kind's script and $0, then the command's words. A shell of no kind Rex
// knows starts no command: it runs alone (nil).
func shellCommandArgv(shell string, login, interactive bool, argv []string) []string {
	kind := commandKind(shell)
	if kind == "nu" {
		if !nuRunsCommands(shell) {
			return nil
		}
		out := []string{shell}
		if login || interactive {
			out = append(out, "--login")
		}
		return append(append(out, "--commands", nuCommand, "--"), argv...)
	}
	script, name, monitor := "", "rex-run", false
	switch kind {
	case "bash", "yash":
		script = bashCommand
	case "zsh":
		script = zshCommand
	case "fish":
		script, name = fishCommand, "--"
	case "ksh":
		script = kshCommand
	case "pdksh":
		script = pdkshCommand
	case "mksh":
		script = mkshCommand
	case "sh":
		script = shCommand
	case "dash":
		script = dashCommand
	default:
		return nil
	}
	if interactive {
		switch kind {
		case "bash":
			script, monitor = bashInteractiveCommand, true
		case "zsh":
			script, monitor = zshInteractiveCommand, true
		case "fish":
			script = fishInteractiveCommand
		}
	}
	flags := "-"
	if interactive {
		flags += "i"
	}
	if login {
		flags += "l"
	}
	out := []string{shell}
	if monitor {
		out = append(out, "+m")
	}
	return append(append(out, flags+"c", script, name), argv...)
}

// binDir is the directory of the server's binary, which every terminal
// finds on PATH, and startPath the PATH the server started with, before
// it put binDir in front of its own. Both are set once, before any
// terminal starts.
var binDir, startPath struct {
	value string
	set   bool
}

// SetBinDir records the directory of the server's binary and the PATH the
// server started with, so terminals get that PATH with the directory found
// first, as Rex's do.
func SetBinDir(dir, path string, pathSet bool) {
	binDir.value, binDir.set = dir, dir != ""
	startPath.value, startPath.set = path, pathSet
}

// basePath is the PATH the block's variables give a terminal before Rex
// makes sure it holds binDir: the block's own, or the server's. A nil
// value unsets it.
func basePath(extra map[string]*string) (string, bool) {
	if v, ok := extra["PATH"]; ok {
		if v == nil {
			return "", false
		}
		return *v, true
	}
	if binDir.set {
		return startPath.value, startPath.set
	}
	return os.LookupEnv("PATH")
}

// terminalPath is the PATH a terminal with the block's variables gets,
// where Rex looks a bare program name up: basePath, with binDir in front
// unless one of its entries already names that directory.
func terminalPath(extra map[string]*string) (string, bool) {
	path, set := basePath(extra)
	switch {
	case !binDir.set:
		return path, set
	case !set:
		return binDir.value, true
	case pathHolds(path, binDir.value):
		return path, true
	}
	return binDir.value + string(filepath.ListSeparator) + path, true
}

// pathHolds reports whether an entry of path names dir, written any way.
func pathHolds(path, dir string) bool {
	want, err := os.Stat(dir)
	for _, e := range filepath.SplitList(path) {
		if e == "" {
			continue
		}
		if filepath.Clean(e) == filepath.Clean(dir) {
			return true
		}
		if fi, serr := os.Stat(e); err == nil && serr == nil && os.SameFile(fi, want) {
			return true
		}
	}
	return false
}

// lookPath finds a program named without a slash in path, as Rex does
// before it starts a terminal. A name with a slash is used as it is, and on
// Windows so is one with a backslash or a drive, such as COMSPEC's
// C:\Windows\system32\cmd.exe. Windows marks no file executable: there a
// name is found with one of PATHEXT's extensions.
func lookPath(name, path string) (string, error) {
	windows := runtime.GOOS == "windows"
	if strings.Contains(name, "/") || windows && (strings.Contains(name, `\`) || filepath.VolumeName(name) != "") {
		return name, nil
	}
	exts := []string{""}
	if windows {
		exts = pathExts(name)
	}
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			dir = "."
		}
		for _, ext := range exts {
			p := filepath.Join(dir, name+ext)
			if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && (windows || fi.Mode().Perm()&0o111 != 0) {
				return p, nil
			}
		}
	}
	return "", &fault{400, fmt.Sprintf("executable %q not found in PATH %q", name, path)}
}

// pathExts are the extensions Windows tries on a program name: none when
// the name already ends in one of PATHEXT's, else each of them in order.
func pathExts(name string) []string {
	list := os.Getenv("PATHEXT")
	if list == "" {
		list = ".COM;.EXE;.BAT;.CMD"
	}
	var exts []string
	for _, e := range strings.Split(strings.ToLower(list), ";") {
		if e == "" {
			continue
		}
		if e[0] != '.' {
			e = "." + e
		}
		if strings.EqualFold(filepath.Ext(name), e) {
			return []string{""}
		}
		exts = append(exts, e)
	}
	return exts
}

// startError is how Rex reports a program that could not start: macOS's
// Rex spawns with posix_spawn, and Linux's and FreeBSD's through Go's
// fork/exec.
func startError(name string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	op := "posix_spawn"
	if runtime.GOOS == "linux" || runtime.GOOS == "freebsd" {
		op = "fork/exec"
	}
	return &codedFault{500, "internal", fmt.Sprintf("creating terminal: %s %s: %v", op, name, err)}
}

// creatorError is an error of the terminal creator as Rex words it.
func creatorError(err error) error {
	msg := fmt.Sprintf("creating %q: %v", "com.superlogical.terminal.shell", err)
	var cf *codedFault
	if errors.As(err, &cf) {
		return &codedFault{cf.status, cf.code, msg}
	}
	code := 400
	var f *fault
	if errors.As(err, &f) {
		code = f.code
	}
	return &fault{code, msg}
}
