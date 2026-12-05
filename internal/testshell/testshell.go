// Package testshell keeps the shells that tests start inside a temporary
// directory. On macOS a terminal starts the account's shell through
// login(1), which resets HOME, so zsh reads its startup files from ZDOTDIR.
// Isolate points ZDOTDIR at files that put a directory of stubs first on
// PATH: a test never finds a real coding agent or editor.
package testshell

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Guarded are the programs a test's terminal must never start for real.
var Guarded = strings.Fields("claude codex copilot crush gemini opencode pi vibe amp cursor-agent agent aider goose cline qwen kimi nvim vim vi view emacs nano micro hx helix code cursor zed lazygit htop ssh mosh tmux screen")

// Isolate prepares dir and sets ZDOTDIR and PATH for the rest of the
// process. It fails when the account's shell would still find a guarded
// program outside dir.
func Isolate(dir string) error {
	bin, zdot := filepath.Join(dir, "bin"), filepath.Join(dir, "zdot")
	for _, d := range []string{bin, zdot} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	for _, n := range Guarded {
		stub := fmt.Sprintf("#!/bin/sh\necho %q >&2\nexit 127\n", n+" is not available to tests")
		if err := os.WriteFile(filepath.Join(bin, n), []byte(stub), 0o755); err != nil {
			return err
		}
	}
	path := fmt.Sprintf("PATH=%q:\"$PATH\"; export PATH\n", bin)
	for name, content := range map[string]string{".zshenv": path, ".zprofile": path, ".zshrc": path + "PS1='%# '\n"} {
		if err := os.WriteFile(filepath.Join(zdot, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	os.Setenv("ZDOTDIR", zdot)
	os.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if runtime.GOOS == "windows" {
		return nil
	}
	shell := accountShell()
	if runtime.GOOS == "darwin" && filepath.Base(shell) != "zsh" {
		return fmt.Errorf("the account's shell, %s, reads the account's own startup files under login(1); these tests need zsh", shell)
	}
	script := "for n in " + strings.Join(Guarded, " ") + `; do command -v "$n" || echo "missing $n"; done`
	cmd := exec.Command(shell, "-lic", script)
	out, _ := cmd.Output()
	var outside []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if !strings.HasPrefix(l, bin+"/") {
			outside = append(outside, l)
		}
	}
	if len(outside) > 0 {
		return fmt.Errorf("a terminal's shell would find programs outside the test: %s", strings.Join(outside, ", "))
	}
	return nil
}

func accountShell() string {
	if runtime.GOOS == "darwin" {
		if u, err := user.Current(); err == nil {
			out, _ := exec.Command("/usr/bin/dscl", ".", "-read", "/Users/"+u.Username, "UserShell").Output()
			if v, ok := bytes.CutPrefix(bytes.TrimSpace(out), []byte("UserShell:")); ok {
				return strings.TrimSpace(string(v))
			}
		}
	} else if b, err := os.ReadFile("/etc/passwd"); err == nil {
		uid := strconv.Itoa(os.Getuid())
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Split(l, ":"); len(f) == 7 && f[2] == uid {
				return f[6]
			}
		}
	}
	return "/bin/sh"
}

// Main runs a package's tests with Isolate in effect.
func Main(run func() int) {
	dir, err := os.MkdirTemp("", "openrex-testshell-")
	if err == nil {
		err = Isolate(dir)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "testshell:", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := run()
	os.RemoveAll(dir)
	os.Exit(code)
}
