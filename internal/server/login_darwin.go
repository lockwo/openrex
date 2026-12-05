package server

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
)

// loginStart starts program with args through login(1), as Rex does for a
// direct command unless login is false. macOS login(1) runs a program for
// the account that is already logged in without asking for a password;
// bash then gives the program a login-style argv[0], such as -sleep.
func loginStart(program string, args []string) (argv []string, path string, viaLogin bool) {
	return loginNamed("-"+filepath.Base(program), append([]string{program}, args...)), "", true
}

// loginNamed starts argv through login(1) with name as its argv[0].
func loginNamed(name string, argv []string) []string {
	u, err := user.Current()
	if err != nil {
		return argv
	}
	if _, err := os.Stat("/usr/bin/login"); err != nil {
		return argv
	}
	login := []string{"/usr/bin/login"}
	if hushLogin(u.HomeDir) {
		login = append(login, "-q")
	}
	return append(append(login, "-flp", u.Username, "/bin/bash", "--noprofile", "--norc", "-c", `name=$1; shift; exec -a "$name" -- "$@"`, "rex-login", name), argv...)
}

func hushLogin(home string) bool {
	_, err := os.Stat(filepath.Join(home, ".hushlogin"))
	return err == nil
}

// shellCommand starts a terminal's shell, as Rex does: through login(1),
// named name.
func shellCommand(shell, name string, args []string) (argv []string, program string) {
	return loginNamed(name, append([]string{shell}, args...)), ""
}

// passwdShell is the account's shell as Directory Services records it.
// Rex reads it with dscl and does not look at $SHELL.
var passwdShell = sync.OnceValue(func() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	out, err := exec.Command("/usr/bin/dscl", ".", "-read", "/Users/"+u.Username, "UserShell").Output()
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "UserShell:"); ok {
			if s := strings.TrimSpace(v); filepath.IsAbs(s) {
				return s
			}
		}
	}
	return ""
})
