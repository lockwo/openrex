//go:build !darwin

package server

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// loginStart starts a direct command that login is not false for. Linux and
// BSD login(1) only start a program for another account when run as root,
// so Rex starts it directly with a login-style argv[0], such as -sleep, and
// closes its block on a quick success like any command. Windows has no
// login(1) and starts it as it is.
func loginStart(program string, args []string) (argv []string, path string, viaLogin bool) {
	if runtime.GOOS == "windows" {
		return append([]string{program}, args...), "", true
	}
	return append([]string{"-" + filepath.Base(program)}, args...), program, false
}

// shellCommand starts a terminal's shell directly, named name, which
// starts with - for a login shell.
func shellCommand(shell, name string, args []string) (argv []string, program string) {
	return append([]string{name}, args...), shell
}

// passwdShell is the account's shell from /etc/passwd.
var passwdShell = sync.OnceValue(func() string {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return ""
	}
	defer f.Close()
	uid := strconv.Itoa(os.Getuid())
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) == 7 && fields[2] == uid && filepath.IsAbs(fields[6]) {
			return fields[6]
		}
	}
	return ""
})
