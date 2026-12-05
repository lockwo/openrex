package loginserver

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// UnavailableError refuses an account that may not log in now: its shell
// refuses logins, PAM's account checks refuse it, or its shadow entry is
// locked or expired.
type UnavailableError struct {
	Account string
	Reason  string
}

func (e *UnavailableError) Error() string {
	if e.Reason == "" {
		return "account " + e.Account + " is not available for login"
	}
	return "account " + e.Account + " is not available for login: " + e.Reason
}

// loginShell is the account's shell from the password database, or
// /bin/sh when it names none.
func loginShell(account string) string {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return "/bin/sh"
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Split(s.Text(), ":")
		if len(fields) >= 7 && fields[0] == account {
			if fields[6] == "" {
				return "/bin/sh"
			}
			return fields[6]
		}
	}
	return "/bin/sh"
}

// refusingShell reports whether a shell exists only to refuse logins.
func refusingShell(shell string) bool {
	switch filepath.Base(shell) {
	case "nologin", "false":
		return true
	}
	return false
}
