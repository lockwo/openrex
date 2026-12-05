// Package pam runs the account and session parts of a PAM policy for the
// login server: it never authenticates, because the login server has
// identified the caller before PAM runs. Linux-PAM is loaded at run time, so
// that a machine without libpam still runs every other command.
package pam

import (
	"fmt"
	"os"
	"path/filepath"
)

// Items of pam_set_item.
const (
	Service = 1
	User    = 2
	TTY     = 3
	RHost   = 4
	RUser   = 8
)

// Flags of pam_setcred.
const (
	EstablishCred = 0x2
	DeleteCred    = 0x4
)

// Error is a PAM call that failed: the call, its code and PAM's text for it.
type Error struct {
	Op   string
	Code int
	Text string
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: %s (code %d)", e.Op, e.Text, e.Code)
}

// PolicyDirs are where Linux-PAM looks for a service's policy, in order.
var PolicyDirs = []string{"/etc/pam.d", "/usr/lib/pam.d"}

// PolicyExists reports whether a policy file for service exists.
func PolicyExists(service string) bool {
	for _, dir := range PolicyDirs {
		if fi, err := os.Stat(filepath.Join(dir, service)); err == nil && !fi.IsDir() {
			return true
		}
	}
	return false
}
