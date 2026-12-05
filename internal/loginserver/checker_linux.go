//go:build linux

package loginserver

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/pam"
)

// checkAccount decides whether an account may log in now: never with a
// shell that refuses logins, and otherwise as PAM's account stack says, or
// with --pam=false as /etc/shadow and /etc/nologin say.
func checkAccount(account string, usePAM bool, service string) error {
	shell := loginShell(account)
	if refusingShell(shell) {
		return &UnavailableError{Account: account}
	}
	if !usePAM {
		return checkShadow(account, shell)
	}
	h, err := pam.Start(service, account)
	if err != nil {
		return err
	}
	_ = h.SetItem(pam.TTY, sessionTTY)
	err = h.AccountManagement()
	h.Messages()
	if endErr := h.End(); err == nil && endErr != nil {
		return endErr
	}
	if err != nil {
		var pe *pam.Error
		if errors.As(err, &pe) {
			return &UnavailableError{Account: account, Reason: pe.Text}
		}
		return err
	}
	return nil
}

// checkShadow is the account check without PAM.
func checkShadow(account, shell string) error {
	if refusingShell(shell) {
		return &UnavailableError{Account: account}
	}
	if _, err := os.Stat("/etc/nologin"); err == nil && account != "root" {
		return &UnavailableError{Account: account, Reason: "/etc/nologin exists"}
	}
	f, err := os.Open("/etc/shadow")
	if err != nil {
		return nil
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Split(s.Text(), ":")
		if len(fields) < 8 || fields[0] != account {
			continue
		}
		if strings.HasPrefix(fields[1], "!") {
			return &UnavailableError{Account: account, Reason: "the account is locked"}
		}
		if days, err := strconv.ParseInt(fields[7], 10, 64); err == nil && days >= 0 && time.Now().Unix()/86400 >= days {
			return &UnavailableError{Account: account, Reason: "the account has expired"}
		}
		return nil
	}
	return nil
}
