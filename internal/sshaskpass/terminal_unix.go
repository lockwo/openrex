//go:build !windows

package sshaskpass

import (
	"os"

	"github.com/charmbracelet/x/termios"
	"golang.org/x/term"
)

func hideInput() (func(), error) {
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	if err := termios.SetTermios(fd, 0, 0, nil, nil, nil, nil, map[termios.L]bool{termios.ECHO: false}); err != nil {
		return nil, err
	}
	return func() { _ = term.Restore(fd, state) }, nil
}
