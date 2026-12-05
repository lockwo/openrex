//go:build !linux || !cgo

package pam

import "errors"

// Available reports why PAM cannot be used here.
func Available() error {
	return errors.New("this build of openrex has no PAM support (it needs Linux and cgo)")
}

// Handle is one PAM transaction. Start always fails here.
type Handle struct{}

func Start(service, user string) (*Handle, error) { return nil, Available() }

func (h *Handle) SetItem(int, string) error { return Available() }
func (h *Handle) AccountManagement() error  { return Available() }
func (h *Handle) SetCredentials() error     { return Available() }
func (h *Handle) DeleteCredentials() error  { return Available() }
func (h *Handle) OpenSession() error        { return Available() }
func (h *Handle) CloseSession() error       { return Available() }
func (h *Handle) Environment() []string     { return nil }
func (h *Handle) Messages() []string        { return nil }
func (h *Handle) End() error                { return nil }
