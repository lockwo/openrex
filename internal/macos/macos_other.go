//go:build !(darwin && cgo)

package macos

import "errors"

// Preflight fails where macOS privacy decisions don't exist.
func Preflight([]string) ([]int, error) {
	return nil, errors.New("tcc: privacy decisions cannot be read here")
}

// ResponsiblePath is "" where macOS doesn't hold an app responsible.
func ResponsiblePath() string { return "" }

// ConsumeToken fails where sandbox extensions don't exist.
func ConsumeToken(string) error {
	return errors.New("sandboxext: sandbox extensions are not supported here")
}
