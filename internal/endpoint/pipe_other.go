//go:build !windows

package endpoint

import "errors"

func pipeName() (string, error) { return "", errors.New("named pipes are Windows-only") }
