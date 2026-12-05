//go:build !windows

package cli

import "errors"

var errNoRegistry = errors.New("the Windows Run key exists only on Windows")

func setRunKey(string) error      { return errNoRegistry }
func deleteRunKey() (bool, error) { return false, errNoRegistry }
