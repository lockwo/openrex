//go:build !darwin && !freebsd && !linux && !windows

package procinfo

import "errors"

func watchExit(int, func()) error { return errors.ErrUnsupported }
