package server

import (
	"os"
	"path/filepath"

	"github.com/lockwo/openrex/internal/statelayout"
)

// AdoptLegacySessions moves the sessions that OpenRex 1.0.1 saved at the
// top of the state directory into dir, the session directory of the
// server that starts, unless dir already holds a layout. The caller holds
// dir's server lock.
func AdoptLegacySessions(state, dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, statelayout.Layout)); err == nil {
		return nil
	}
	_, err := statelayout.EachLegacy(state, func(name string) error {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return os.Rename(filepath.Join(state, name), filepath.Join(dir, name))
	})
	return err
}
