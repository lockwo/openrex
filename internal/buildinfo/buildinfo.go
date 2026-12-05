// Package buildinfo reports this build's version.
package buildinfo

import (
	"runtime/debug"
	"strings"
)

// version, when set at link time (-ldflags -X
// github.com/lockwo/openrex/internal/buildinfo.version=...), is the version
// release builds report, without a leading v.
var version string

// Version is this build's version, as version and server status print it
// and as terminals see it in TERM_PROGRAM_VERSION.
func Version() string {
	if version != "" {
		return version
	}
	// A tagged release. Untagged builds carry a pseudo-version such as
	// v0.0.0-20261206075501-9cdcf2702157+dirty.
	if info, ok := debug.ReadBuildInfo(); ok {
		v := info.Main.Version
		if v != "" && v != "(devel)" && !strings.Contains(v, "+") && strings.Count(v, "-") < 2 {
			return strings.TrimPrefix(v, "v")
		}
	}
	return "development"
}
