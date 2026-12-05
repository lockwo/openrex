package server

import (
	"runtime"
	"runtime/debug"

	"github.com/lockwo/openrex/internal/buildinfo"
)

// APIRevision is the rex.control.v1 revision OpenRex serves.
const APIRevision = 31

// versionInfo answers server.version with Rex's fields, in Rex's order. The
// commit, build time and dirty flag come from the build's VCS stamp when it
// has one.
type versionInfo struct {
	RexVersion  string `json:"rex_version"`
	Platform    string `json:"platform"`
	Commit      string `json:"commit"`
	BuiltAt     string `json:"built_at"`
	Dirty       bool   `json:"dirty"`
	APIRevision int    `json:"api_revision"`
}

func serverVersion() versionInfo {
	v := versionInfo{RexVersion: buildinfo.Version(), Platform: runtime.GOOS + "_" + runtime.GOARCH, APIRevision: APIRevision}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				v.Commit = s.Value
			case "vcs.time":
				v.BuiltAt = s.Value
			case "vcs.modified":
				v.Dirty = s.Value == "true"
			}
		}
	}
	if v.BuiltAt == "" {
		// Rex's built_at is a time.Time, and its CLI refuses an empty string;
		// a build without a VCS stamp reports the zero time, as Rex would.
		v.BuiltAt = "0001-01-01T00:00:00Z"
	}
	return v
}
