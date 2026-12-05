package cli

import (
	"path/filepath"
	"strings"
)

// OpenHelperName is the name under which the binary acts as "openrex open",
// for $BROWSER, which some programs require to be a single program name.
const OpenHelperName = "openrex-open"

// OpenHelperArgs turns the arguments of a binary started as openrex-open
// into those of "openrex open". Every argument is a URL or file, flags
// included, except a lone --help or -h.
func OpenHelperArgs(argv0 string, args []string) []string {
	name := strings.TrimSuffix(filepath.Base(argv0), ".exe")
	if name != OpenHelperName {
		return args
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		return []string{"open", "--help"}
	}
	if len(args) == 0 {
		return []string{"open"}
	}
	return append([]string{"open", "--"}, args...)
}
