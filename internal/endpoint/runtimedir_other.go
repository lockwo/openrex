//go:build !(linux || freebsd)

package endpoint

// unusableRuntimeDir accepts any XDG_RUNTIME_DIR: only Linux and FreeBSD
// check it, as Rex does.
func unusableRuntimeDir(string) string { return "" }

// RuntimeFallback is always "" here.
func RuntimeFallback() string { return "" }
