//go:build pprof

package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
)

// A build with -tags pprof serves net/http/pprof on the Unix socket that
// OPENREX_PPROF_SOCKET names, for tests/soak. Release builds leave it out.
// The variable is removed before anything starts, so the server's terminals
// and the commands they run never inherit it.
func init() {
	path := os.Getenv("OPENREX_PPROF_SOCKET")
	if path == "" {
		return
	}
	_ = os.Unsetenv("OPENREX_PPROF_SOCKET")
	l, err := net.Listen("unix", path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pprof:", err)
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	go func() { _ = http.Serve(l, mux) }()
}
