package main

import (
	"context"
	"log/slog"

	"github.com/lockwo/openrex/internal/serverlog"
)

// watchHangup does nothing: Windows has no SIGHUP. The log size limit
// keeps a server's log in bounds instead.
func watchHangup(context.Context, *slog.Logger, string, *serverlog.Limited, func()) {}
