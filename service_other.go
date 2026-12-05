//go:build !windows

package main

import "github.com/lockwo/openrex/internal/cli"

// runAsService reports false: only Windows has the Service Control Manager.
func runAsService(cli.ServeOptions) (bool, error) { return false, nil }
