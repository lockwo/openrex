//go:build !windows

package cli

import "context"

// installWindowsService needs the Service Control Manager.
func installWindowsService(context.Context, *invocation, string) (installPlan, error) {
	return installPlan{Platform: "windows"}, fail(1, "a Windows Service can be installed only on Windows")
}

func uninstallWindowsService(*installPlan) error { return nil }

func windowsServiceExists() bool { return false }
