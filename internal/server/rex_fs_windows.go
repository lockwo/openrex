package server

import (
	"os"

	"golang.org/x/sys/windows"
)

// freeBytes reports the room the caller has on dir's volume.
func freeBytes(dir string) (uint64, bool) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, false
	}
	var free uint64
	if windows.GetDiskFreeSpaceEx(p, &free, nil, nil) != nil {
		return 0, false
	}
	return free, true
}

// fileIdentity is empty: Windows reports no file ID through os.FileInfo.
func fileIdentity(os.FileInfo) string { return "" }
