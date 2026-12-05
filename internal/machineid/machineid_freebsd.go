package machineid

import "syscall"

// platformID is the host UUID the kernel reports.
func platformID() string {
	id, _ := syscall.Sysctl("kern.hostuuid")
	return id
}
