//go:build !(darwin && cgo) && !linux && !freebsd

package machineid

// platformID is unknown here, so no state directory is claimed.
func platformID() string { return "" }
