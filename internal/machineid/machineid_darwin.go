//go:build darwin && cgo

package machineid

/*
#include <time.h>
#include <unistd.h>

static int rex_host_uuid(unsigned char *id) {
	struct timespec wait = {0, 0};
	return gethostuuid(id, &wait);
}
*/
import "C"

import (
	"encoding/hex"
	"unsafe"
)

// platformID is the hardware UUID of the Mac.
func platformID() string {
	var id [16]byte
	if C.rex_host_uuid((*C.uchar)(unsafe.Pointer(&id[0]))) != 0 {
		return ""
	}
	return hex.EncodeToString(id[:])
}
