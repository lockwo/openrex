//go:build darwin && cgo

package macos

/*
#cgo LDFLAGS: -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <errno.h>
#include <libproc.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

extern pid_t responsibility_get_pid_responsible_for_pid(pid_t);

typedef int (*rex_tcc_preflight_fn)(CFStringRef, CFDictionaryRef);

// TCCAccessPreflight lives in a private framework, so look it up rather
// than link it. It never makes macOS ask the person anything.
static int rex_tcc_preflight(const char *service, int *missing) {
	static rex_tcc_preflight_fn fn;
	static int looked;
	if (!looked) {
		void *h = dlopen("/System/Library/PrivateFrameworks/TCC.framework/TCC", RTLD_LAZY | RTLD_LOCAL);
		if (h) fn = (rex_tcc_preflight_fn)dlsym(h, "TCCAccessPreflight");
		looked = 1;
	}
	if (!fn) { *missing = 1; return -1; }
	CFStringRef s = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
	if (!s) return -1;
	int r = fn(s, NULL);
	CFRelease(s);
	return r;
}

static int rex_responsible_path(char *buf, int size) {
	pid_t pid = responsibility_get_pid_responsible_for_pid(getpid());
	if (pid <= 0) return 0;
	return proc_pidpath(pid, buf, (uint32_t)size);
}

typedef int64_t (*rex_sandbox_consume_fn)(const char *);

static int64_t rex_sandbox_extension_consume(const char *token, int *missing, int *err) {
	rex_sandbox_consume_fn fn = (rex_sandbox_consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
	if (!fn) { *missing = 1; return -1; }
	errno = 0;
	int64_t h = fn(token);
	*err = errno;
	return h;
}
*/
import "C"

import (
	"errors"
	"syscall"
	"unsafe"
)

// Preflight reads the TCC decision for each service, as it applies to this
// process: 0 granted, 1 denied, 2 not yet asked, anything else unknown.
func Preflight(services []string) ([]int, error) {
	out := make([]int, len(services))
	for i, s := range services {
		cs := C.CString(s)
		var missing C.int
		out[i] = int(C.rex_tcc_preflight(cs, &missing))
		C.free(unsafe.Pointer(cs))
		if missing != 0 {
			return nil, errors.New("tcc: TCCAccessPreflight is missing")
		}
	}
	return out, nil
}

// ResponsiblePath is the executable macOS holds responsible for this
// process, or "" when it can't tell.
func ResponsiblePath() string {
	buf := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
	n := C.rex_responsible_path((*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)))
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

// ConsumeToken gives this process, and every program it starts afterwards,
// the access a sandbox extension token grants.
func ConsumeToken(token string) error {
	cs := C.CString(token)
	defer C.free(unsafe.Pointer(cs))
	var missing, errno C.int
	if C.rex_sandbox_extension_consume(cs, &missing, &errno) >= 0 {
		return nil
	}
	if missing != 0 {
		return errors.New("sandboxext: sandbox_extension_consume is missing")
	}
	if errno == 0 {
		errno = C.int(syscall.EINVAL)
	}
	return errors.New("sandboxext: macOS refused the token: " + syscall.Errno(errno).Error())
}
