package procinfo

import (
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The leading fields of the NT structures cwd reads from another process,
// with that process's addresses kept as integers. They match the target's
// layout only when it has this server's pointer width.
type processBasicInformation struct {
	exitStatus   int32
	peb          uintptr
	affinityMask uintptr
	basePriority int32
	processID    uintptr
	parentID     uintptr
}

type processEnvironmentBlock struct {
	flags             [4]byte
	mutant            uintptr
	imageBase         uintptr
	loader            uintptr
	processParameters uintptr
}

type unicodeString struct {
	length, maximumLength uint16
	buffer                uintptr
}

type processParameters struct {
	maximumLength, length, flags, debugFlags uint32
	consoleHandle                            uintptr
	consoleFlags                             uint32
	stdin, stdout, stderr                    uintptr
	currentDirectory                         unicodeString
	directoryHandle                          uintptr
	dllPath, imagePath, commandLine          unicodeString
	environment                              uintptr
}

// cwd reads the current directory in pid's process parameters, which its
// PEB points to.
func cwd(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	params, ok := readParameters(h)
	if !ok {
		return ""
	}
	dir, ok := readUnicode(h, params.currentDirectory)
	if !ok || dir == "" {
		return ""
	}
	return filepath.Clean(dir)
}

func readParameters(h windows.Handle) (params processParameters, ok bool) {
	var machine, native uint16
	if windows.IsWow64Process2(h, &machine, &native) != nil {
		return params, false
	}
	if machine == 0 { // IMAGE_FILE_MACHINE_UNKNOWN: not running under WOW64
		machine = native
	}
	if machinePointerSize(machine) != unsafe.Sizeof(uintptr(0)) {
		return params, false
	}
	var info processBasicInformation
	var n uint32
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), &n) != nil || n != uint32(unsafe.Sizeof(info)) {
		return params, false
	}
	var peb processEnvironmentBlock
	if !readMemory(h, info.peb, unsafe.Pointer(&peb), unsafe.Sizeof(peb)) {
		return params, false
	}
	ok = readMemory(h, peb.processParameters, unsafe.Pointer(&params), unsafe.Sizeof(params))
	return params, ok
}

func readUnicode(h windows.Handle, s unicodeString) (string, bool) {
	if s.length%2 != 0 || s.length > s.maximumLength {
		return "", false
	}
	if s.length == 0 {
		return "", true
	}
	buf := make([]uint16, s.length/2)
	if !readMemory(h, s.buffer, unsafe.Pointer(&buf[0]), uintptr(s.length)) {
		return "", false
	}
	return windows.UTF16ToString(buf), true
}

// machinePointerSize is the pointer width of code for an IMAGE_FILE_MACHINE
// value, or 0 for one this server doesn't know.
func machinePointerSize(machine uint16) uintptr {
	switch machine {
	case 0x014c, 0x01c4: // I386, ARMNT
		return 4
	case 0x8664, 0xaa64: // AMD64, ARM64
		return 8
	}
	return 0
}

// readMemory copies size bytes at addr in process h to p, all or nothing.
func readMemory(h windows.Handle, addr uintptr, p unsafe.Pointer, size uintptr) bool {
	var n uintptr
	return windows.ReadProcessMemory(h, addr, (*byte)(p), size, &n) == nil && n == size
}
