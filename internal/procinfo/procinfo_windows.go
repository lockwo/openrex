package procinfo

import (
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func describe(pid int) Process {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return Process{}
	}
	defer windows.CloseHandle(h)
	p := Process{Path: processImage(h)}
	p.Name = strings.TrimSuffix(filepath.Base(p.Path), ".exe")
	if p.Path == "" {
		p.Name = ""
	}
	if sid := processUser(h); sid != nil {
		if u, err := user.LookupId(sid.String()); err == nil {
			p.User = u.Username
		}
	}
	p.CWD = cwd(pid)
	return p
}

func processImage(h windows.Handle) string {
	var buf [32768]uint16
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func processUser(h windows.Handle) *windows.SID {
	var token windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		return nil
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		return nil
	}
	return u.User.Sid
}

// Invocation and environment reads, unlike Cwd, require the same user.
func ownedProcess(pid int) (windows.Handle, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return 0, false
	}
	state, err := windows.WaitForSingleObject(h, 0)
	u := processUser(h)
	self, selfErr := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || state != uint32(windows.WAIT_TIMEOUT) || u == nil || selfErr != nil || !windows.EqualSid(u, self.User.Sid) {
		windows.CloseHandle(h)
		return 0, false
	}
	return h, true
}

func processArgs(h windows.Handle, params processParameters) (string, []string, bool) {
	image, ok := readUnicode(h, params.imagePath)
	if !ok {
		return "", nil, false
	}
	line, ok := readUnicode(h, params.commandLine)
	if !ok {
		return "", nil, false
	}
	args, err := windows.DecomposeCommandLine(line)
	return image, args, err == nil
}

func startArgs(pid int) (string, []string) {
	h, ok := ownedProcess(pid)
	if !ok {
		return "", nil
	}
	defer windows.CloseHandle(h)
	params, ok := readParameters(h)
	if !ok {
		return "", nil
	}
	image, args, _ := processArgs(h, params)
	return image, args
}

func launch(pid int) ([]string, []string, bool) {
	h, ok := ownedProcess(pid)
	if !ok {
		return nil, nil, false
	}
	defer windows.CloseHandle(h)
	params, ok := readParameters(h)
	if !ok {
		return nil, nil, false
	}
	_, args, ok := processArgs(h, params)
	if !ok || params.environment == 0 {
		return nil, nil, false
	}
	// Read up to page boundaries so a terminator near the end of an
	// allocation does not require the following page to be accessible.
	var env []string
	var line []uint16
	var buf [2048]uint16
	addr := params.environment
	for read := 0; read < 32<<20; {
		n := (4096 - addr%4096) / 2
		if !readMemory(h, addr, unsafe.Pointer(&buf[0]), n*2) {
			return nil, nil, false
		}
		for _, ch := range buf[:n] {
			if ch != 0 {
				line = append(line, ch)
				continue
			}
			if len(line) == 0 {
				return args, env, true
			}
			env = append(env, windows.UTF16ToString(line))
			line = line[:0]
		}
		addr += n * 2
		read += int(n * 2)
	}
	return nil, nil, false
}

// parent is the process that started pid, as Rex finds it: zero when
// that process cannot be opened or started after pid, so its id now names
// another process.
func parent(pid int) int {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var info processBasicInformation
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil) != nil {
		return 0
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(info.parentID))
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(p)
	if !startedBefore(p, h) {
		return 0
	}
	return int(info.parentID)
}

// startedBefore reports whether process a started no later than b.
func startedBefore(a, b windows.Handle) bool {
	var ac, bc, x, k, u windows.Filetime
	if windows.GetProcessTimes(a, &ac, &x, &k, &u) != nil || windows.GetProcessTimes(b, &bc, &x, &k, &u) != nil {
		return false
	}
	return ac.Nanoseconds() <= bc.Nanoseconds()
}

func group(int) int { return 0 }

func children(pid int) []int {
	var ids []int
	for _, p := range processTable() {
		if p.parent == pid {
			ids = append(ids, p.pid)
		}
	}
	return ids
}

func startID(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	if created, ok := processTime(h); ok {
		return strconv.FormatUint(created, 10)
	}
	return ""
}

func processTime(h windows.Handle) (uint64, bool) {
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil || exited.LowDateTime != 0 || exited.HighDateTime != 0 {
		return 0, false
	}
	return uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime), true
}
