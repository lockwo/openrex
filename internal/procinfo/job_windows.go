package procinfo

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProcessJob tracks one terminal's processes, including children whose
// parent has exited. Its handle must stay open until the terminal closes:
// as in Rex, closing it ends every process still in the job.
type ProcessJob struct {
	mu   sync.Mutex
	h    windows.Handle
	root int
	key  uintptr // completion key of the job's notifications
	// leaves caches, for each member Rex has looked at, whether it lets
	// its children leave the job.
	leaves map[uint32]bool

	watch *jobWatch // guarded by jobPort.mu
}

var terminalJobs sync.Map // *ProcessJob -> struct{}
var (
	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	isProcessInJob     = kernel32.NewProc("IsProcessInJob")
	getPackageFullName = kernel32.NewProc("GetPackageFullName")
)

// TerminalJob identifies the terminal job containing a process handle,
// or zero. Only jobs created here count as terminal membership proof.
func TerminalJob(process windows.Handle) int {
	if job := terminalJobOf(process); job != nil {
		return job.root
	}
	return 0
}

func terminalJobOf(process windows.Handle) *ProcessJob {
	var found *ProcessJob
	terminalJobs.Range(func(key, _ any) bool {
		job := key.(*ProcessJob)
		if job.contains(process) {
			found = job
		}
		return found == nil
	})
	return found
}

func (j *ProcessJob) contains(process windows.Handle) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.h == 0 {
		return false
	}
	var member int32
	ok, _, _ := isProcessInJob.Call(uintptr(process), uintptr(j.h), uintptr(unsafe.Pointer(&member)))
	return ok != 0 && member != 0
}

// jobLimits is what Rex's terminal jobs allow: a process may start
// children outside the job, and closing the job ends its processes.
const jobLimits = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK

// jobAssociateCompletionPort is JOBOBJECT_ASSOCIATE_COMPLETION_PORT.
type jobAssociateCompletionPort struct {
	key  uintptr
	port windows.Handle
}

// NewProcessJob creates a terminal's job and has its process notifications
// delivered, as Rex's are, to the server's one completion port.
func NewProcessJob() (*ProcessJob, error) {
	port, err := jobCompletionPort()
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = jobLimits
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	j := &ProcessJob{h: h}
	j.key = registerJob(j)
	assoc := jobAssociateCompletionPort{key: j.key, port: port}
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectAssociateCompletionPortInformation, uintptr(unsafe.Pointer(&assoc)), uint32(unsafe.Sizeof(assoc))); err != nil {
		unregisterJob(j)
		windows.CloseHandle(h)
		return nil, err
	}
	return j, nil
}

// Attach must run before the initial process is resumed, so its children
// inherit membership even when the first command runs immediately.
func (j *ProcessJob) Attach(h windows.Handle, pid int) error {
	if err := windows.AssignProcessToJobObject(j.h, h); err != nil {
		return err
	}
	j.root = pid
	terminalJobs.Store(j, struct{}{})
	return nil
}

func (j *ProcessJob) Close() {
	unregisterJob(j)
	j.mu.Lock()
	defer j.mu.Unlock()
	terminalJobs.Delete(j)
	if j.h != 0 {
		windows.CloseHandle(j.h)
		j.h = 0
	}
}

type processEntry struct {
	pid, parent int
	created     uint64 // Windows FILETIME ticks, 100 ns
	name        string
	helper      bool
}

// processTable is the system's process list, read the way Rex reads it
// to follow children that left a job.
func processTable() []processEntry {
	// SYSTEM_PROCESS_INFORMATION holds pointers: keep the buffer aligned.
	buf := make([]uint64, 32<<10)
	for {
		var n uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)*8), &n)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) || len(buf) >= 8<<20 {
			return nil
		}
		buf = make([]uint64, max(len(buf)*2, int(n/8)+4096))
	}
	var out []processEntry
	for off := uintptr(0); ; {
		e := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Add(unsafe.Pointer(&buf[0]), off))
		p := processEntry{pid: int(e.UniqueProcessID), parent: int(e.InheritedFromUniqueProcessID), created: uint64(e.CreateTime)}
		if e.ImageName.Buffer != nil {
			p.name = windows.UTF16ToString(unsafe.Slice(e.ImageName.Buffer, e.ImageName.Length/2))
		}
		out = append(out, p)
		if e.NextEntryOffset == 0 {
			return out
		}
		off += uintptr(e.NextEntryOffset)
	}
}

func consoleHelper(name string) bool {
	switch strings.ToLower(filepath.Base(name)) {
	case "conhost.exe", "openconsole.exe", "wslhost.exe", "wslrelay.exe":
		return true
	}
	return false
}

func inspectProcess(p *processEntry) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var ok bool
	p.created, ok = processTime(h)
	p.helper = consoleHelper(p.name)
	return ok
}

// idsLocked lists the job's members. The caller holds j.mu.
func (j *ProcessJob) idsLocked() []uintptr {
	if j.h == 0 {
		return nil
	}
	// JOBOBJECT_BASIC_PROCESS_ID_LIST has two DWORDs followed by ULONG_PTRs.
	buf := make([]uintptr, 2+32)
	for {
		err := windows.QueryInformationJobObject(j.h, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&buf[0])), uint32(len(buf))*uint32(unsafe.Sizeof(buf[0])), nil)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) {
			return nil
		}
		buf = make([]uintptr, len(buf)*2)
	}
	header := (*[2]uint32)(unsafe.Pointer(&buf[0]))
	start := 8 / int(unsafe.Sizeof(buf[0]))
	return buf[start : start+int(header[1])]
}

// leavesLocked reports whether any member may start children outside the
// job, as Rex decides it: a packaged app's children run in the app's own
// job, and Cygwin and MSYS2 programs start theirs outside it. Each member
// is looked at once. The caller holds j.mu.
func (j *ProcessJob) leavesLocked(ids []uintptr) bool {
	next := make(map[uint32]bool, len(ids))
	leaves := false
	for _, id := range ids {
		leave, seen := j.leaves[uint32(id)]
		if !seen {
			leave = childrenMayLeave(uint32(id))
		}
		next[uint32(id)] = leave
		leaves = leaves || leave
	}
	j.leaves = next
	return leaves
}

// mayLeave reports whether a member of the job may have children outside it.
func (j *ProcessJob) mayLeave() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	ids := j.idsLocked()
	return ids != nil && j.leavesLocked(ids)
}

func childrenMayLeave(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return packaged(h) || cygwin(h)
}

func packaged(h windows.Handle) bool {
	if getPackageFullName.Find() != nil {
		return false
	}
	var n uint32
	r, _, _ := getPackageFullName.Call(uintptr(h), uintptr(unsafe.Pointer(&n)), 0)
	return r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || r == 0
}

// cygwin reports whether the process's program is a Cygwin or MSYS2 one:
// its runtime DLL sits beside it.
func cygwin(h windows.Handle) bool {
	buf := make([]uint16, 512)
	n := uint32(len(buf))
	err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
	if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		buf = make([]uint16, 32768)
		n = uint32(len(buf))
		err = windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
	}
	if err != nil {
		return false
	}
	image := windows.UTF16ToString(buf[:n])
	cut := strings.LastIndexAny(image, `\/`)
	if cut < 0 {
		return false
	}
	for _, dll := range []string{"msys-2.0.dll", "cygwin1.dll"} {
		name, err := windows.UTF16PtrFromString(image[:cut+1] + dll)
		if err != nil {
			continue
		}
		if _, err := windows.GetFileAttributes(name); err == nil {
			return true
		}
	}
	return false
}

// inOtherJob reports whether the notifications place pid in another
// terminal's job, and that job still holds it.
func (j *ProcessJob) inOtherJob(pid int) bool {
	other := lookupJob(pid)
	if other == nil || other == j {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return other.contains(h)
}

func (j *ProcessJob) processes() []processEntry {
	table := processTable()
	listed := j.members(table)
	out := make([]processEntry, 0, len(listed))
	for _, p := range table {
		if listed[p.pid] && inspectProcess(&p) {
			out = append(out, p)
		}
	}
	return out
}

// members is the job's processes, as Rex lists them for its foreground
// and port scans: the job's members and, only when a member may start
// children outside the job, their descendants in the process table that
// started no earlier than their parent and are not in another terminal's
// job.
func (j *ProcessJob) members(table []processEntry) map[int]bool {
	j.mu.Lock()
	ids := j.idsLocked()
	leave := ids != nil && j.leavesLocked(ids)
	j.mu.Unlock()
	if ids == nil {
		return nil
	}
	listed := make(map[int]bool, len(ids))
	for _, id := range ids {
		listed[int(id)] = true
	}
	if !leave {
		return listed
	}
	children := make(map[int][]int, len(table))
	var queue []int
	for i, p := range table {
		children[p.parent] = append(children[p.parent], i)
		if listed[p.pid] {
			queue = append(queue, i)
		}
	}
	for next := 0; next < len(queue); next++ {
		parent := table[queue[next]]
		for _, i := range children[parent.pid] {
			p := table[i]
			if p.pid == parent.pid || p.created < parent.created || listed[p.pid] || j.inOtherJob(p.pid) {
				continue
			}
			listed[p.pid] = true
			queue = append(queue, i)
		}
	}
	return listed
}

// TerminalAncestor identifies the terminal whose job a process left, or
// zero. Rex attributes a process outside every terminal job to the
// terminal of its nearest running ancestor in one, when that job's
// members may start children outside it. It walks at most 16 parents,
// each found as parent finds it, and stops at any that exited or that
// another terminal's job holds.
func TerminalAncestor(pid int) int {
	for cur, n := parent(pid), 0; cur > 1 && n < 16; cur, n = parent(cur), n+1 {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cur))
		if err != nil {
			return 0
		}
		_, live := processTime(h)
		job := terminalJobOf(h)
		windows.CloseHandle(h)
		switch {
		case !live:
			return 0
		case job != nil:
			if job.mayLeave() {
				return job.root
			}
			return 0
		}
	}
	return 0
}

// Foreground returns the newest live non-console-helper, or resolves the
// shell/wrapper tree when command is true. ConPTY has no Unix foreground
// group: Rex uses its job's members rather than attaching the server to
// the child's console.
func (j *ProcessJob) Foreground(command bool) int {
	ps := j.processes()
	if command {
		return commandInTree(ps, j.root)
	}
	best := -1
	for i, p := range ps {
		if best < 0 || ps[best].helper && !p.helper || ps[best].helper == p.helper && p.created > ps[best].created {
			best = i
		}
	}
	if best < 0 {
		return 0
	}
	return ps[best].pid
}

func childOf(p, parent processEntry) bool {
	return p.pid != parent.pid && p.parent == parent.pid && p.created >= parent.created
}

func oldestOrphan(ps []processEntry, root int) int {
	best := -1
	for i, p := range ps {
		if p.helper || p.pid == root {
			continue
		}
		hasParent := false
		for _, parent := range ps {
			if childOf(p, parent) {
				hasParent = true
				break
			}
		}
		if !hasParent && (best < 0 || p.created < ps[best].created) {
			best = i
		}
	}
	return best
}

// Rex treats siblings started within 250 ms of each other as a pipeline,
// selecting its first process rather than the last one that was launched.
func firstInPipeline(ps []processEntry, parent, newest int) int {
	for {
		previous := -1
		for i, p := range ps {
			if p.helper || !childOf(p, ps[parent]) {
				continue
			}
			cur := ps[newest]
			before := p.created < cur.created || p.created == cur.created && p.pid < cur.pid
			if before && cur.created-p.created <= 2500000 && (previous < 0 || p.created > ps[previous].created || p.created == ps[previous].created && p.pid > ps[previous].pid) {
				previous = i
			}
		}
		if previous < 0 {
			return newest
		}
		newest = previous
	}
}

func commandInTree(ps []processEntry, root int) int {
	current := -1
	for i, p := range ps {
		if p.pid == root && !p.helper {
			current = i
			break
		}
	}
	orphan := current < 0
	if orphan {
		current = oldestOrphan(ps, root)
	}
	if current < 0 {
		for i, p := range ps {
			if current < 0 || p.created > ps[current].created {
				current = i
			}
		}
		if current < 0 {
			return 0
		}
		return ps[current].pid
	}
	for range len(ps) {
		p := ps[current]
		next, count := -1, 0
		for i, child := range ps {
			if !child.helper && childOf(child, p) {
				count++
				if next < 0 || child.created > ps[next].created {
					next = i
				}
			}
		}
		if count == 0 {
			if !orphan && p.pid == root {
				next = oldestOrphan(ps, root)
				orphan = true
			}
			if next < 0 {
				return p.pid
			}
		}
		name := strings.TrimSuffix(strings.ToLower(p.name), ".exe")
		switch name {
		case "cmd", "powershell", "pwsh", "bash", "sh", "zsh", "fish", "nu", "elvish", "dash", "ksh", "csh", "tcsh":
			if count > 1 {
				next = firstInPipeline(ps, current, next)
			}
		default:
			if count != 1 || !wrapper(p.pid) {
				return p.pid
			}
		}
		current = next
	}
	return ps[current].pid
}
