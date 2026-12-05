package procinfo

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The listening ports of a Windows terminal, as Rex finds them: the
// system's TCP listener tables, with the process and creation time of each
// socket, attributed to the processes of the terminal's job.

var getExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const (
	tcpTableOwnerModuleListener = 6 // TCP_TABLE_OWNER_MODULE_LISTENER
	tcpStateListen              = 2 // MIB_TCP_STATE_LISTEN
	tcpRow4Size                 = 160
	tcpRow6Size                 = 192
)

// listener is one row of a listener table.
type listener struct {
	addr    netip.Addr
	port    uint16
	pid     int
	created uint64 // FILETIME ticks, as process creation times
}

// scanAll scans each leader's job in turn: a Windows terminal's processes
// are its job's, not those of a controlling terminal.
func scanAll(leaders []int) []Listeners {
	out := make([]Listeners, len(leaders))
	for i, leader := range leaders {
		out[i] = scan(leader)
	}
	return out
}

func scan(leader int) Listeners {
	job := jobByRoot(leader)
	if job == nil {
		return Listeners{}
	}
	out := Listeners{Supported: true}
	rows, err := tcpListeners()
	if err != nil {
		out.Partial = true
		return out
	}
	members := job.members(processTable())
	if members == nil {
		out.Partial = true
		return out
	}
	inspected := map[int]*socketOwner{}
	owner := func(pid int) *socketOwner {
		o, ok := inspected[pid]
		if !ok {
			o = inspectOwner(pid)
			inspected[pid] = o
		}
		return o
	}
	var claimed []listener
	for _, r := range rows {
		o := owner(r.pid)
		if members[r.pid] {
			// A member's socket, unless the process id was reused since
			// the socket was made, or the process is a console helper.
			switch {
			case o.state == ownerUnreadable:
				out.Partial = true
				continue
			case o.state == ownerGone || r.created < o.created || o.helper:
				continue
			}
		} else if o.state != ownerReadable || !o.exited || r.created < o.created || o.helper || !job.holdsExited(r.pid) {
			// The socket of a process that has exited, held by a child
			// it handed the socket to, belongs to the job that held it.
			continue
		}
		claimed = append(claimed, r)
	}
	for _, r := range claimed {
		if r.addr.Is4() && dualStack(claimed, r) {
			continue
		}
		s := Socket{Addr: r.addr, Port: r.port, PID: r.pid}
		dup := false
		for _, have := range out.Sockets {
			if have == s {
				dup = true
				break
			}
		}
		if !dup {
			out.Sockets = append(out.Sockets, s)
		}
	}
	return out
}

// dualStack reports whether an IPv4 listener is the IPv4 side of an IPv6
// socket that accepts both, which both tables list: Rex reports the IPv6
// one.
func dualStack(rows []listener, r listener) bool {
	for _, o := range rows {
		if o.addr.Is6() && o.port == r.port && o.pid == r.pid && o.created == r.created {
			return true
		}
	}
	return false
}

func jobByRoot(root int) *ProcessJob {
	var found *ProcessJob
	terminalJobs.Range(func(key, _ any) bool {
		if j := key.(*ProcessJob); j.root == root {
			found = j
		}
		return found == nil
	})
	return found
}

// holdsExited reports whether the job held pid, a process that exited.
func (j *ProcessJob) holdsExited(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return j.contains(h)
}

type ownerState int

const (
	ownerReadable ownerState = iota
	ownerUnreadable
	ownerGone
)

type socketOwner struct {
	state   ownerState
	exited  bool
	helper  bool
	created uint64
}

func inspectOwner(pid int) *socketOwner {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return &socketOwner{state: ownerUnreadable}
		}
		return &socketOwner{state: ownerGone}
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil {
		return &socketOwner{state: ownerGone}
	}
	return &socketOwner{
		created: uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime),
		exited:  exited.HighDateTime != 0 || exited.LowDateTime != 0,
		helper:  consoleHelper(processImage(h)),
	}
}

// tcpListeners reads the IPv4 and IPv6 listener tables.
func tcpListeners() ([]listener, error) {
	if err := getExtendedTCPTable.Find(); err != nil {
		return nil, err
	}
	var out []listener
	buf := make([]uint64, 1024)
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		var err error
		if buf, err = tcpTable(buf, family); err != nil {
			return nil, err
		}
		out = appendListeners(out, buf, family)
	}
	return out, nil
}

// tcpTable reads one family's table into buf, growing it as Rex does: by
// a quarter and 8 KiB more, at most eight times.
func tcpTable(buf []uint64, family uint32) ([]uint64, error) {
	for range 8 {
		size := uint32(len(buf) * 8)
		r, _, _ := getExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), tcpTableOwnerModuleListener, 0)
		switch windows.Errno(r) {
		case 0:
			return buf, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			buf = make([]uint64, int(size+size/4)/8+1024)
		default:
			return buf, windows.Errno(r)
		}
	}
	return buf, windows.ERROR_INSUFFICIENT_BUFFER
}

func appendListeners(out []listener, buf []uint64, family uint32) []listener {
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(buf)*8)
	n := int(binary.LittleEndian.Uint32(b))
	size := tcpRow4Size
	if family == windows.AF_INET6 {
		size = tcpRow6Size
	}
	if n > (len(b)-8)/size {
		return out
	}
	for i := range n {
		row := b[8+i*size : 8+(i+1)*size]
		var l listener
		if family == windows.AF_INET {
			// MIB_TCPROW_OWNER_MODULE
			if binary.LittleEndian.Uint32(row) != tcpStateListen {
				continue
			}
			l.addr = netip.AddrFrom4([4]byte(row[4:8]))
			l.port = binary.BigEndian.Uint16(row[8:10])
			l.pid = int(binary.LittleEndian.Uint32(row[20:]))
			l.created = binary.LittleEndian.Uint64(row[24:])
		} else {
			// MIB_TCP6ROW_OWNER_MODULE
			if binary.LittleEndian.Uint32(row[48:]) != tcpStateListen {
				continue
			}
			l.addr = netip.AddrFrom16([16]byte(row[:16]))
			if scope := binary.LittleEndian.Uint32(row[16:]); scope != 0 && (l.addr.IsLinkLocalUnicast() || l.addr.IsLinkLocalMulticast()) {
				l.addr = l.addr.WithZone(strconv.FormatUint(uint64(scope), 10))
			}
			l.port = binary.BigEndian.Uint16(row[20:22])
			l.pid = int(binary.LittleEndian.Uint32(row[52:]))
			l.created = binary.LittleEndian.Uint64(row[56:])
		}
		out = append(out, l)
	}
	return out
}
