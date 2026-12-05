//go:build darwin && cgo

package procinfo

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

// tcp_listener reports the local address of an fd that is a listening TCP
// socket: 4 or 6 for its family, 0 for any other fd, -1 when it cannot be
// read.
static int tcp_listener(int pid, int fd, unsigned char addr[16], int *port, unsigned int *scope) {
	struct socket_fdinfo si;
	int n = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &si, sizeof si);
	if (n != sizeof si) return -1;
	if (si.psi.soi_kind != SOCKINFO_TCP) return 0;
	struct tcp_sockinfo *t = &si.psi.soi_proto.pri_tcp;
	if (t->tcpsi_state != TSI_S_LISTEN) return 0;
	struct in_sockinfo *in = &t->tcpsi_ini;
	*port = ntohs((unsigned short)in->insi_lport);
	*scope = 0;
	if (in->insi_vflag & INI_IPV6) {
		memcpy(addr, &in->insi_laddr.ina_6, 16);
		*scope = in->insi_v6.in6_ifindex;
		return 6;
	}
	if (in->insi_vflag & INI_IPV4) {
		memcpy(addr, &in->insi_laddr.ina_46.i46a_addr4, 4);
		return 4;
	}
	return 0;
}
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// startArgs reads the path a process was started through and its
// arguments from kern.procargs2.
func startArgs(pid int) (exec string, argv []string) {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 4 {
		return "", nil
	}
	argc := int(binary.LittleEndian.Uint32(b))
	b = b[4:]
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil
	}
	exec, b = string(b[:i]), bytes.TrimLeft(b[i:], "\x00")
	for len(argv) < argc && len(argv) < 64 {
		j := bytes.IndexByte(b, 0)
		if j < 0 {
			break
		}
		argv, b = append(argv, string(b[:j])), b[j+1:]
	}
	return exec, argv
}

// launch reads a process's whole launch line and its environment from
// kern.procargs2.
func launch(pid int) (argv, env []string, ok bool) {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 4 {
		return nil, nil, false
	}
	argc := int(binary.LittleEndian.Uint32(b))
	b = b[4:]
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return nil, nil, false
	}
	b = bytes.TrimLeft(b[i:], "\x00")
	for len(argv) < argc {
		j := bytes.IndexByte(b, 0)
		if j < 0 {
			return nil, nil, false
		}
		argv, b = append(argv, string(b[:j])), b[j+1:]
	}
	for len(b) > 0 {
		j := bytes.IndexByte(b, 0)
		if j <= 0 {
			break
		}
		env, b = append(env, string(b[:j])), b[j+1:]
	}
	return argv, env, len(argv) > 0
}

func parent(pid int) int {
	if b, ok := bsdinfo(pid); ok {
		return int(b.pbi_ppid)
	}
	return 0
}

// startID is the process's start time, seconds and microseconds since the
// epoch, as Rex writes it.
func startID(pid int) string {
	if b, ok := bsdinfo(pid); ok {
		return fmt.Sprintf("%d.%06d", uint64(b.pbi_start_tvsec), uint64(b.pbi_start_tvusec))
	}
	return ""
}

func group(pid int) int {
	if b, ok := bsdinfo(pid); ok {
		return int(b.pbi_pgid)
	}
	return 0
}

func children(pid int) []int {
	var buf [256]C.int
	n := C.proc_listchildpids(C.pid_t(pid), unsafe.Pointer(&buf[0]), C.int(unsafe.Sizeof(buf)))
	if n <= 0 {
		return nil
	}
	if int(n) > len(buf) {
		n = C.int(len(buf))
	}
	out := make([]int, n)
	for i := range out {
		out[i] = int(buf[i])
	}
	return out
}

func bsdinfo(pid int) (C.struct_proc_bsdinfo, bool) {
	var b C.struct_proc_bsdinfo
	n := C.proc_pidinfo(C.int(pid), C.PROC_PIDTBSDINFO, 0, unsafe.Pointer(&b), C.int(unsafe.Sizeof(b)))
	return b, n == C.int(unsafe.Sizeof(b)) && int(b.pbi_pid) == pid
}

func describe(pid int) Process {
	var p Process
	if b, ok := bsdinfo(pid); ok {
		p.UID, p.hasUID = int(b.pbi_uid), true
		p.Name = C.GoString(&b.pbi_comm[0])
	} else {
		// The full record of another account's process is private, but its
		// short record, with the owner and name, is not.
		var s C.struct_proc_bsdshortinfo
		if C.proc_pidinfo(C.int(pid), C.PROC_PIDT_SHORTBSDINFO, 0, unsafe.Pointer(&s), C.int(unsafe.Sizeof(s))) == C.int(unsafe.Sizeof(s)) && int(s.pbsi_pid) == pid {
			p.UID, p.hasUID = int(s.pbsi_uid), true
			p.Name = C.GoString(&s.pbsi_comm[0])
		}
	}
	var path [C.PROC_PIDPATHINFO_MAXSIZE]C.char
	if C.proc_pidpath(C.int(pid), unsafe.Pointer(&path[0]), C.uint32_t(len(path))) > 0 {
		p.Path = C.GoString(&path[0])
	}
	p.CWD = cwd(pid)
	return p
}

func cwd(pid int) string {
	var v C.struct_proc_vnodepathinfo
	if C.proc_pidinfo(C.int(pid), C.PROC_PIDVNODEPATHINFO, 0, unsafe.Pointer(&v), C.int(unsafe.Sizeof(v))) != C.int(unsafe.Sizeof(v)) {
		return ""
	}
	return C.GoString(&v.pvi_cdir.vip_path[0])
}

func scan(leader int) Listeners { return scanAll([]int{leader})[0] }

// scanAll looks at the system's processes once, as Rex's port scan does,
// and lists the sockets of those whose controlling terminal is a leader's.
func scanAll(leaders []int) []Listeners {
	out := make([]Listeners, len(leaders))
	byTTY := map[int32][]int{}
	for i, leader := range leaders {
		out[i].Supported = true
		lb, ok := bsdinfo(leader)
		if !ok || lb.e_tdev == ^C.uint32_t(0) {
			continue
		}
		tty := int32(lb.e_tdev)
		byTTY[tty] = append(byTTY[tty], i)
	}
	if len(byTTY) == 0 {
		return out
	}
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		for _, at := range byTTY {
			for _, i := range at {
				out[i].Partial = true
			}
		}
		return out
	}
	for _, p := range procs {
		at := byTTY[p.Eproc.Tdev]
		pid := int(p.Proc.P_pid)
		if len(at) == 0 || pid <= 0 {
			continue
		}
		// Only processes this account may look at count.
		if _, ok := bsdinfo(pid); !ok {
			continue
		}
		var l Listeners
		listening(pid, &l)
		for _, i := range at {
			out[i].Sockets = append(out[i].Sockets, l.Sockets...)
			out[i].Partial = out[i].Partial || l.Partial
		}
	}
	return out
}

// listening adds the TCP sockets pid listens on to out.
func listening(pid int, out *Listeners) {
	cpid := C.int(pid)
	size := C.proc_pidinfo(cpid, C.PROC_PIDLISTFDS, 0, nil, 0)
	if size <= 0 {
		out.Partial = true
		return
	}
	fds := make([]C.struct_proc_fdinfo, int(size)/int(unsafe.Sizeof(C.struct_proc_fdinfo{}))+16)
	size = C.proc_pidinfo(cpid, C.PROC_PIDLISTFDS, 0, unsafe.Pointer(&fds[0]), C.int(len(fds))*C.int(unsafe.Sizeof(fds[0])))
	if size <= 0 {
		out.Partial = true
		return
	}
	for _, fd := range fds[:int(size)/int(unsafe.Sizeof(fds[0]))] {
		if fd.proc_fdtype != C.PROX_FDTYPE_SOCKET {
			continue
		}
		var raw [16]C.uchar
		var port C.int
		var scope C.uint
		family := C.tcp_listener(cpid, fd.proc_fd, &raw[0], &port, &scope)
		var addr netip.Addr
		switch family {
		case -1:
			out.Partial = true
			continue
		case 4:
			addr = netip.AddrFrom4([4]byte{byte(raw[0]), byte(raw[1]), byte(raw[2]), byte(raw[3])})
		case 6:
			var a [16]byte
			for i := range a {
				a[i] = byte(raw[i])
			}
			addr = netip.AddrFrom16(a).Unmap()
			if addr.Is6() && addr.IsLinkLocalUnicast() && scope != 0 {
				addr = addr.WithZone(strconv.Itoa(int(scope)))
			}
		default:
			continue
		}
		out.Sockets = append(out.Sockets, Socket{Addr: addr, Port: uint16(port), PID: pid})
	}
}
