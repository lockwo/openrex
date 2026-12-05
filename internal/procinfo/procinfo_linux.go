package procinfo

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func describe(pid int) Process {
	var p Process
	base := "/proc/" + strconv.Itoa(pid) + "/"
	if fi, err := os.Stat(base); err == nil {
		if uid, ok := statUID(fi); ok {
			p.UID, p.hasUID = uid, true
		}
	}
	if b, err := os.ReadFile(base + "comm"); err == nil {
		p.Name = strings.TrimSuffix(string(b), "\n")
	}
	p.Path, _ = os.Readlink(base + "exe")
	p.Path = strings.TrimSuffix(p.Path, " (deleted)")
	p.CWD = cwd(pid)
	return p
}

func cwd(pid int) string {
	dir, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd")
	return dir
}

// ttyOf is the controlling terminal field of /proc/PID/stat.
func ttyOf(pid int) (string, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return "", false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 5 {
		return "", false
	}
	return f[4], f[4] != "0"
}

func scan(leader int) Listeners { return scanAll([]int{leader})[0] }

// scanAll reads the system's listening sockets and processes once and
// lists the sockets of the processes whose controlling terminal is a
// leader's.
func scanAll(leaders []int) []Listeners {
	out := make([]Listeners, len(leaders))
	byTTY := map[string][]int{}
	for i, leader := range leaders {
		out[i].Supported = true
		if tty, ok := ttyOf(leader); ok {
			byTTY[tty] = append(byTTY[tty], i)
		}
	}
	if len(byTTY) == 0 {
		return out
	}
	partial := func(at []int) {
		for _, i := range at {
			out[i].Partial = true
		}
	}
	listening := map[string]Socket{}
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if err := readListening(name, listening); err != nil && !os.IsNotExist(err) {
			for _, at := range byTTY {
				partial(at)
			}
		}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		for _, at := range byTTY {
			partial(at)
		}
		return out
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		tty, ok := ttyOf(pid)
		at := byTTY[tty]
		if !ok || len(at) == 0 {
			continue
		}
		dir := "/proc/" + e.Name() + "/fd/"
		fds, err := os.ReadDir(dir)
		if err != nil {
			partial(at)
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(dir + fd.Name())
			if err != nil {
				continue
			}
			inode, ok := strings.CutPrefix(link, "socket:[")
			if !ok {
				continue
			}
			if s, ok := listening[strings.TrimSuffix(inode, "]")]; ok {
				s.PID = pid
				for _, i := range at {
					out[i].Sockets = append(out[i].Sockets, s)
				}
			}
		}
	}
	return out
}

// readListening adds the sockets in the LISTEN state of a /proc/net table,
// keyed by inode.
func readListening(name string, into map[string]Socket) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != "0A" {
			continue
		}
		host, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			continue
		}
		raw, err := hex.DecodeString(host)
		if err != nil || len(raw) != 4 && len(raw) != 16 {
			continue
		}
		// The kernel prints each 32-bit word in host (little-endian) order.
		for i := 0; i+4 <= len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		addr, _ := netip.AddrFromSlice(raw)
		into[f[9]] = Socket{Addr: addr.Unmap(), Port: uint16(port)}
	}
	return sc.Err()
}

func statUID(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// startArgs reads the arguments from /proc/PID/cmdline. The path the
// process was started through is the first when it is absolute; a bare
// name is looked up on the process's own PATH, and a relative path in its
// working directory, for the file that is its executable.
func startArgs(pid int) (exec string, argv []string) {
	dir := "/proc/" + strconv.Itoa(pid)
	b, err := os.ReadFile(dir + "/cmdline")
	if err != nil || len(b) == 0 {
		return "", nil
	}
	argv = strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	exec = argv[0]
	switch {
	case exec == "" || filepath.IsAbs(exec):
	case strings.Contains(exec, "/"):
		if cwd, err := os.Readlink(dir + "/cwd"); err == nil {
			exec = filepath.Join(cwd, exec)
		}
	default:
		exec = onPath(dir, exec)
	}
	return exec, argv
}

// onPath finds name on the PATH in the environment of the process at dir
// that is the process's executable, or returns name.
func onPath(dir, name string) string {
	env, err := os.ReadFile(dir + "/environ")
	if err != nil {
		return name
	}
	self, err := os.Stat(dir + "/exe")
	if err != nil {
		return name
	}
	for _, kv := range strings.Split(string(env), "\x00") {
		path, ok := strings.CutPrefix(kv, "PATH=")
		if !ok {
			continue
		}
		for _, d := range filepath.SplitList(path) {
			if !filepath.IsAbs(d) {
				continue
			}
			candidate := filepath.Join(d, name)
			if fi, err := os.Stat(candidate); err == nil && os.SameFile(fi, self) {
				return candidate
			}
		}
	}
	return name
}

func launch(pid int) (argv, env []string, ok bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	b, err := os.ReadFile(dir + "/cmdline")
	if err != nil || len(b) == 0 {
		return nil, nil, false
	}
	argv = strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	if e, err := os.ReadFile(dir + "/environ"); err == nil && len(e) > 0 {
		env = strings.Split(strings.TrimSuffix(string(e), "\x00"), "\x00")
	}
	return argv, env, true
}

func parent(pid int) int { return statField(pid, 1) }

func group(pid int) int { return statField(pid, 2) }

// startID is the boot ID and the process's start tick from /proc/PID/stat,
// as Rex writes it. Both are needed because pids and ticks repeat on reboot.
func startID(pid int) string {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	tick := statField(pid, 19)
	if tick == 0 {
		return ""
	}
	return strings.TrimSpace(string(boot)) + "/" + strconv.Itoa(tick)
}

// statField reads field i after the command name in /proc/PID/stat: 1 is
// the parent, 2 the process group.
func statField(pid, i int) int {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	s := string(b)
	if j := strings.LastIndexByte(s, ')'); j >= 0 {
		if f := strings.Fields(s[j+1:]); len(f) > i {
			n, _ := strconv.Atoi(f[i])
			return n
		}
	}
	return 0
}

func children(pid int) []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		if c, err := strconv.Atoi(e.Name()); err == nil && parent(c) == pid {
			out = append(out, c)
		}
	}
	return out
}
