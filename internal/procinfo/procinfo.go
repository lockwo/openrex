// Package procinfo describes the processes in a terminal and the TCP ports
// they listen on, as the terminal block's process, program_status and ports
// methods report them.
package procinfo

import (
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// Process describes one process. Fields that cannot be read are left out.
type Process struct {
	PID  int    `json:"pid"`
	UID  int    `json:"user_id"`
	User string `json:"user,omitempty"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
	// Invoked is the path the executable was started through, when it
	// leads to Path. Argv0 is the first argument, cut to 256 bytes.
	Invoked string `json:"invoked_path,omitempty"`
	Argv0   string `json:"argv0,omitempty"`
	// Script is the script an interpreter such as python or node runs,
	// as an absolute path.
	Script string `json:"script,omitempty"`
	CWD    string `json:"cwd,omitempty"`
	hasUID bool
}

// Socket is a TCP socket a process listens on.
type Socket struct {
	Addr netip.Addr
	Port uint16
	PID  int
}

// Listeners is the result of a scan of one terminal's processes.
type Listeners struct {
	Sockets []Socket
	// Partial is set when some processes could not be looked at.
	Partial bool
	// Supported is false where this platform cannot list ports.
	Supported bool
}

// Describe reads what it can about pid.
func Describe(pid int) Process {
	p := describe(pid)
	p.PID = pid
	if p.Path != "" {
		p.Name = filepath.Base(p.Path)
	}
	exec, argv := startArgs(pid)
	argv0 := ""
	if len(argv) > 0 {
		argv0 = argv[0]
	}
	p.Script = script(p.Name, argv, p.CWD)
	if len(argv0) > 256 {
		argv0 = argv0[:256]
	}
	p.Argv0 = argv0
	if filepath.IsAbs(exec) && p.Path != "" {
		a, errA := os.Stat(exec)
		b, errB := os.Stat(p.Path)
		if errA == nil && errB == nil && os.SameFile(a, b) {
			p.Invoked = exec
		}
	}
	if p.hasUID {
		if u, err := user.LookupId(strconv.Itoa(p.UID)); err == nil {
			p.User = u.Username
		}
	}
	return p
}

// Name is the file name of pid's executable, or the system's name for the
// process when its path cannot be read. Empty if the process is gone.
func Name(pid int) string {
	if p, ok := procName(pid); ok {
		return p
	}
	p := describe(pid)
	if p.Path != "" {
		return filepath.Base(p.Path)
	}
	return p.Name
}

// Scan lists the TCP sockets in the listening state held by the processes
// whose controlling terminal is the one leader, a process in the terminal,
// is attached to. Sockets come sorted by port, then address, then pid.
func Scan(leader int) Listeners {
	l := scan(leader)
	sortSockets(l.Sockets)
	return l
}

// ScanAll is Scan for several leaders, with one look at the system's
// processes: ScanAll(leaders)[i] is what Scan(leaders[i]) finds.
func ScanAll(leaders []int) []Listeners {
	out := scanAll(leaders)
	for _, l := range out {
		sortSockets(l.Sockets)
	}
	return out
}

func sortSockets(s []Socket) {
	sort.Slice(s, func(i, j int) bool {
		a, b := s[i], s[j]
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if c := a.Addr.Compare(b.Addr); c != 0 {
			return c < 0
		}
		return a.PID < b.PID
	})
}

// interpreters run a script named by their first argument that is not a
// flag.
var interpreters = []string{"python", "node", "nodejs", "ruby", "bun", "php"}

// script is the script an interpreter was started with, resolved against
// its working directory. Code given with -c, -e or -m has none.
func script(name string, argv []string, cwd string) string {
	base := strings.ToLower(name)
	if len(argv) > 0 && base == "" {
		base = strings.ToLower(filepath.Base(argv[0]))
	}
	known := false
	for _, i := range interpreters {
		if strings.HasPrefix(base, i) {
			known = true
			break
		}
	}
	if !known || len(argv) < 2 {
		return ""
	}
	for _, a := range argv[1:] {
		switch {
		case a == "-c" || a == "-e" || a == "-m" || a == "-" || a == "--eval" || a == "-p" || a == "--print":
			return ""
		case strings.HasPrefix(a, "-"):
			continue
		case filepath.IsAbs(a):
			return a
		case cwd != "":
			return filepath.Join(cwd, a)
		default:
			return ""
		}
	}
	return ""
}

// Command is the process a foreground wrapper such as sudo, git or cargo
// runs for the user: from pid it follows wrappers that have exactly one
// child in their own process group, at most eight deep.
func Command(pid int) int {
	for range 8 {
		if !wrapper(pid) {
			return pid
		}
		g, next, n := group(pid), 0, 0
		for _, c := range children(pid) {
			if group(c) == g {
				next, n = c, n+1
			}
		}
		if n != 1 {
			return pid
		}
		pid = next
	}
	return pid
}

// wrapper reports whether pid runs another program on the user's behalf.
// node counts when it runs a package manager's script.
func wrapper(pid int) bool {
	name := Name(pid)
	if runtime.GOOS == "windows" {
		name = strings.TrimSuffix(strings.ToLower(name), ".exe")
	}
	switch name {
	case "go", "su", "uv", "git", "nix", "uvx", "sudo", "time", "doas", "cargo", "poetry", "script", "timeout", "caffeinate":
		return true
	case "node", "nodejs":
		_, argv := startArgs(pid)
		if len(argv) < 2 {
			return false
		}
		base := filepath.Base(argv[1])
		if ext := filepath.Ext(base); ext != "" {
			base = strings.TrimSuffix(base, ext)
		}
		switch base {
		case "npm", "npx", "pnpm", "pnpx", "yarn", "npm-cli", "npx-cli":
			return true
		}
	}
	return false
}

// Parent is pid's parent process, or 0.
func Parent(pid int) int { return parent(pid) }

// Launch reads the whole launch line of a process and its environment, as
// NAME=VALUE entries. ok is false when the launch line can't be read.
func Launch(pid int) (argv, env []string, ok bool) { return launch(pid) }

// StartID names when pid started, as a server's runtime record does, or is
// "" when the system cannot say.
func StartID(pid int) string { return startID(pid) }

// Cwd is the working directory of process pid as the system reports it,
// or "" when it can't be read.
func Cwd(pid int) string { return cwd(pid) }
