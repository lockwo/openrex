package cli

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lockwo/openrex/internal/streamrelay"
	"github.com/lockwo/openrex/internal/transport"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Forwards relay connections through tunnel blocks: -L listens here and has
// the server dial, -R has the server listen and this machine dial. Each
// connection is one rex.data.bytes.v1 stream.

type fwdSpec struct {
	dir               string // L or R
	bind, lpath, host string
	port, hport       int
	tpath             string
	agent             bool
}

func (s fwdSpec) listen() string {
	if s.lpath != "" {
		return s.lpath
	}
	return net.JoinHostPort(s.bind, strconv.Itoa(s.port))
}

func (s fwdSpec) target() string {
	if s.tpath != "" {
		return s.tpath
	}
	return net.JoinHostPort(s.host, strconv.Itoa(s.hport))
}

func (s fwdSpec) String() string {
	if s.agent {
		return "-R ssh-agent:" + s.tpath
	}
	return "-" + s.dir + " " + s.listen() + ":" + s.target()
}

func (s fwdSpec) label() string { return "fwd " + s.String() }

// listenHere takes the address or socket a -L forward listens on.
func (s fwdSpec) listenHere() (net.Listener, error) {
	if s.lpath != "" {
		return streamrelay.ListenUnix(s.lpath)
	}
	return streamrelay.ListenTCP(s.listen())
}

func isSocketPart(p string) bool { return strings.Contains(p, "/") }

// localPath resolves a socket path on this machine.
func localPath(p string) string {
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// splitSpec splits a forward at the colons outside [brackets].
func splitSpec(raw string) ([]string, error) {
	var parts []string
	start := 0
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case ':':
			parts = append(parts, raw[start:i])
			start = i + 1
		case '[':
			j := strings.IndexByte(raw[i:], ']')
			if j < 0 {
				return nil, errors.New("unclosed [")
			}
			i += j
		}
	}
	return append(parts, raw[start:]), nil
}

// parseBind reads a bind address: an IP address, bracketed or not,
// localhost, or * or nothing for every interface.
func parseBind(b string) (string, error) {
	switch b {
	case "", "*":
		return "0.0.0.0", nil
	case "localhost":
		return "127.0.0.1", nil
	}
	h := b
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return "", fmt.Errorf("bind address %q is not an IP address, localhost or *", b)
	}
	if a.Zone() != "" {
		return "", fmt.Errorf("bind address %q has a zone", b)
	}
	return a.String(), nil
}

func parseFwdSpec(cmd *rexCommand, dir, raw string) (fwdSpec, error) {
	shape := usage(cmd, "forward %q: want [bind_address:]port:host:hostport, [bind_address:]port:socket, socket:host:hostport or socket:socket", raw)
	s := fwdSpec{dir: dir, bind: "127.0.0.1"}
	parts, err := splitSpec(raw)
	if err != nil {
		return s, usage(cmd, "forward %q: %v", raw, err)
	}
	var listen, tgt []string
	switch n := len(parts); {
	case isSocketPart(parts[0]):
		s.lpath, tgt = parts[0], parts[1:]
	case n == 2 && isSocketPart(parts[1]) || n == 3 && isSocketPart(parts[2]):
		listen, tgt = parts[:n-1], parts[n-1:]
	case n == 3 || n == 4:
		listen, tgt = parts[:n-2], parts[n-2:]
	default:
		return s, shape
	}
	if s.lpath == "" {
		if len(listen) == 2 {
			if s.bind, err = parseBind(listen[0]); err != nil {
				return s, usage(cmd, "forward %q: %v", raw, err)
			}
		}
		p, err := strconv.ParseUint(listen[len(listen)-1], 10, 16)
		if err != nil {
			return s, usage(cmd, "forward %q: listen port: %q is not a number from 0 to 65535", raw, listen[len(listen)-1])
		}
		s.port = int(p)
	}
	switch {
	case len(tgt) == 1 && isSocketPart(tgt[0]):
		s.tpath = tgt[0]
	case len(tgt) == 2 && !isSocketPart(tgt[0]) && !isSocketPart(tgt[1]):
		host := tgt[0]
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
		if host == "" {
			return s, usage(cmd, "forward %q: the host is empty", raw)
		}
		p, err := strconv.ParseUint(tgt[1], 10, 16)
		if err != nil || p == 0 {
			return s, usage(cmd, "forward %q: host port: %q is not a number from 1 to 65535", raw, tgt[1])
		}
		s.host, s.hport = host, int(p)
	default:
		return s, shape
	}
	// Paths on this machine are resolved here; the server resolves its own,
	// which must be absolute or in its home directory.
	local, remote := &s.lpath, &s.tpath
	if dir == "R" {
		local, remote = remote, local
	}
	if *local != "" {
		*local = localPath(*local)
	}
	if p := *remote; p != "" && !filepath.IsAbs(p) && !strings.HasPrefix(p, "~/") {
		return s, usage(cmd, "forward %q: the socket %q is on the server, so its path must be absolute or start with ~/", raw, p)
	}
	return s, nil
}

// fwdLogger writes log lines as Rex's CLI does: date, time, level and
// key=value attributes. WARN always shows; DEBUG and INFO need -v.
type fwdLogger struct {
	mu      sync.Mutex
	out     io.Writer
	verbose bool
}

func logValue(v string) string {
	if v == "" || strings.ContainsAny(v, " =\"\t\n") {
		return strconv.Quote(v)
	}
	return v
}

func (l *fwdLogger) log(level, msg string, kv ...string) {
	if level != "WARN" && !l.verbose {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %-5s %s", time.Now().Format("2006/01/02 15:04:05"), level, msg)
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteString(" " + kv[i] + "=" + logValue(kv[i+1]))
	}
	b.WriteByte('\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.out, b.String())
}

type forward struct {
	spec   fwdSpec
	block  string
	ln     net.Listener
	listen string // where it listens, once known
	done   bool
}

type forwarder struct {
	c     *client
	in    *invocation
	sid   string
	log   *fwdLogger
	via   string
	ready func(f *forward) error
	// runCtx outlives the command's own context, so that blocks can still
	// be closed after an interrupt.
	runCtx context.Context
	mu     sync.Mutex
	fwds   map[string]*forward
	order  []string // block IDs in the order the forwards started
	// conn is the current control connection. linked is closed while it is
	// usable, and replaced by an open channel while reconnecting.
	conn   *transport.Control
	linked chan struct{}
}

func newConnRef() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "conn:" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
}

// forwardState is a tunnel block as forward ls and close see it.
type forwardState struct {
	Session     string `json:"session_id"`
	Block       string `json:"block_id"`
	State       string `json:"state"`
	Direction   string `json:"direction"`
	Client      string `json:"client,omitempty"`
	ClientLabel string `json:"client_label,omitempty"`
	Listen      string `json:"listen,omitempty"`
	Connect     string `json:"connect,omitempty"`
	Connections int    `json:"connections"`
	label       string
	lastOwner   string
	sshAgent    bool
}

type tunnelInfoReply struct {
	Flavor        string `json:"flavor"`
	Target        string `json:"target"`
	Address       string `json:"address"`
	ClientAddress string `json:"client_address"`
	ClientTarget  string `json:"client_target"`
	LastOwner     string `json:"last_owner"`
	SSHAgent      bool   `json:"ssh_agent"`
	Connections   int    `json:"connections"`
}

// rpcCaller is either the HTTP API or a control connection.
type rpcCaller func(ctx context.Context, method string, payload, result any) error

func listForwards(ctx context.Context, call rpcCaller, sid string) ([]forwardState, error) {
	var blocks struct {
		Blocks []struct {
			ID      string `json:"block_id"`
			Label   string `json:"label"`
			Creator string `json:"creator_name"`
			Owner   string `json:"owner"`
		} `json:"blocks"`
	}
	if err := call(ctx, "session.list_blocks", map[string]string{"session_id": sid}, &blocks); err != nil {
		return nil, err
	}
	var clients struct {
		Clients []struct {
			ID    string `json:"client_id"`
			State string `json:"connection_state"`
			Info  struct {
				Label string `json:"label"`
			} `json:"info"`
		} `json:"clients"`
	}
	if err := call(ctx, "session.list_clients", map[string]string{"session_id": sid}, &clients); err != nil {
		return nil, err
	}
	var out []forwardState
	for _, b := range blocks.Blocks {
		if b.Creator != "com.superlogical.tunnel" {
			continue
		}
		var info tunnelInfoReply
		if err := call(ctx, "block.method", map[string]any{"session_id": sid, "block_id": b.ID, "method": "info"}, &info); err != nil {
			continue // Closed meanwhile.
		}
		f := forwardState{Session: sid, Block: b.ID, Connections: info.Connections, label: b.Label, lastOwner: info.LastOwner, sshAgent: info.SSHAgent}
		if info.Flavor == "dial" {
			f.Direction, f.Listen, f.Connect = "local", info.ClientAddress, info.Target
		} else {
			f.Direction, f.Listen, f.Connect = "remote", info.Address, info.ClientTarget
		}
		who := b.Owner
		if who == "" {
			who = info.LastOwner
		}
		f.State = "orphaned"
		for _, c := range clients.Clients {
			if c.ID != who || who == "" {
				continue
			}
			f.Client, f.ClientLabel = c.ID, c.Info.Label
			if b.Owner != "" && c.State == "connected" {
				f.State = "active"
			} else {
				f.State = "away"
			}
		}
		out = append(out, f)
	}
	return out, nil
}

func directionText(d string) string {
	if d == "local" {
		return "client -> server"
	}
	return "server -> client"
}

func runForwardList(ctx context.Context, c *client, in *invocation) (int, error) {
	sessions, err := c.listedSessions(ctx, in)
	if err != nil {
		return 0, err
	}
	all := []forwardState{}
	label := map[string]string{}
	for _, s := range sessions {
		list, err := listForwards(ctx, c.rpc, s.ID)
		if err != nil {
			return 0, err
		}
		all = append(all, list...)
		label[s.ID] = s.Label
	}
	orphans := map[string]int{}
	for _, f := range all {
		if f.State == "orphaned" {
			orphans[f.Session]++
		}
	}
	switch {
	case in.on("json"):
		if err := encodeJSON(in.out, map[string][]forwardState{"forwards": all}); err != nil {
			return 0, err
		}
	case in.on("quiet"):
		for _, f := range all {
			fmt.Fprintln(in.out, f.Block)
		}
	default:
		// Listing several sessions, Rex names each forward's session.
		many := len(sessions) > 1
		head := []string{"STATE", "ID", "DIRECTION", "CLIENT", "LISTEN", "CONNECT", "CONNS"}
		if many {
			head = append([]string{"SESSION"}, head...)
		}
		rows := [][]string{head}
		for _, f := range all {
			id := f.Block
			if in.on("short") {
				id = shortID(id)
			}
			row := []string{f.State, id, directionText(f.Direction), dash(f.ClientLabel), dash(f.Listen), dash(f.Connect), strconv.Itoa(f.Connections)}
			if many {
				row = append([]string{label[f.Session]}, row...)
			}
			rows = append(rows, row)
		}
		if err := table(in.out, rows); err != nil {
			return 0, err
		}
	}
	emptyHint(in, len(all) == 0, "No forwards.")
	// Listing several sessions, each warning names its session.
	for _, ses := range sessions {
		n := orphans[ses.ID]
		where, flag := "", ""
		if len(sessions) > 1 {
			where, flag = " in session "+ses.Label, " -s "+ses.Label
		}
		switch {
		case n == 1:
			fmt.Fprintf(in.stderr, "warning: 1 forward%s has no client; close it with openrex forward close --orphaned%s\n", where, flag)
		case n > 1:
			fmt.Fprintf(in.stderr, "warning: %d forwards%s have no client; close them with openrex forward close --orphaned%s\n", n, where, flag)
		}
	}
	return 0, nil
}

func runForwardClose(ctx context.Context, c *client, in *invocation) (int, error) {
	if len(in.args) == 0 && !in.on("orphaned") && !in.on("all") {
		return 0, usage(in.cmd, "give forwards to close, or --orphaned or --all")
	}
	if len(in.args) > 0 {
		targets, err := c.resolve(ctx, []string{"block"}, in.args, in.str("session"), "")
		if err != nil {
			return 0, err
		}
		for i, t := range targets {
			if err := c.attach(ctx, t.Session); err != nil {
				return 0, err
			}
			var d struct {
				Block struct {
					Creator string `json:"creator_name"`
				} `json:"block"`
			}
			if err := c.rpc(ctx, "session.describe_block", map[string]string{"session_id": t.Session, "block_id": t.Block}, &d); err != nil {
				return 0, err
			}
			if d.Block.Creator != "com.superlogical.tunnel" {
				return 0, fail(3, "%q names a block that is not a forward", in.args[i])
			}
			if err := c.rpc(ctx, "block.close", map[string]string{"session_id": t.Session, "block_id": t.Block}, nil); err != nil {
				return 0, err
			}
		}
		return 0, nil
	}
	results, err := c.resolveAll(ctx, []string{"session"}, []string{in.str("session")}, "", "")
	if err != nil {
		return 0, err
	}
	r := results[0]
	if r.Status != "resolved" || r.Target == nil {
		return 0, targetError([]string{"session"}, in.str("session"), r)
	}
	sid := r.Target.Session
	if err := c.attach(ctx, sid); err != nil {
		return 0, err
	}
	list, err := listForwards(ctx, c.rpc, sid)
	if err != nil {
		return 0, err
	}
	for _, f := range list {
		if in.on("all") || f.State == "orphaned" {
			if err := c.rpc(ctx, "block.close", map[string]string{"session_id": sid, "block_id": f.Block}, nil); err != nil {
				return 0, err
			}
		}
	}
	return 0, nil
}

func runForwardNew(ctx context.Context, c *client, in *invocation) (int, error) {
	var specs []fwdSpec
	for _, dir := range []string{"L", "R"} {
		name := map[string]string{"L": "local", "R": "remote"}[dir]
		for _, raw := range in.arrays[name] {
			s, err := parseFwdSpec(in.cmd, dir, raw)
			if err != nil {
				return 0, err
			}
			specs = append(specs, s)
		}
	}
	if len(specs) == 0 {
		return 0, usage(in.cmd, "give at least one -L or -R")
	}
	return runForwards(ctx, c, in, specs, nil)
}

// knownPorts are the usual ports of schemes a forward target may leave out.
var knownPorts = map[string]int{"http": 80, "https": 443, "ssh": 22, "postgres": 5432, "postgresql": 5432, "mysql": 3306, "redis": 6379, "vnc": 5900}

type fwdTarget struct {
	u    *url.URL // nil for host:port
	host string
	port int
}

func (t fwdTarget) at(addr string) string {
	if t.u == nil {
		return addr
	}
	u := *t.u
	u.Host = addr
	return u.String()
}

// parseFwdTarget reads a URL, host:port or port. ok is false for anything
// else, which may name a block.
func parseFwdTarget(cmd *rexCommand, arg string) (fwdTarget, bool, error) {
	if strings.Contains(arg, "://") {
		u, err := url.Parse(arg)
		if err != nil || u.Host == "" {
			return fwdTarget{}, false, usage(cmd, "target %q is not a URL", arg)
		}
		port := 0
		if p := u.Port(); p != "" {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil || n == 0 {
				return fwdTarget{}, false, usage(cmd, "target %q: %q is not a port from 1 to 65535", arg, p)
			}
			port = int(n)
		} else if port = knownPorts[strings.ToLower(u.Scheme)]; port == 0 {
			return fwdTarget{}, false, usage(cmd, "target %q: give a port; openrex does not know the usual port for %s", arg, u.Scheme)
		}
		return fwdTarget{u, u.Hostname(), port}, true, nil
	}
	host, p := "localhost", arg
	if h, port, ok := strings.Cut(arg, ":"); ok {
		host, p = h, port
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 || host == "" {
		return fwdTarget{}, false, nil
	}
	return fwdTarget{&url.URL{Scheme: "http", Host: net.JoinHostPort(host, p)}, host, int(n)}, true, nil
}

// oneSpec is the forward open and share set up, listening on --bind.
func oneSpec(in *invocation, dir string, t fwdTarget) (fwdSpec, error) {
	bind, err := parseBind(in.str("bind"))
	if err != nil {
		return fwdSpec{}, usage(in.cmd, "--bind: %v", err)
	}
	s := fwdSpec{dir: dir, bind: bind, host: t.host, hport: t.port}
	if in.set["port"] {
		n, _ := strconv.ParseUint(in.str("port"), 0, 16)
		s.port = int(n)
	}
	return s, nil
}

// forwardHost is the host a URL for a forward names: localhost for the
// IPv4 loopback address or every interface (where every interface means
// the server, the host rex reached it at), else the address itself.
func forwardHost(bind, everywhere string) string {
	a, err := netip.ParseAddr(bind)
	switch {
	case err != nil || a == netip.MustParseAddr("127.0.0.1"):
		return "localhost"
	case a.IsUnspecified():
		return everywhere
	}
	return bind
}

func runForwardOpen(ctx context.Context, c *client, in *invocation) (int, error) {
	if _, err := parseBind(in.str("bind")); err != nil {
		return 0, usage(in.cmd, "--bind: %v", err)
	}
	t, ok, err := parseFwdTarget(in.cmd, in.args[0])
	if err != nil {
		return 0, err
	}
	if !ok {
		if t, err = blockTarget(ctx, c, in); err != nil {
			return 0, err
		}
	}
	s, err := oneSpec(in, "L", t)
	if err != nil {
		return 0, err
	}
	return runForwards(ctx, c, in, []fwdSpec{s}, func(f *forward) error {
		_, port, _ := net.SplitHostPort(f.listen)
		u := t.at(net.JoinHostPort(forwardHost(s.bind, "localhost"), port))
		fmt.Fprintln(in.out, u)
		if !in.on("url-only") {
			openURL(in, u)
		}
		return nil
	})
}

func runForwardShare(ctx context.Context, c *client, in *invocation) (int, error) {
	if _, err := parseBind(in.str("bind")); err != nil {
		return 0, usage(in.cmd, "--bind: %v", err)
	}
	t, ok, err := parseFwdTarget(in.cmd, in.args[0])
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, usage(in.cmd, "target %q is not a URL, host:port or port", in.args[0])
	}
	if !strings.Contains(in.args[0], "://") {
		t.u = nil
	}
	s, err := oneSpec(in, "R", t)
	if err != nil {
		return 0, err
	}
	return runForwards(ctx, c, in, []fwdSpec{s}, func(f *forward) error {
		_, port, _ := net.SplitHostPort(f.listen)
		server := "localhost"
		if u, err := url.Parse(c.srv.Name); err == nil && u.Hostname() != "" {
			server = u.Hostname()
		}
		fmt.Fprintln(in.out, t.at(net.JoinHostPort(forwardHost(s.bind, server), port)))
		return nil
	})
}

// blockTarget finds the port a program in a terminal block listens on.
func blockTarget(ctx context.Context, c *client, in *invocation) (fwdTarget, error) {
	b, err := c.resolveOne(ctx, "block", in.args[0], in.str("session"), "")
	if err != nil {
		return fwdTarget{}, err
	}
	if err := c.attach(ctx, b.Session); err != nil {
		return fwdTarget{}, err
	}
	var ports struct {
		Ports []struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
			PID     int    `json:"pid"`
		} `json:"ports"`
		Processes []struct {
			PID    int    `json:"pid"`
			Name   string `json:"name"`
			Script string `json:"script"`
		} `json:"processes"`
	}
	err = c.rpc(ctx, "block.method", map[string]any{"session_id": b.Session, "block_id": b.Block, "method": "ports"}, &ports)
	if err != nil || len(ports.Ports) == 0 {
		return fwdTarget{}, fail(1, "no program in block %q is listening on a TCP port", in.args[0])
	}
	if len(ports.Ports) > 1 {
		var list strings.Builder
		fmt.Fprintf(&list, "the programs in block %q listen on %d ports; forward one with:", in.args[0], len(ports.Ports))
		for _, p := range ports.Ports {
			label := ""
			for _, pr := range ports.Processes {
				if pr.PID == p.PID {
					label = pr.Name
					if pr.Script != "" {
						label = filepath.Base(pr.Script)
					}
				}
			}
			fmt.Fprintf(&list, "\n  openrex forward open %s  (%s)", net.JoinHostPort(listenerHost(p.Address), strconv.Itoa(p.Port)), label)
		}
		return fwdTarget{}, fail(1, "%s", list.String())
	}
	in.set["session"], in.values["session"] = true, b.Session
	p := ports.Ports[0]
	host := listenerHost(p.Address)
	return fwdTarget{&url.URL{Scheme: "http", Host: net.JoinHostPort("localhost", strconv.Itoa(p.Port))}, host, p.Port}, nil
}

// listenerHost is where the server reaches a program listening on address:
// itself for an address of every interface, by the address's own IP version.
func listenerHost(address string) string {
	a, err := netip.ParseAddr(address)
	switch {
	case err != nil:
		return "127.0.0.1"
	case a.Is4() || a.Is4In6():
		if a.IsUnspecified() || a.Unmap().IsUnspecified() {
			return "127.0.0.1"
		}
		return a.Unmap().String()
	case a.IsUnspecified():
		return "::1"
	}
	return a.String()
}

// openURL hands a URL to $BROWSER (commands separated by colons, %s for
// the URL), or else the system's handler. The first command that starts
// is the one: if it fails, openURL warns and goes no further.
func openURL(in *invocation, u string) {
	run := func(name string, args ...string) {
		if err := exec.Command(name, args...).Run(); err != nil {
			fmt.Fprintf(in.stderr, "warning: could not open %s: %s: %v\n", u, name, err)
		}
	}
	if b := os.Getenv("BROWSER"); b != "" && (strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) {
		for _, command := range strings.Split(b, ":") {
			args := strings.Fields(command)
			if len(args) == 0 {
				continue
			}
			substituted := false
			for i, a := range args {
				if strings.Contains(a, "%s") {
					args[i], substituted = strings.ReplaceAll(a, "%s", u), true
				}
			}
			if !substituted {
				args = append(args, u)
			}
			if _, err := exec.LookPath(args[0]); err != nil {
				continue
			}
			run(args[0], args[1:]...)
			return
		}
	}
	switch runtime.GOOS {
	case "darwin":
		run("open", u)
	case "windows":
		run("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		run("xdg-open", u)
	}
}

func runForwardAgent(ctx context.Context, c *client, in *invocation) (int, error) {
	agent := in.str("agent")
	if agent == "" {
		agent = os.Getenv("SSH_AUTH_SOCK")
	}
	if agent == "" {
		return 0, usage(in.cmd, "no SSH agent to forward: SSH_AUTH_SOCK is not set; start an agent or give --agent")
	}
	return runForwards(ctx, c, in, []fwdSpec{{dir: "R", agent: true, tpath: localPath(agent)}}, nil)
}

// runForwards sets up the forwards and relays until they stop, the
// session ends or the command is interrupted, which closes the blocks.
func runForwards(ctx context.Context, c *client, in *invocation, specs []fwdSpec, ready func(*forward) error) (int, error) {
	ctx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	// A forward names this machine in its hello, as Rex's does.
	c.info.Label = clientLabel()
	f := &forwarder{c: c, in: in, fwds: map[string]*forward{}, log: &fwdLogger{out: in.stderr, verbose: in.num("verbose") > 0}, via: c.srv.Name, ready: ready, linked: make(chan struct{})}
	close(f.linked)
	query := in.str("session")
	results, err := c.resolveAll(ctx, []string{"session"}, []string{query}, "", "")
	if err != nil {
		return 0, err
	}
	if r := results[0]; r.Status != "resolved" || r.Target == nil {
		return 0, targetError([]string{"session"}, query, r)
	} else {
		f.sid = r.Target.Session
	}
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.runCtx = runCtx
	if f.conn, err = c.control(runCtx); err != nil {
		return 0, err
	}
	defer func() { f.current().Close() }()
	if err := f.call(ctx, "session.attach", map[string]string{"session_id": f.sid}, nil); err != nil {
		return 0, err
	}
	// A forward set up again takes over the block a killed run left, unless
	// a -R forward asks for any free port. As with Rex's CLI, that run may
	// still be listed, its connection lost.
	left := map[string]string{}
	away := map[string]bool{}
	existing, err := listForwards(ctx, f.call, f.sid)
	if err == nil {
		for _, e := range existing {
			if e.State == "orphaned" || e.State == "away" {
				left[e.label] = e.Block
				away[e.Block] = e.State == "away"
			}
		}
		for _, e := range existing {
			reused := false
			for _, s := range specs {
				reused = reused || left[s.label()] == e.Block && !(s.dir == "R" && s.lpath == "" && s.port == 0)
			}
			if e.State == "orphaned" && !reused {
				f.log.log("WARN", "found a forward that nothing is carrying; close it with openrex forward close", "block", e.Block, "label", e.label)
			}
		}
	}
	for _, s := range specs {
		if id := left[s.label()]; id != "" && !(s.dir == "R" && s.lpath == "" && s.port == 0) {
			delete(left, s.label())
			if err := f.call(ctx, "session.own_block", map[string]any{"session_id": f.sid, "block_ids": []string{id}, "mode": "take"}, nil); err == nil {
				if err := f.adopt(ctx, runCtx, s, id, away[id]); err == nil {
					continue
				}
			}
		}
		if s.agent {
			// A session has one forwarded agent, and the newest wins.
			for _, e := range existing {
				if e.sshAgent && f.fwds[e.Block] == nil && f.call(ctx, "block.close", map[string]string{"session_id": f.sid, "block_id": e.Block}, nil) == nil {
					f.log.log("WARN", "replaced the SSH agent forward the session already had", "block", e.Block, "client", e.ClientLabel, "state", e.State)
				}
			}
		}
		if err := f.start(ctx, runCtx, s); err != nil {
			f.closeAll()
			return 0, err
		}
	}
	for {
		select {
		case <-ctx.Done():
			f.closeAll()
			return 0, nil
		case ev, ok := <-f.current().Events:
			if !ok {
				// Rex keeps its forwards through a dropped connection: the
				// listeners stay open while it reconnects and carries on with
				// the same blocks.
				code, err := f.reconnect(ctx)
				switch {
				case ctx.Err() != nil:
					f.closeAll()
					return 0, nil
				case err != nil || code >= 0:
					f.closeListeners()
					return max(code, 0), err
				case f.remaining() == 0:
					return 0, nil
				}
				continue
			}
			if code, err := f.event(runCtx, ev); err != nil || code >= 0 {
				f.closeListeners()
				return max(code, 0), err
			}
		}
	}
}

func (f *forwarder) current() *transport.Control {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conn
}

// link waits until a control connection is usable and returns it.
func (f *forwarder) link(ctx context.Context) (*transport.Control, error) {
	f.mu.Lock()
	linked := f.linked
	f.mu.Unlock()
	select {
	case <-linked:
		return f.current(), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// reconnect replaces a lost control connection, retrying with backoff as
// Rex does. The server resumes the same client when it can, so its blocks
// stay owned; otherwise the forwarder attaches again and takes its blocks
// back. Forwards whose blocks are gone stop. code is -1 to keep going.
func (f *forwarder) reconnect(ctx context.Context) (int, error) {
	f.mu.Lock()
	old := f.conn
	f.linked = make(chan struct{})
	f.mu.Unlock()
	old.Close()
	f.log.log("INFO", "lost the connection to the server; reconnecting", "err", old.Lost())
	var conn *transport.Control
	for delay := 500 * time.Millisecond; ; delay = min(2*delay, 10*time.Second) {
		var err error
		if conn, err = f.c.dialControl(f.runCtx, true, old.Token); err == nil {
			break
		}
		f.log.log("DEBUG", "could not reconnect", "err", errText(err), "retry", delay.String())
		select {
		case <-ctx.Done():
			return -1, nil
		case <-time.After(delay):
		}
	}
	call := func(method string, payload, result any) error {
		ctx, cancel := context.WithTimeout(f.runCtx, 30*time.Second)
		defer cancel()
		return conn.Call(ctx, method, payload, result)
	}
	gone := func(err error) (int, error) {
		conn.Close()
		var we *transport.WireError
		if errors.As(err, &we) && (we.Code == "session_not_found" || we.Code == "not_found") {
			return 3, fail(3, "session …%s is gone, so its forwards stopped", shortID(f.sid))
		}
		return 0, err
	}
	if conn.Resumed {
		f.log.log("INFO", "reconnected")
	} else {
		f.log.log("INFO", "reconnected as a new client")
		if err := call("session.attach", map[string]string{"session_id": f.sid}, nil); err != nil {
			return gone(err)
		}
	}
	var blocks struct {
		Blocks []struct {
			ID string `json:"block_id"`
		} `json:"blocks"`
	}
	if err := call("session.list_blocks", map[string]string{"session_id": f.sid}, &blocks); err != nil {
		return gone(err)
	}
	live := map[string]bool{}
	for _, b := range blocks.Blocks {
		live[b.ID] = true
	}
	f.mu.Lock()
	var keep []*forward
	for _, id := range f.order {
		if fw := f.fwds[id]; !fw.done {
			keep = append(keep, fw)
		}
	}
	f.mu.Unlock()
	for _, fw := range keep {
		if !live[fw.block] {
			f.closedForward(fw)
			continue
		}
		if conn.Resumed {
			continue
		}
		if err := call("session.own_block", map[string]any{"session_id": f.sid, "block_ids": []string{fw.block}, "mode": "take"}, nil); err != nil {
			f.log.log("WARN", "couldn't take back a forward's block: "+errText(err), "forward", fw.spec.String(), "block", fw.block)
			f.closedForward(fw)
			continue
		}
		f.log.log("DEBUG", "took back the block", "forward", fw.spec.String(), "block", fw.block)
	}
	f.mu.Lock()
	f.conn = conn
	close(f.linked)
	f.mu.Unlock()
	return -1, nil
}

// closedForward stops a forward whose block is gone.
func (f *forwarder) closedForward(fw *forward) {
	f.mu.Lock()
	fw.done = true
	f.mu.Unlock()
	if fw.ln != nil {
		fw.ln.Close()
	}
	f.log.log("WARN", "the forward's block was closed on the server, so the forward stopped", "forward", fw.spec.String(), "block", fw.block)
}

func (f *forwarder) call(ctx context.Context, method string, payload, result any) error {
	err := f.current().Call(ctx, method, payload, result)
	var we *transport.WireError
	if errors.As(err, &we) {
		code := 1
		if we.Code == "session_not_found" || we.Code == "not_found" {
			code = 3
		}
		return fail(code, "%s", we.Message)
	}
	return err
}

func (f *forwarder) remaining() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, fw := range f.fwds {
		if !fw.done {
			n++
		}
	}
	return n
}

// adopt carries on with a block left behind for the same forward. One whose
// forwarder is still listed, its connection lost, is announced as Rex's CLI
// announces it.
func (f *forwarder) adopt(ctx, runCtx context.Context, s fwdSpec, id string, away bool) error {
	fw := &forward{spec: s, block: id}
	if s.dir == "L" {
		ln, err := s.listenHere()
		if err != nil {
			return err
		}
		fw.ln, fw.listen = ln, ln.Addr().String()
		go f.accept(runCtx, fw)
	} else {
		var info tunnelInfoReply
		if err := f.call(ctx, "block.method", map[string]any{"session_id": f.sid, "block_id": id, "method": "info"}, &info); err != nil {
			return err
		}
		fw.listen = info.Address
	}
	f.mu.Lock()
	f.fwds[id] = fw
	f.order = append(f.order, id)
	f.mu.Unlock()
	if !away {
		f.log.log("DEBUG", "took over a tunnel block", "forward", s.String(), "block", id)
	} else {
		f.log.log("INFO", "adopted a block that an earlier openrex forward left behind", "forward", s.String(), "block", id)
		if s.dir == "L" {
			f.log.log("INFO", "forwarding", "listen", fw.listen, "to", s.target(), "via", f.via)
		} else {
			f.log.log("INFO", "forwarding", "listen", fw.listen, "on", f.via, "to", s.target())
		}
	}
	if f.ready != nil {
		return f.ready(fw)
	}
	return nil
}

func (f *forwarder) start(ctx, runCtx context.Context, s fwdSpec) error {
	fw := &forward{spec: s}
	var options map[string]any
	flavor := "com.superlogical.tunnel.dial"
	if s.dir == "L" {
		ln, err := s.listenHere()
		if err != nil {
			return fail(1, "listening for %s: %v", s.String(), err)
		}
		fw.ln, fw.listen = ln, ln.Addr().String()
		options = map[string]any{"client_address": fw.listen}
		if s.tpath != "" {
			options["path"] = s.tpath
		} else {
			options["host"], options["port"] = s.host, s.hport
		}
	} else {
		flavor = "com.superlogical.tunnel.listen"
		options = map[string]any{"client_target": s.target()}
		switch {
		case s.agent:
			options["ssh_agent"] = true
		case s.lpath != "":
			options["path"] = s.lpath
		default:
			options["address"] = s.bind
			if s.port != 0 {
				options["port"] = s.port
			}
		}
	}
	var created struct {
		Block string `json:"block_id"`
	}
	if err := f.conn.Call(ctx, "session.new_block", map[string]any{"session_id": f.sid, "flavor": flavor, "options": options, "label": s.label()}, &created); err != nil {
		if fw.ln != nil {
			fw.ln.Close()
		}
		var we *transport.WireError
		if errors.As(err, &we) {
			seq := f.conn.Seq()
			return fail(1, "creating the block for %s: stream response \"control-%d\" failed: %s (status=%d code=%s)", s.String(), seq, we.Message, we.Status, we.Code)
		}
		return err
	}
	fw.block = created.Block
	f.mu.Lock()
	f.fwds[fw.block] = fw
	f.order = append(f.order, fw.block)
	f.mu.Unlock()
	f.log.log("DEBUG", "created a tunnel block", "forward", s.String(), "block", fw.block)
	if s.dir == "L" {
		f.log.log("INFO", "forwarding", "listen", fw.listen, "to", s.target(), "via", f.via)
		go f.accept(runCtx, fw)
	} else {
		var info tunnelInfoReply
		if err := f.call(ctx, "block.method", map[string]any{"session_id": f.sid, "block_id": fw.block, "method": "info"}, &info); err != nil {
			return err
		}
		fw.listen = info.Address
		f.log.log("INFO", "forwarding", "listen", fw.listen, "on", f.via, "to", s.target())
	}
	if f.ready != nil {
		return f.ready(fw)
	}
	return nil
}

func errText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func (f *forwarder) accept(ctx context.Context, fw *forward) {
	for {
		nc, err := fw.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			peer := ""
			if a, ok := nc.RemoteAddr().(*net.TCPAddr); ok {
				peer = a.String()
			}
			// A Unix socket's peer has no address to name.
			kv := []string{"listen", fw.listen}
			if _, ok := nc.RemoteAddr().(*net.TCPAddr); ok {
				kv = append(kv, "peer", peer)
			}
			stream, err := f.open(ctx, fw, newConnRef())
			if err != nil {
				nc.Close()
				f.log.log("DEBUG", "relay ended", append(kv, "err", errText(err))...)
				return
			}
			f.log.log("DEBUG", "relay opened stream", kv...)
			f.log.log("DEBUG", "relay ended", append(kv, "err", errText(relayStream(nc, stream)))...)
		}()
	}
}

func (f *forwarder) open(ctx context.Context, fw *forward, ref string) (*transport.ByteStream, error) {
	// A connection that arrives while the control connection is down waits
	// for it to come back.
	conn, err := f.link(ctx)
	if err != nil {
		return nil, err
	}
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	if err := conn.Call(ctx, "data.connect", map[string]string{"session_id": f.sid, "block_id": fw.block, "data_ref_id": ref, "subprotocol": "rex.data.bytes.v1"}, &ticket); err != nil {
		return nil, err
	}
	return conn.OpenBytes(ctx, ticket.Ticket)
}

// errClosedEarly is how a relay ends when the server closes the stream
// normally while this end's connection is still sending.
var errClosedEarly = errors.New("streamrelay: stream closed before the connection finished")

// relayStream relays a connection and a stream as Rex's streamrelay does.
// The first failure is the relay's: it drops the stream and resets the
// connection, and later ones do not count. Once the stream's data has
// ended, the relay watches for the server closing it: a close with a
// failure ends the relay as "stream ended", and a normal close before the
// connection finished sending ends it too. Once both ends have finished,
// the relay waits for the server to close the stream, and how it closes
// then does not count.
//
// Rex's stream reports its end to that watch just before a read the end
// fails returns, so when the server cuts a stream that the relay is
// reading, Rex's own relay reports "stream ended" instead of the read's
// failure now and then. This one always reports the read's, as Rex nearly
// always does.
func relayStream(nc net.Conn, s *transport.ByteStream) error {
	defer nc.Close()
	defer s.Abort()
	r := &relayer{nc: nc, s: s}
	ended := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(relayEnd{s}, nc); err != nil {
			r.abort(fmt.Errorf("streamrelay: connection to stream: %w", err))
			return
		}
		r.halfClosed.Store(true)
		if err := s.CloseWrite(); err != nil {
			r.abort(fmt.Errorf("streamrelay: half-close stream: %w", transport.DataError(err)))
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(nc, relayEnd{s}); err != nil {
			r.abort(fmt.Errorf("streamrelay: stream to connection: %w", err))
			return
		}
		if cw, ok := nc.(interface{ CloseWrite() error }); ok {
			if err := cw.CloseWrite(); err != nil {
				r.abort(fmt.Errorf("streamrelay: half-close connection: %w", err))
				return
			}
		}
		go func() {
			defer close(ended)
			end := s.Finish()
			switch {
			case errors.Is(end, context.Canceled) || errors.Is(end, context.DeadlineExceeded):
				r.abort(end)
			case end != nil:
				r.abort(fmt.Errorf("streamrelay: stream ended: %w", transport.DataError(end)))
			case !r.halfClosed.Load():
				r.abort(errClosedEarly)
			}
		}()
	}()
	wg.Wait()
	r.mu.Lock()
	r.done = true
	err := r.err
	r.mu.Unlock()
	if err == nil {
		<-ended
	}
	return err
}

// relayer holds a relay's first failure.
type relayer struct {
	nc         net.Conn
	s          *transport.ByteStream
	halfClosed atomic.Bool // the connection's data has all gone into the stream
	mu         sync.Mutex
	err        error
	done       bool
}

// abort ends the relay with err unless it already ended: it drops the
// stream and resets the connection.
func (r *relayer) abort(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil || r.done {
		return
	}
	r.err = err
	r.s.Abort()
	if tc, ok := r.nc.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	r.nc.Close()
}

// relayEnd is a relayed stream whose failures read as Rex's do.
type relayEnd struct{ s *transport.ByteStream }

func (r relayEnd) Read(p []byte) (int, error) {
	n, err := r.s.Read(p)
	if err != nil && err != io.EOF {
		err = transport.DataError(err)
	}
	return n, err
}

func (r relayEnd) Write(p []byte) (int, error) {
	n, err := r.s.Write(p)
	if err != nil {
		err = transport.DataError(err)
	}
	return n, err
}

type controlEvent struct {
	Type    string `json:"type"`
	Payload struct {
		SessionID string `json:"session_id"`
		Event     struct {
			Type    string `json:"type"`
			Payload struct {
				BlockID  string          `json:"block_id"`
				ClientID string          `json:"client_id"`
				Name     string          `json:"name"`
				Payload  json.RawMessage `json:"payload"`
			} `json:"payload"`
		} `json:"event"`
	} `json:"payload"`
}

// event handles one event. code is -1 to keep going.
func (f *forwarder) event(ctx context.Context, raw json.RawMessage) (int, error) {
	var ev controlEvent
	if json.Unmarshal(raw, &ev) != nil {
		return -1, nil
	}
	if ev.Type == "session_destroyed" && ev.Payload.SessionID == f.sid {
		return 3, fail(3, "session …%s is gone, so its forwards stopped", shortID(f.sid))
	}
	if ev.Type != "session_event" || ev.Payload.SessionID != f.sid {
		return -1, nil
	}
	e := ev.Payload.Event
	f.mu.Lock()
	fw := f.fwds[e.Payload.BlockID]
	f.mu.Unlock()
	switch {
	case e.Type == "client_disconnected" && e.Payload.ClientID == f.current().ID:
		// Destroying the session detaches its clients before it closes the
		// blocks.
		return 3, fail(3, "session …%s is gone, so its forwards stopped", shortID(f.sid))
	case e.Type == "block_event" && e.Payload.Name == "connection_requested":
		var req struct {
			Ref    string `json:"ref"`
			Peer   string `json:"peer"`
			Client string `json:"client"`
		}
		if json.Unmarshal(e.Payload.Payload, &req) != nil {
			return -1, nil
		}
		if req.Client != f.current().ID {
			f.log.log("DEBUG", "ignoring a connection request for another client", "block", e.Payload.BlockID, "client", req.Client)
		} else if fw != nil {
			go f.answer(ctx, fw, req.Ref, req.Peer)
		}
	case e.Type == "block_closed" && fw != nil:
		f.closedForward(fw)
		if f.remaining() == 0 {
			return 0, nil
		}
	}
	return -1, nil
}

// answer connects a connection the server accepted to the target here.
func (f *forwarder) answer(ctx context.Context, fw *forward, ref, peer string) {
	kv := []string{"forward", fw.spec.String(), "peer", peer}
	f.log.log("DEBUG", "connection opened", kv...)
	stream, err := f.open(ctx, fw, ref)
	if err == nil {
		network := "tcp"
		if fw.spec.tpath != "" {
			network = "unix"
		}
		target := append(kv, "target", fw.spec.target())
		var nc net.Conn
		if nc, err = net.DialTimeout(network, fw.spec.target(), 10*time.Second); err != nil {
			err = fmt.Errorf("streamrelay: %w", err)
			stream.Abort()
			f.log.log("DEBUG", "relay dial failed", append(target, "err", errText(err))...)
		} else {
			f.log.log("DEBUG", "relay dialed target", target...)
			err = relayStream(nc, stream)
			f.log.log("DEBUG", "relay ended", append(target, "err", errText(err))...)
		}
	}
	f.log.log("DEBUG", "connection closed", append(kv, "err", errText(err))...)
}

func (f *forwarder) closeListeners() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, fw := range f.fwds {
		if fw.ln != nil {
			fw.ln.Close()
			if fw.spec.lpath != "" {
				_ = os.Remove(fw.spec.lpath)
			}
		}
	}
}

// closeAll ends every forward and closes its block on the server.
func (f *forwarder) closeAll() {
	f.closeListeners()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	f.mu.Lock()
	var blocks []string
	for _, id := range f.order {
		if !f.fwds[id].done {
			blocks = append(blocks, id)
		}
	}
	f.mu.Unlock()
	if len(blocks) == 0 {
		return
	}
	// Interrupted while the connection was down, Rex connects once more to
	// close its blocks.
	conn := f.current()
	select {
	case <-conn.Done:
		next, err := f.c.dialControl(ctx, true, conn.Token)
		if err != nil {
			return
		}
		defer next.Close()
		conn = next
	default:
	}
	for _, id := range blocks {
		_ = conn.Call(ctx, "block.close", map[string]string{"session_id": f.sid, "block_id": id}, nil)
	}
}
