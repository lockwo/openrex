package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	mrand "math/rand/v2"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/sshaskpass"
)

// RemoteCommand is the program an ssh endpoint runs on the remote machine
// to find its server.
var RemoteCommand = "openrex"

// remotePrograms are where the remote program is looked for, in order:
// on the PATH that ssh's commands get, then where a per-user install puts
// it.
func remotePrograms() []string { return []string{RemoteCommand, "~/.local/bin/" + RemoteCommand} }

// checkSSH validates an ssh:// endpoint. The destination goes to ssh after
// "--", so it can never be read as an option.
func checkSSH(u *url.URL) error {
	host := u.Hostname()
	if host == "" || !safeName(host) && net.ParseIP(host) == nil {
		return fmt.Errorf("ssh endpoint %q must name a host", u.String())
	}
	if u.User != nil {
		if _, password := u.User.Password(); password || !safeName(u.User.Username()) {
			return fmt.Errorf("ssh endpoint %q has an invalid user", u.Redacted())
		}
	}
	if p := u.Port(); p != "" {
		if port, err := strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("ssh endpoint %q has an invalid port", u.String())
		}
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("ssh endpoint %q must not include a path, query or fragment", u.String())
	}
	return nil
}

func safeName(s string) bool {
	if s == "" || s[0] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.", r)) {
			return false
		}
	}
	return true
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// sshStatusArgs runs a remote command through a shared master connection,
// as Rex does. Windows OpenSSH cannot multiplex connections, so there each
// command connects on its own.
func sshStatusArgs(control, dest string, remote ...string) []string {
	mux := []string{"-o", "ControlMaster=auto", "-o", `ControlPath="` + control + `"`, "-o", "ControlPersist=10"}
	if runtime.GOOS == "windows" {
		mux = []string{"-o", "ControlMaster=no", "-o", "ControlPath=none"}
	}
	args := append(append([]string{"-T"}, mux...), "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=5", "-o", "BatchMode=yes", "--", dest)
	return append(args, remote...)
}

func sshForwardArgs(local, remote, dest string) []string {
	return []string{"-N", "-T", "-o", "ExitOnForwardFailure=yes", "-o", "StreamLocalBindUnlink=yes", "-o", "StreamLocalBindMask=0177",
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=5", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "BatchMode=yes",
		"-L", local + ":" + remote, "--", dest}
}

// findSSH finds the ssh client: on PATH, else where macOS and Linux put it.
func findSSH() (string, error) {
	if p, err := exec.LookPath("ssh"); err == nil {
		return p, nil
	}
	if runtime.GOOS == "windows" {
		return "", &sshError{kind: sshNotInstalled, err: errors.New("no ssh on PATH")}
	}
	if fi, err := os.Stat("/usr/bin/ssh"); err == nil && !fi.IsDir() {
		return "/usr/bin/ssh", nil
	}
	return "", &sshError{kind: sshNotInstalled, err: errors.New("no ssh on PATH or at /usr/bin/ssh")}
}

// sshRoute is what one connection learns about an ssh host.
type sshRoute struct {
	ssh     string // the ssh client
	askpass *sshaskpass.Server
	timeout time.Duration
	dest    string // the endpoint, as ssh gets it
	host    string // the endpoint without its scheme, as messages name it
	dir     string // where the forwarded sockets and master connections live
	control string // the master connection's socket
	program string // the remote program that answered
	godebug bool   // the host's GODEBUG stops Go programs, so commands clear it
	windows bool   // the host looks like Windows
}

// remote is a remote command of the program that answered.
func (r *sshRoute) remote(args ...string) []string {
	cmd := append([]string{r.program}, args...)
	if r.godebug && !r.windows {
		return []string{"sh", "-c", shellQuote("GODEBUG= exec " + strings.Join(cmd, " "))}
	}
	return cmd
}

// startError is ssh failing to start.
func (r *sshRoute) startError(err error) error {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		return &sshError{kind: sshNotInstalled, err: fmt.Errorf("starting %s: %w", r.ssh, err)}
	}
	return tunnelError(r.dest, err, nil)
}

// run runs ssh to the end and returns its standard output. Once ctx ends
// it stops ssh, keeping what ssh printed.
func (r *sshRoute) run(ctx context.Context, args []string) ([]byte, error) {
	var out bytes.Buffer
	stderr := &lineRing{}
	cmd := exec.Command(r.ssh, r.promptArgs(args, 20)...)
	cmd.Env, cmd.Stdout, cmd.Stderr, cmd.WaitDelay = r.env(), &out, stderr, time.Second
	if err := cmd.Start(); err != nil {
		return nil, r.startError(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return out.Bytes(), sshExitError(r.dest, err, stderr.lines())
		}
		return out.Bytes(), nil
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
		return nil, &stoppedError{stderr.lines(), ctx.Err()}
	}
}

// Logins a host drops are tried again, after a growing pause, until they
// have taken loginRetryTime.
const (
	loginRetryFirst = 50 * time.Millisecond
	loginRetryMax   = time.Second
	loginRetryTime  = 6 * time.Second
)

// output runs a remote command, trying again while the host drops the
// login, as sshd does when too many logins are in progress at once.
func (r *sshRoute) output(ctx context.Context, remote []string) ([]byte, error) {
	args := sshStatusArgs(r.control, r.dest, remote...)
	var start time.Time
	var delay time.Duration
	for tries := 1; ; tries++ {
		out, err := r.run(ctx, args)
		var se *sshError
		if !errors.As(err, &se) || !se.droppedBeforeLogin() {
			return out, err
		}
		if start.IsZero() {
			start = time.Now()
		}
		delay = min(max(2*delay, loginRetryFirst), loginRetryMax)
		wait := delay/2 + mrand.N(delay+1)
		if time.Since(start)+wait > loginRetryTime {
			return nil, &loginDroppedError{tries, err}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// status runs the remote server status, looking for the program where it
// may be installed.
func (r *sshRoute) status(ctx context.Context) ([]byte, error) {
	saw127 := false
	for _, program := range remotePrograms() {
		if r.windows && program != RemoteCommand {
			break
		}
		r.program = program
		out, err := r.plainStatus(ctx)
		var re *remoteError
		if errors.As(err, &re) && re.notFound() {
			saw127 = saw127 || re.code == 127
			continue
		}
		return out, err
	}
	return nil, &rexNotFoundError{host: r.host, dest: r.dest, windows: r.windows, ambiguous: !r.windows && !saw127}
}

// plainStatus runs the status of one program. A host whose GODEBUG stops
// Go programs gets the command again through sh, without GODEBUG.
func (r *sshRoute) plainStatus(ctx context.Context) ([]byte, error) {
	out, err := r.output(ctx, r.remote("server", "status", "--json"))
	var re *remoteError
	if r.godebug || r.windows || !errors.As(err, &re) || !re.stoppedByGodebug() {
		return out, err
	}
	r.godebug = true
	again, err2 := r.output(ctx, r.remote("server", "status", "--json"))
	if errors.As(err2, &re) && !re.errorLine() {
		r.godebug = false
		return out, err
	}
	return again, err2
}

// hostFailure words a remote command that failed: the program saying it
// found no server, or the command failing on its own.
func (r *sshRoute) hostFailure(re *remoteError) error {
	if re.errorLine() {
		return &noServerError{host: r.host, message: re.message()}
	}
	return &hostCommandError{host: r.host, windows: r.windows, err: re}
}

// stdioError words a dial-stdio session that ended before it answered.
func (r *sshRoute) stdioError(err error) error {
	var re *remoteError
	switch {
	case !errors.As(err, &re):
		return err
	case re.notFound():
		return &rexNotFoundError{host: r.host, dest: r.dest, windows: r.windows}
	}
	return &stdioError{host: r.host, err: re}
}

// tunnel reaches the remote server: through a forwarded local socket, or,
// when ssh cannot forward to the server, over the standard input and output
// of an ssh session per connection.
type tunnel struct {
	route *sshRoute
	cmd   *exec.Cmd // the forward
	local string    // the forward's local socket
	stdio []string  // the remote command of each stdio session

	mu        sync.Mutex
	failed    error // a stdio session that ended before it answered
	remote    string
	stderr    *lineRing
	ready     time.Time
	rechecked bool
}

// openTunnel asks the remote machine where its server listens, then
// forwards a private local socket to that socket.
func openTunnel(ctx context.Context, u *url.URL) (result *tunnel, err error) {
	r := &sshRoute{dest: u.String(), program: RemoteCommand, timeout: sshaskpass.Timeout(ctx)}
	r.host = strings.TrimPrefix(r.dest, "ssh://")
	if r.ssh, err = findSSH(); err != nil {
		return nil, err
	}
	root, err := endpoint.RuntimeRoot()
	if err != nil {
		return nil, &sshError{dest: r.dest, err: err}
	}
	r.dir = filepath.Join(root, "ssh")
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return nil, &sshError{dest: r.dest, err: err}
	}
	r.control = filepath.Join(r.dir, "c"+randomHex(4)+".0")
	if sshaskpass.Interactive() && os.Getenv("SSH_ASKPASS") == "" && os.Getenv("SSH_ASKPASS_REQUIRE") == "" {
		r.askpass, err = sshaskpass.Start(r.dir)
		if err != nil {
			return nil, err
		}
		defer func() {
			if result == nil {
				r.askpass.Close()
			}
		}()
	}
	t := &tunnel{route: r}
	socket := cachedSSHSocket(r.dest)
	pipe := false
	if socket == "" {
		out, statusErr := r.status(ctx)
		if statusErr != nil {
			var re *remoteError
			if errors.As(statusErr, &re) {
				return nil, r.hostFailure(re)
			}
			return nil, statusErr
		}
		socket, pipe, err = statusSocket(out)
		if err != nil {
			return nil, fmt.Errorf("reading the server status from %s: %w", r.host, err)
		}
		if socket != "" {
			storeSSHSocket(r.dest, socket)
		}
	}
	if socket == "" {
		// The host's server listens only on a named pipe, as on Windows, or
		// its status does not say: reach it through dial-stdio.
		r.windows = r.windows || pipe
		t.stdio = r.remote("__internal", "dial-stdio", "--autostart=false")
		return t, nil
	}
	err = t.forward(ctx, socket)
	var se *sshError
	if errors.As(err, &se) && se.kind == sshForward {
		t.stdio = r.remote("-S", shellQuote(socket), "__internal", "dial-stdio", "--autostart=false")
		return t, nil
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

// statusSocket reads where a remote server status says its Unix socket is,
// primary listeners first, and whether it listens on a named pipe.
func statusSocket(out []byte) (socket string, pipe bool, err error) {
	var st struct {
		Listeners []struct {
			Endpoint  string   `json:"endpoint"`
			Addresses []string `json:"addresses"`
			Transport string   `json:"transport"`
			Primary   bool     `json:"primary"`
		} `json:"listeners"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return "", false, err
	}
	for _, l := range st.Listeners {
		pipe = pipe || l.Transport == "named_pipe" || strings.HasPrefix(l.Endpoint, "npipe:")
	}
	ls := slices.Clone(st.Listeners)
	slices.SortStableFunc(ls, func(a, b struct {
		Endpoint  string   `json:"endpoint"`
		Addresses []string `json:"addresses"`
		Transport string   `json:"transport"`
		Primary   bool     `json:"primary"`
	}) int {
		switch {
		case a.Primary == b.Primary:
			return 0
		case a.Primary:
			return -1
		}
		return 1
	})
	for _, l := range ls {
		if !strings.HasPrefix(l.Endpoint, "unix://") {
			continue
		}
		if len(l.Addresses) > 0 && validSocket(l.Addresses[0]) {
			return l.Addresses[0], pipe, nil
		}
		if u, err := url.Parse(l.Endpoint); err == nil && validSocket(u.Path) {
			return path.Clean(u.Path), pipe, nil
		}
	}
	return "", pipe, nil
}

// validSocket accepts an absolute socket path ssh can forward to.
func validSocket(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.ContainsAny(p, ":\x00\r\n")
}

// forward starts ssh forwarding a private local socket to the remote one
// and waits for the socket to answer.
func (t *tunnel) forward(ctx context.Context, remote string) error {
	r := t.route
	local := filepath.Join(r.dir, randomHex(8)+".sock")
	stderr := &lineRing{scan: true}
	cmd := exec.Command(r.ssh, r.promptArgs(sshForwardArgs(local, remote, r.dest), 20)...)
	cmd.Env, cmd.Stderr, cmd.WaitDelay = r.env(), stderr, time.Second
	if err := cmd.Start(); err != nil {
		return r.startError(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	for {
		if c, err := net.Dial("unix", local); err == nil {
			c.Close()
			t.cmd, t.local = cmd, local
			t.remote, t.stderr, t.ready = remote, stderr, time.Now()
			return nil
		}
		select {
		case err := <-exited:
			os.Remove(local)
			if err == nil {
				err = exitStatus(0)
			}
			return tunnelError(r.dest, err, stderr.lines())
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			<-exited
			os.Remove(local)
			return &stoppedError{stderr.lines(), ctx.Err()}
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// failure is the first stdio session that ended before it answered.
func (t *tunnel) failure() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.failed
}

func (t *tunnel) fail(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failed == nil {
		t.failed = err
	}
}

func (t *tunnel) close() {
	t.closeForward()
	if t.route.askpass != nil {
		t.route.askpass.Close()
	}
}

func (r *sshRoute) env() []string {
	env := os.Environ()
	if r.askpass != nil {
		env = append(env, r.askpass.Env()...)
	}
	return env
}

// Interactive ssh can ask questions and gets a longer keepalive grace.
// Batch commands retain exactly the noninteractive argument list.
func (r *sshRoute) promptArgs(args []string, keepaliveCount int) []string {
	if !sshaskpass.Interactive() {
		return args
	}
	out := make([]string, 0, len(args)+2)
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			return append(out, args[i:]...)
		}
		if args[i] == "-o" && i+1 < len(args) && args[i+1] == "BatchMode=yes" {
			i++
			if d := r.timeout; d > 0 {
				seconds := max(1, int((d+time.Second-1)/time.Second))
				out = append(out, "-o", "ConnectTimeout="+strconv.Itoa(seconds))
			}
			continue
		}
		if args[i] == "ServerAliveCountMax=5" {
			out = append(out, "ServerAliveCountMax="+strconv.Itoa(keepaliveCount))
		} else {
			out = append(out, args[i])
		}
	}
	return out
}

// lineRing keeps the last lines a process writes, as ssh's errors quote
// them: without carriage returns or empty lines, each at most 1024 bytes.
type lineRing struct {
	mu      sync.Mutex
	partial []byte
	kept    []string
	scan    bool // stream readers stop scanning an overlong token, then drain
	stopped bool
}

const (
	ringLines   = 64
	ringLineMax = 1024
)

func (r *lineRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(p)
	for len(p) > 0 && !r.stopped {
		line, rest, newline := bytes.Cut(p, []byte{'\n'})
		if r.scan && len(r.partial)+len(line) >= 64<<10 {
			r.stopped = true
			r.partial = nil
			break
		}
		take := min(len(line), (64<<10)-len(r.partial))
		r.partial = append(r.partial, line[:take]...)
		if !newline {
			break
		}
		r.add(r.partial)
		r.partial = r.partial[:0]
		p = rest
	}
	return n, nil
}

func (r *lineRing) add(line []byte) {
	line = bytes.TrimRight(line, "\r")
	if len(line) == 0 {
		return
	}
	if len(line) > ringLineMax {
		line = line[:ringLineMax]
	}
	if len(r.kept) == ringLines {
		r.kept = r.kept[1:]
	}
	r.kept = append(r.kept, string(line))
}

// lines is what was written, a last line without a newline included.
func (r *lineRing) lines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.partial) > 0 {
		r.add(r.partial)
		r.partial = nil
	}
	return slices.Clone(r.kept)
}
