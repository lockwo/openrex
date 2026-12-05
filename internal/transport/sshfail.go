package transport

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lockwo/openrex/internal/sshaskpass"
)

// sshKind is what an ssh failure was about, judged from what ssh printed.
type sshKind int

const (
	sshOther sshKind = iota
	sshNotInstalled
	sshAuthentication
	sshHostKey
	sshForward
	sshConnect
)

var sshKindMessages = map[sshKind]string{
	sshNotInstalled:   "no ssh client is installed",
	sshAuthentication: "ssh authentication failed",
	sshHostKey:        "ssh host key verification failed",
	sshForward:        "ssh could not set up the forward",
	sshConnect:        "ssh could not connect to the host",
}

// sshPatterns are the parts of ssh's messages that tell what failed. The
// kinds are tried in this order, each against the lines from the last.
var sshPatterns = []struct {
	kind     sshKind
	patterns []string
}{
	{sshHostKey, []string{"Host key verification failed", "REMOTE HOST IDENTIFICATION HAS CHANGED", "host key is known for"}},
	{sshAuthentication, []string{"Permission denied (", "Too many authentication failures"}},
	{sshForward, []string{"administratively prohibited", "Could not request local forwarding", "cannot listen to", "unix_listener:", "Bad local forwarding specification"}},
	{sshConnect, []string{"Could not resolve hostname", "Connection refused", "Connection timed out", "Operation timed out", "No route to host", "Network is unreachable",
		"Connection closed by", "Connection reset by", "kex_exchange_identification", "not responding", "Broken pipe"}},
}

const (
	bannerTimeout = "Connection timed out during banner exchange"
	proxyStopped  = "its ProxyCommand or ProxyJump stopped before ssh could log in"
	loginAsksHint = "If the host asks you to do something, such as open a link, do that and try again"
)

// sshError is ssh itself failing: it could not run, log in, or forward.
type sshError struct {
	kind  sshKind
	dest  string
	line  string   // the line of ssh's output that tells what failed
	lines []string // what ssh printed, last lines first kept
	err   error
}

func (e *sshError) Error() string {
	msg, ok := sshKindMessages[e.kind]
	if !ok {
		msg = "ssh tunnel failed"
	}
	if e.dest != "" {
		msg += " (" + e.dest + ")"
	}
	switch {
	case e.line != "":
		msg += ": " + e.line
	case e.err != nil:
		msg += ": " + e.err.Error()
	}
	return msg
}

func (e *sshError) Unwrap() error { return e.err }

// droppedBeforeLogin reports a host that closed the connection before the
// login, as sshd does when too many logins are in progress at once.
func (e *sshError) droppedBeforeLogin() bool {
	host, ok := closedConnectionHost(e.line)
	return e.kind == sshConnect && ok && host != "UNKNOWN"
}

// loginTimedOut reports a login that stalled, which may be the host waiting
// for the user.
func (e *sshError) loginTimedOut() bool {
	if e.line == bannerTimeout {
		return false
	}
	for _, l := range e.lines {
		if l == bannerTimeout {
			return false
		}
	}
	if isLoginTimedOutLine(e.line) {
		return true
	}
	return len(e.lines) > 0 && isLoginTimedOutLine(e.lines[len(e.lines)-1])
}

// printed is what ssh printed beyond the line the message already quotes,
// cleaned for showing.
func (e *sshError) printed() []string {
	var rest []string
	for _, l := range e.lines {
		if l != e.line && !strings.HasSuffix(e.line, ": "+l) {
			rest = append(rest, l)
		}
	}
	return cleanLines(rest)
}

// remoteError is the remote command failing: ssh logged in, and the
// command it ran exited with a status of its own.
type remoteError struct {
	dest  string
	code  int
	lines []string
}

func (e *remoteError) Error() string {
	if len(e.lines) == 0 {
		return fmt.Sprintf("command on %s exited with status %d", e.dest, e.code)
	}
	return fmt.Sprintf("command on %s failed: %s", e.dest, e.lines[len(e.lines)-1])
}

// errorLine reports whether the remote program printed an "Error: " line.
func (e *remoteError) errorLine() bool {
	for _, l := range e.lines {
		if strings.HasPrefix(l, "Error: ") {
			return true
		}
	}
	return false
}

// notFound reports a remote shell that did not find the program: status 127
// from a POSIX shell, or 1 from Windows' cmd.exe when no "Error: " line says
// the program itself failed.
func (e *remoteError) notFound() bool {
	return e.code == 127 || e.code == 1 && !e.errorLine()
}

// message is what the remote program said: its last "Error: " line, else
// a Go runtime failure, else the last line, else the status.
func (e *remoteError) message() string {
	for i := len(e.lines) - 1; i >= 0; i-- {
		if msg, ok := strings.CutPrefix(e.lines[i], "Error: "); ok {
			return msg
		}
	}
	if l := e.crash(); l != "" {
		return l
	}
	if len(e.lines) == 0 {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.lines[len(e.lines)-1]
}

// crash is the first line in which the Go runtime reports a crash.
func (e *remoteError) crash() string {
	for _, l := range e.lines {
		if strings.HasPrefix(l, "fatal error: ") || strings.HasPrefix(l, "panic: ") {
			return l
		}
	}
	return ""
}

// stoppedByGodebug reports a remote program that GODEBUG stopped before
// it could start.
func (e *remoteError) stoppedByGodebug() bool {
	l := e.crash()
	return strings.HasPrefix(l, "fatal error: ") && strings.Contains(l, "GODEBUG")
}

// stoppedError is ssh still running when the connection's time ran out.
type stoppedError struct {
	lines []string
	err   error
}

func (e *stoppedError) Error() string {
	if errors.Is(e.err, context.DeadlineExceeded) {
		return "ssh did not finish in time"
	}
	return "canceled before ssh finished"
}

func (e *stoppedError) Unwrap() error { return e.err }

// SSHPrinted describes what ssh printed before a connection's time ran out
// with ssh still running, as Rex's CLI adds it to the timeout: "" when ssh
// printed nothing worth showing.
func SSHPrinted(err error) string {
	var stopped *stoppedError
	if !errors.As(err, &stopped) {
		return ""
	}
	lines := cleanLines(stopped.lines)
	if len(lines) == 0 {
		return ""
	}
	return printedBlock(lines) + "\n" + loginAsksHint
}

// sshFailure words a failure to reach the server through ssh as Rex's CLI
// does: the reason, what ssh printed, and how to fix it.
type sshFailure struct {
	err  error
	tail string
}

func (e *sshFailure) Error() string { return e.err.Error() + e.tail }
func (e *sshFailure) Unwrap() error { return e.err }

// rexNotFoundError is a host whose shell did not find the remote program.
type rexNotFoundError struct {
	host, dest string
	windows    bool
	ambiguous  bool // the shell may be Windows' cmd.exe
}

func (e *rexNotFoundError) Error() string {
	switch {
	case e.windows:
		return "openrex was not found on " + e.host + ", which looks like a Windows machine: either OpenRex is not installed there, or its folder is not on the system PATH. Install OpenRex there with its Windows installer, which adds it to the system PATH, and the next ssh session finds it"
	case e.ambiguous:
		return "openrex was not found on " + e.host + ": either OpenRex is not installed there, or it is not on the PATH that commands run over ssh get. If " + e.host + " runs Windows, install OpenRex with its Windows installer, which adds it to the system PATH. Otherwise, run \"openrex server install " + e.dest + "\" to install OpenRex there from here, or set PATH in a file that the shell reads for commands run without a login shell, such as ~/.cshrc for csh"
	}
	return "openrex was not found on " + e.host + ": either OpenRex is not installed there, or it is not on the PATH of a non-interactive shell. To install OpenRex there from here, run \"openrex server install " + e.dest + "\". Otherwise set PATH for non-interactive shells there, for example in ~/.bashrc for bash or ~/.zshenv for zsh, since ssh runs commands without a login shell"
}

// noServerError is a host whose program ran and said it found no server.
type noServerError struct {
	host, socket, message string
}

func (e *noServerError) Error() string {
	where := "on " + e.host
	if e.socket != "" {
		where = "at " + e.socket + " on " + e.host
	}
	if e.message != "" {
		where += " (" + e.message + ")"
	}
	return "no OpenRex server is running " + where + "; start one there with \"openrex server start\", or run \"openrex server install\" there so that one starts at boot and when needed"
}

// hostCommandError is a remote command that failed for another reason.
type hostCommandError struct {
	host    string
	windows bool
	err     *remoteError
}

func (e *hostCommandError) Error() string {
	msg := fmt.Sprintf("a command that OpenRex ran on %s to reach its server failed with exit status %d", e.host, e.err.code)
	if len(e.err.lines) > 0 {
		msg += ": " + e.err.message()
	}
	if e.err.stoppedByGodebug() {
		where := "often from /etc/environment"
		if e.windows {
			where = "often in the user or system environment variables"
		}
		msg += ". The ssh sessions on " + e.host + " set GODEBUG, " + where + ", to a value that stops Go programs such as openrex"
	}
	return msg
}

func (e *hostCommandError) Unwrap() error { return e.err }

// stdioError is the remote dial-stdio failing.
type stdioError struct {
	host string
	err  *remoteError
}

func (e *stdioError) Error() string {
	return "openrex __internal dial-stdio on " + e.host + " failed: " + e.err.message()
}

func (e *stdioError) Unwrap() error { return e.err }

// loginDroppedError is a host that dropped every login tried in time.
type loginDroppedError struct {
	tries int
	err   error
}

func (e *loginDroppedError) Error() string {
	return fmt.Sprintf("%v (the host dropped all %d tries before the login, most likely because too many ssh logins to it were in progress at once)", e.err, e.tries)
}

func (e *loginDroppedError) Unwrap() error { return e.err }

// sshExitError reads how an ssh process ended. A status other than 255 is
// the remote command's own; 255, a signal or a failure to run is ssh's.
func sshExitError(dest string, err error, lines []string) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Exited() && exit.ExitCode() != 255 {
		return &remoteError{dest: dest, code: exit.ExitCode(), lines: lines}
	}
	return tunnelError(dest, err, lines)
}

// tunnelError classifies an ssh process that ended, whatever its status.
func tunnelError(dest string, err error, lines []string) error {
	kind, line := classifyStderr(lines)
	if line == "" && len(lines) > 0 {
		line = lines[len(lines)-1]
	}
	return &sshError{kind: kind, dest: dest, line: line, lines: lines, err: err}
}

// classifyStderr finds the line that tells why ssh failed.
func classifyStderr(lines []string) (sshKind, string) {
	if n := len(lines); n > 0 {
		if host, ok := closedConnectionHost(lines[n-1]); ok && host == "UNKNOWN" {
			return classifyProxyClosed(lines[:n-1])
		}
	}
	return matchPatterns(lines)
}

// classifyProxyClosed reads a connection a ProxyCommand or ProxyJump
// closed, which ssh reports as closed by UNKNOWN.
func classifyProxyClosed(lines []string) (sshKind, string) {
	var rest []string
	for _, l := range lines {
		if !strings.HasPrefix(l, "kex_exchange_identification:") {
			rest = append(rest, l)
		}
	}
	if kind, line := matchPatterns(rest); kind != sshOther {
		return kind, line
	}
	if len(rest) == 0 {
		return sshConnect, proxyStopped + ". Run ssh to this host in a terminal to see the proxy's error, which ssh hides when it shares a connection"
	}
	return sshConnect, proxyStopped + ": " + rest[len(rest)-1]
}

func matchPatterns(lines []string) (sshKind, string) {
	for _, group := range sshPatterns {
		for i := len(lines) - 1; i >= 0; i-- {
			for _, p := range group.patterns {
				if strings.Contains(lines[i], p) {
					return group.kind, lines[i]
				}
			}
		}
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if isLoginTimedOutLine(lines[i]) {
			return sshConnect, lines[i]
		}
	}
	return sshOther, ""
}

// isLoginTimedOutLine matches ssh's "Connection to HOST port N timed out".
func isLoginTimedOutLine(s string) bool {
	rest, ok := strings.CutPrefix(s, "Connection to ")
	if !ok {
		return false
	}
	rest, ok = strings.CutSuffix(rest, " timed out")
	if !ok {
		return false
	}
	host, port, ok := strings.Cut(rest, " port ")
	return ok && host != "" && port != "" && strings.TrimLeft(port, "0123456789") == ""
}

// closedConnectionHost reads the host of ssh's "Connection closed by HOST
// port N" or "Connection reset by HOST port N".
func closedConnectionHost(s string) (string, bool) {
	rest, ok := strings.CutPrefix(s, "Connection closed by ")
	if !ok {
		if rest, ok = strings.CutPrefix(s, "Connection reset by "); !ok {
			return "", false
		}
	}
	host, port, ok := strings.Cut(rest, " port ")
	if !ok || host == "" || strings.Contains(host, " ") || port == "" || strings.TrimLeft(port, "0123456789") != "" {
		return "", false
	}
	return host, true
}

// cleanLines keeps the last lines of ssh's output worth showing: at most
// ten, 2000 bytes in all, without the noise every ssh run prints.
func cleanLines(lines []string) []string {
	var kept []string
	budget := 2000
	for i := len(lines) - 1; i >= 0 && len(kept) < 10 && budget > 0; i-- {
		s := cleanText(lines[i], budget)
		if s == "" || strings.HasPrefix(s, "Warning: Permanently added ") || s == bannerTimeout || isLoginTimedOutLine(s) {
			continue
		}
		kept = append(kept, s)
		budget -= len(s)
	}
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}
	return kept
}

// cleanText makes a line safe to show in a terminal: runs of white space
// become one space, control and direction characters go, and it stops at
// max bytes.
func cleanText(s string, max int) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = space || b.Len() > 0
			continue
		case unicode.IsControl(r), r == 0x61c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == utf8.RuneError:
			continue
		}
		n := utf8.RuneLen(r)
		if space {
			n++
		}
		if b.Len()+n > max {
			break
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

func printedBlock(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return "ssh printed:\n  " + strings.Join(lines, "\n  ")
}

// sshHint says how to fix a login that needed an answer ssh could not ask.
func sshHint(kind sshKind, dest string) string {
	if sshaskpass.Interactive() {
		return ""
	}
	switch kind {
	case sshAuthentication:
		return "ssh could not ask for a passphrase or password here. Add the key to ssh-agent with ssh-add, or run the command in a terminal"
	case sshHostKey:
		return "ssh could not ask whether to trust the host's key here. Run \"ssh " + shellQuote(dest) + "\" once in a terminal to check and accept it, or run the command in a terminal"
	}
	return ""
}

const droppedHint = "sshd drops new connections before the login when too many logins are in progress at once, as its MaxStartups setting allows. Raising MaxStartups in the host's sshd_config lets more in. A firewall that resets connections looks the same"

// reportSSH words a failure to reach the server at name through ssh. The
// host's own answers stand alone. Everything else follows "connecting to
// Rex server NAME: ", with what ssh printed and a hint when there is one.
func reportSSH(name string, err error) error {
	var (
		notFound *rexNotFoundError
		noServer *noServerError
		hostCmd  *hostCommandError
		dropped  *loginDroppedError
		tunnel   *sshError
	)
	switch {
	case errors.As(err, &notFound), errors.As(err, &noServer), errors.As(err, &hostCmd):
		return err
	case errors.As(err, &dropped):
		return &ConnectError{name, &sshFailure{dropped, "\n" + droppedHint}}
	case errors.As(err, &tunnel):
		var tail string
		printed := tunnel.printed()
		if len(printed) > 0 {
			tail += "\n" + printedBlock(printed)
		}
		if hint := sshHint(tunnel.kind, tunnel.dest); hint != "" {
			tail += "\n" + hint
		}
		if tunnel.loginTimedOut() && len(printed) > 0 {
			tail += "\n" + loginAsksHint
		}
		return &ConnectError{name, &sshFailure{tunnel, tail}}
	}
	return &ConnectError{name, err}
}

// shellQuote quotes a word for a POSIX shell when it needs quoting.
func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./_-", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func exitStatus(code int) error { return errors.New("exit status " + strconv.Itoa(code)) }
