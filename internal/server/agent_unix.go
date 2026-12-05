//go:build !windows

package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/lockwo/openrex/internal/endpoint"
)

// Every terminal gets an SSH_AUTH_SOCK of its own, laid out as on Rex in the
// server's agent directory, agent/ID in the runtime directory:
//
//   - t-BLOCK, a terminal's socket, is a link to its session's s-SESSION;
//   - s-SESSION leads to the agent rex forward ssh-agent forwards to the
//     session, the socket f-SESSION, else to the agent the server was
//     started with, else nowhere: it exists while the session has a
//     terminal or a forward and an agent to lead to;
//   - ambient holds the path of the server's own agent, if it has one.
//
// So a terminal that started before a forward uses it, goes back to the
// server's agent when the forward ends, and follows its window to another
// session. The server removes the directory when it stops, and a server
// that starts empties what a killed one left.

type agentSession struct {
	terminals int
	forward   any // the tunnel forwarding the session's agent, if any
}

var agents = struct {
	sync.Mutex
	opened    bool
	dir       string
	ambient   string
	terminals map[string]string // block ID -> session ID
	sessions  map[string]*agentSession
}{terminals: map[string]string{}, sessions: map[string]*agentSession{}}

// maxSocketPath is the longest path a Unix socket may have, leaving room
// for the terminating NUL, as Rex counts it.
const maxSocketPath = len(syscall.RawSockaddrUnix{}.Path) - 1

// OpenAgentDir sets up the agent directory of the server listening on
// endpointURL, agent/ID in the runtime directory, where ID starts the hash
// that names the server's runtime record. An error leaves terminals with
// the server's own SSH_AUTH_SOCK.
func OpenAgentDir(endpointURL string) error {
	root, err := endpoint.RuntimeRoot()
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(endpointURL))
	agents.Lock()
	defer agents.Unlock()
	agents.opened = true
	return openAgentDirLocked(filepath.Join(root, "agent", hex.EncodeToString(sum[:4])), os.Getenv("SSH_AUTH_SOCK"))
}

func openAgentDirLocked(dir, ambient string) error {
	if n := len(dir) + len("/t-") + 12; n > maxSocketPath {
		return fmt.Errorf("agentsock: a socket in %q would have a path of %d bytes, longer than the %d a socket path may have", dir, n, maxSocketPath)
	}
	ambient = inheritedAgent(ambient)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("agentsock: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("agentsock: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("agentsock: %w", err)
	}
	if ambient != "" {
		if err := os.WriteFile(filepath.Join(dir, "ambient"), []byte(ambient), 0o600); err != nil {
			return fmt.Errorf("agentsock: recording the server's own agent: %w", err)
		}
	}
	agents.dir, agents.ambient = dir, ambient
	return nil
}

// inheritedAgent is the agent behind ambient. A server started in another
// server's terminal takes that server's own agent, not the terminal's
// link, and none if the link is gone.
func inheritedAgent(ambient string) string {
	if ambient == "" || !strings.HasPrefix(filepath.Base(ambient), "t-") {
		return ambient
	}
	fi, err := os.Lstat(ambient)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	dir := filepath.Dir(ambient)
	if !privateDir(dir) {
		return ambient
	}
	if b, err := os.ReadFile(filepath.Join(dir, "ambient")); err == nil {
		return string(b)
	}
	if err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return ""
	}
	return ambient
}

// privateDir reports a directory only this account can use, as an agent
// directory is.
func privateDir(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// CloseAgentDir removes the agent directory as the server stops.
func CloseAgentDir() {
	agents.Lock()
	defer agents.Unlock()
	if agents.dir != "" {
		_ = os.RemoveAll(agents.dir)
	}
	agents.dir = ""
}

// agentDir is the agent directory, or "" when terminals keep the server's
// agent. A server that was given no endpoint, as in tests, uses one of a
// random ID.
func agentDir() string {
	agents.Lock()
	defer agents.Unlock()
	return agentDirLocked()
}

func agentDirLocked() string {
	if !agents.opened {
		agents.opened = true
		root, err := endpoint.RuntimeRoot()
		if err != nil {
			return ""
		}
		var id [4]byte
		_, _ = rand.Read(id[:])
		_ = openAgentDirLocked(filepath.Join(root, "agent", hex.EncodeToString(id[:])), os.Getenv("SSH_AUTH_SOCK"))
	}
	return agents.dir
}

// agentID is the last 12 hex digits of a block or session ID.
func agentID(id string) string {
	id = strings.ReplaceAll(id[strings.IndexByte(id, ':')+1:], "-", "")
	return id[max(0, len(id)-12):]
}

// terminalAgentPath names the agent socket of a terminal block.
func terminalAgentPath(block string) string {
	dir := agentDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "t-"+agentID(block))
}

// forwardAgentPath names the socket of the agent forwarded to a session.
func forwardAgentPath(session string) string {
	dir := agentDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "f-"+agentID(session))
}

// serveTerminalAgent links the agent socket of a new terminal block in
// session sid until the block leaves service.
func serveTerminalAgent(path, block, sid string, t *terminal) {
	if path == "" {
		return
	}
	t.agentBlock = block
	attachTerminalAgent(block, sid)
}

// attachTerminalAgent links a terminal's socket to session sid's, which
// it may have moved to.
func attachTerminalAgent(block, sid string) {
	agents.Lock()
	defer agents.Unlock()
	if agents.dir == "" {
		return
	}
	old, moved := agents.terminals[block]
	if moved && old == sid {
		return
	}
	agents.terminals[block] = sid
	agentSessionLocked(sid).terminals++
	syncSessionAgentLocked(sid)
	_ = setAgentLink(filepath.Join(agents.dir, "t-"+agentID(block)), filepath.Join(agents.dir, "s-"+agentID(sid)))
	if moved {
		agentSessionLocked(old).terminals--
		syncSessionAgentLocked(old)
	}
}

// detachTerminalAgent removes a terminal's socket as its block leaves
// service.
func detachTerminalAgent(block string) {
	agents.Lock()
	defer agents.Unlock()
	sid, ok := agents.terminals[block]
	if !ok {
		return
	}
	delete(agents.terminals, block)
	if agents.dir != "" {
		_ = os.Remove(filepath.Join(agents.dir, "t-"+agentID(block)))
	}
	agentSessionLocked(sid).terminals--
	syncSessionAgentLocked(sid)
}

// forwardAgentUp leads session sid's terminals to the agent that tunnel
// forwards. The newest forward wins.
func forwardAgentUp(sid string, tunnel any) {
	agents.Lock()
	defer agents.Unlock()
	agentSessionLocked(sid).forward = tunnel
	syncSessionAgentLocked(sid)
}

// forwardAgentDown leads session sid's terminals back to the server's
// agent when tunnel is still the session's forward, and reports whether it
// was.
func forwardAgentDown(sid string, tunnel any) bool {
	agents.Lock()
	defer agents.Unlock()
	st := agents.sessions[sid]
	if st == nil || st.forward != tunnel {
		return false
	}
	st.forward = nil
	syncSessionAgentLocked(sid)
	return true
}

func agentSessionLocked(sid string) *agentSession {
	st := agents.sessions[sid]
	if st == nil {
		st = &agentSession{}
		agents.sessions[sid] = st
	}
	return st
}

// syncSessionAgentLocked points the session's link where its terminals'
// agent is, or removes it.
func syncSessionAgentLocked(sid string) {
	st := agentSessionLocked(sid)
	target := ""
	switch {
	case st.forward != nil:
		target = filepath.Join(agents.dir, "f-"+agentID(sid))
	case st.terminals > 0:
		target = agents.ambient
	default:
		delete(agents.sessions, sid)
	}
	if agents.dir == "" {
		return
	}
	link := filepath.Join(agents.dir, "s-"+agentID(sid))
	if target == "" {
		_ = os.Remove(link)
		return
	}
	_ = setAgentLink(link, target)
}

// setAgentLink points link at target in one step, so that a program never
// finds it missing.
func setAgentLink(link, target string) error {
	if cur, err := os.Readlink(link); err == nil && cur == target {
		return nil
	}
	for {
		tmp := filepath.Join(filepath.Dir(link), ".new-"+rand.Text())
		err := os.Symlink(target, tmp)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("agentsock: %w", err)
		}
		if err := os.Rename(tmp, link); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("agentsock: %w", err)
		}
		return nil
	}
}

// withAgent points a terminal's SSH_AUTH_SOCK at its own socket.
func withAgent(env []string, path string) []string {
	if path == "" {
		return env
	}
	out := env[:0]
	for _, v := range env {
		if !strings.HasPrefix(v, "SSH_AUTH_SOCK=") {
			out = append(out, v)
		}
	}
	return append(out, "SSH_AUTH_SOCK="+path)
}
