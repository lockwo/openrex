package transport

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

// recoverForward handles a forward that accepted a connection but closed
// it before the server answered. ssh reports individual channel failures
// without exiting the forwarding process. A stale remembered socket is
// refreshed through status, rather than reported as an HTTP error.
func (t *tunnel) recoverForward(ctx context.Context, err error) (bool, error) {
	if t.stdio != nil || t.stderr == nil || !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)) {
		return false, nil
	}
	// The socket and stderr are different pipes. Give the stderr reader a
	// chance to receive ssh's explanation of the socket closing.
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-time.After(100 * time.Millisecond):
	}
	t.stderr.mu.Lock()
	line := ""
	for i := len(t.stderr.kept) - 1; i >= 0; i-- {
		l := t.stderr.kept[i]
		if strings.HasPrefix(l, "channel ") && strings.Contains(l, ": open failed: ") {
			line = l
			break
		}
	}
	t.stderr.mu.Unlock()
	if strings.Contains(line, "administratively prohibited") {
		t.useStdio()
		return true, nil
	}
	r := t.route
	out, statusErr := r.status(ctx)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	var re *remoteError
	if errors.As(statusErr, &re) && !re.errorLine() {
		return false, r.hostFailure(re)
	}
	socket, _, parseErr := statusSocket(out)
	if statusErr != nil || parseErr != nil || socket == "" {
		// Rex retains the last known socket in the cache even when no
		// server currently answers there. A later status can replace it.
		return false, &noServerError{host: r.host, socket: t.remote}
	}
	if socket != t.remote {
		t.closeForward()
		storeSSHSocket(r.dest, socket)
		return true, t.forward(ctx, socket)
	}
	if !t.rechecked {
		t.rechecked = true
		// A server can briefly refuse connections while starting. Keep
		// the forward and allow that grace period before changing routes.
		remaining := time.Until(t.ready.Add(5 * time.Second))
		if remaining > 0 {
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case <-time.After(remaining):
			}
		}
		return true, nil
	}
	// The host says the socket still belongs to a running server, but
	// forwarded connections keep closing. dial-stdio bypasses forwarding.
	t.useStdio()
	return true, nil
}

func (t *tunnel) useStdio() {
	t.closeForward()
	t.stdio = t.route.remote("-S", shellQuote(t.remote), "__internal", "dial-stdio", "--autostart=false")
}

func (t *tunnel) closeForward() {
	if t.cmd != nil && t.cmd.Process != nil {
		_ = t.cmd.Process.Kill()
	}
	if t.local != "" {
		_ = os.Remove(t.local)
	}
	t.cmd, t.local = nil, ""
}
