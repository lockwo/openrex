package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
	endpoints "github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/hostid"
	"github.com/lockwo/openrex/internal/procinfo"
	"github.com/lockwo/openrex/internal/statelayout"
)

// unreachable reports whether err means no server answered, as opposed to a
// server that answered with an error.
func unreachable(err error) bool {
	var refused *rpcFailure
	var f *failure
	return !errors.As(err, &refused) && errors.As(err, &f) && f.code == 4
}

func runServerStop(ctx context.Context, _ *client, in *invocation) (int, error) {
	c, err := dial()
	if err != nil {
		return 0, err
	}
	defer c.close()
	c.info = nil // Rex's server stop introduces no client.
	if err := c.requireLocal(); err != nil {
		return 0, err
	}
	var record *endpoints.Record
	if c.srv.Path != "" && !c.srv.Pipe {
		path, rerr := endpoints.RecordPath(endpoints.SocketURL(c.srv.Path))
		var rec endpoints.Record
		if rerr == nil {
			rec, rerr = endpoints.ReadRecord(path)
		}
		if rerr != nil {
			if in.on("discard") {
				return discardState(ctx, in, c, false)
			}
			return 0, c.prefixed(fail(1, "openrex server is not running\n%v", rerr))
		}
		record = &rec
	}
	p := map[string]any{}
	if in.on("if-idle") {
		p["if_idle"] = true
	}
	var status struct {
		PID      int    `json:"pid"`
		Instance string `json:"instance_id"`
	}
	if err = c.rpc(ctx, "server.status", nil, &status); err == nil {
		if record != nil && (record.PID != status.PID || record.InstanceID != status.Instance) {
			return 0, fail(1, "refusing to signal server: runtime identity does not match endpoint %s", endpoints.SocketURL(c.srv.Path))
		}
		err = c.rpc(ctx, "server.stop", p, nil)
	}
	var refused *rpcFailure
	switch {
	case err != nil && unreachable(err):
		if in.on("discard") {
			return discardState(ctx, in, c, false)
		}
		// A connection that runs out the request's time, as any does with
		// --timeout 0, Rex words as the stop request's.
		if errors.Is(c.dialErr, context.DeadlineExceeded) && ctx.Err() == nil {
			return 0, fail(1, "server stop request timed out after %s; increase --timeout: %v", requestTimeout, context.DeadlineExceeded)
		}
		return 0, c.prefixed(fail(1, "openrex server is not running\n%s", stopUnanswered(c, err)))
	case errors.As(err, &refused) && refused.wire.Status == http.StatusConflict:
		return 0, fail(1, "%s, so it was not stopped", refused.wire.Message)
	case errors.As(err, &refused) && refused.wire.Status == http.StatusNotFound && in.on("if-idle"):
		return 0, fail(4, "the server is too old for --if-idle, so it was left running")
	case err != nil:
		return 0, err
	}
	// The call returns before the process exits. Wait until it no longer
	// answers, so a following start or --discard does not race it. As
	// Rex's does, the CLI leaves first: the server waits for its caller to
	// leave, a second at most, before it exits.
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
	if c.srv.IsLocal() {
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline) && c.srv.Listening(); {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	// As Rex's stop does, wait for the process too: it still holds its
	// locks for a moment after it stops listening.
	if record != nil {
		if err := waitForExit(ctx, *record); err != nil {
			return 0, fail(1, "%v", err)
		}
	}
	if in.on("discard") {
		return discardState(ctx, in, c, true)
	}
	_, err = fmt.Fprintln(in.out, "OpenRex server stopped.")
	return 0, err
}

// waitForExit waits a while for the server that rec records to exit, as
// Rex's server stop does, when it is still running.
func waitForExit(ctx context.Context, rec endpoints.Record) error {
	if rec.PID <= 0 || rec.PID == os.Getpid() || !processAlive(rec.PID) {
		return nil
	}
	if rec.StartID != "" {
		if id := procinfo.StartID(rec.PID); id != "" && id != rec.StartID {
			// Another process has the recorded pid now.
			return nil
		}
	}
	exited := make(chan struct{})
	if err := procinfo.WatchExit(rec.PID, func() { close(exited) }); err != nil {
		if errors.Is(err, procinfo.ErrNoProcess) {
			return nil
		}
		return fmt.Errorf("waiting for OpenRex server process %d to exit: %w", rec.PID, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case <-exited:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("waiting for OpenRex server process %d to exit: %w", rec.PID, ctx.Err())
	}
}

// stopUnanswered names the connection failure without the endpoint prefix.
func stopUnanswered(c *client, err error) string {
	if why := c.unanswered(false); why != "" {
		return why
	}
	return err.Error()
}

// discardState deletes the sessions that the server c reaches saved below
// the state directory, as Rex does, unless a server holds them again.
func discardState(ctx context.Context, in *invocation, c *client, stopped bool) (int, error) {
	state, err := defaultStateDir()
	if dir := in.str("state-dir"); dir != "" {
		state, err = hostid.StateRoot(dir)
	}
	if err != nil {
		return 0, err
	}
	dir := hostid.SessionDir(state, c.endpointName())
	var removed bool
	err = whileStopped(ctx, c, func() (err error) {
		removed, err = discardSessions(state, dir)
		return err
	})
	if err != nil {
		return 0, err
	}
	var msg string
	switch {
	case stopped && removed:
		msg = "OpenRex server stopped. Deleted its saved sessions."
	case stopped:
		msg = fmt.Sprintf("OpenRex server stopped, and there were no saved sessions in %s.", dir)
	case removed:
		msg = "No OpenRex server was running. Deleted its saved sessions."
	default:
		msg = fmt.Sprintf("No OpenRex server was running, and there were no saved sessions in %s.", dir)
	}
	_, err = fmt.Fprintln(in.out, msg)
	return 0, err
}

// whileStopped runs f once no server can be running on c's socket, as
// Rex's server stop --discard does: it holds the start lock that server
// starts take, so that none starts meanwhile, finds nothing answering on
// the socket, and waits for a server the runtime record still names to
// exit. Other endpoints have no start lock to hold.
func whileStopped(ctx context.Context, c *client, f func() error) error {
	if c.srv.Path == "" || c.srv.Pipe {
		return f()
	}
	path, err := endpoints.RecordPath(endpoints.SocketURL(c.srv.Path))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	lock := flock.New(filepath.Join(filepath.Dir(path), "start.lock"))
	lockCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := lock.TryLockContext(lockCtx, 50*time.Millisecond); err != nil {
		return fail(1, "acquiring server startup lock: %v", err)
	}
	defer lock.Unlock()
	if c.srv.Listening() {
		return errSessionsHeld
	}
	if rec, err := endpoints.ReadRecord(path); err == nil {
		if err := waitForExit(ctx, rec); err != nil {
			return fail(1, "%v", err)
		}
	}
	return f()
}

// errSessionsHeld means a server took the sessions that were to be
// discarded.
var errSessionsHeld = fail(1, "a server started before the saved sessions could be deleted, so nothing was deleted. Run openrex server stop --discard again")

// discardSessions deletes dir, the session directory of a server below
// state, unless the server holds it again, and the sessions OpenRex 1.0.1
// left at the top of state, which a server would otherwise adopt as it
// starts. It reports whether there were any.
func discardSessions(state, dir string) (bool, error) {
	if _, err := os.Stat(filepath.Dir(dir)); err == nil {
		lock := flock.New(filepath.Join(filepath.Dir(dir), hostid.ServerLock))
		ok, err := lock.TryLock()
		if err != nil {
			return false, err
		}
		if !ok {
			return false, errSessionsHeld
		}
		// Windows refuses to delete a file that is open, so the lock goes
		// only after it is released.
		defer func() {
			_ = lock.Unlock()
			_ = os.Remove(lock.Path())
		}()
	}
	_, err := os.Lstat(dir)
	removed := err == nil
	if removed {
		if err := os.RemoveAll(dir); err != nil {
			return false, err
		}
	}
	legacy, err := statelayout.EachLegacy(state, func(name string) error {
		return os.Remove(filepath.Join(state, name))
	})
	return removed || legacy, err
}
