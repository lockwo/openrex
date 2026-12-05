package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

// stdioConn is a connection to the remote server over the standard input
// and output of an ssh session that runs the remote dial-stdio.
type stdioConn struct {
	t      *tunnel
	cmd    *exec.Cmd
	in     *os.File // ssh's standard input
	out    *os.File // ssh's standard output
	stderr *lineRing

	done    chan struct{} // closed once ssh has exited
	waitErr error
	got     atomic.Bool // the session answered
	once    sync.Once
}

// dialStdio starts an ssh session running the remote dial-stdio.
func (t *tunnel) dialStdio(ctx context.Context) (net.Conn, error) {
	r := t.route
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	c := &stdioConn{t: t, in: inW, out: outR, stderr: &lineRing{scan: true}, done: make(chan struct{})}
	c.cmd = exec.Command(r.ssh, r.promptArgs(sshStatusArgs(r.control, r.dest, t.stdio...), 5)...)
	c.cmd.Env, c.cmd.Stdin, c.cmd.Stdout, c.cmd.Stderr, c.cmd.WaitDelay = r.env(), inR, outW, c.stderr, time.Second
	err = c.cmd.Start()
	inR.Close()
	outW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		return nil, r.startError(err)
	}
	go func() {
		c.waitErr = c.cmd.Wait()
		close(c.done)
	}()
	return c, nil
}

// failure is why ssh ended, when it ended before the session answered: an
// error of ssh's, or of the remote command's.
func (c *stdioConn) failure() error {
	if c.got.Load() {
		return nil
	}
	select {
	case <-c.done:
	case <-time.After(2 * time.Second):
		return nil
	}
	if c.waitErr == nil {
		return nil
	}
	err := sshExitError(c.t.route.dest, c.waitErr, c.stderr.lines())
	c.t.fail(err)
	return err
}

func (c *stdioConn) Read(p []byte) (int, error) {
	n, err := c.out.Read(p)
	if n > 0 {
		c.got.Store(true)
	}
	if errors.Is(err, io.EOF) {
		if f := c.failure(); f != nil {
			return n, f
		}
	}
	return n, err
}

func (c *stdioConn) Write(p []byte) (int, error) {
	n, err := c.in.Write(p)
	if err != nil {
		if f := c.failure(); f != nil {
			return n, f
		}
	}
	return n, err
}

func (c *stdioConn) Close() error {
	c.once.Do(func() {
		c.in.Close()
		c.out.Close()
		select {
		case <-c.done:
		default:
			_ = c.cmd.Process.Kill()
		}
	})
	return nil
}

type stdioAddr string

func (a stdioAddr) Network() string { return "ssh" }
func (a stdioAddr) String() string  { return string(a) }

func (c *stdioConn) LocalAddr() net.Addr  { return stdioAddr("") }
func (c *stdioConn) RemoteAddr() net.Addr { return stdioAddr(c.t.route.dest) }

func (c *stdioConn) SetDeadline(t time.Time) error {
	_ = c.out.SetReadDeadline(t)
	_ = c.in.SetWriteDeadline(t)
	return nil
}

func (c *stdioConn) SetReadDeadline(t time.Time) error {
	_ = c.out.SetReadDeadline(t)
	return nil
}

func (c *stdioConn) SetWriteDeadline(t time.Time) error {
	_ = c.in.SetWriteDeadline(t)
	return nil
}

// ServeStdio connects standard input and output to the server at a socket
// or named pipe of this machine, for a client that reaches it over ssh.
// It ends when the server closes the connection.
func (s *Server) ServeStdio(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	var conn net.Conn
	var err error
	if s.Pipe {
		conn, err = dialPipe(ctx, s.Path)
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "unix", s.Path)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	go func() {
		_, _ = io.Copy(conn, stdin)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, err = io.Copy(stdout, conn)
	return err
}
