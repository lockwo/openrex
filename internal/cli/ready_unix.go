//go:build !windows

package cli

import (
	"os"
	"os/exec"
)

// readyPipe hands the server it starts the write end of a pipe as
// REX_SERVER_READY_FD, on which it reports that it is ready, as Rex does.
func readyPipe(cmd *exec.Cmd) (r, w *os.File, err error) {
	if r, w, err = os.Pipe(); err != nil {
		return nil, nil, err
	}
	cmd.ExtraFiles = []*os.File{w}
	cmd.Env = append(cmd.Env, "REX_SERVER_READY_FD=3")
	return r, w, nil
}
