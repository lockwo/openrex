package cli

import (
	"os"
	"os/exec"
)

// readyPipe: Windows passes no extra descriptors, so the started server is
// found by its pipe instead.
func readyPipe(*exec.Cmd) (r, w *os.File, err error) { return nil, nil, nil }
