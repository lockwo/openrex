package cli

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// DialStdio serves the hidden "__internal dial-stdio": it connects standard
// input and output to the server on this machine, for a client that
// reaches it over ssh when ssh cannot forward to its socket. As Rex's does,
// it reads the global --autostart and --server after its name and ignores
// anything else.
func DialStdio(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			i = len(args)
		case a == "--autostart":
			autostart = true
		case strings.HasPrefix(a, "--autostart="):
			if on, err := strconv.ParseBool(strings.TrimPrefix(a, "--autostart=")); err == nil {
				autostart = on
			}
		case (a == "-S" || a == "--server") && i+1 < len(args):
			i++
			serverChoice, explicitServer = args[i], true
		case strings.HasPrefix(a, "--server="):
			serverChoice, explicitServer = strings.TrimPrefix(a, "--server="), true
		case strings.HasPrefix(a, "-S") && len(a) > 2:
			serverChoice, explicitServer = strings.TrimPrefix(a, "-S"), true
		}
	}
	c, err := dial()
	if err == nil && !c.srv.IsLocal() {
		err = fmt.Errorf("--server %s is not on this machine, and dial-stdio only connects to a Unix socket or named pipe on this machine", c.srv.Name)
	}
	if err == nil {
		err = c.start()
	}
	if err == nil {
		err = c.srv.ServeStdio(context.Background(), stdin, stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "Error:", err)
		return 1
	}
	return 0
}
