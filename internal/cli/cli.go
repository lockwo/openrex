// Package cli provides the OpenRex automation commands.
package cli

import (
	"context"
	"errors"
	"github.com/lockwo/openrex/internal/clicolor"
	"github.com/lockwo/openrex/internal/transport"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
)

// Run executes one command. Process exit statuses from wait and run --wait
// pass through unchanged. The CLI does not destroy processes on interrupt.
func Run(args []string, stdout, stderr io.Writer) int {
	return run(args, os.Stdin, stdout, stderr)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	clicolor.Mode = "auto"
	code, err := dispatch(args, stdin, stdout, stderr)
	if err == nil {
		return code
	}
	clicolor.Error(stderr, err)
	var u *usageError
	var f *failure
	switch {
	case errors.As(err, &u):
		u.writeTrailer(stderr)
		return 2
	case errors.As(err, &f):
		return f.code
	case connectionLost(err):
		return 4
	case errors.Is(err, context.Canceled):
		return 130
	default:
		return 1
	}
}

// connectionLost reports a server that could not be reached or stopped
// answering, which Rex's CLI reports with status 4.
func connectionLost(err error) bool {
	var ce *transport.ConnectError
	var nr *transport.ErrNotRunning
	var re *transport.RefusedError
	return errors.As(err, &ce) || errors.As(err, &nr) || errors.As(err, &re) || errors.Is(err, transport.ErrClosed)
}

func interruptContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func dispatch(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	n, err := leadingGlobals(args)
	if err != nil {
		return 0, err
	}
	pre, rest := args[:n], args[n:]
	// Shell completion passes the command line through unparsed.
	if len(rest) > 0 && (rest[0] == ShellCompRequestCmd || rest[0] == ShellCompNoDescRequestCmd) {
		return complete(append(slices.Clone(pre), rest[1:]...), rest[0] == ShellCompRequestCmd, stdout, stderr), nil
	}
	if len(rest) > 0 && rest[0] == "help" {
		cmd, _ := findRex(rest[1:])
		switch {
		case cmd != nil:
		case wantsHelp(rest[1:]):
			cmd = command("help")
		default:
			cmd = rootCommand
		}
		noteColor(append(slices.Clone(pre), rest[1:]...))
		return 0, cmd.help(stdout)
	}
	cmd, tail := findRex(rest)
	if cmd == nil {
		if len(rest) > 0 {
			// Like Rex, parse the global flags before rejecting the command:
			// a bad flag is reported first, and --help shows the root help.
			if _, help, err := parseRex(rootCommand, args); err != nil {
				return 0, err
			} else if help {
				return 0, rootCommand.help(stdout)
			}
			return 0, usage(rootCommand, "unknown command %q for \"openrex\"", rest[0])
		}
		cmd = rootCommand
	}
	if cmd.external == "" {
		return runRex(cmd, append(slices.Clone(pre), tail...), stdin, stdout, stderr)
	}
	// The command parses its own arguments. The global flags, before its
	// name or among its arguments as Rex accepts them anywhere, are parsed
	// here.
	if cmd.external == "__internal" && len(tail) > 0 && wantsHelp(tail[1:]) {
		switch tail[0] {
		case "dial-stdio":
			return 0, (&rexCommand{path: "__internal dial-stdio", use: "dial-stdio", short: "Connect standard input and output to the Rex server on this machine"}).help(stdout)
		case "askpass":
			return 0, (&rexCommand{path: "__internal askpass", use: "askpass <prompt>", short: "Ask the Rex process that started ssh one of ssh's questions"}).help(stdout)
		}
	}
	if wantsHelp(tail) || len(tail) == 0 && len(cmd.children()) > 0 {
		return 0, cmd.help(stdout)
	}
	if len(cmd.children()) > 0 && !strings.HasPrefix(tail[0], "-") {
		return 0, groupError(cmd, tail)
	}
	ext, globals := rest[1:], []string(nil)
	if cmd.external != "__internal" {
		var own []string
		globals, own = splitGlobals(cmd, tail)
		ext = append(slices.Clone(rest[1:len(rest)-len(tail)]), own...)
	}
	in, help, err := parseRex(&rexCommand{path: cmd.path, use: cmd.use}, append(slices.Clone(pre), globals...))
	if err != nil {
		return 0, err
	}
	if help {
		return 0, cmd.help(stdout)
	}
	if err := applyGlobals(cmd, in); err != nil {
		return 0, err
	}
	if cmd.external == "__internal" {
		if code, ok := RunInternal(rest[1:], stdout); ok {
			return code, nil
		}
	}
	return External[cmd.external](ext, stdin, stdout, stderr), nil
}

func shortID(id string) string {
	if len(id) > 6 {
		return id[len(id)-6:]
	}
	return id
}
