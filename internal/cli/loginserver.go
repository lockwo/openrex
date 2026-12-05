package cli

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"

	endpoints "github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/loginserver"
	"github.com/lockwo/openrex/internal/serverlog"
)

func init() {
	rexCommands = append(rexCommands,
		&rexCommand{path: "login-server session", use: "session --account NAME [--principal DISPLAY] [--remote-addr IP] -- ARGS...", short: "Run an account server inside a login session",
			long: "Run an account server inside a login session", hidden: true, offline: true, dash: true, args: noArgs,
			flags: []flagSpec{
				{name: "account", typ: stringFlag, varname: "NAME", usage: "run the server as account NAME (required)"},
				{name: "principal", typ: stringFlag, varname: "DISPLAY", usage: "record the caller's DISPLAY name"},
				{name: "remote-addr", typ: stringFlag, varname: "IP", usage: "record the caller's IP address (a literal, never a name)"},
				{name: "runtime-root", typ: stringFlag, varname: "DIR", usage: "keep fallback accounts/ below DIR (default: $REX_RUNTIME_DIR, else /run/rex, or /var/run/rex on FreeBSD)"},
				{name: "pam", typ: boolFlag, usage: "open PAM sessions and run PAM account checks (default true, --pam=false uses shadow-based checks and no login session)"},
				{name: "pam-service", typ: stringFlag, varname: "NAME", usage: "use the PAM policy for service NAME (default rex-login-server)"},
			},
			run: runLoginServerSession},
	)
}

// loginRuntimeRoot is --runtime-root, or its default.
func loginRuntimeRoot(in *invocation) string {
	if in.set["runtime-root"] {
		return in.str("runtime-root")
	}
	if dir := os.Getenv("REX_RUNTIME_DIR"); dir != "" {
		return dir
	}
	return "/run/rex"
}

func loginPAM(in *invocation) (bool, string) {
	service := "rex-login-server"
	if in.set["pam-service"] {
		service = in.str("pam-service")
	}
	return !in.set["pam"] || in.on("pam"), service
}

func loginLogger(in *invocation, command string) (*slog.Logger, error) {
	format := "text"
	if in.set["log-format"] {
		format = in.str("log-format")
		if err := serverlog.CheckFormat(format); err != nil {
			return nil, usage(in.cmd, "%v", err)
		}
	}
	return serverlog.New(os.Stderr, format, slog.LevelInfo).With("command", command), nil
}

func runLoginServer(_ context.Context, _ *client, in *invocation) (int, error) {
	if runtime.GOOS != "linux" && runtime.GOOS != "freebsd" {
		return 0, fail(1, "openrex login-server is supported only on Linux and FreeBSD")
	}
	log, err := loginLogger(in, "openrex login-server")
	if err != nil {
		return 0, err
	}
	root := loginRuntimeRoot(in)
	o := loginserver.Options{TailscaledSocket: in.str("tailscaled-socket"), RuntimeRoot: root, Log: log,
		Accounts: "/etc/rex/accounts.jsonc"}
	if runtime.GOOS == "freebsd" {
		o.Accounts = "/usr/local/etc/rex/accounts.jsonc"
	}
	if in.set["accounts"] {
		o.Accounts = in.str("accounts")
	}
	o.PAM, o.PAMService = loginPAM(in)
	listen := "unix://" + filepath.ToSlash(filepath.Join(root, "login-server.sock"))
	if in.set["listen"] {
		listen = in.str("listen")
	}
	e, err := endpoints.Parse(listen)
	if err == nil && e.Kind != endpoints.Unix {
		return 0, usage(in.cmd, "--listen must be a unix:// endpoint")
	}
	if err != nil {
		return 0, usage(in.cmd, "%v", err)
	}
	o.Listen = e
	for _, raw := range in.arrays["extra-listen"] {
		e, err := endpoints.Parse(raw)
		switch {
		case err != nil:
		case e.Kind == endpoints.HTTPS || e.Kind == endpoints.LoginServer || e.Kind == endpoints.Pipe:
			err = usage(in.cmd, "invalid --extra-listen %q: unsupported login server endpoint", raw)
			return 0, err
		case e.IsTCP() && !in.on("allow-anonymous"):
			return 0, usage(in.cmd, "invalid --extra-listen %q: %s", raw, anonymousTCP("login-server", "extra-listen", raw))
		}
		if err != nil {
			return 0, usage(in.cmd, "invalid --extra-listen %q: %v", raw, err)
		}
		o.ExtraListen = append(o.ExtraListen, e)
	}
	if err := loginserver.Run(o); err != nil {
		return 0, fail(1, "%v", err)
	}
	return 0, nil
}

func runLoginServerSession(_ context.Context, _ *client, in *invocation) (int, error) {
	if !in.set["account"] || in.str("account") == "" {
		return 0, usage(in.cmd, "--account is required")
	}
	if os.Geteuid() != 0 {
		return 0, fail(1, "openrex login-server session must run as root; current uid is %d", os.Geteuid())
	}
	log, err := loginLogger(in, "openrex login-server session")
	if err != nil {
		return 0, err
	}
	o := loginserver.SessionOptions{Account: in.str("account"), Principal: in.str("principal"), RemoteAddr: in.str("remote-addr"),
		RuntimeRoot: loginRuntimeRoot(in), Args: in.argv, Log: log}
	o.PAM, o.PAMService = loginPAM(in)
	status, err := loginserver.RunSession(o)
	if err != nil {
		return 0, fail(1, "%v", err)
	}
	return status, nil
}
