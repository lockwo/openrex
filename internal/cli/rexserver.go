package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/buildinfo"
	endpoints "github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/hostid"
	"github.com/lockwo/openrex/internal/serverlog"
	"github.com/lockwo/openrex/internal/settings"
	"github.com/lockwo/openrex/internal/transport"
)

// APIRevision is the Rex control API revision OpenRex speaks.
const APIRevision = 31

// Version is this build's version, as version and server status print it.
func Version() string { return buildinfo.Version() }

// ServeOptions are the flags of server run, checked.
type ServeOptions struct {
	// Listen is the primary endpoint; DefaultListen reports that it is the
	// local server's own socket or pipe.
	Listen          endpoints.Endpoint
	DefaultListen   bool
	ExtraListen     []endpoints.Endpoint
	SocketMode      os.FileMode
	AllowAnonymous  bool
	AllowIdentified bool // --tailnet-allow-identified
	TailscaledSock  string
	ExitEmpty       bool
	Origins         []string // --websocket-origin-pattern
	BlockDirs       []string
	BlockReload     bool
	StateDir        string
	Config          string
	Restore, NoFS   bool
	MaxSessions     int
	MaxBlocks       int
	MaxWindows      int
	MaxPanes        int
	LogFormat       string
	LogLevel        slog.Level
	LogMaxSize      int64
	// The embedded tailnet node.
	Tailscale, TailscaleAllowMembers        bool
	TailscaleHostname, TailscaleControlURL  string
	TailscaleAuthKeyFile, TailscaleStateDir string
	TailscaleTags                           []string
	// OpenRex's own HTTP listener for the browser and the openrex CLI, with
	// a token, and its TLS files.
	HTTPListen, TLSCert, TLSKey string
	// PairingRelayList, if set, is the URL of the relay list that pairing
	// uses instead of the one built in. BrowserPairing lets a browser pair
	// over the HTTP listener.
	PairingRelayList string
	BrowserPairing   bool
}

// Serve runs a server in the foreground until it stops. main sets it.
var Serve func(ServeOptions) error

func checkSocketMode(v string) error {
	if _, err := parseSocketMode(v); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return fmt.Errorf("--socket-mode is not available on Windows")
	}
	return nil
}

func parseSocketMode(v string) (os.FileMode, error) {
	n, err := strconv.ParseUint(v, 8, 32)
	if err != nil || n&^0o770 != 0 {
		return 0, fmt.Errorf("invalid socket mode %q (want octal owner and group permission bits such as 0600 or 0660)", v)
	}
	return os.FileMode(n), nil
}

func checkLogLevel(v string) error {
	_, err := serverlog.ParseLevel(v)
	return err
}

func checkSize(v string) error {
	_, err := serverlog.ParseSize(v)
	return err
}

// serverFlags are the flags of server run.
var serverFlags = []flagSpec{
	{name: "listen", typ: stringFlag, varname: "ENDPOINT", usage: "listen on ENDPOINT (default: the local Rex Unix socket, or the Rex named pipe on Windows)"},
	{name: "extra-listen", typ: arrayFlag, varname: "ENDPOINT", usage: "also listen on unix, http, tailnet, tailnet-serve, or login-server ENDPOINT (repeatable, but not tailnet-serve or login-server on Windows)"},
	{name: "socket-mode", typ: stringFlag, varname: "MODE", usage: "set Unix socket permissions to MODE, owner and group bits only (default 0600, not available on Windows)", check: checkSocketMode},
	{name: "allow-anonymous", typ: boolFlag, usage: "admit anonymous callers on plain TCP listeners (every connection gets full access)"},
	{name: "tailnet-allow-identified", typ: boolFlag, usage: "admit every identified caller through the host's tailscaled (default: node owner)"},
	{name: "tailscaled-socket", typ: stringFlag, varname: "PATH", usage: "use the tailscaled LocalAPI socket at PATH (default: platform socket)"},
	{name: "tailscale-allow-tailnet-members", typ: boolFlag, usage: "allow any tailnet member permitted by ACLs to reach Rex"},
	{name: "exit-empty", typ: boolFlag, usage: "stop when no sessions or control connections remain"},
	{name: "websocket-origin-pattern", typ: arrayFlag, varname: "PATTERN", usage: "allow browser WebSockets from cross-origin PATTERN (repeatable)"},
	{name: "block-dir", typ: arrayFlag, varname: "DIR", usage: "discover executable block plugins in DIR (repeatable)"},
	{name: "block-plugin-reload", typ: boolFlag, usage: "reload block plugins after source changes"},
	{name: "state-dir", typ: stringFlag, varname: "DIR", usage: "store persistent server state below DIR"},
	{name: "restore", typ: boolFlag, def: "true", usage: "restore the saved sessions (false starts without them and saves nothing)"},
	{name: "no-fs", typ: boolFlag, usage: "leave out the fs block, so that clients cannot copy files to or from this machine with openrex cp"},
	{name: "config", typ: stringFlag, varname: "PATH", usage: "read the config file at PATH (default: REX_CONFIG, else rex/init.lua in the config directory)"},
	{name: "max-sessions", typ: intFlag, varname: "N", def: "64", usage: "refuse new sessions once the server holds N (0 for no limit)"},
	{name: "max-blocks", typ: intFlag, varname: "N", def: "1024", usage: "refuse new blocks once the server holds N across all sessions (0 for no limit)"},
	{name: "max-windows", typ: intFlag, varname: "N", def: "64", usage: "refuse new windows once a session holds N (0 for no limit)"},
	{name: "max-panes", typ: intFlag, varname: "N", def: "64", usage: "refuse new panes once a window holds N (0 for no limit)"},
	{name: "tailscale", typ: boolFlag, usage: "also serve the API over the tailnet as an embedded tsnet node"},
	{name: "tailscale-hostname", typ: stringFlag, varname: "NAME", def: "rex", usage: "tailnet device NAME for --tailscale"},
	{name: "tailscale-control-url", typ: stringFlag, varname: "URL", usage: "register the tailnet node with the control server at URL, such as Headscale"},
	{name: "tailscale-auth-key-file", typ: stringFlag, varname: "FILE", usage: "enroll --tailscale with the one-time auth key read from FILE ('-' for stdin)"},
	{name: "tailscale-advertise-tag", typ: arrayFlag, varname: "TAG", usage: "advertise ACL TAG (tag:name) when --tailscale enrolls the node (repeatable)"},
	{name: "log-format", typ: stringFlag, varname: "FORMAT", def: "text", usage: "write server logs as FORMAT: text or json", check: serverlog.CheckFormat},
	{name: "log-level", typ: stringFlag, varname: "LEVEL", usage: "log at LEVEL and above: debug, info, warn, or error (default info, or debug if -v is given without this flag)", check: checkLogLevel},
	{name: "log-max-size", typ: stringFlag, varname: "SIZE", usage: "empty the log file on stderr before it grows past SIZE, such as 50MiB (0 disables)", check: checkSize},
	{name: "http-listen", typ: stringFlag, varname: "ADDRESS", hidden: true, usage: "also serve the browser and the openrex CLI over HTTP at ADDRESS, such as 127.0.0.1:7731, with the access token (default none)"},
	{name: "tls-cert", typ: stringFlag, varname: "FILE", hidden: true, usage: "serve --http-listen over HTTPS with the PEM certificate chain in FILE"},
	{name: "tls-key", typ: stringFlag, varname: "FILE", hidden: true, usage: "serve --http-listen over HTTPS with the PEM private key in FILE"},
	{name: "tailscale-state-dir", typ: stringFlag, varname: "DIR", hidden: true, usage: "keep the embedded node identities below DIR (default STATE-DIR/tsnet)"},
	{name: "pairing-relay-list", typ: stringFlag, varname: "URL", usage: "pair devices through the DERP relays the relay list at URL names instead of the built-in list, Superlogical's unless this build names another (OpenRex only). The list has Rex's form: {\"relays\":[{\"id\":N,\"host\":HOST,\"state\":\"active\",\"port\":PORT,\"stun_port\":PORT}]}, and the devices must use it too"},
	{name: "browser-pairing", typ: boolFlag, usage: "also let a browser pair over the HTTP listener, by pasting a pairing link on the server's own web page (OpenRex only)"},
}

// anonymousTCP is Rex's refusal of a TCP endpoint without --allow-anonymous.
func anonymousTCP(cmd, flag, raw string) string {
	return fmt.Sprintf("openrex %s: --%s %s is a TCP endpoint whose callers Rex cannot identify. Every connection would be admitted anonymously with full access. To serve it anyway: openrex %s --%s %s --allow-anonymous. For identified remote access: --extra-listen tailnet://:PORT (host tailscaled) or --tailscale (embedded node)", cmd, flag, raw, cmd, flag, raw)
}

func serveOptions(in *invocation) (ServeOptions, error) {
	for _, name := range []string{"tailscale-auth-key-file", "tailscale-advertise-tag"} {
		if in.set[name] && !in.on("tailscale") {
			return ServeOptions{}, usage(in.cmd, "--%s requires --tailscale", name)
		}
	}
	o := ServeOptions{AllowAnonymous: in.on("allow-anonymous"), AllowIdentified: in.on("tailnet-allow-identified"),
		TailscaledSock: in.str("tailscaled-socket"), ExitEmpty: in.on("exit-empty"), Origins: in.arrays["websocket-origin-pattern"],
		BlockDirs: in.arrays["block-dir"], BlockReload: in.on("block-plugin-reload"),
		StateDir: in.str("state-dir"), Config: in.str("config"), Restore: in.on("restore"), NoFS: in.on("no-fs"),
		MaxSessions: in.num("max-sessions"), MaxBlocks: in.num("max-blocks"), MaxWindows: in.num("max-windows"), MaxPanes: in.num("max-panes"),
		LogFormat: in.str("log-format"), LogLevel: slog.LevelInfo, SocketMode: 0o600,
		Tailscale: in.on("tailscale"), TailscaleAllowMembers: in.on("tailscale-allow-tailnet-members"),
		TailscaleHostname: in.str("tailscale-hostname"), TailscaleControlURL: in.str("tailscale-control-url"),
		TailscaleAuthKeyFile: in.str("tailscale-auth-key-file"), TailscaleStateDir: in.str("tailscale-state-dir"),
		TailscaleTags: in.arrays["tailscale-advertise-tag"],
		HTTPListen:    in.str("http-listen"), TLSCert: in.str("tls-cert"), TLSKey: in.str("tls-key"),
		PairingRelayList: in.str("pairing-relay-list"), BrowserPairing: in.on("browser-pairing")}
	if in.set["socket-mode"] {
		o.SocketMode, _ = parseSocketMode(in.str("socket-mode"))
	}
	if in.set["log-level"] {
		o.LogLevel, _ = serverlog.ParseLevel(in.str("log-level"))
	} else if in.num("verbose") > 0 {
		o.LogLevel = slog.LevelDebug
	}
	if in.set["log-max-size"] {
		o.LogMaxSize, _ = serverlog.ParseSize(in.str("log-max-size"))
	}
	for _, raw := range in.arrays["extra-listen"] {
		e, err := endpoints.Parse(raw)
		switch {
		case err != nil:
		case e.Kind == endpoints.HTTPS:
			err = errors.New("HTTPS listen endpoints require TLS configuration")
		case e.IsTCP() && !o.AllowAnonymous:
			err = errors.New(anonymousTCP(in.cmd.path, "extra-listen", raw))
		case runtime.GOOS == "windows" && (e.Kind == endpoints.TailnetServe || e.Kind == endpoints.LoginServer):
			err = errors.New("tailnet-serve and login-server listeners are not available on Windows")
		}
		if err != nil {
			return ServeOptions{}, usage(in.cmd, "invalid --extra-listen %q: %v", raw, err)
		}
		o.ExtraListen = append(o.ExtraListen, e)
	}
	if !in.set["listen"] {
		e, err := endpoints.Default()
		if err != nil {
			return ServeOptions{}, err
		}
		o.Listen, o.DefaultListen = e, true
		o.addLoginServerSocket()
		return o, nil
	}
	raw := in.str("listen")
	e, err := endpoints.Parse(raw)
	if err == nil && e.Kind == endpoints.HTTPS {
		err = errors.New("HTTPS listen endpoints require TLS configuration")
	}
	if err != nil {
		return ServeOptions{}, usage(in.cmd, "%v", err)
	}
	if e.Kind == endpoints.TailnetServe || e.Kind == endpoints.LoginServer {
		return ServeOptions{}, usage(in.cmd, "--listen cannot be a %s endpoint; use --extra-listen", strings.Split(raw, ":")[0])
	}
	if e.IsTCP() && !o.AllowAnonymous {
		return ServeOptions{}, fail(1, "%s", anonymousTCP(in.cmd.path, "listen", raw))
	}
	o.Listen = e
	if d, err := endpoints.Default(); err == nil && d.Kind == e.Kind {
		o.DefaultListen = d.Path == e.Path
		// As on Rex, any socket in the runtime directory gets the login
		// server's socket beside it, not only the default one.
		if filepath.Dir(d.Path) == filepath.Dir(e.Path) {
			o.addLoginServerSocket()
		}
	}
	return o, nil
}

// addLoginServerSocket adds, on systems with a login server, the socket in
// the runtime directory through which the login server forwards callers
// to this account's server, as the last listener.
func (o *ServeOptions) addLoginServerSocket() {
	if runtime.GOOS != "linux" && runtime.GOOS != "freebsd" || o.Listen.Kind != endpoints.Unix {
		return
	}
	path := filepath.Join(filepath.Dir(o.Listen.Path), "login-server.sock")
	o.ExtraListen = append(o.ExtraListen, endpoints.Endpoint{Kind: endpoints.LoginServer, Raw: "login-server://" + filepath.ToSlash(path), Path: path})
}

// defaultStateDir is OpenRex's state directory, where Rex's is rex in
// XDG_STATE_HOME: this machine's own when another machine owns it.
func defaultStateDir() (string, error) {
	dir, err := settings.Dir()
	if err != nil {
		return "", err
	}
	return hostid.StateRoot(filepath.Join(dir, "state"))
}

// ServerLog is the log that server start keeps below state for the server
// listening on endpointURL, as Rex keeps it: beside that server's
// directory, so that each endpoint has its own.
func ServerLog(state, endpointURL string) string {
	return hostid.ServerDir(state, endpointURL) + ".log"
}

const serverRunLong = `Run a Rex server in the foreground until it is stopped.

Ctrl+C, SIGTERM, and openrex server stop end the server after it saves its sessions.

On Unix, what SIGHUP does depends on how the server runs. A server in a terminal saves and stops, because closing a terminal sends SIGHUP. A server with no terminal, such as one that systemd, launchd, or a container runtime runs, logs the signal and keeps running. A server started under nohup keeps ignoring the signal. A server that openrex server start launched reopens its log file instead. See openrex server logs --help.

If nothing reads the server's output any more, for example because tee exited when its terminal closed or an ssh connection dropped, the server keeps running and its log lines are lost. Stop it with openrex server stop.`

func init() {
	byName := map[string]flagSpec{}
	for _, f := range serverFlags {
		byName[f.name] = f
	}
	var startFlags []flagSpec
	for _, name := range []string{"extra-listen", "socket-mode", "allow-anonymous", "tailnet-allow-identified", "tailscaled-socket",
		"websocket-origin-pattern", "block-dir", "block-plugin-reload", "state-dir", "restore", "config",
		"max-sessions", "max-blocks", "max-windows", "max-panes", "tailscale-allow-tailnet-members", "tailscale",
		"tailscale-hostname", "tailscale-control-url", "tailscale-auth-key-file", "tailscale-advertise-tag",
		"log-format", "log-level", "log-max-size", "http-listen", "tls-cert", "tls-key", "tailscale-state-dir", "pairing-relay-list", "browser-pairing"} {
		f := byName[name]
		switch name {
		case "tailscale-auth-key-file":
			f.usage = "enroll --tailscale with the one-time auth key read from FILE"
		case "log-max-size":
			f.def, f.usage = "50MiB", "limit the active detached log to SIZE by clearing old contents (0 disables)"
		}
		startFlags = append(startFlags, f)
	}
	startFlags = append(startFlags,
		flagSpec{name: "env", typ: arrayFlag, varname: "NAME", usage: "pass environment variable NAME or NAME=VALUE to a new server (repeatable)"},
		flagSpec{name: "elevated", typ: boolFlag, usage: "keep the administrator rights of a terminal opened with Run as administrator, and admit only programs with them (Windows only)"},
		fJSON("server information"))
	rexCommands = append(rexCommands,
		&rexCommand{path: "server run", use: "run", short: "Run a foreground server", offline: true, args: noArgs, flags: serverFlags,
			long: serverRunLong, run: runServerRun},
		// Rex also has a hidden serve command that runs the same foreground server.
		&rexCommand{path: "serve", use: "serve", short: "Run a foreground server", hidden: true, offline: true, args: noArgs, flags: serverFlags,
			long: serverRunLong, run: runServerRun},
		&rexCommand{path: "server start", use: "start", short: "Start a persistent server", offline: true, args: noArgs, flags: startFlags,
			long: `Start a persistent server.

If the server is already running, this command succeeds and leaves it as it is. Start options apply only to a new server. A running server keeps its settings until you restart it.

If you pass --env and this command does not launch the server, it prints a warning that names the variables it could not apply. To apply them, stop the server and run this command again, or set them in the service that starts the server, such as a systemd unit.

The log size limit applies only to the file created for a detached server. Rex clears that file before a write would exceed --log-max-size.`,
			run: runServerStart},
		&rexCommand{path: "server status", use: "status", short: "Show server status", offline: true, args: noArgs,
			flags: []flagSpec{fJSON("server information")}, run: runServerStatus},
		&rexCommand{path: "server logs", use: "logs", short: "Show detached server logs", offline: true, args: noArgs,
			long: `Show logs captured for a server launched by openrex server start.

Without --server, the command shows the log of the server that REX_SERVER names, and otherwise the log of your own server. The server must be on this machine.

On Windows, the server that openrex server install runs as a Windows Service writes to this log too, so this command shows its output as well. As with openrex server start, Rex clears that log before it grows past 50MiB.

Servers started by other service managers, such as systemd or launchd, log through that manager instead. For a personal server run by the systemd user unit that the Linux packages and the home-manager module install, run journalctl --user -u openrex. For the shared server that the Linux packages and the NixOS module install, run journalctl -u rex.service.

On Unix, a log rotation tool that renames the log and creates a new file must then send SIGHUP to the server. Only a server that openrex server start launched reopens its log on SIGHUP. See openrex server run --help for what the signal does to other servers. On Windows, use a tool that copies the log and then empties it, or use --log-max-size. --follow continues across log rotation.`,
			flags: []flagSpec{{name: "follow", typ: boolFlag, usage: "follow appended log output until the server stops"},
				{name: "state-dir", typ: stringFlag, varname: "DIR", usage: "read server logs below DIR"},
				{name: "lines", short: "n", typ: intFlag, varname: "N", def: "200", usage: "show the newest N log lines"},
				{name: "all", typ: boolFlag, usage: "show the entire available detached log"}},
			exclusive: [][]string{{"lines", "all"}}, run: runServerLogs},
		&rexCommand{path: "token", use: "token", short: "Show the server access token (OpenRex only)", offline: true, args: noArgs,
			long: `Print the token that admits a client to the local OpenRex server.

The CLI on the server's machine reaches the server over its socket. The browser, the
OpenRex apps and an openrex CLI given OPENREX_URL reach it over the HTTP listener that
openrex server start --http-listen ADDRESS opens (there is none by default), and present
OPENREX_TOKEN, or the token file the server writes when it first starts. -S SERVER
connects to SERVER, a host's label or a server address.

Pairing lets a phone, tablet or browser connect without the token. On the server's
machine, run openrex api call server.pairing.open (or choose Pair a device in the
browser's connection settings) and give the device the rex://pair link. The device
shows a six-digit code. Check that openrex server status --json shows the same code
under pairing.request, then allow it with openrex api call server.pairing.confirm
and its device_id. The link works for five minutes and pairs one device.
server.pairing.remove unpairs a device and ends its connections at once.`,
			run: runToken},
		&rexCommand{path: "version", use: "version", short: "Print version information", offline: true, args: noArgs,
			long: `Print version information.

This outputs the current Rex version as well as its API version. The API
version describes the API versions that this client can speak. To check
what versions a server can speak, use "openrex whoami".

The --json flag can be used to get a machine-readable format of the
version information. This breaks down the version into subfields that are
more machine friendly, too.`,
			flags: []flagSpec{fJSON("version information")}, run: runVersion},
		&rexCommand{path: "whoami", use: "whoami", short: "Show your identity, server, and Rex location", args: noArgs,
			long: `Show your identity, server, and Rex location.

This command outputs a variety of information to answer "who/where am I?"
such as your identity as seen by the server, the server you're connected
to and via what mechanism, the various identifiers of the server, the
location within Rex you're running this command (session, window, block),
etc.

This command is particularly useful to get the proper IDs for API calls
and to verify you're talking to the server and in the contet you expect.
You can use the --json flag to get a machine readable format.`,
			flags: []flagSpec{fJSON("identity, server, and location")}, run: runWhoami},
	)
}

func runServerRun(_ context.Context, _ *client, in *invocation) (int, error) {
	o, err := serveOptions(in)
	if err != nil {
		return 0, err
	}
	if err := Serve(o); err != nil {
		return 0, err
	}
	return 0, nil
}

func runToken(_ context.Context, _ *client, in *invocation) (int, error) {
	token, err := settings.Token(false)
	if err != nil {
		return 0, err
	}
	_, err = fmt.Fprintln(in.out, token)
	return 0, err
}

func runVersion(_ context.Context, _ *client, in *invocation) (int, error) {
	v := struct {
		Version  string `json:"rex_version"`
		Platform string `json:"platform"`
		Commit   string `json:"commit,omitempty"`
		Built    string `json:"built_at,omitempty"`
		Dirty    bool   `json:"dirty"`
		API      int    `json:"api_revision"`
	}{Version: Version(), Platform: runtime.GOOS + "_" + runtime.GOARCH, API: APIRevision}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				v.Commit = s.Value
			case "vcs.time":
				v.Built = s.Value
			case "vcs.modified":
				v.Dirty = s.Value == "true"
			}
		}
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, v)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "openrex %s\n", v.Version)
	if v.Commit != "" {
		fmt.Fprintf(&b, "commit: %s\n", v.Commit)
	}
	if v.Built != "" {
		fmt.Fprintf(&b, "built: %s\n", v.Built)
	}
	fmt.Fprintf(&b, "api: revision %d (supports 0 to %d)\n", APIRevision, APIRevision)
	_, err := io.WriteString(in.out, b.String())
	return 0, err
}

// serverStatus is what server status reports: the server's own status,
// version and its view of the caller, decoded as far as the CLI prints it.
// raw keeps every field for --json.
type serverStatus struct {
	PID       int             `json:"pid"`
	Endpoint  string          `json:"endpoint"`
	Instance  string          `json:"instance_id"`
	Host      string          `json:"host_id"`
	Started   time.Time       `json:"started_at"`
	Version   string          `json:"rex_version"`
	API       int             `json:"api_revision"`
	ExitEmpty bool            `json:"exit_empty"`
	Sessions  int             `json:"session_count"`
	LogPath   string          `json:"log_path"`
	Tailscale json.RawMessage `json:"tailscale"`
	Account   string          `json:"account"`
	You       struct {
		Display   string `json:"display"`
		Transport string `json:"transport"`
	} `json:"you"`
	Listeners []struct {
		Endpoint  string   `json:"endpoint"`
		Addresses []string `json:"addresses"`
		Transport string   `json:"transport"`
		Admission string   `json:"admission"`
		Primary   bool     `json:"primary"`
	} `json:"listeners"`
	raw map[string]json.RawMessage
}

// whoami is server.whoami: the caller as the server sees it.
type whoami struct {
	Principal json.RawMessage `json:"principal"`
	Account   string          `json:"account"`
}

// status asks the server for its status, version and the caller's
// identity, as Rex's server status does, and adds where it was reached and
// the log a server start wrote for it.
func (c *client) status(ctx context.Context) (serverStatus, error) {
	raw := map[string]json.RawMessage{}
	if err := c.rpc(ctx, "server.status", nil, &raw); err != nil {
		return serverStatus{}, err
	}
	var version struct {
		Version json.RawMessage `json:"rex_version"`
	}
	if err := c.rpc(ctx, "server.version", nil, &version); err != nil {
		return serverStatus{}, err
	}
	var who whoami
	if err := c.rpc(ctx, "server.whoami", nil, &who); err != nil {
		return serverStatus{}, err
	}
	raw["rex_version"] = version.Version
	raw["you"] = who.Principal
	raw["account"], _ = json.Marshal(who.Account)
	raw["endpoint"], _ = json.Marshal(c.endpointName())
	raw["log_path"], _ = json.Marshal(c.logPath())
	b, _ := json.Marshal(raw)
	var st serverStatus
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fail(4, "invalid server response: %v", err)
	}
	st.raw = raw
	return st, nil
}

// endpointName is the endpoint the client reached, as status names it.
func (c *client) endpointName() string {
	if c.srv.IsLocal() && !c.srv.Pipe {
		return endpoints.SocketURL(c.srv.Path)
	}
	return c.srv.Name
}

// logPath is the log that server start keeps for the local server the
// client reached, if the log exists below the default state directory.
func (c *client) logPath() string {
	endpoint := c.logEndpoint()
	if endpoint == "" {
		return ""
	}
	state, err := defaultStateDir()
	if err != nil {
		return ""
	}
	path, err := filepath.Abs(ServerLog(state, endpoint))
	if err != nil {
		return ""
	}
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

// statusJSON is the status as Rex's --json shapes it, without the fields
// that keys lists, plus extra.
func (st serverStatus) statusJSON(drop []string, extra map[string]any) json.RawMessage {
	order := []string{"principal", "account", "endpoint", "pid", "instance_id", "host_id", "started_at", "rex_version", "api_revision", "exit_empty", "session_count", "log_path", "started", "tailscale", "listeners", "you", "session_id", "window_id", "block_id"}
	fields := map[string]json.RawMessage{}
	for k, v := range st.raw {
		fields[k] = v
	}
	for k, v := range extra {
		b, _ := json.Marshal(v)
		fields[k] = b
	}
	for _, k := range drop {
		delete(fields, k)
	}
	var b bytes.Buffer
	b.WriteByte('{')
	for _, k := range order {
		if v, ok := fields[k]; ok {
			if b.Len() > 1 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "%q:%s", k, v)
		}
	}
	b.WriteByte('}')
	return b.Bytes()
}

// write prints a status as Rex's server status and whoami do.
func (st serverStatus) write(out io.Writer, you string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "you: %s\nendpoint: %s\n", you, st.Endpoint)
	for _, l := range st.Listeners {
		tags := []string{l.Transport, l.Admission}
		if l.Primary {
			tags = append(tags, "primary")
		}
		// A socket listener's endpoint names its one address already, as
		// for login-server:// and tailnet-serve:// sockets.
		_, path, _ := strings.Cut(l.Endpoint, "://")
		at := ""
		if !strings.HasPrefix(l.Endpoint, "unix:") && !strings.HasPrefix(l.Endpoint, `\\.\pipe\`) && len(l.Addresses) > 0 && !(len(l.Addresses) == 1 && (l.Addresses[0] == l.Endpoint || l.Addresses[0] == path)) {
			at = " at " + strings.Join(l.Addresses, ", ")
		}
		fmt.Fprintf(&b, "listener: %s%s (%s)\n", l.Endpoint, at, strings.Join(tags, ", "))
	}
	fmt.Fprintf(&b, "pid: %d\ninstance: %s\nhost: %s\nstarted: %s\nversion: %s\napi: revision %d (supports 0 to %d)\nexit-empty: %t\nsessions: %d\n",
		st.PID, st.Instance, st.Host, st.Started.UTC().Truncate(time.Second).Format(time.RFC3339), st.Version, st.API, st.API, st.ExitEmpty, st.Sessions)
	if _, err := io.WriteString(out, b.String()); err != nil {
		return err
	}
	if len(st.Tailscale) > 0 && string(st.Tailscale) != "null" {
		if err := writeTailscaleStatus(out, st.Tailscale); err != nil {
			return err
		}
	}
	if st.LogPath != "" {
		_, err := fmt.Fprintf(out, "log: %s\n", st.LogPath)
		return err
	}
	return nil
}

// notRunning words a server status that found no server, as Rex's does:
// why the connection failed, naming the endpoint.
func notRunning(c *client, err error) error {
	// With the default socket moved off an unusable XDG_RUNTIME_DIR, Rex
	// says where it looked and why.
	if why := endpoints.RuntimeFallback(); why != "" && !explicitServer && os.Getenv("OPENREX_URL") == "" {
		if e, derr := endpoints.Default(); derr == nil {
			return fail(1, "no OpenRex server is running at %s. %s", e.Path, why)
		}
	}
	if c != nil {
		if why := c.unanswered(true); why != "" {
			return fail(1, "openrex server is not running\n%s", why)
		}
	}
	// The failure's own words: an error about REX_SERVER's server says so
	// once, at the start.
	msg := err.Error()
	if c != nil && c.env != "" {
		msg = strings.TrimPrefix(msg, c.env+": ")
	}
	return fail(1, "openrex server is not running\n%s", msg)
}

// unanswered says why the server did not answer, as Rex's server status
// and stop do: the connection's own error, after the endpoint when named.
// It is "" when no connection failed.
func (c *client) unanswered(named bool) string {
	var missing *transport.ErrNotRunning
	var ce *transport.ConnectError
	switch {
	case errors.As(c.dialErr, &missing):
		why := "connecting to API control: " + missing.Err.Error()
		if named {
			why = "connecting to Rex server " + endpoints.SocketURL(missing.Path) + ": " + why
		}
		return why
	case errors.As(c.dialErr, &ce) && named:
		return ce.Error()
	case errors.As(c.dialErr, &ce):
		return ce.Err.Error()
	}
	return ""
}

func runServerStatus(ctx context.Context, _ *client, in *invocation) (int, error) {
	c, err := dial()
	if err != nil {
		return 0, notRunning(nil, err)
	}
	defer c.drop()
	c.info = nil // Rex's server status introduces no client.
	st, err := c.status(ctx)
	if err != nil {
		// Rex reports a -S label it could not reach, in time or at all, as
		// the failed connection itself.
		if explicitServer && transport.IsLabel(serverChoice) && unreachable(err) {
			return 0, err
		}
		// A server that accepts but never answers runs out the request's
		// time, which Rex words as the request's.
		if errors.Is(c.dialErr, context.DeadlineExceeded) && ctx.Err() == nil {
			return 0, fail(1, "server status request timed out after %s; increase --timeout: %v", requestTimeout, context.DeadlineExceeded)
		}
		if unreachable(err) {
			return 0, c.prefixed(notRunning(c, err))
		}
		return 0, err
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, st.statusJSON([]string{"account"}, nil))
	}
	return 0, st.write(in.out, st.You.Display+" over "+st.You.Transport)
}

func runWhoami(ctx context.Context, c *client, in *invocation) (int, error) {
	var who whoami
	if err := c.rpc(ctx, "server.whoami", nil, &who); err != nil {
		return 0, err
	}
	st, err := c.status(ctx)
	if err != nil {
		return 0, err
	}
	// The place this command runs in, from the terminal's variables.
	// The terminal's variables describe its own server. With -S naming
	// another, they say nothing about where this command is.
	var where target
	if explicitServer && serverChoice != os.Getenv("REX_SERVER") {
	} else if id := os.Getenv("REX_BLOCK"); id != "" {
		if t, err := c.resolveOne(ctx, "block", id, "", ""); err == nil {
			where = t
		}
	} else if id := os.Getenv("REX_SESSION"); id != "" {
		if t, err := c.resolveOne(ctx, "session", id, "", ""); err == nil {
			where.Session = t.Session
		}
	}
	if in.on("json") {
		extra := map[string]any{"principal": st.raw["you"]}
		for k, v := range map[string]string{"session_id": where.Session, "window_id": where.Window, "block_id": where.Block} {
			if v != "" {
				extra[k] = v
			}
		}
		drop := []string{"you", "listeners"}
		if st.LogPath == "" {
			drop = append(drop, "log_path")
		}
		return 0, encodeJSON(in.out, st.statusJSON(drop, extra))
	}
	you := st.You.Display + " over " + st.You.Transport
	if st.Account != "" {
		you += ", acting as " + st.Account
	}
	if err := st.write(in.out, you); err != nil {
		return 0, err
	}
	_, err = fmt.Fprintf(in.out, "session: %s\nwindow: %s\nblock: %s\n", dash(where.Session), dash(where.Window), dash(where.Block))
	return 0, err
}

type startRequest struct {
	stateDir  string
	exitEmpty bool
	in        *invocation // server start's flags, if any
	env       []string
	elevated  bool
	// listen is the socket the server listens on: the default endpoint
	// unless autostart found another personal socket missing.
	listen *transport.Server
}

// runArgs are the server run flags of a server that start launches, as Rex
// passes them: the endpoint, the limits and the log settings first, then
// every other flag given.
func (r startRequest) runArgs(listen string) []string {
	value := func(name string) string {
		if r.in != nil && r.in.set[name] {
			return r.in.str(name)
		}
		for _, f := range serverFlags {
			if f.name == name {
				return f.def
			}
		}
		return ""
	}
	args := []string{"--listen", listen}
	if r.exitEmpty {
		args = append(args, "--exit-empty")
	}
	logMax := "50MiB"
	if r.in != nil {
		logMax = r.in.str("log-max-size")
	}
	args = append(args, "--log-max-size", logMax)
	fixed := []string{"max-sessions", "max-blocks", "max-windows", "max-panes", "log-format"}
	for _, name := range fixed {
		args = append(args, "--"+name, value(name))
	}
	if r.in == nil {
		return args
	}
	for _, f := range serverFlags {
		if !r.in.set[f.name] || slices.Contains(fixed, f.name) || f.name == "log-max-size" || f.name == "listen" {
			continue
		}
		switch f.typ {
		case arrayFlag:
			for _, v := range r.in.arrays[f.name] {
				args = append(args, "--"+f.name, v)
			}
		case boolFlag:
			if r.in.on(f.name) {
				args = append(args, "--"+f.name)
			} else {
				args = append(args, "--"+f.name+"=false")
			}
		default:
			args = append(args, "--"+f.name, r.in.str(f.name))
		}
	}
	return args
}

// socketStatus asks the server at a socket for its status, as server status
// does.
func socketStatus(ctx context.Context, srv *transport.Server) (serverStatus, error) {
	c := &client{srv: srv}
	defer c.close()
	return c.status(ctx)
}

// startServer launches server run detached on the local socket, with its
// output in the log below the state directory, unless a server already
// answers there, and waits until it reports that it is ready. It reports
// the status of the server and whether it started it.
func startServer(ctx context.Context, r startRequest) (serverStatus, bool, error) {
	srv := r.listen
	if srv == nil {
		var err error
		if srv, err = transport.Default(); err != nil {
			return serverStatus{}, false, err
		}
	}
	if srv.Listening() {
		st, err := socketStatus(ctx, srv)
		return st, false, err
	}
	if err := ctx.Err(); err != nil {
		return serverStatus{}, false, err
	}
	if srv.Path != "" && !srv.Pipe {
		if err := checkSocketDir(srv.Path); err != nil {
			return serverStatus{}, false, err
		}
	}
	state := r.stateDir
	if state == "" {
		var err error
		if state, err = defaultStateDir(); err != nil {
			return serverStatus{}, false, err
		}
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		return serverStatus{}, false, err
	}
	// One start at a time: a second caller waits, then finds the server.
	// As on Rex, the lock sits beside the endpoint's runtime record.
	lockDir := state
	if srv.Path != "" && !srv.Pipe {
		if path, err := endpoints.RecordPath(endpoints.SocketURL(srv.Path)); err == nil {
			lockDir = filepath.Dir(path)
			if err := os.MkdirAll(lockDir, 0o700); err != nil {
				return serverStatus{}, false, err
			}
		}
	}
	lockCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	release, handoff, err := lockStart(lockCtx, filepath.Join(lockDir, "start.lock"))
	if err != nil {
		return serverStatus{}, false, fmt.Errorf("waiting for another server start: %w", err)
	}
	defer release()
	if srv.Listening() {
		st, err := socketStatus(ctx, srv)
		return st, false, err
	}
	listen := endpoints.SocketURL(srv.Path)
	logPath, err := filepath.Abs(ServerLog(state, listen))
	if err != nil {
		return serverStatus{}, false, err
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return serverStatus{}, false, err
	}
	logFile, err := serverlog.Open(logPath)
	if err != nil {
		return serverStatus{}, false, err
	}
	defer logFile.Close()
	offset, _ := logFile.Seek(0, io.SeekEnd)
	exe, err := os.Executable()
	if err != nil {
		return serverStatus{}, false, err
	}
	args := append([]string{"server", "run"}, r.runArgs(listen)...)
	if r.stateDir == "" {
		args = append(args, "--state-dir", state)
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.Dir = "/"
	if runtime.GOOS == "windows" {
		cmd.Dir = os.Getenv("SystemRoot")
	}
	// Like Rex, the server learns where clients find it and reports on a
	// pipe when it is ready.
	cmd.Env = append(os.Environ(), "OPENREX_SERVER_LOG="+logPath, "REX_SERVER="+listen)
	cmd.Env = append(cmd.Env, r.env...)
	ready, readyW, err := readyPipe(cmd)
	if err != nil {
		return serverStatus{}, false, err
	}
	// As Rex's clients do, hand the server the start lock this start holds,
	// so that it doesn't wait for it.
	if handoff != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, handoff)
		cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%d", endpoints.StartLockFDEnv, 2+len(cmd.ExtraFiles)), endpoints.StartLockHeldEnv+"=1")
	}
	detach(cmd)
	if !r.elevated {
		if err := limitRights(cmd); err != nil {
			return serverStatus{}, false, err
		}
	}
	err = cmd.Start()
	if readyW != nil {
		readyW.Close()
	}
	if err != nil {
		if ready != nil {
			ready.Close()
		}
		return serverStatus{}, false, err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	announced := make(chan bool, 1)
	if ready != nil {
		go func() {
			defer ready.Close()
			line, _ := bufio.NewReader(ready).ReadBytes('\n')
			announced <- len(line) > 0
		}()
	}
	deadline := time.After(20 * time.Second)
	for {
		select {
		case <-exited:
			return serverStatus{}, false, fail(1, "the server exited during startup:\n%s", strings.TrimSpace(logSince(logPath, offset)))
		case <-deadline:
			return serverStatus{}, false, fail(1, "the server did not answer within 20s; see %s", logPath)
		case <-ctx.Done():
			return serverStatus{}, false, ctx.Err()
		case ok := <-announced:
			// Without a ready line, the socket tells.
			announced = nil
			if !ok {
				continue
			}
		case <-time.After(50 * time.Millisecond):
			if ready != nil && announced != nil {
				continue
			}
		}
		if srv.Listening() {
			if st, err := socketStatus(ctx, srv); err == nil {
				return st, true, nil
			}
		}
	}
}

func logSince(path string, offset int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	_, _ = f.Seek(offset, io.SeekStart)
	b, _ := io.ReadAll(io.LimitReader(f, 8<<10))
	return string(b)
}

func runServerStart(ctx context.Context, _ *client, in *invocation) (int, error) {
	if _, err := serveOptions(in); err != nil {
		return 0, err
	}
	if in.on("elevated") && runtime.GOOS != "windows" {
		return 0, fail(1, "--elevated is for Windows only. A Rex server here always runs with the rights of the user who starts it")
	}
	r := startRequest{stateDir: in.str("state-dir"), in: in, elevated: in.on("elevated")}
	// As Rex's does, the command starts the server -S names, which must be
	// on this machine, and otherwise the default one.
	if explicitServer {
		c, err := dial()
		if err != nil {
			return 0, err
		}
		if err := c.requireLocal(); err != nil {
			return 0, err
		}
		r.listen = c.srv
	}
	var names []string
	for _, e := range in.arrays["env"] {
		name, _, hasValue := strings.Cut(e, "=")
		names = append(names, name)
		if hasValue {
			r.env = append(r.env, e)
		} else if v, ok := os.LookupEnv(name); ok {
			r.env = append(r.env, name+"="+v)
		}
	}
	// As on Rex, --timeout bounds the start, and 0 or less ends it at once.
	sctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	st, started, err := startServer(sctx, r)
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return 0, fail(1, "starting the server timed out after %s; increase --timeout: %v", requestTimeout, context.DeadlineExceeded)
	}
	if err != nil {
		return 0, err
	}
	// Without -S, it then reports the server that REX_SERVER names, as
	// server status would, even when that is not the one it started.
	if !explicitServer && os.Getenv("REX_SERVER") != "" {
		c, err := dial()
		if err != nil {
			return 0, err
		}
		defer c.drop()
		c.info = nil
		if st, err = c.status(ctx); err != nil {
			if unreachable(err) {
				return 0, c.prefixed(notRunning(c, err))
			}
			return 0, err
		}
	}
	if !started && len(names) > 0 {
		fmt.Fprintf(in.stderr, "warning: --env %s did not apply, because this command did not start the server. A running server keeps the environment it started with. Stop it with openrex server stop and run this command again. If a service manager such as systemd starts the server, set the variables in its service instead.\n", strings.Join(names, ", "))
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, st.statusJSON([]string{"account"}, map[string]any{"started": started}))
	}
	_, err = fmt.Fprintf(in.out, "OpenRex server running at %s (pid %d)\n", st.Endpoint, st.PID)
	return 0, err
}

func runServerLogs(ctx context.Context, _ *client, in *invocation) (int, error) {
	if in.set["lines"] && in.num("lines") <= 0 {
		return 0, usage(in.cmd, "--lines must be greater than zero")
	}
	// The log of the server -S or REX_SERVER names, else the default one,
	// which must be on this machine.
	c, err := dial()
	if err != nil {
		return 0, err
	}
	defer c.close()
	if err := c.requireLocal(); err != nil {
		return 0, err
	}
	state := in.str("state-dir")
	if state == "" {
		if state, err = defaultStateDir(); err != nil {
			return 0, err
		}
	}
	path, err := filepath.Abs(ServerLog(state, c.logEndpoint()))
	if err != nil {
		return 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, c.prefixed(fail(1, "opening detached server log %q created by openrex server start (servers started by a service manager use that manager's logs): %v", path, err))
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return 0, err
	}
	if !in.on("all") {
		data = lastLines(data, in.num("lines"))
	}
	if _, err := in.out.Write(data); err != nil {
		return 0, err
	}
	if !in.on("follow") {
		return 0, nil
	}
	pid := 0
	if path, err := endpoints.RecordPath(c.logEndpoint()); err == nil {
		if rec, err := endpoints.ReadRecord(path); err == nil {
			pid = rec.PID
		}
	}
	r := bufio.NewReader(f)
	for {
		n, err := io.Copy(in.out, r)
		if err != nil {
			return 0, err
		}
		// A log rotated away is reopened under the same name.
		if fi, err := os.Stat(path); err == nil {
			if cur, err := f.Stat(); err == nil && !os.SameFile(fi, cur) {
				if nf, err := os.Open(path); err == nil {
					f.Close()
					f = nf
					r = bufio.NewReader(f)
					continue
				}
			}
		}
		if n == 0 && (pid == 0 || !processAlive(pid)) {
			return 0, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// lastLines keeps the final n lines of data.
func lastLines(data []byte, n int) []byte {
	end := len(data)
	if end > 0 && data[end-1] == '\n' {
		end--
	}
	for i := end - 1; i >= 0; i-- {
		if data[i] == '\n' {
			n--
			if n == 0 {
				return data[i+1:]
			}
		}
	}
	return data
}
