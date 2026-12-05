package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"
	"time"

	"github.com/lockwo/openrex/internal/cli"
	"github.com/lockwo/openrex/internal/config"
	"github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/hostid"
	"github.com/lockwo/openrex/internal/pairing"
	"github.com/lockwo/openrex/internal/procinfo"
	"github.com/lockwo/openrex/internal/rexcontrol"
	"github.com/lockwo/openrex/internal/server"
	"github.com/lockwo/openrex/internal/serverlog"
	"github.com/lockwo/openrex/internal/settings"
	"github.com/lockwo/openrex/internal/tailnet"
)

// idleGrace is how long a server started with --exit-empty waits, with no
// sessions and no connections, before it stops.
const idleGrace = 10 * time.Second

func serve(o cli.ServeOptions) error {
	if ok, err := runAsService(o); ok {
		return err
	}
	return serveUntil(o, nil)
}

// serveUntil runs a server until a signal, server.stop, --exit-empty or
// done ends it.
func serveUntil(o cli.ServeOptions, done <-chan struct{}) error {
	// A server that openrex server start launched names its log file, for
	// server status and SIGHUP. Its terminals must not inherit the variable.
	logPath := os.Getenv("OPENREX_SERVER_LOG")
	os.Unsetenv("OPENREX_SERVER_LOG")
	var out io.Writer = os.Stderr
	var limited *serverlog.Limited
	if serverlog.IsRegular(os.Stderr) {
		limited = serverlog.NewLimited(os.Stderr, o.LogMaxSize)
		out = limited
	}
	log := serverlog.New(out, o.LogFormat, o.LogLevel).With("command", "openrex server run")
	slog.SetDefault(log)
	if timers, err := rexcontrol.UseTestTimers(); err != nil {
		return fmt.Errorf("invalid test timers: %w", err)
	} else if len(timers) > 0 {
		log.Warn("running with test timers, which give up on clients sooner than a real server does", timers...)
	}
	if err := runServer(o, log, out, logPath, limited, done); err != nil {
		return err
	}
	log.Info("Rex server stopped")
	return nil
}

// bound is one configured endpoint, listening.
type bound struct {
	listeners []net.Listener
	admit     rexcontrol.Admit
	status    map[string]any
}

func (b bound) close() {
	for _, l := range b.listeners {
		l.Close()
	}
}

// listen binds an endpoint. A socket in the runtime directory gets a
// private directory.
// systemdSockets are the sockets systemd passed that no endpoint has taken
// yet, by path.
var systemdSockets map[string]rexcontrol.Inherited

func listen(ctx context.Context, o cli.ServeOptions, e endpoint.Endpoint, primary bool, log *slog.Logger, tn func() (*rexcontrol.Tailnet, error)) (bound, error) {
	var b bound
	var transport, admission string
	var err error
	one := func(l net.Listener, e error) {
		if l != nil {
			b.listeners = append(b.listeners, l)
		}
		err = e
	}
	switch e.Kind {
	case endpoint.Unix:
		if s, ok := systemdSockets[e.Path]; ok {
			delete(systemdSockets, e.Path)
			one(s.Adopt())
		} else {
			one(rexcontrol.ListenSocket(e.Path, o.SocketMode))
		}
		b.admit, transport, admission = rexcontrol.PeerAdmit, "unix", "peer_credentials"
	case endpoint.Pipe:
		one(rexcontrol.ListenLocal(e.Path))
		b.admit, transport, admission = rexcontrol.PeerAdmit, "named_pipe", "peer_credentials"
	case endpoint.TCP:
		one(net.Listen("tcp", e.Addr))
		b.admit, transport, admission = rexcontrol.AnonymousAdmit, "tcp", "anonymous"
		if err == nil {
			log.Warn("TCP listener admits every caller anonymously with full access", "endpoint", e.Raw, "flag", "--allow-anonymous")
		}
	case endpoint.Tailnet, endpoint.TailnetServe:
		var t *rexcontrol.Tailnet
		if t, err = tn(); err != nil {
			return b, err
		}
		transport, admission = "tailscale", t.Admission()
		if e.Kind == endpoint.Tailnet {
			b.listeners, err = t.Listen(e.Addr)
			b.admit = t.AdmitAddress
		} else {
			// tailscaled forwards Serve requests as root, or as this
			// account when it runs as it.
			one(rexcontrol.ListenRoot(e.Path, true))
			b.admit = t.AdmitServe
		}
	case endpoint.LoginServer:
		one(rexcontrol.ListenRoot(e.Path, false))
		b.admit, transport, admission = rexcontrol.AdmitLoginServer, "unix", "login_server"
		if err == nil {
			log.Info(fmt.Sprintf("login-server socket %s accepts connections from uid 0", e.Path))
		}
	default:
		return b, fmt.Errorf("unsupported server endpoint %s", e.Raw)
	}
	if err != nil {
		b.close()
		return bound{}, err
	}
	addresses := make([]string, len(b.listeners))
	for i, l := range b.listeners {
		addresses[i] = l.Addr().String()
	}
	b.status = map[string]any{"endpoint": e.String(), "addresses": addresses, "transport": transport, "admission": admission}
	if primary {
		b.status["primary"] = true
	}
	return b, nil
}

func runServer(o cli.ServeOptions, log *slog.Logger, out io.Writer, logPath string, limited *serverlog.Limited, done <-chan struct{}) error {
	started := time.Now().UTC()
	if (o.TLSCert == "") != (o.TLSKey == "") {
		return errors.New("supply both --tls-cert and --tls-key")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if done != nil {
		go func() {
			select {
			case <-done:
				stop()
			case <-ctx.Done():
			}
		}()
	}
	// Whoever started the server, such as the login server, may wait for
	// its ready line. A server that fails closes the descriptor unwritten.
	ready := rexcontrol.ReadyFD()
	if ready != nil {
		defer ready.Close()
	}
	// The listeners come first: a server that cannot listen everywhere it
	// was told to does not start at all. Sockets that systemd passed
	// (rex.socket) serve the endpoints at their paths.
	inherited, err := rexcontrol.InheritedSockets()
	if err != nil {
		return err
	}
	systemdSockets = map[string]rexcontrol.Inherited{}
	for _, s := range inherited {
		systemdSockets[s.Path] = s
	}
	// The unit that delegates a cgroup says so for the server alone.
	os.Unsetenv("REX_CGROUP_DELEGATED")
	var tn *rexcontrol.Tailnet
	tailnetClient := func() (*rexcontrol.Tailnet, error) {
		if tn == nil {
			t, err := rexcontrol.NewTailnet(ctx, o.TailscaledSock, o.AllowIdentified)
			if err != nil {
				return nil, err
			}
			tn = t
		}
		return tn, nil
	}
	// As Rex's does, the server takes the start lock beside its runtime
	// record before it listens: the lock a client that started it hands
	// over, or else its own, once whoever holds it lets go.
	if o.Listen.Kind == endpoint.Unix {
		if path, err := endpoint.RecordPath(o.Listen.String()); err == nil {
			if err := endpoint.HoldStartLock(ctx, path); err != nil {
				if ctx.Err() != nil {
					log.Info("stopping before the server is ready")
					return nil
				}
				log.Warn("locking the runtime directory", "path", path, "error", err)
			}
		}
	}
	primary, err := listen(ctx, o, o.Listen, true, log, tailnetClient)
	if err != nil {
		var inUse *rexcontrol.InUseError
		if errors.As(err, &inUse) {
			return err
		}
		return fmt.Errorf("listening on %s: %w", o.Listen, err)
	}
	defer primary.close()
	all := []bound{primary}
	for i, e := range o.ExtraListen {
		// A tailscaled that does not answer fails the listener as itself.
		if e.Kind == endpoint.Tailnet || e.Kind == endpoint.TailnetServe {
			if _, err := tailnetClient(); err != nil {
				return fmt.Errorf("binding extra listener %d: %w", i, err)
			}
		}
		b, err := listen(ctx, o, e, false, log, tailnetClient)
		if err != nil {
			// As Rex says it, an endpoint in use is named as configured.
			var inUse *rexcontrol.InUseError
			if errors.As(err, &inUse) {
				return fmt.Errorf("binding extra listener %d: %w", i, &rexcontrol.InUseError{Endpoint: e.String()})
			}
			return fmt.Errorf("binding extra listener %d: listening on %s: %w", i, e, err)
		}
		defer b.close()
		all = append(all, b)
	}
	for _, s := range inherited {
		if _, unused := systemdSockets[s.Path]; unused {
			for _, u := range systemdSockets {
				u.Close()
			}
			return fmt.Errorf("openrex server run: systemd passed %s, but no endpoint is configured to listen there. To serve it, add --listen %s or --extra-listen %s. The ListenStream= line in the socket unit and the --listen or --extra-listen option must name the same address.", s.Describe(), s.Path, endpoint.SocketURL(s.Path))
		}
	}
	statuses := make([]map[string]any, len(all))
	for i, b := range all {
		statuses[i] = b.status
	}

	// OpenRex's HTTP listener serves the browser and the openrex CLI, which
	// present the access token.
	var ln net.Listener
	origin, scheme, port := "", "http", ""
	if o.TLSCert != "" {
		scheme = "https"
	}
	if o.HTTPListen != "" {
		if ln, err = net.Listen("tcp", o.HTTPListen); err != nil {
			return err
		}
	}
	if ln != nil {
		defer ln.Close()
		if o.TLSCert == "" && !ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
			return errors.New("refusing non-loopback HTTP listener: configure TLS or use an SSH tunnel")
		}
		host, _, err := net.SplitHostPort(o.HTTPListen)
		if err != nil {
			return err
		}
		if host == "" || net.ParseIP(host).IsUnspecified() {
			host = "localhost"
		}
		if _, port, err = net.SplitHostPort(ln.Addr().String()); err != nil {
			return err
		}
		origin = scheme + "://" + net.JoinHostPort(host, port)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// New terminals find this binary first. Like Rex's, the CLI in them
	// reaches the server over its socket.
	dir := filepath.Dir(exe)
	startPath, startPathSet := os.LookupEnv("PATH")
	server.SetBinDir(dir, startPath, startPathSet)
	env := map[string]string{"REX_BIN_DIR": dir, "PATH": dir + string(os.PathListSeparator) + startPath}
	for key, value := range env {
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	token, err := settings.Token(true)
	if err != nil {
		return err
	}
	state := o.StateDir
	if state == "" {
		dir, err := settings.Dir()
		if err != nil {
			return err
		}
		state = filepath.Join(dir, "state")
	}
	// As on Rex, a state directory another machine owns keeps this
	// machine's state below it.
	if state, err = hostid.StateRoot(state); err != nil {
		return err
	}
	tsDir := o.TailscaleStateDir
	if tsDir == "" {
		tsDir = filepath.Join(state, "tsnet")
	}
	// The configuration file, init.lua, loads once now and again on
	// server.config_reload. Its trust rules decide which saved programs
	// resume, so it loads before the sessions are restored.
	configPath := o.Config
	if configPath == "" {
		configPath = config.Path()
	}
	var api *server.Server
	// Restored terminals get their agent sockets as they start, and the
	// directory goes once they have stopped.
	if err := server.OpenAgentDir(o.Listen.String()); err != nil {
		log.Warn("not giving terminals SSH agent sockets", "err", err)
	}
	defer server.CloseAgentDir()
	// Restored terminals claim the server's directories as they start.
	server.UseStateDirs(state)
	// As on Rex, each endpoint's server saves its sessions in a directory
	// of its own, so that servers on other endpoints can share state.
	sessions := hostid.SessionDir(state, o.Listen.String())
	if o.Restore {
		release, err := hostid.HoldServerLock(sessions, cli.Version())
		if err != nil {
			return err
		}
		defer release()
		if err := server.AdoptLegacySessions(state, sessions); err != nil {
			log.Warn("moving the sessions OpenRex 1.0.1 saved", "dir", state, "err", err)
		}
		if api, err = server.OpenConfig(sessions, configPath); err != nil {
			return err
		}
	} else {
		log.Info("not restoring or saving sessions, because the server was started with --restore=false", "dir", sessions)
		api = server.New()
		api.UseConfig(configPath)
	}
	defer api.Close()
	// Like Rex's, each state directory is a host of its own, named by the
	// host-id file there. Without one the server runs with no host ID.
	if api.RexHostID, err = hostid.ID(state); err != nil {
		log.Warn("continuing without host identity", "err", err)
	}
	api.SetLimits(server.Limits{Sessions: o.MaxSessions, Blocks: o.MaxBlocks, Windows: o.MaxWindows, Panes: o.MaxPanes})
	if o.NoFS {
		api.DisableFS()
	}
	findBlockPlugins(o.BlockDirs, log)
	// Hosts are kept even when sessions are not restored, as Rex keeps them.
	api.UseHostsDir(state)
	api.UseInternalCommand(exe)
	assets, err := fs.Sub(bundle, "web/dist")
	if err != nil {
		return err
	}
	routes := http.NewServeMux()
	routes.Handle("/api/events", api.WithClient(&api.Events))
	account := ""
	if u, err := user.Current(); err == nil {
		account = u.Username
	}
	routes.HandleFunc("GET /api/server/status", func(w http.ResponseWriter, r *http.Request) {
		st := map[string]any{"pid": os.Getpid(), "origin": origin, "endpoint": o.Listen.String(), "instance_id": api.InstanceID,
			"started_at": started, "rex_version": cli.Version(), "api_revision": cli.APIRevision, "exit_empty": o.ExitEmpty,
			"session_count": api.SessionCount(), "tailscale": api.TailscaleStatus(r.Context()),
			"listeners": statuses, "you": server.HTTPPrincipal(r), "account": account, "log_path": logPath}
		if api.RexHostID != "" {
			st["host_id"] = api.RexHostID
		}
		// As on Rex, only the owner on this machine sees pairing.
		if server.OwnerLocal(r.Context()) {
			st["pairing"] = api.PairingStatus()
		}
		_ = json.NewEncoder(w).Encode(st)
	})
	routes.Handle("/", api)
	var h *http.Server
	// The tailnet node serves the same gateway, so the bearer check applies.
	ts := tailscaleControl{tailnet.NewController(tsDir, o.TailscaleHostname, o.TailscaleControlURL, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.Handler.ServeHTTP(w, r) }), out)}
	ts.OnChange = func(st tailnet.Status) {
		api.Events.Emit("tailscale.status_changed", "", "", map[string]any{"tailscale": st})
	}
	defer ts.Close()
	api.UseTailscale(ts)
	pairDir, err := filepath.Abs(filepath.Join(state, "pairing"))
	if err != nil {
		return err
	}
	pair := pairing.New(pairDir, log, pairing.Options{UserAgent: "openrex/" + cli.Version(), RelayList: o.PairingRelayList, Browser: o.BrowserPairing})
	defer pair.Shutdown()
	api.UsePairing(pair)
	h = &http.Server{
		Handler:           gateway(routes, http.FileServerFS(assets), token, pair),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		ErrorLog:  slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	api.StopHook(func() {
		api.RequestShutdown()
		stop()
	})
	defer h.Close()
	if o.Tailscale {
		if _, err := ts.Enable(ctx, server.TailscaleEnable{Hostname: o.TailscaleHostname, AllowMembers: o.TailscaleAllowMembers, AuthKeyFile: o.TailscaleAuthKeyFile, Tags: o.TailscaleTags, ControlURL: o.TailscaleControlURL}); err != nil {
			return fmt.Errorf("start embedded tailnet: %w", err)
		}
	}
	// Native clients, Rex's CLI and OpenRex's among them, reach the control
	// and data streams on the listeners. The browser, and the CLI given
	// OPENREX_URL, reach them through the authenticated HTTP listener.
	native := rexcontrol.New(ctx, api, nil)
	native.Listeners, native.ExitEmpty, native.Origins = statuses, o.ExitEmpty, o.Origins
	native.Stop = func() {
		api.RequestShutdown()
		stop()
	}
	// A paired browser is a paired device, and the token's holder is the
	// owner on this machine only over loopback, as on the HTTP API.
	gw := native.Gateway(func(r *http.Request) (any, error) {
		if d, ok := pairing.DeviceFrom(r.Context()); ok {
			return rexcontrol.PairedDevice(d.Display()), nil
		}
		if server.OwnerLocal(r.Context()) {
			return rexcontrol.PeerAdmit(r)
		}
		return rexcontrol.AnonymousAdmit(r)
	})
	routes.Handle("/api/control", gw)
	routes.Handle("/api/data", gw)
	routes.Handle("/api/help", gw)
	// Paired devices reach the native API through the pairing tunnel.
	pair.UseAPI(native.Admitted(func(r *http.Request) (any, error) {
		d, ok := pairing.DeviceFrom(r.Context())
		if !ok {
			return nil, errors.New("only a paired device may use the tunnel")
		}
		return rexcontrol.PairedDevice(d.Display()), nil
	}))
	pair.Resume()
	servers := make(chan error, 1)
	report := func(err error) {
		select {
		case servers <- err:
		default:
		}
	}
	for _, b := range all {
		for _, l := range b.listeners {
			go func() { report(native.Serve(l, b.admit)) }()
		}
	}
	if ln != nil {
		go func() {
			if o.TLSCert != "" {
				report(h.ServeTLS(ln, o.TLSCert, o.TLSKey))
			} else {
				report(h.Serve(ln))
			}
		}()
		log.Info("OpenRex web client", "url", origin)
	}
	watchHangup(ctx, log, logPath, limited, stop)
	if o.ExitEmpty {
		go exitWhenEmpty(ctx, api, native, stop)
	}
	// As Rex does, the server records where it listens, its pid and its
	// instance in the runtime directory while it runs. server stop names
	// that record when no server answers.
	if o.Listen.Kind == endpoint.Unix {
		if path, err := endpoint.RecordPath(o.Listen.String()); err == nil {
			rec := endpoint.Record{Endpoint: o.Listen.String(), PID: os.Getpid(), InstanceID: api.InstanceID, StartID: procinfo.StartID(os.Getpid())}
			if err := endpoint.WriteRecord(path, rec); err != nil {
				log.Warn("writing the runtime record", "path", path, "error", err)
			} else {
				defer endpoint.RemoveRecord(path, api.InstanceID)
			}
		}
	}
	// As Rex's does, the server holds the start lock only while it starts.
	endpoint.ReleaseStartLock()
	log.Info("Rex server ready", "endpoint", o.Listen.String(), "instance_id", api.InstanceID, "exit_empty", o.ExitEmpty)
	if err := rexcontrol.NotifyReady(); err != nil {
		log.Warn("telling systemd the server is ready", "error", err)
	}
	if err := rexcontrol.ReportReady(ready, o.Listen.String(), api.InstanceID); err != nil {
		log.Warn("reporting readiness", "error", err)
	}
	select {
	case <-ctx.Done():
		return nil
	case err = <-servers:
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// exitWhenEmpty stops the server once it has had no sessions, no clients
// and no open control connections for idleGrace.
func exitWhenEmpty(ctx context.Context, api *server.Server, native *rexcontrol.Handler, stop func()) {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	idle := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if api.SessionCount() > 0 || api.ClientCount() > 0 || native.Connections() > 0 {
			idle = time.Now()
		} else if time.Since(idle) >= idleGrace {
			api.RequestShutdown()
			stop()
			return
		}
	}
}

// findBlockPlugins reports the executables in the --block-dir directories.
// OpenRex has no block plugin host, so it names each one it leaves out.
func findBlockPlugins(dirs []string, log *slog.Logger) {
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			log.Debug("skipping block plugin directory", "dir", dir, "err", err)
			continue
		}
		for _, e := range entries {
			if info, err := e.Info(); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
				log.Warn("block plugin not loaded: OpenRex does not run block plugins", "path", filepath.Join(dir, e.Name()))
			}
		}
	}
}
