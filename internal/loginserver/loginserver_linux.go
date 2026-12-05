//go:build linux

package loginserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/loginserver/forwarded"
	"github.com/lockwo/openrex/internal/pam"
	"github.com/lockwo/openrex/internal/rexcontrol"
)

// Run serves the login server until a signal stops it.
func Run(o Options) error {
	// Rex reads the accounts file first, so an unreadable one is reported
	// even to a caller who is not root.
	log := o.Log
	accounts, err := LoadAccounts(o.Accounts)
	if err != nil {
		return fmt.Errorf("loading accounts file: %w", err)
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("openrex login-server must run as root; current uid is %d", os.Geteuid())
	}
	if o.PAM {
		if err := pam.Available(); err != nil {
			return err
		}
		if !pam.PolicyExists(o.PAMService) {
			log.Warn(fmt.Sprintf(`no PAM policy for service %s at /etc/pam.d/%s or /usr/lib/pam.d/%s; Linux-PAM will use the "other" policy, which admits with the distribution's common stacks on Debian and Ubuntu and refuses every account on RHEL-family systems and Arch`, o.PAMService, o.PAMService, o.PAMService))
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	inherited, err := rexcontrol.InheritedSockets()
	if err != nil {
		return err
	}
	byPath := map[string]rexcontrol.Inherited{}
	for _, s := range inherited {
		byPath[s.Path] = s
	}
	s := &loginServer{log: log, accounts: accounts, opts: o,
		mgr: &manager{runtimeRoot: o.RuntimeRoot, pam: o.PAM, pamService: o.PAMService, log: log}}
	type bound struct {
		l     net.Listener
		admit rexcontrol.Admit
		kind  string
	}
	var all []bound
	defer func() {
		for _, b := range all {
			b.l.Close()
		}
	}()
	var tn *rexcontrol.Tailnet
	for i, e := range append([]endpoint.Endpoint{o.Listen}, o.ExtraListen...) {
		var l net.Listener
		var admit rexcontrol.Admit
		kind := "unix"
		switch {
		case e.Kind == endpoint.Unix && i == 0:
			if in, ok := byPath[e.Path]; ok {
				delete(byPath, e.Path)
				l, err = in.Adopt()
			} else {
				l, err = rexcontrol.ListenRoot(e.Path, false)
			}
			admit = rexcontrol.PeerAdmit
		case e.Kind == endpoint.Unix:
			if in, ok := byPath[e.Path]; ok {
				delete(byPath, e.Path)
				l, err = in.Adopt()
			} else {
				l, err = rexcontrol.ListenSocket(e.Path, 0o666)
			}
			admit = rexcontrol.PeerAdmit
		case e.Kind == endpoint.TCP:
			l, err = net.Listen("tcp", e.Addr)
			admit, kind = rexcontrol.AnonymousAdmit, "tcp"
			if err == nil {
				log.Warn("TCP listener admits every caller anonymously with full access", "endpoint", e.Raw, "flag", "--allow-anonymous")
			}
		case e.Kind == endpoint.Tailnet || e.Kind == endpoint.TailnetServe:
			if tn == nil {
				if tn, err = rexcontrol.NewTailnet(ctx, o.TailscaledSocket, true); err != nil {
					return err
				}
			}
			kind = "tailscale"
			if e.Kind == endpoint.Tailnet {
				var ls []net.Listener
				if ls, err = tn.Listen(e.Addr); err == nil {
					for _, x := range ls[1:] {
						all = append(all, bound{x, tn.AdmitAddress, kind})
					}
					l = ls[0]
				}
				admit = tn.AdmitAddress
			} else {
				l, err = rexcontrol.ListenRoot(e.Path, true)
				admit = tn.AdmitServe
			}
		default:
			err = fmt.Errorf("unsupported login server endpoint %s", e.Raw)
		}
		if err != nil {
			return fmt.Errorf("listening on %s: %w", e, err)
		}
		all = append(all, bound{l, admit, kind})
	}
	for path := range byPath {
		return fmt.Errorf("openrex login-server: systemd passed unix socket %s, but no endpoint is configured to listen there", path)
	}
	log.Info("login server starting", "accounts", o.Accounts, "runtime_root", o.RuntimeRoot, "listeners", len(all))
	errs := make(chan error, len(all))
	for _, b := range all {
		srv := &http.Server{
			Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, b.admit, b.kind) }),
			ReadHeaderTimeout: 10 * time.Second,
			ConnContext:       rexcontrol.ConnContext,
		}
		go func() { errs <- srv.Serve(b.l) }()
		context.AfterFunc(ctx, func() { srv.Close() })
	}
	notify := newNotifier()
	notify.send("READY=1")
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	for {
		select {
		case <-ctx.Done():
			notify.send("STOPPING=1")
			return nil
		case err := <-errs:
			if ctx.Err() != nil {
				return nil
			}
			return err
		case <-hup:
			notify.send(fmt.Sprintf("RELOADING=1\nMONOTONIC_USEC=%d", monotonicUsec()))
			s.reload()
			notify.send("READY=1")
		}
	}
}

type loginServer struct {
	log      *slog.Logger
	opts     Options
	mgr      *manager
	mu       sync.Mutex
	accounts *Map
	active   map[*activeConn]struct{}
}

// activeConn is a forwarded connection, kept so that a reload can close it
// when the caller loses the account.
type activeConn struct {
	caller    Caller
	requested string
	account   string
	conn      net.Conn
}

func (s *loginServer) policy() *Map {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accounts
}

func (s *loginServer) reload() {
	m, err := LoadAccounts(s.opts.Accounts)
	if err != nil {
		s.log.Error("account policy reload failed; previous policy retained", "error", err)
		return
	}
	s.mu.Lock()
	s.accounts = m
	revoked := 0
	for a := range s.active {
		got, err := m.Resolve(a.caller, a.requested)
		if err != nil || got.Name != a.account {
			a.conn.Close()
			delete(s.active, a)
			revoked++
		}
	}
	s.mu.Unlock()
	s.log.Info("account policy reloaded", "revoked_requests", revoked)
}

// requestedAccount takes the account a client asks for, as the subprotocol
// rex.as.ACCOUNT, out of the request.
func requestedAccount(r *http.Request) string {
	requested := ""
	var keep []string
	for _, v := range r.Header.Values("Sec-Websocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if a, ok := strings.CutPrefix(p, "rex.as."); ok {
				requested = a
				continue
			}
			if p != "" {
				keep = append(keep, p)
			}
		}
	}
	r.Header.Del("Sec-Websocket-Protocol")
	if len(keep) > 0 {
		r.Header.Set("Sec-Websocket-Protocol", strings.Join(keep, ", "))
	}
	return requested
}

// statusWriter records the status of a response, and the connection of one
// that was hijacked.
type statusWriter struct {
	http.ResponseWriter
	status   int
	onHijack func(net.Conn)
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacking is not supported")
	}
	c, rw, err := h.Hijack()
	if err == nil && w.onHijack != nil {
		w.onHijack(c)
	}
	return c, rw, err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *loginServer) serve(rw http.ResponseWriter, r *http.Request, admit rexcontrol.Admit, transport string) {
	start := time.Now()
	w := &statusWriter{ResponseWriter: rw}
	p, err := admit(r)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	pm, ok := p.(map[string]any)
	if !ok {
		// A typed principal becomes the map this server expects.
		b, _ := json.Marshal(p)
		pm = map[string]any{}
		_ = json.Unmarshal(b, &pm)
	}
	if transport == "unix" {
		if _, ok := pm["remote_addr"]; !ok {
			pm["remote_addr"] = "@"
		}
	}
	c := Caller{Principal: pm}
	remote, _ := pm["remote_addr"].(string)
	who := []any{"principal", c.Display(), "kind", c.kind(), "listener", transport, "remote", remote}
	if uid, ok := c.uid(); ok && c.kind() == "peer" {
		who = append(who, "uid", uid)
	}
	requested := requestedAccount(r)
	defer func() {
		status := w.status
		if status == 0 {
			status = http.StatusOK
		}
		level := slog.LevelInfo
		switch {
		case status >= 500:
			level = slog.LevelError
		case status >= 400:
			level = slog.LevelWarn
		}
		s.log.Log(context.Background(), level, "request complete", append([]any{"method", r.Method, "path", r.URL.Path, "status", status, "duration", time.Since(start)}, who...)...)
	}()
	refuse := func(status int, account string, body map[string]any, extra ...any) {
		attrs := append(append([]any{}, who...), "requested", requested, "account", account, "status", status)
		s.log.Warn("login server refused request", append(attrs, extra...)...)
		writeJSON(w, status, body)
	}
	policy := s.policy()
	acct, err := policy.Resolve(c, requested)
	if err != nil {
		var re *ResolveError
		if !errors.As(err, &re) {
			refuse(http.StatusInternalServerError, "", map[string]any{"error": err.Error()})
			return
		}
		body := map[string]any{"error": re.Message, "code": re.Code}
		if re.Code == "account_required" {
			body["accounts"] = re.Accounts
			if re.AnyAcct {
				body["any_regular_account"] = true
			}
		}
		var extra []any
		if re.Listed {
			extra = []any{"policy_path", policy.Path}
		}
		refuse(re.Status, "", body, extra...)
		return
	}
	if err := checkAccount(acct.Name, s.opts.PAM, s.opts.PAMService); err != nil {
		var ue *UnavailableError
		if errors.As(err, &ue) {
			refuse(http.StatusForbidden, acct.Name, map[string]any{"error": err.Error(), "code": "account_unavailable"})
		} else {
			refuse(http.StatusBadGateway, acct.Name, map[string]any{"error": "account server for " + acct.Name + " is unavailable"}, "error", err.Error())
		}
		return
	}
	ip := ""
	if transport != "unix" {
		if host, _, err := net.SplitHostPort(remote); err == nil && net.ParseIP(host) != nil {
			ip = host
		}
	}
	if err := s.mgr.ensure(r.Context(), acct, c, ip); err != nil {
		msg := "account server for " + acct.Name + " is unavailable"
		var wrong *WrongPeerError
		if errors.As(err, &wrong) {
			msg = "the login server refused to connect to the account server for " + acct.Name + ", because another user runs it"
		}
		refuse(http.StatusBadGateway, acct.Name, map[string]any{"error": msg}, "error", err.Error())
		return
	}
	id, err := forwarded.Encode(forwarded.Identity{Principal: pm, Account: acct.Name})
	if err != nil {
		refuse(http.StatusInternalServerError, acct.Name, map[string]any{"error": err.Error()})
		return
	}
	entry := &activeConn{caller: c, requested: requested, account: acct.Name}
	w.onHijack = func(conn net.Conn) {
		entry.conn = conn
		s.mu.Lock()
		if s.active == nil {
			s.active = map[*activeConn]struct{}{}
		}
		s.active[entry] = struct{}{}
		s.mu.Unlock()
	}
	defer func() {
		s.mu.Lock()
		delete(s.active, entry)
		s.mu.Unlock()
	}()
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = "http", "rex"
			pr.Out.Host = "rex"
			pr.Out.Header.Set(forwarded.Header, id)
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return s.mgr.dial(ctx, acct) },
		},
		ModifyResponse: func(resp *http.Response) error {
			s.log.Info("login server admitted request", append(append([]any{}, who...), "requested", requested, "account", acct.Name, "status", resp.StatusCode)...)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			refuse(http.StatusBadGateway, acct.Name, map[string]any{"error": "account server for " + acct.Name + " is unavailable"}, "error", err.Error())
		},
	}
	proxy.ServeHTTP(w, r)
}
