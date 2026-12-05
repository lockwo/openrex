package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lockwo/openrex/internal/transport"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	endpoints "github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/hosts"
	"github.com/lockwo/openrex/internal/settings"
)

var hostsCommands = []*rexCommand{
	{path: "hosts", use: "hosts [command]", short: "List and change the hosts you connect to", long: `List and change your hosts, the other Rex servers you connect to by label.

Your home keeps your hosts, so every device that follows the same home sees the same list. The hosts of this machine's own server always count too, whatever your home is. If a host of this machine and a host of your home have the same label, this machine's host wins.

A new host goes to your home. A change to a host goes to the server the host came from. If your home is away, the change is held on this machine and sent the next time openrex hosts reaches your home. Until then, the list shows the hosts your home had when it was last reached.

To use a host, give its label to --server, as in "openrex -S studio session ls".

Without a command, list your hosts. The --server option and REX_SERVER do not change which servers this command talks to.`,
		flags: []flagSpec{fJSON("the hosts")}, args: noArgs, offline: true, run: runHostsList},
	{path: "hosts list", use: "list", short: "List your hosts",
		long: `List the hosts your home keeps, including changes held for it, and the hosts of this machine's own server.

FROM says which server a host came from, and is left out when your home is this machine. SOURCE is the init.lua line that declares a host, "stored" for a host added with openrex hosts, or "held" for a host not yet sent to your home.

If your home is away, the list shows the hosts it had when it was last reached, and says how long ago that was. Warnings go to standard error.`,
		flags: []flagSpec{fJSON("the hosts")}, args: noArgs, offline: true, run: runHostsList},
	{path: "hosts add", use: "add LABEL ENDPOINT...", short: "Add a host to your home",
		long: `Add a host called LABEL, reached at each ENDPOINT in turn. An endpoint takes the same forms as --server.

A socket path, such as unix:///tmp/rex.sock, works only on a device where the path exists, such as the local end of an ssh -L forward. Other devices skip it and try the next endpoint.

The host goes to your home, so every device that follows your home sees it. No other host of yours may have the same label, ignoring case.

If your home is away, the host is held on this machine and listed at once. It is sent the next time openrex hosts reaches your home.`,
		flags: []flagSpec{{name: "icon", typ: stringFlag, varname: "NAME", usage: "show the icon NAME next to the host"}}, args: minArgs(2), offline: true, run: runHostsAdd},
	{path: "hosts edit", use: "edit LABEL", short: "Change a host",
		long: `Change the host called LABEL, ignoring case. Give at least one option. --endpoint replaces all of the host's endpoints, and may be given more than once.

The change goes to the server the host came from: your home, or this machine. Editing a host declared in init.lua stores a host that takes the declaration's place. The line stays in the file, but no longer has an effect.

If the host is your home's and your home is away, the change is held on this machine and sent the next time openrex hosts reaches your home.`,
		flags: []flagSpec{{name: "label", typ: stringFlag, varname: "NEW", usage: "rename the host to NEW"},
			{name: "endpoint", typ: arrayFlag, varname: "ENDPOINT", usage: "reach the host at ENDPOINT (repeatable, replaces all endpoints)"},
			{name: "icon", typ: stringFlag, varname: "NAME", usage: "show the icon NAME next to the host (empty removes it)"}},
		args: exactArgs(1), offline: true, run: runHostsEdit},
	{path: "hosts remove", use: "remove LABEL", short: "Remove a host", long: `Remove the host called LABEL, ignoring case, from the server it came from: your home, or this machine.

Removing a host declared in init.lua hides it. The line stays in the file, but no longer has an effect.

If the host is your home's and your home is away, the removal is held on this machine and sent the next time openrex hosts reaches your home.`, args: exactArgs(1), offline: true, run: runHostsRemove},
	{path: "hosts check", use: "check [LABEL...]", short: "Check which hosts can be reached from here",
		long: `Try to reach each of your hosts, or only the hosts called LABEL, ignoring case. All hosts are tried at once, and each one has up to --timeout to answer.

STATUS is one of:

  reachable                a Rex server answered at ENDPOINT
  not reachable from here  nothing answered, but the host may work from another network or device
  down                     a machine answered, but not a Rex server

DETAIL says why a host could not be reached. For a reachable host, it says when the address now leads to a different machine than the one you added.

The check succeeds whatever it finds. Commands that connect to a host try the address that answered first.`,
		flags: []flagSpec{fJSON("the results")}, offline: true, run: runHostsCheck},
}

// hostWarning is a problem the server found with the hosts its
// configuration file declares.
type hostWarning struct {
	Server  string `json:"server"`
	Message string `json:"message"`
}

func writeWarnings(out io.Writer, warnings []hostWarning) {
	for _, w := range warnings {
		fmt.Fprintf(out, "warning: %s: %s\n", w.Server, w.Message)
	}
}

func findHost(list []*hosts.Record, label string) *hosts.Record {
	for _, r := range list {
		if strings.EqualFold(r.Label, label) {
			return r
		}
	}
	return nil
}

func declaredAt(r *hosts.Record) string {
	var s string
	_ = json.Unmarshal(r.Get("source"), &s)
	return s
}

func hostSource(r *hosts.Record) string {
	if s := declaredAt(r); s != "" {
		return s
	}
	return "stored"
}

func runHostsList(ctx context.Context, _ *client, in *invocation) (int, error) {
	d, err := openHosts(ctx, directoryOptions{deliver: true, stderr: in.stderr})
	if err != nil {
		return 0, err
	}
	defer d.close()
	if in.on("json") {
		type entry struct {
			Host *hosts.Record `json:"host"`
			From string        `json:"from"`
			Held bool          `json:"held"`
		}
		entries := make([]entry, len(d.entries))
		for i, e := range d.entries {
			from := "home"
			if !d.home.IsThisMachine() && !e.fromHome {
				from = "this_machine"
			}
			entries[i] = entry{e.rec, from, e.held}
		}
		type homeView struct {
			Label       string     `json:"label"`
			Endpoint    string     `json:"endpoint"`
			ThisMachine bool       `json:"this_machine"`
			Reached     bool       `json:"reached"`
			CopyTime    *time.Time `json:"copy_time,omitempty"`
		}
		view := homeView{Label: d.home.Name(), Endpoint: d.home.Endpoint, Reached: d.reached}
		if d.home.IsThisMachine() {
			view = homeView{Endpoint: d.local.srv.Name, ThisMachine: true, Reached: true}
		} else if !d.reached && !d.seen.IsZero() {
			view.CopyTime = &d.seen
		}
		warnings := d.warnings
		if warnings == nil {
			warnings = []hostWarning{}
		}
		return 0, encodeJSON(in.out, struct {
			Home     homeView      `json:"home"`
			Hosts    []entry       `json:"hosts"`
			Warnings []hostWarning `json:"warnings"`
		}{view, entries, warnings})
	}
	if notice := d.notice(); notice != "" {
		fmt.Fprintln(in.stderr, notice)
	}
	writeWarnings(in.stderr, d.warnings)
	if len(d.entries) == 0 {
		_, err := fmt.Fprintln(in.out, "No hosts. Add one with: openrex hosts add LABEL ENDPOINT")
		return 0, err
	}
	rows := [][]string{{"LABEL", "ENDPOINTS", "SOURCE"}}
	if !d.home.IsThisMachine() {
		rows[0] = []string{"LABEL", "ENDPOINTS", "FROM", "SOURCE"}
	}
	for _, e := range d.entries {
		source := hostSource(e.rec)
		if e.held {
			source = "held"
		}
		row := []string{e.rec.Label, strings.Join(e.rec.Endpoints, ", "), source}
		if !d.home.IsThisMachine() {
			from := "this machine"
			if e.fromHome {
				from = d.home.Name()
			}
			row = []string{row[0], row[1], from, source}
		}
		rows = append(rows, row)
	}
	return 0, table(in.out, rows)
}

func checkHostFields(cmd *rexCommand, label *string, endpoints []string) error {
	if label != nil {
		if err := hosts.CheckLabel(*label); err != nil {
			return usage(cmd, "host record label: %v", err)
		}
	}
	for i, e := range endpoints {
		if err := hosts.CheckEndpoint(e); err != nil {
			return usage(cmd, "host record endpoints[%d]: %v", i, err)
		}
	}
	return nil
}

func (c *client) putHost(ctx context.Context, r *hosts.Record) error {
	return c.rpc(ctx, "hosts.put", map[string]any{"host": r}, nil)
}

// heldNote is what a change held for an away home says.
func heldNote(d *hostDirectory, what string) string {
	name := d.home.Name()
	return fmt.Sprintf("%s is not reachable. Holding %s on this machine. It will be sent to %s the next time openrex hosts can reach it.\n", name, what, name)
}

func runHostsAdd(ctx context.Context, _ *client, in *invocation) (int, error) {
	label, endpoints := in.args[0], in.args[1:]
	if err := checkHostFields(in.cmd, &label, endpoints); err != nil {
		return 0, err
	}
	d, err := openHosts(ctx, directoryOptions{deliver: true, stderr: in.stderr})
	if err != nil {
		return 0, err
	}
	defer d.close()
	if old := d.find(label); old != nil {
		hint := "openrex hosts edit " + old.rec.Label
		for _, e := range endpoints {
			hint += " --endpoint " + e
		}
		return 0, fail(1, "a host named %q already exists (%s).\nRename it, or use: %s", old.rec.Label, strings.Join(old.rec.Endpoints, ", "), hint)
	}
	r := &hosts.Record{ID: hosts.NewID(), Label: label, Endpoints: endpoints}
	r.Set("id", r.ID)
	r.Set("label", label)
	r.Set("endpoints", endpoints)
	if in.set["icon"] {
		r.Set("icon", in.str("icon"))
	}
	if name, err := os.Hostname(); err == nil && name != "" {
		r.Set("added_from", name)
	}
	switch {
	case d.home.IsThisMachine():
		if err := d.local.putHost(ctx, r); err != nil {
			return 0, err
		}
		_, err = fmt.Fprintf(in.out, "Added %s.\n", label)
	case d.away():
		if err := d.hold(r); err != nil {
			return 0, err
		}
		_, err = io.WriteString(in.out, heldNote(d, strconv.Quote(label)))
	default:
		if err := d.remote.putHost(ctx, r); err != nil {
			return 0, err
		}
		d.changed(ctx)
		_, err = fmt.Fprintf(in.out, "Added %s to %s.\n", label, d.home.Name())
	}
	return 0, err
}

// declaredNote says where a declaration a change overrides lives.
func declaredNote(d *hostDirectory, e *hostEntry, effect string) string {
	at := declaredAt(e.rec)
	if at == "" {
		return ""
	}
	where := "this machine"
	if e.fromHome {
		where = d.home.Name()
	}
	return fmt.Sprintf(" It is declared at %s on %s. %s", at, where, effect)
}

func runHostsEdit(ctx context.Context, _ *client, in *invocation) (int, error) {
	if !in.set["label"] && !in.set["endpoint"] && !in.set["icon"] {
		return 0, usage(in.cmd, "give --label, --endpoint or --icon to say what to change")
	}
	var label *string
	if in.set["label"] {
		l := in.str("label")
		label = &l
	}
	if err := checkHostFields(in.cmd, label, in.arrays["endpoint"]); err != nil {
		return 0, err
	}
	d, err := openHosts(ctx, directoryOptions{deliver: true, stderr: in.stderr})
	if err != nil {
		return 0, err
	}
	defer d.close()
	old := d.find(in.args[0])
	if old == nil {
		return 0, fail(1, "no host has that label: %q", in.args[0])
	}
	r := old.rec.Clone()
	if label != nil {
		if other := d.find(*label); other != nil && other.rec.ID != old.rec.ID {
			return 0, fail(1, "a host named %q already exists (%s)", other.rec.Label, strings.Join(other.rec.Endpoints, ", "))
		}
		r.Label = *label
		r.Set("label", *label)
	}
	if in.set["endpoint"] {
		r.Endpoints = in.arrays["endpoint"]
		r.Set("endpoints", r.Endpoints)
	}
	if in.set["icon"] {
		if icon := in.str("icon"); icon == "" {
			r.Delete("icon")
		} else {
			r.Set("icon", icon)
		}
	}
	if old.fromHome && d.away() {
		if err := d.hold(r); err != nil {
			return 0, err
		}
		_, err = io.WriteString(in.out, heldNote(d, "the change to "+strconv.Quote(r.Label)))
		return 0, err
	}
	if err := d.target(old).putHost(ctx, r); err != nil {
		return 0, err
	}
	if old.fromHome {
		d.changed(ctx)
	}
	note := declaredNote(d, old, "That line no longer has an effect, because the stored host takes its place.")
	_, err = fmt.Fprintf(in.out, "Changed %s.%s\n", r.Label, note)
	return 0, err
}

func runHostsRemove(ctx context.Context, _ *client, in *invocation) (int, error) {
	d, err := openHosts(ctx, directoryOptions{deliver: true, stderr: in.stderr})
	if err != nil {
		return 0, err
	}
	defer d.close()
	old := d.find(in.args[0])
	if old == nil {
		return 0, fail(1, "no host has that label: %q", in.args[0])
	}
	if old.fromHome && d.away() {
		d.unhold(old.rec.ID)
		if old.held {
			if err := d.saveHeld(); err != nil {
				return 0, err
			}
			_, err = fmt.Fprintf(in.out, "Removed %s. It had not been sent to %s yet.\n", old.rec.Label, d.home.Name())
			return 0, err
		}
		d.held.removals = append(d.held.removals, old.rec.ID)
		if err := d.saveHeld(); err != nil {
			return 0, err
		}
		_, err = io.WriteString(in.out, heldNote(d, "the removal of "+strconv.Quote(old.rec.Label)))
		return 0, err
	}
	if err := d.target(old).rpc(ctx, "hosts.remove", map[string]string{"id": old.rec.ID}, nil); err != nil {
		return 0, err
	}
	if old.fromHome {
		d.changed(ctx)
	}
	note := declaredNote(d, old, "That line no longer has an effect.")
	_, err = fmt.Fprintf(in.out, "Removed %s.%s\n", old.rec.Label, note)
	return 0, err
}

// hostOrigin is the address this client uses for a TCP or ssh endpoint.
func hostOrigin(endpoint string) (string, error) {
	if err := hosts.CheckEndpoint(endpoint); err != nil {
		return "", err
	}
	if strings.Contains(endpoint, "://") {
		u, _ := url.Parse(endpoint)
		if u.Scheme == "ssh" {
			return endpoint, nil
		}
		return u.Scheme + "://" + u.Host, nil
	}
	u, _ := url.Parse("https://" + endpoint)
	if settings.Loopback(u.Hostname()) {
		return "http://" + u.Host, nil
	}
	return "https://" + u.Host, nil
}

// dialAddress is the TCP address behind an origin.
func dialAddress(origin string) string {
	u, _ := url.Parse(origin)
	if u.Port() != "" {
		return u.Host
	}
	port := map[string]string{"http": "80", "https": "443", "ssh": "22"}[u.Scheme]
	return net.JoinHostPort(u.Hostname(), port)
}

// localHost finds a host by label in the host directory: this machine's
// hosts and the home's, whatever -S says.
func localHost(label string) *hosts.Record { return knownHost(label) }

// reachHost picks the first of a host's endpoints that answers from here,
// starting with the one that answered last time, and remembers it.
func reachHost(r *hosts.Record) (*transport.Server, error) {
	var failures []string
	for _, e := range endpointOrder(r) {
		srv, err := endpointServer(e)
		if err == nil {
			if err = reachable(srv); err == nil {
				rememberEndpoint(r, e)
				return srv, nil
			}
			err = unreachableEndpoint(e, srv, err)
		}
		failures = append(failures, fmt.Sprintf("\n  %s: %v", e, err))
	}
	return nil, fail(4, "host %q could not be reached:%s", r.Label, strings.Join(failures, ""))
}

// unreachableEndpoint words an endpoint that did not answer as Rex's
// client does: the control connection it tried, for each origin it tried.
// Rex tries a bare host over HTTPS and then HTTP.
func unreachableEndpoint(e string, srv *transport.Server, err error) error {
	switch {
	case srv.IsLocal():
		return controlDialError("http://rex", "unix", srv.Path)
	case srv.SSH != nil:
		return err
	case strings.Contains(e, "://"):
		return controlDialError(srv.Origin(), "tcp", dialAddress(srv.Origin()))
	}
	var parts []string
	for _, scheme := range []string{"https", "http"} {
		origin := scheme + "://" + e
		parts = append(parts, origin+": "+controlDialError(origin, "tcp", dialAddress(origin)).Error())
	}
	return errors.New(strings.Join(parts, "; "))
}

// controlDialError is the failure of a control connection to origin, which
// dials addr on network.
func controlDialError(origin, network, addr string) error {
	conn, err := net.DialTimeout(network, addr, 5*time.Second)
	if err == nil {
		conn.Close()
		err = errors.New("the server closed the connection")
	}
	return fmt.Errorf("connecting to API control: failed to WebSocket dial: failed to send handshake request: Get %q: %w", origin+"/api/control", err)
}

// endpointOrder is the order a host's endpoints are tried in: the one that
// last answered first, then the others as listed.
func endpointOrder(r *hosts.Record) []string {
	last := ""
	if r.ID != "" {
		last = transport.RememberedEndpoint(r.ID)
	}
	if last == "" || !slices.Contains(r.Endpoints, last) {
		return r.Endpoints
	}
	order := []string{last}
	for _, e := range r.Endpoints {
		if e != last {
			order = append(order, e)
		}
	}
	return order
}

func rememberEndpoint(r *hosts.Record, endpoint string) {
	if r.ID != "" {
		transport.RememberEndpoint(r.ID, endpoint)
	}
}

// movedHost says when the server at a reachable endpoint is not the
// machine whose host ID the record holds.
func movedHost(ctx context.Context, r *hosts.Record, endpoint string) string {
	var want string
	if json.Unmarshal(r.Get("host_id"), &want) != nil || want == "" {
		return ""
	}
	srv, err := endpointServer(endpoint)
	if err != nil {
		return ""
	}
	c := &client{srv: srv, info: cliInfo()}
	defer c.close()
	var status struct {
		HostID string `json:"host_id"`
	}
	if c.rpc(ctx, "server.status", nil, &status) != nil || status.HostID == "" || status.HostID == want {
		return ""
	}
	return fmt.Sprintf("the address now leads to a different machine (host_id %s, the record has %s)", status.HostID, want)
}

// endpointServer reads a host's endpoint: a bare host name means HTTPS, or
// HTTP on loopback, as hosts check probes it.
func endpointServer(e string) (*transport.Server, error) {
	if err := hosts.CheckEndpoint(e); err != nil {
		return nil, err
	}
	if !hosts.IsLocalSocket(e) && !strings.Contains(e, "://") {
		origin, err := hostOrigin(e)
		if err != nil {
			return nil, err
		}
		e = origin
	}
	srv, err := resolveServer(e)
	if err != nil {
		return nil, err
	}
	return srv, nil
}

// reachable reports whether a server's endpoint accepts connections.
func reachable(srv *transport.Server) error {
	if srv.IsLocal() {
		if _, err := os.Stat(srv.Path); err != nil {
			return err
		}
		if !srv.Listening() {
			return errors.New("no server listens on this socket")
		}
		return nil
	}
	addr := ""
	if srv.SSH != nil {
		addr = dialAddress(srv.SSH.String())
	} else {
		addr = dialAddress(srv.Origin())
	}
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	conn.Close()
	return nil
}

type hostAttempt struct {
	Endpoint string `json:"endpoint"`
	Error    string `json:"error,omitempty"`
}

type hostCheck struct {
	Label    string        `json:"label"`
	ID       string        `json:"id"`
	Status   string        `json:"status"`
	Endpoint string        `json:"endpoint,omitempty"`
	Detail   string        `json:"detail,omitempty"`
	Attempts []hostAttempt `json:"attempts"`
}

// probe reports whether an OpenRex server answers at an endpoint: an HTTP
// server that asks for OpenRex's bearer credential, or a native socket that
// serves the method catalog.
func probe(ctx context.Context, endpoint string) (status, detail string, err error) {
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	target := ""
	if hosts.IsLocalSocket(endpoint) {
		path := strings.TrimPrefix(endpoint, "unix://")
		if u, perr := url.Parse(endpoint); perr == nil && u.Scheme == "unix" {
			path = endpoints.URLPath(u.Path)
		}
		if _, err := os.Stat(path); err != nil {
			// Worded as the control connection Rex's check opens reports it.
			conn, dialErr := (&net.Dialer{}).DialContext(ctx, "unix", path)
			if dialErr == nil {
				conn.Close()
				dialErr = err
			}
			return "unreachable_from_here", "no socket at this path", fmt.Errorf("connecting to API control: failed to WebSocket dial: failed to send handshake request: Get \"http://rex/api/control\": %w", dialErr)
		}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}
		target = "http://rex/api/help"
	} else {
		origin, err := hostOrigin(endpoint)
		if err != nil {
			return "unreachable_from_here", "", err
		}
		if strings.HasPrefix(origin, "ssh://") {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", dialAddress(origin))
			if err != nil {
				return "unreachable_from_here", reason(err), err
			}
			conn.Close()
			return "reachable", "", nil
		}
		target = origin + "/api/help"
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", target, nil)
	res, err := (&http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return "unreachable_from_here", reason(err), err
	}
	res.Body.Close()
	if strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") && (res.StatusCode == 200 || res.StatusCode == 401 && strings.Contains(res.Header.Get("WWW-Authenticate"), "OpenRex")) {
		return "reachable", "", nil
	}
	return "down", "not an OpenRex server: " + res.Status, fmt.Errorf("%s answered %s", target, res.Status)
}

func reason(err error) string {
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns):
		return "name does not resolve"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, fs.ErrNotExist):
		return "no socket at this path"
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		return "timed out"
	}
	return "could not connect"
}

func runHostsCheck(ctx context.Context, _ *client, in *invocation) (int, error) {
	d, err := openHosts(ctx, directoryOptions{deliver: true, stderr: in.stderr})
	if err != nil {
		return 0, err
	}
	defer d.close()
	list := d.records()
	writeWarnings(in.stderr, d.warnings)
	if len(in.args) > 0 {
		var chosen []*hosts.Record
		for _, label := range in.args {
			r := findHost(list, label)
			if r == nil {
				return 0, fail(1, "no host has that label: %q", label)
			}
			if !slices.Contains(chosen, r) {
				chosen = append(chosen, r)
			}
		}
		list = chosen
	}
	list = hosts.Sorted(list)
	results := make([]hostCheck, len(list))
	var wg sync.WaitGroup
	for i, r := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			res := hostCheck{Label: r.Label, ID: r.ID, Status: "unreachable_from_here", Attempts: []hostAttempt{}}
			for _, e := range endpointOrder(r) {
				status, detail, err := probe(ctx, e)
				attempt := hostAttempt{Endpoint: e}
				if err != nil {
					attempt.Error = err.Error()
				}
				res.Attempts = append(res.Attempts, attempt)
				if res.Detail == "" || status != "unreachable_from_here" {
					res.Status, res.Detail = status, detail
				}
				if status == "reachable" {
					res.Endpoint = e
					res.Detail = movedHost(ctx, r, e)
					rememberEndpoint(r, e)
					break
				}
			}
			results[i] = res
		}()
	}
	wg.Wait()
	if in.on("json") {
		return 0, encodeJSON(in.out, map[string][]hostCheck{"hosts": results})
	}
	rows := [][]string{{"LABEL", "STATUS", "ENDPOINT", "DETAIL"}}
	for _, r := range results {
		endpoint := r.Endpoint
		if endpoint == "" && len(r.Attempts) > 0 {
			endpoint = r.Attempts[0].Endpoint
		}
		status := map[string]string{"reachable": "reachable", "down": "down"}[r.Status]
		if status == "" {
			status = "not reachable from here"
		}
		rows = append(rows, []string{r.Label, status, endpoint, r.Detail})
	}
	return 0, tabbed(in.out, rows)
}

// tabbed writes rows through text/tabwriter, leaving out a row's empty
// trailing cells, so a short row ends the column blocks it does not reach.
func tabbed(out io.Writer, rows [][]string) error {
	w := tabwriter.NewWriter(out, 0, 8, 2, ' ', 0)
	for _, r := range rows {
		for len(r) > 0 && r[len(r)-1] == "" {
			r = r[:len(r)-1]
		}
		if _, err := fmt.Fprintln(w, strings.Join(r, "\t")); err != nil {
			return err
		}
	}
	return w.Flush()
}
