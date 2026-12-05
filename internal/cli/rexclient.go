package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

func init() {
	rexCommands = append(rexCommands,
		group("client", "Manage clients", `Inspect the clients connected to the server.

A client is one program connected to the server, such as Rex.app or this
command. Each client says what it is when it connects, and a person may give
it a label.`),
		&rexCommand{path: "client ls", use: "ls", short: "List clients", args: noArgs,
			long: `List the clients connected to the server.

Each client says what it is when it connects. The label is the name a person
gave it, and two clients may share one. Command line clients such as this one
are hidden unless --all is given. With --json, the output is the server's full
reply, including command line clients. Use -s to list only the clients
attached to one session.`,
			examples:  "openrex client ls\nopenrex client ls -s work\nopenrex client ls --all\nopenrex client ls -q",
			flags:     []flagSpec{fSession, {name: "all", typ: boolFlag, usage: "include command line clients"}, fJSON("clients"), fQuiet, fShort},
			exclusive: [][]string{{"json", "quiet"}}, run: runClientList},
		&rexCommand{path: "client inspect", use: "inspect [CLIENT]", short: "Inspect a client", args: maxArgs(1),
			long: `Show one client and the actions it offers.

CLIENT is a client ID, label, or ID suffix. With no CLIENT, -C or REX_CLIENT
names the client, and otherwise the app client is used when exactly one is
connected.`,
			examples: "openrex client inspect studio\nopenrex client inspect 3f9a\nopenrex client inspect --json",
			flags:    []flagSpec{fJSON("the client and its actions")}, run: runClientInspect},
		&rexCommand{path: "block types", use: "types", short: "List block types", args: noArgs, sortFlags: true,
			flags: []flagSpec{fJSON("block types")}, run: runBlockTypes},
		&rexCommand{path: "login-server", use: "login-server", short: "Run the multi-account login server", offline: true, args: noArgs,
			long: `Run the login server, which connects each caller to the Rex server of an account they are allowed to use.

The login server runs as root. It identifies each caller, selects an operating system account through the accounts file, and starts or reuses a Rex server for that account. It proxies each accepted connection to the selected server.

Clients select an account with https://ACCOUNT@host:port. Tailnet listeners admit every identified caller because the accounts file controls authorization. Local users use sudo to request another account.

Send SIGHUP to reload the accounts file. Reloading closes revoked connections but leaves account servers and sessions running.`,
			flags: []flagSpec{
				{name: "listen", typ: stringFlag, varname: "ENDPOINT", usage: "listen on the root-only Unix ENDPOINT (default: unix://RUNTIME-ROOT/login-server.sock)"},
				{name: "extra-listen", typ: arrayFlag, varname: "ENDPOINT", usage: "also listen on unix, http, tailnet, or tailnet-serve ENDPOINT (repeatable)"},
				{name: "allow-anonymous", typ: boolFlag, usage: "admit anonymous callers on plain TCP listeners (every connection gets full access)"},
				{name: "tailscaled-socket", typ: stringFlag, varname: "PATH", usage: "use the tailscaled LocalAPI socket at PATH (default: platform socket)"},
				{name: "accounts", typ: stringFlag, varname: "FILE", usage: "map callers to accounts with the HuJSON FILE (default /etc/rex/accounts.jsonc, or /usr/local/etc/rex/accounts.jsonc on FreeBSD)"},
				{name: "runtime-root", typ: stringFlag, varname: "DIR", usage: "keep the socket and accounts/ below DIR (default: $REX_RUNTIME_DIR, else /run/rex, or /var/run/rex on FreeBSD)"},
				{name: "pam", typ: boolFlag, usage: "open PAM sessions and run PAM account checks (default true, --pam=false uses shadow-based checks and no login session)"},
				{name: "pam-service", typ: stringFlag, varname: "NAME", usage: "use the PAM policy for service NAME (default rex-login-server)"},
				{name: "log-format", typ: stringFlag, varname: "FORMAT", usage: "write server logs as FORMAT: text or json (default text)"},
			},
			run: runLoginServer},
	)
}

type clientView struct {
	ID   string `json:"client_id"`
	Info struct {
		Kind     string `json:"kind"`
		Platform string `json:"platform"`
		Name     string `json:"name"`
		Version  string `json:"version"`
		Label    string `json:"label"`
	} `json:"info"`
	Principal struct {
		Display   string `json:"display"`
		Transport string `json:"transport"`
	} `json:"principal"`
	Connected time.Time `json:"connected_at"`
	State     string    `json:"connection_state"`
	Sessions  []string  `json:"session_ids"`
}

func (v clientView) program() string {
	return strings.TrimSpace(v.Info.Name + " " + v.Info.Version)
}

func (v clientView) principal(self string) string {
	p := v.Principal.Display + " over " + v.Principal.Transport
	if v.ID == self {
		p += " (you)"
	}
	return p
}

func runClientList(ctx context.Context, c *client, in *invocation) (int, error) {
	session := ""
	if in.set["session"] {
		t, err := c.resolveOne(ctx, "session", in.str("session"), "", "")
		if err != nil {
			return 0, err
		}
		session = t.Session
	}
	// This invocation is a client too, listed as you. It does not attach
	// to the session it lists.
	conn, err := c.control(ctx)
	if err != nil {
		return 0, err
	}
	self := conn.ID
	payload := map[string]any{}
	if session != "" {
		payload["session_id"] = session
	}
	var raw json.RawMessage
	if err := c.rpc(ctx, "client.list", payload, &raw); err != nil {
		return 0, err
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, raw)
	}
	var res struct {
		Clients []clientView `json:"clients"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fail(4, "invalid server response: %v", err)
	}
	var shown []clientView
	for _, v := range res.Clients {
		if in.on("all") || v.Info.Kind != "cli" {
			shown = append(shown, v)
		}
	}
	if in.on("quiet") {
		for _, v := range shown {
			fmt.Fprintln(in.out, v.ID)
		}
		return 0, nil
	}
	rows := [][]string{{"LABEL", "CLIENT", "KIND", "PRINCIPAL", "AGE", "ID"}}
	for _, v := range shown {
		rows = append(rows, []string{v.Info.Label, v.program(), v.Info.Kind, v.principal(self), age(time.Since(v.Connected)) + " ago", idColumn(in, v.ID)})
	}
	return 0, table(in.out, rows)
}

func runClientInspect(ctx context.Context, c *client, in *invocation) (int, error) {
	query := optionalArg(in, 1)
	if query == "" {
		query = os.Getenv("REX_CLIENT")
	}
	t, err := c.resolveOne(ctx, "client", query, "", "")
	if err != nil {
		return 0, err
	}
	var raw json.RawMessage
	if err := c.rpc(ctx, "client.inspect", map[string]any{"client_id": t.Client}, &raw); err != nil {
		return 0, err
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, raw)
	}
	var res struct {
		Client  clientView `json:"client"`
		Actions []struct {
			Name  string          `json:"name"`
			Title string          `json:"title"`
			Args  json.RawMessage `json:"args"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fail(4, "invalid server response: %v", err)
	}
	v := res.Client
	sessions := "-"
	if len(v.Sessions) > 0 {
		sessions = strings.Join(v.Sessions, ", ")
	}
	state := v.State
	if state == "" {
		state = "connected"
	}
	rows := [][]string{{"label:", dash(v.Info.Label)}, {"client:", dash(v.program())}, {"kind:", dash(v.Info.Kind)}, {"platform:", dash(v.Info.Platform)},
		{"principal:", v.principal("")}, {"connected:", age(time.Since(v.Connected)) + " ago"}, {"state:", state}, {"sessions:", sessions}, {"id:", v.ID}}
	if err := table(in.out, rows); err != nil {
		return 0, err
	}
	if len(res.Actions) == 0 {
		return 0, nil
	}
	rows = [][]string{{"ACTION", "TITLE"}}
	for _, a := range res.Actions {
		rows = append(rows, []string{a.Name, a.Title})
	}
	fmt.Fprintln(in.out)
	return 0, table(in.out, rows)
}

func runBlockTypes(ctx context.Context, c *client, in *invocation) (int, error) {
	var raw json.RawMessage
	if err := c.rpc(ctx, "block_creator.list", nil, &raw); err != nil {
		return 0, err
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, raw)
	}
	var res struct {
		Creators []struct {
			Flavors []struct {
				Flavor      string `json:"flavor"`
				Title       string `json:"title"`
				Description string `json:"description"`
			} `json:"flavors"`
		} `json:"creators"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fail(4, "invalid server response: %v", err)
	}
	var rows [][]string
	for _, cr := range res.Creators {
		for _, f := range cr.Flavors {
			rows = append(rows, []string{f.Flavor, f.Title, f.Description})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
	return 0, table(in.out, append([][]string{{"FLAVOR", "TITLE", "DESCRIPTION"}}, rows...))
}
