package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/lockwo/openrex/internal/home"
	"github.com/lockwo/openrex/internal/transport"
)

func init() {
	rexCommands = append(rexCommands,
		&rexCommand{path: "home", use: "home", short: "Configure your home server", hidden: true, offline: true, long: `Configure your home server.

IMPORTANT: Home servers are still a work-in-progress. They aren't 
supported everywhere yet and will be complete soon.

A home server is the Rex server that is the source of truth for your
host directory, keyboard shortcuts, Lua configuration, settings, and more.

Your home server is this machine if you haven't specified another.
The REX_HOME environment variable can be used to change the home server
on a per command basis. The REX_SERVER environment variable defines who a
command talks to, but not where it sources its home data.
`,
			flags: []flagSpec{fJSON("the home and your identity")}, args: noArgs, run: runHome},
		&rexCommand{path: "home set", use: "set ENDPOINT", short: "Follow ENDPOINT for hosts and shortcuts", offline: true,
			long: `Make the server at ENDPOINT your home. ENDPOINT takes the same forms as --server.

The server is asked for its status first. If it cannot be reached, your home is not changed, so a mistyped address or a server that is down never becomes your home. The home is named by --label, or by the endpoint's host or socket name if no label is given.

Your choice is written to home.json in Rex's state directory, along with the host ID the server reports. openrex home uses the host ID to warn you if the address later leads to a different machine. This command fails while REX_HOME is set, because that variable takes precedence over the file.`,
			flags: []flagSpec{{name: "label", typ: stringFlag, varname: "NAME", usage: "call the home NAME in output"}},
			args:  exactArgs(1), run: runHomeSet},
		&rexCommand{path: "home unset", use: "unset", short: "Follow this machine again", offline: true,
			long: `Forget the home you chose, so this machine's own server is your home again. This removes home.json. It succeeds if no home was chosen.

This command fails while REX_HOME is set, because that variable takes precedence over the file.`,
			args: noArgs, run: runHomeUnset},
	)
}

// homeLine is the first line of openrex home: the home's name and where
// it is reached.
func homeLine(name, endpoint string) string {
	return fmt.Sprintf("%-10s %-34s %s\n", "home:", name, endpoint)
}

func runHome(ctx context.Context, _ *client, in *invocation) (int, error) {
	rec, _, err := resolveHome()
	if err != nil {
		return 0, err
	}
	var c *client
	endpoint := rec.Endpoint
	if rec.IsThisMachine() {
		s, _, serr := localServer()
		if serr != nil {
			return 0, serr
		}
		c = &client{srv: s, info: cliInfo()}
		endpoint = c.endpointName()
		err = c.start()
		if err == nil {
			_, err = c.control(ctx)
		}
		if err != nil {
			err = fail(4, "home this machine is unreachable: %s", err.Error())
		}
	} else if c, err = dialHome(rec.Endpoint); err == nil {
		err = c.reachHome(ctx, rec.Name())
	}
	if c != nil {
		defer c.close()
	}
	if err != nil {
		if !in.on("json") && c != nil {
			io.WriteString(in.out, homeLine(rec.Name(), endpoint))
		}
		return 0, err
	}
	var who whoami
	if err := c.rpc(ctx, "server.whoami", nil, &who); err != nil {
		return 0, err
	}
	var status struct {
		HostID string          `json:"host_id"`
		Config json.RawMessage `json:"config"`
	}
	if err := c.rpc(ctx, "server.status", nil, &status); err != nil {
		return 0, err
	}
	if rec.HostID != "" && status.HostID != "" && rec.HostID != status.HostID {
		fmt.Fprintf(in.stderr, "warning: home %s now reports host ID %s, but reported %s when it was chosen. It may be a different machine. Run openrex home set to follow it.\n", rec.Name(), status.HostID, rec.HostID)
	}
	if in.on("json") {
		label := ""
		if !rec.IsThisMachine() {
			label = rec.Name()
		}
		type homeView struct {
			ThisMachine bool   `json:"this_machine"`
			Label       string `json:"label"`
			Endpoint    string `json:"endpoint"`
			HostID      string `json:"host_id"`
			Source      string `json:"source"`
		}
		return 0, encodeJSON(in.out, struct {
			Home      homeView        `json:"home"`
			Principal json.RawMessage `json:"principal"`
			Account   string          `json:"account"`
			Config    json.RawMessage `json:"config"`
		}{homeView{rec.IsThisMachine(), label, endpoint, rec.HostID, rec.Source.String()}, who.Principal, who.Account, status.Config})
	}
	var you struct {
		Display   string `json:"display"`
		Transport string `json:"transport"`
	}
	_ = json.Unmarshal(who.Principal, &you)
	var config struct {
		Generation int `json:"generation"`
	}
	_ = json.Unmarshal(status.Config, &config)
	text := homeLine(rec.Name(), endpoint)
	if rec.HostID != "" {
		text += fmt.Sprintf("%-10s %s\n", "host:", rec.HostID)
	}
	identity := you.Display + " over " + you.Transport
	if who.Account != "" {
		identity += ", acting as " + who.Account
	}
	text += fmt.Sprintf("%-10s %s\n%-10s generation %d\n", "you:", identity, "config:", config.Generation)
	switch rec.Source {
	case home.File:
		text += fmt.Sprintf("%-10s %s\n", "from:", rec.Path)
	case home.Env:
		text += fmt.Sprintf("%-10s %s\n", "from:", "REX_HOME")
	}
	_, err = io.WriteString(in.out, text)
	return 0, err
}

func runHomeSet(ctx context.Context, _ *client, in *invocation) (int, error) {
	endpoint := in.args[0]
	if _, err := transport.Parse(endpoint); err != nil {
		var ue *transport.UsageError
		if errors.As(err, &ue) {
			return 0, usage(in.cmd, "%v", err)
		}
		return 0, err
	}
	if os.Getenv("REX_HOME") != "" {
		return 0, fail(1, "%v", home.ErrEnvSet)
	}
	dir, err := homeStateDir()
	if err != nil {
		return 0, err
	}
	rec := home.Record{Endpoint: endpoint, Label: in.str("label"), Source: home.File}
	if rec.Label == "" {
		rec.Label = home.DefaultLabel(endpoint)
	}
	c, err := dialHome(endpoint)
	if err != nil {
		return 0, err
	}
	defer c.close()
	if err := c.reachHome(ctx, rec.Label); err != nil {
		var f *failure
		if errors.As(err, &f) {
			f.message = "home was not changed: " + f.message
		}
		return 0, err
	}
	var status struct {
		HostID string `json:"host_id"`
	}
	if err := c.rpc(ctx, "server.status", nil, &status); err != nil {
		return 0, fail(4, "home was not changed: asking %s for its status: %v", endpoint, err)
	}
	rec.HostID = status.HostID
	if err := home.Set(dir, rec); err != nil {
		return 0, fail(1, "%v", err)
	}
	host := ""
	if id := rec.HostID; id != "" {
		host = fmt.Sprintf(" (host %.8s…)", id)
	}
	_, err = fmt.Fprintf(in.out, "Home is now %s%s, reached at %s.\n", rec.Label, host, endpoint)
	return 0, err
}

func runHomeUnset(_ context.Context, _ *client, in *invocation) (int, error) {
	dir, err := homeStateDir()
	if err != nil {
		return 0, err
	}
	if err := home.Unset(dir); err != nil {
		return 0, fail(1, "%v", err)
	}
	_, err = io.WriteString(in.out, "Home is this machine again.\n")
	return 0, err
}
