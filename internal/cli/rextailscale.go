package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"unicode"

	"github.com/lockwo/openrex/internal/clicolor"
	qrcode "github.com/skip2/go-qrcode"
)

const tailscaleLong = `Manage the server's Tailscale node`

var tailscaleCommands = []*rexCommand{
	{path: "server tailscale", use: "tailscale [command]", short: "Manage the server's Tailscale node", long: tailscaleLong, args: noArgs, offline: true,
		run: func(_ context.Context, _ *client, in *invocation) (int, error) { return 0, in.cmd.help(in.out) }},
	{path: "server tailscale on", use: "on", short: "Serve the API over the tailnet",
		long: `Serve the API over the tailnet.

Running 'on' more than once succeeds. The setting lasts until the server stops, and a restarted server goes back to its start flags. To keep Tailscale on, start the server with --tailscale. On Windows, "openrex server install -- --tailscale" does that each time the server starts. The first time a node is turned on, you sign in to Tailscale. The sign-in URL appears in the server log and in 'openrex server status'.

To enroll a new node without a browser, use a one-time auth key. Pass --auth-key-file with a path, or '-' to read the key from stdin. The key itself cannot be given on the command line, because it would be visible in the process list. Only a node's first enrollment needs the key, because the server keeps the enrolled identity. The key is ignored while the node is already on. ACL tags given with --advertise-tag are also applied only when this call enrolls the node for the first time.

--control-url registers a node this call starts with another control server, such as Headscale. Each control server keeps its own saved login, so a node moved to a new one signs in again. To move a node that is already on, turn it off first. The server's --tailscale-control-url is used when this flag is left out.`,
		flags: []flagSpec{
			{name: "hostname", typ: stringFlag, varname: "NAME", usage: "tailnet device NAME when this call starts the node (defaults to the server's configured name)"},
			{name: "allow-tailnet-members", typ: boolFlag, usage: "allow any caller admitted by the tailnet instead of only this node's owner"},
			{name: "auth-key-file", typ: stringFlag, varname: "FILE", usage: "enroll a new node with the one-time tailscale auth key read from FILE ('-' for stdin)"},
			{name: "advertise-tag", typ: arrayFlag, varname: "TAG", usage: "advertise ACL TAG (tag:name) when this call enrolls a new node (repeatable)"},
			{name: "control-url", typ: stringFlag, varname: "URL", usage: "register a node this call starts with the control server at URL, such as Headscale"},
			fJSON("the resulting state")},
		args: noArgs, run: runTailscaleOn},
	{path: "server tailscale off", use: "off", short: "Stop serving the API over the tailnet",
		long:  "Stop serving the API over the tailnet.\n\nRunning 'off' more than once succeeds. Tailnet connections close while sessions keep running. You stay signed in, so the next 'on' reconnects without signing in again. Use 'logout' to forget this device.",
		flags: []flagSpec{fJSON("the resulting state")}, args: noArgs, run: tailscaleCall("server.tailscale.disable")},
	{path: "server tailscale logout", use: "logout", short: "Sign out of Tailscale and stop tailnet serving", sortFlags: true,
		long:  "Sign out of the enabled Tailscale node and stop tailnet serving. The next 'on' must sign in again. If already off, this leaves the saved login unchanged.",
		flags: []flagSpec{fJSON("the resulting state")}, args: noArgs, run: tailscaleCall("server.tailscale.logout")},
	{path: "server tailscale login", use: "login", short: "Request a Tailscale sign-in link", sortFlags: true,
		long:  "Request a sign-in link for the enabled Tailscale node. Tailscale can take a few seconds to produce the link. If none is shown, run the command again or check 'openrex server status'.",
		flags: []flagSpec{fJSON("the resulting state")}, args: noArgs, run: tailscaleCall("server.tailscale.login")},
	{path: "server tailscale rename", use: "rename NAME", short: "Rename the enabled Tailscale node", sortFlags: true,
		long:  "Rename the enabled Tailscale node without restarting or signing in again. NAME must be one DNS label of 1 to 63 ASCII letters, digits, or hyphens, with no leading or trailing hyphen. The new DNS name may appear after this command returns.",
		flags: []flagSpec{fJSON("the resulting state")}, args: exactArgs(1), run: runTailscaleRename},
	{path: "server tailscale pair", use: "pair", short: "Show a QR code to pair another device", sortFlags: true,
		long:  "Show the server's tailnet address as a QR code to scan with Rex on another device.\n\nThe code holds only the address, not a credential. The other device must be on the same tailnet. Tailscale must be on and its HTTPS address ready.",
		flags: []flagSpec{fJSON("the address")}, args: noArgs, run: runTailscalePair},
}

// pairingURL is the address the pairing code holds: the server's tailnet
// HTTPS address, once Tailscale is on and HTTPS is ready.
func pairingURL(st *tailscaleStatus, server string) (string, error) {
	if st == nil {
		return "", errors.New("this server does not support Tailscale")
	}
	if st.HTTPS != nil && st.HTTPS.State == "available" && st.HTTPS.URL != "" {
		return st.HTTPS.URL, nil
	}
	command := func(sub string) string {
		if server != "" {
			return "openrex -S " + shellQuote(server) + " server tailscale " + sub
		}
		return "openrex server tailscale " + sub
	}
	switch st.State {
	case "disabled":
		return "", fmt.Errorf("tailscale is off (turn it on with '%s')", command("on"))
	case "needs_login":
		return "", fmt.Errorf("tailscale needs you to sign in (run '%s')", command("login"))
	case "needs_machine_approval":
		return "", errors.New("tailscale is waiting for this device to be approved in the admin console")
	}
	return "", errors.New("tailscale HTTPS is not ready yet (try again in a few seconds)")
}

// colorOutput reports whether to color output written to out.
func colorOutput(out io.Writer) bool { return clicolor.Enabled(out) }

// renderQR draws text's code at medium error correction, two module rows to
// a line with half blocks, each line ending in a newline. In color, the
// first column is a white block and the rest is black on white, and the
// last row of an odd count is a white top half.
func renderQR(text string, color bool) (string, error) {
	code, err := qrcode.New(text, qrcode.Medium)
	if err != nil {
		return "", err
	}
	bm := code.Bitmap()
	var b strings.Builder
	for y := 0; y < len(bm); y += 2 {
		x := 0
		if color {
			if y+1 == len(bm) {
				b.WriteString("\x1b[38;5;231m" + strings.Repeat("▀", len(bm)) + "\x1b[0m\n")
				break
			}
			b.WriteString("\x1b[38;5;231m█\x1b[38;5;16;48;5;231m")
			x = 1
		}
		for ; x < len(bm[y]); x++ {
			top, bottom := bm[y][x], y+1 < len(bm) && bm[y+1][x]
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteByte(' ')
			}
		}
		if color {
			b.WriteString("\x1b[0m")
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func runTailscalePair(ctx context.Context, c *client, in *invocation) (int, error) {
	var status struct {
		Tailscale *tailscaleStatus `json:"tailscale"`
	}
	if err := c.rpc(ctx, "server.status", nil, &status); err != nil {
		return 0, err
	}
	server := ""
	if in.set["server"] {
		server = in.str("server")
	}
	address, err := pairingURL(status.Tailscale, server)
	if err != nil {
		return 0, fail(1, "%v", err)
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, struct {
			URL string `json:"url"`
		}{address})
	}
	code, err := renderQR(address, colorOutput(in.out))
	if err != nil {
		return 0, fail(1, "%v", err)
	}
	_, err = fmt.Fprintf(in.out, "Tap \"Pair via QR Code\" in Rex on your other device.\n\n%s\n%s\nYour device must be connected to the same Tailscale network.\n", code, address)
	return 0, err
}

// tailscaleStatus is the part of a status the text rendering shows.
type tailscaleStatus struct {
	Error      string   `json:"error"`
	State      string   `json:"state"`
	DNSName    string   `json:"dns_name"`
	AuthURL    string   `json:"auth_url"`
	Tags       []string `json:"tags"`
	ControlURL string   `json:"control_url"`
	HTTPS      *struct {
		State string `json:"state"`
		URL   string `json:"url"`
	} `json:"https"`
}

// writeTailscaleStatus renders a status as Rex's server status lists it.
func writeTailscaleStatus(out io.Writer, raw json.RawMessage) error {
	var st tailscaleStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return fail(4, "invalid server response: %v", err)
	}
	label := st.State
	switch st.State {
	case "running":
		if st.DNSName != "" {
			label += " · " + st.DNSName
		}
	case "needs_login":
		label = "needs login"
	case "needs_machine_approval":
		label = "needs device approval"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "tailscale: %s\n", label)
	if st.State == "needs_login" && st.AuthURL != "" {
		fmt.Fprintf(&b, "  authenticate: %s\n", st.AuthURL)
	}
	if st.Error != "" {
		fmt.Fprintf(&b, "  error: %s\n", st.Error)
	}
	if len(st.Tags) > 0 {
		fmt.Fprintf(&b, "  tags: %s\n", strings.Join(st.Tags, ", "))
	}
	if st.ControlURL != "" {
		fmt.Fprintf(&b, "  control server: %s\n", st.ControlURL)
	}
	if st.HTTPS != nil && st.HTTPS.State != "" {
		value := st.HTTPS.State
		if st.HTTPS.URL != "" {
			value = st.HTTPS.URL
		}
		fmt.Fprintf(&b, "  https: %s\n", value)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func tailscaleRequest(ctx context.Context, c *client, in *invocation, method string, payload any) (int, error) {
	var res struct {
		Tailscale json.RawMessage `json:"tailscale"`
	}
	if err := c.rpc(ctx, method, payload, &res); err != nil {
		return 0, err
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, res.Tailscale)
	}
	return 0, writeTailscaleStatus(in.out, res.Tailscale)
}

func tailscaleCall(method string) func(context.Context, *client, *invocation) (int, error) {
	return func(ctx context.Context, c *client, in *invocation) (int, error) {
		return tailscaleRequest(ctx, c, in, method, nil)
	}
}

func runTailscaleRename(ctx context.Context, c *client, in *invocation) (int, error) {
	return tailscaleRequest(ctx, c, in, "server.tailscale.rename", map[string]string{"hostname": in.args[0]})
}

// checkTag follows Tailscale's ACL tag rules.
func checkTag(tag string) error {
	name, ok := strings.CutPrefix(tag, "tag:")
	switch {
	case !ok:
		return errors.New("tags must start with 'tag:'")
	case name == "":
		return errors.New("tag names must not be empty")
	case !unicode.IsLetter(rune(name[0])) || name[0] > unicode.MaxASCII:
		return errors.New("tag names must start with a letter, after 'tag:'")
	}
	for _, r := range name {
		if r > unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' {
			return errors.New("tag names can only contain numbers, letters, or dashes")
		}
	}
	return nil
}

func checkControlURL(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return fmt.Errorf("invalid tailscale control URL %q: %w", raw, err)
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Errorf("invalid tailscale control URL %q: scheme must be http or https", raw)
	case u.Hostname() == "":
		return fmt.Errorf("invalid tailscale control URL %q: missing host", raw)
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return fmt.Errorf("invalid tailscale control URL %q: must not contain credentials, a query, or a fragment", raw)
	}
	return nil
}

func readAuthKey(path string, stdin io.Reader) (string, error) {
	var b []byte
	var err error
	if path == "-" {
		if b, err = io.ReadAll(io.LimitReader(stdin, 8193)); err != nil {
			return "", fmt.Errorf("reading tailscale auth key from stdin: %w", err)
		}
	} else if b, err = os.ReadFile(path); err != nil {
		return "", fmt.Errorf("reading tailscale auth key: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

func runTailscaleOn(ctx context.Context, c *client, in *invocation) (int, error) {
	tags := in.arrays["advertise-tag"]
	for _, tag := range tags {
		if err := checkTag(tag); err != nil {
			return 0, usage(in.cmd, "invalid tailscale advertise tag %q: %v", tag, err)
		}
	}
	members := in.on("allow-tailnet-members")
	if len(tags) > 0 && !members {
		return 0, usage(in.cmd, "--advertise-tag requires --allow-tailnet-members")
	}
	payload := map[string]any{"allow_tailnet_members": members}
	if control := in.str("control-url"); in.set["control-url"] {
		if err := checkControlURL(control); err != nil {
			return 0, usage(in.cmd, "%v", err)
		}
		payload["control_url"] = control
	}
	if in.set["auth-key-file"] {
		key, err := readAuthKey(in.str("auth-key-file"), in.stdin)
		if err != nil {
			return 0, err
		}
		payload["auth_key"] = key
	}
	if name := in.str("hostname"); name != "" {
		payload["hostname"] = name
	}
	if len(tags) > 0 {
		payload["advertise_tags"] = tags
	}
	return tailscaleRequest(ctx, c, in, "server.tailscale.enable", payload)
}
