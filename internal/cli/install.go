package cli

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
)

// installMarker begins every file openrex server install writes, so that
// uninstall removes only its own files.
const installMarker = "# openrex server install wrote this file"

// The systemd user units install writes: Rex's own, as its Linux packages
// ship them, behind a header that marks them as written by install.
//
//go:embed units/rex.service
var serviceUnit string

//go:embed units/rex.socket
var socketUnit string

func init() {
	installFlags := []flagSpec{
		{name: "user", typ: boolFlag, usage: "start the server when you sign in and stop it when you sign out, instead of at boot"},
		fJSON("what the command did"),
		{name: "package", typ: boolFlag, usage: "over ssh, install the Rex package for the whole machine through sudo"},
		{name: "label", typ: stringFlag, varname: "LABEL", usage: "over ssh, add the machine to your hosts as LABEL (default its host name)"},
		{name: "channel", typ: stringFlag, varname: "NAME", usage: "over ssh, install from the release channel NAME: stable, preview, or snapshot"},
		{name: "yes", typ: boolFlag, usage: "over ssh, answer yes to every question"},
		{name: "platform", typ: stringFlag, varname: "NAME", hidden: true, usage: "install for NAME: systemd, windows, or a system without systemd (no-systemd, darwin, freebsd)"},
		{name: "root", typ: stringFlag, varname: "DIR", hidden: true, usage: "write machine-wide files below DIR"},
		{name: "files-only", typ: boolFlag, hidden: true, usage: "write the files without running the service manager"},
	}
	rexCommands = append(rexCommands,
		&rexCommand{path: "server install", use: "install [flags] [ssh://[USER@]HOST[:PORT]] [-- SERVER-FLAG...]", short: "Start your server at boot and keep it running",
			offline: true, dash: true, args: maxArgs(1), flags: installFlags, run: runServerInstall,
			long: `Install a Rex server, locally or remotely.

For local installations, this is only supported on Linux with systemd and
Windows systems today. For remote installations, this is only supported when
targeting Linux with systemd. On other systems, please refer to the 
documented installation instructions: 
https://www.superlogical.com/openrex/docs/installation

On Linux, this enables the the rex.socket unit and account lingering (if 
possible), so that Rex starts up automatically on system boot. Root isn't
required. If you pass --user, the server starts only when you log in
and stops when you log out (instead of at boot).

On Windows, this creates a Windows Service that runs the server as your
account, starting at boot. This requires administrator rights. The command
will ask for your Windows password. This is stored with the service, not with
Rex. If you pass --user, no administrator rights are required and the server
starts on account login via a user registry key.

Running this command multiple times is safe (it may overwrite your prior
configuration if you are changing it). Running this command after you've
ran the package installer is also safe.

With an ssh:// endpoint, the command sets up a server remotely. Each command
that is run is output first with confirmation required. Pass --yes to 
automate the whole thing.`},
		&rexCommand{path: "server uninstall", use: "uninstall [ssh://[USER@]HOST[:PORT]]", short: "Stop starting your server on its own",
			offline: true, args: maxArgs(1), run: runServerUninstall,
			flags: []flagSpec{{name: "user", typ: boolFlag, usage: "undo a openrex server install --user"}, fJSON("what the command did"),
				{name: "yes", typ: boolFlag, usage: "over ssh, answer yes to every question"}, installFlags[6], installFlags[7], installFlags[8]},
			long: `Undo "openrex server install".

On Linux, this disables and stops rex.socket and rex.service, and removes the copies of them that openrex server install wrote to ~/.config/systemd/user. Stopping the server ends every program running in its sessions. Units that a package installed stay in place, disabled. If ~/.config/systemd/user has a rex.service or rex.socket that openrex did not write, such as one from the home-manager module, nothing is disabled or removed.

Lingering stays on, because other services of your account may need it. Turn it off with "loginctl disable-linger".

On Windows, this stops and deletes the Windows Service that openrex server install created, which ends every program running in its sessions. It also unregisters the "Rex Server" source of the Event Log, unless the service of another account still uses it. Removing the service needs a terminal started with "Run as administrator". Your account keeps the right to log on as a service, because other services may need it.

It also deletes the value named "Rex Server" that openrex server install --user added to HKCU\Software\Microsoft\Windows\CurrentVersion\Run, which needs no administrator rights. A server that the value started keeps running, along with its sessions. Stop it with "openrex server stop".

--user is accepted so that both commands take the same flags. Uninstall does the same with or without it.

With an ssh:// endpoint, the command runs "openrex server uninstall" on that machine instead, after asking. Rex stays installed there, and the machine stays in your hosts. The command says how to remove each.`},
	)
}

// installPlan is what install or uninstall does: files to write or remove
// and service manager commands to run, in order.
type installPlan struct {
	Platform string            `json:"platform"`
	User     bool              `json:"user"`
	Files    map[string]string `json:"-"`
	Wrote    []string          `json:"files"`
	Removed  []string          `json:"removed,omitempty"`
	Commands [][]string        `json:"commands"`
	Ran      bool              `json:"ran"`
}

func detectPlatform(root string) string {
	switch runtime.GOOS {
	case "windows":
		return "windows"
	case "linux":
		if _, err := os.Stat(filepath.Join(root, "/run/systemd/system")); err == nil {
			return "systemd"
		}
		if _, err := exec.LookPath("systemctl"); err == nil {
			return "systemd"
		}
		return "no-systemd"
	}
	return runtime.GOOS
}

// unsupportedInstall is why install cannot start a server at boot here.
func unsupportedInstall(platform string) error {
	const start = `Run "openrex server start" for a server that runs until the machine restarts. openrex server install, which starts one at boot, `
	if platform == "no-systemd" {
		return fail(1, "%sneeds systemd, and this system has no systemctl", start)
	}
	name := map[string]string{"darwin": "macOS", "freebsd": "FreeBSD", "openbsd": "OpenBSD", "netbsd": "NetBSD"}[platform]
	if name == "" {
		name = platform
	}
	return fail(1, "%sis not supported on %s yet", start, name)
}

// installAccount names the account the server runs as: the one that ran
// sudo, if it did.
func installAccount() (name, home string, err error) {
	if n := os.Getenv("SUDO_USER"); n != "" && os.Geteuid() == 0 {
		u, err := user.Lookup(n)
		if err != nil {
			return "", "", err
		}
		return u.Username, u.HomeDir, nil
	}
	u, err := user.Current()
	if err != nil {
		return "", "", err
	}
	home, err = os.UserHomeDir()
	return u.Username, home, err
}

func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=@%+,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func shellJoin(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = shellQuote(a)
	}
	return strings.Join(q, " ")
}

// planInstall builds the files and commands of an install. argv is the
// server's command line.
func planInstall(platform string, userMode bool, account, configHome string, argv []string) (installPlan, error) {
	p := installPlan{Platform: platform, User: userMode, Files: map[string]string{}}
	switch platform {
	case "windows":
		start := append([]string{argv[0], "server", "start"}, argv[3:]...)
		p.Files[`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Rex Server`] = windowsCommandLine(start)
		p.Commands = [][]string{start}
	default:
		return p, unsupportedInstall(platform)
	}
	return p, nil
}

// windowsCommandLine quotes args as CommandLineToArgvW reads them.
func windowsCommandLine(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		if a != "" && !strings.ContainsAny(a, " \t\"") {
			q[i] = a
			continue
		}
		var b strings.Builder
		b.WriteByte('"')
		slashes := 0
		for _, r := range a {
			switch r {
			case '\\':
				slashes++
				continue
			case '"':
				b.WriteString(strings.Repeat(`\`, 2*slashes+1))
			default:
				b.WriteString(strings.Repeat(`\`, slashes))
			}
			slashes = 0
			b.WriteRune(r)
		}
		b.WriteString(strings.Repeat(`\`, 2*slashes))
		b.WriteByte('"')
		q[i] = b.String()
	}
	return strings.Join(q, " ")
}

func installContext(in *invocation) (platform, account, configHome string, err error) {
	if len(in.args) > 0 {
		return "", "", "", fail(1, "OpenRex does not install over ssh yet: run openrex server install on that machine")
	}
	for _, f := range []string{"package", "label", "channel", "yes"} {
		if in.set[f] {
			return "", "", "", usage(in.cmd, "--%s needs an ssh:// endpoint", f)
		}
	}
	platform = in.str("platform")
	if platform == "" {
		platform = detectPlatform(in.str("root"))
	}
	if platform != "systemd" && platform != "windows" {
		return "", "", "", unsupportedInstall(platform)
	}
	var home string
	if account, home, err = installAccount(); err != nil {
		return
	}
	configHome = os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" || os.Getenv("SUDO_USER") != "" {
		configHome = filepath.Join(home, ".config")
	}
	return
}

func runServerInstall(ctx context.Context, _ *client, in *invocation) (int, error) {
	platform, account, configHome, err := installContext(in)
	if err != nil {
		return 0, err
	}
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if platform == "systemd" {
		return installSystemd(ctx, in, exe, account, configHome)
	}
	// The server flags are checked now, not when the service first starts.
	if _, _, err := parseRex(command("server run"), in.argv); err != nil {
		return 0, err
	}
	if !in.on("user") {
		p, err := installWindowsService(ctx, in, exe)
		if err != nil {
			return 0, err
		}
		return 0, reportPlan(in, p, "installed")
	}
	if windowsServiceExists() {
		return 0, fail(1, "the Windows Service already starts your server, so the sign-in entry cannot. Remove the service first with openrex server uninstall, from a terminal started with Run as administrator")
	}
	p, err := planInstall(platform, true, account, configHome, append([]string{exe, "server", "run"}, in.argv...))
	if err != nil {
		return 0, err
	}
	for _, content := range p.Files {
		if err := setRunKey(content); err != nil {
			return 0, err
		}
	}
	p.Wrote, p.Commands = []string{`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Rex Server`}, nil
	return 0, reportPlan(in, p, "installed")
}

func runServerUninstall(ctx context.Context, _ *client, in *invocation) (int, error) {
	platform, account, configHome, err := installContext(in)
	if err != nil {
		return 0, err
	}
	if platform == "systemd" {
		return uninstallSystemd(ctx, in, account, configHome)
	}
	p, err := planInstall(platform, false, account, configHome, []string{"openrex", "server", "run"})
	if err != nil {
		return 0, err
	}
	p.Commands = nil
	if !in.on("files-only") {
		if err := uninstallWindowsService(&p); err != nil {
			return 0, err
		}
	}
	if removed, err := deleteRunKey(); err != nil {
		return 0, err
	} else if removed {
		p.Removed = append(p.Removed, `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Rex Server`)
	}
	return 0, reportPlan(in, p, "uninstalled")
}

func writeInstallFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if strings.HasPrefix(content, "#!") {
		mode = 0o755
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func reportPlan(in *invocation, p installPlan, what string) error {
	if in.on("json") {
		if p.Wrote == nil {
			p.Wrote = []string{}
		}
		if p.Commands == nil {
			p.Commands = [][]string{}
		}
		return encodeJSON(in.out, p)
	}
	var b strings.Builder
	for _, f := range p.Wrote {
		fmt.Fprintf(&b, "wrote %s\n", f)
	}
	for _, f := range p.Removed {
		fmt.Fprintf(&b, "removed %s\n", f)
	}
	verb := "ran"
	if !p.Ran {
		verb = "to run"
	}
	for _, c := range p.Commands {
		fmt.Fprintf(&b, "%s: %s\n", verb, shellJoin(c))
	}
	if what == "uninstalled" && len(p.Removed) == 0 {
		b.WriteString("OpenRex server install had not set anything up.\n")
	} else {
		fmt.Fprintf(&b, "OpenRex server %s (%s).\n", what, p.Platform)
	}
	_, err := fmt.Fprint(in.out, b.String())
	return err
}
