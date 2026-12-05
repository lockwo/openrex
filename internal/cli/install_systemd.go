package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// systemdUnitHeader begins the units that install writes, naming the binary
// they run. The service's comments come from the packaged unit.
func systemdUnitHeader(exe string, service bool) string {
	h := installMarker + ` to run
# ` + exe + `
#
# openrex server uninstall removes it, and openrex server install writes it again,
# for example after you move openrex. Change the server's options in a drop-in
# file, as "Customizing" below explains, since install may replace this one.
`
	if service {
		h += `#
# The comments below come from the unit that the Linux packages install,
# so they name /usr/bin/openrex. This copy runs the binary above.
`
	}
	return h + "\n"
}

// quoteExecPath writes a path for ExecStart=, which systemd splits like a
// shell and in which % starts a specifier.
func quoteExecPath(p string) string {
	p = strings.ReplaceAll(p, "%", "%%")
	if !strings.ContainsAny(p, " \t\"'\\") {
		return p
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(p) + `"`
}

// systemdUnits are the two units install writes, by file name.
func systemdUnits(exe string) map[string]string {
	service := strings.Replace(serviceUnit, "\nExecStart=/usr/bin/openrex server run --log-format text\n",
		"\nExecStart="+quoteExecPath(exe)+" server run --log-format text\n", 1)
	return map[string]string{
		"rex.service": systemdUnitHeader(exe, true) + service,
		"rex.socket":  systemdUnitHeader(exe, false) + socketUnit,
	}
}

// systemd runs the user manager's commands, announcing each on stderr as
// Rex does, unless --files-only.
type systemd struct {
	ctx       context.Context
	in        *invocation
	filesOnly bool
}

func (s systemd) announce(args ...string) {
	fmt.Fprintf(s.in.stderr, "+ %s\n", shellJoin(args))
}

func (s systemd) run(args ...string) error {
	s.announce(args...)
	if s.filesOnly {
		return nil
	}
	out, err := exec.CommandContext(s.ctx, args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fail(1, "%s: %s", shellJoin(args), failureReason(out, err))
	}
	return nil
}

func failureReason(out []byte, err error) string {
	if msg := strings.TrimSpace(string(out)); msg != "" {
		return msg
	}
	return err.Error()
}

// reachUserManager fails as Rex does when the account has no user manager,
// such as in a shell started with su.
func (s systemd) reachUserManager() error {
	if s.filesOnly {
		return nil
	}
	cmd := exec.CommandContext(s.ctx, "systemctl", "--user", "show", "--property=Version")
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = nil, &stderr
	if err := cmd.Run(); err != nil {
		return fail(1, `openrex server install needs systemd's user manager for your account, but it could not be reached (%s). That happens in a container without systemd, and in a shell started with su or sudo instead of a login. Run "openrex server start" instead, for a server that runs until the machine restarts`, failureReason(stderr.Bytes(), err))
	}
	return nil
}

// lingering reports whether logind keeps the account's user manager running
// while it is logged out.
func lingering(account string) bool {
	_, err := os.Stat(filepath.Join("/var/lib/systemd/linger", account))
	return err == nil
}

func foreignUnitError(path string) error {
	return fail(1, "%s was written by something other than openrex, and openrex server install does not replace it. It already sets up a server for this account. Remove it first to let openrex manage the server instead", path)
}

func installSystemd(ctx context.Context, in *invocation, exe, account, configHome string) (int, error) {
	if len(in.argv) > 0 {
		return 0, fail(1, `On Linux, systemd starts the server, so openrex server install does not take server flags. Set them in a drop-in file instead: run "systemctl --user edit rex.service" and set ExecStart= as the comments in rex.service show. Nothing was changed`)
	}
	s := systemd{ctx: ctx, in: in, filesOnly: in.on("files-only")}
	if err := s.reachUserManager(); err != nil {
		return 0, err
	}
	dir := filepath.Join(configHome, "systemd", "user")
	units := systemdUnits(exe)
	same := true
	for _, name := range []string{"rex.service", "rex.socket"} {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			same = false
		case err != nil:
			return 0, err
		case !strings.HasPrefix(string(data), installMarker):
			return 0, foreignUnitError(path)
		case string(data) != units[name]:
			same = false
		}
	}
	if !same {
		for _, name := range []string{"rex.service", "rex.socket"} {
			path := filepath.Join(dir, name)
			s.announce("write", path)
			if err := writeInstallFile(path, units[name]); err != nil {
				return 0, err
			}
		}
		if err := s.run("systemctl", "--user", "daemon-reload"); err != nil {
			return 0, err
		}
	}
	if err := s.run("systemctl", "--user", "enable", "--now", "rex.socket"); err != nil {
		return 0, err
	}
	linger, lingerErr := "skipped", ""
	switch {
	case lingering(account):
		linger = "already_on"
	case !in.on("user"):
		uid := account
		if u, err := user.Lookup(account); err == nil {
			uid = u.Uid
		}
		if err := s.run("loginctl", "enable-linger", uid); err != nil {
			linger, lingerErr = "failed", strings.TrimPrefix(err.Error(), "loginctl enable-linger "+uid+": ")
		} else {
			linger = "enabled"
		}
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, struct {
			Units      string `json:"units"`
			UnitDir    string `json:"unit_dir"`
			Executable string `json:"executable"`
			Socket     string `json:"socket"`
			Linger     string `json:"linger"`
		}{"written", dir, exe, "started", linger})
	}
	var b strings.Builder
	if same {
		fmt.Fprintf(&b, "The units in %s already run %s.\n", dir, exe)
	} else {
		fmt.Fprintf(&b, "Wrote rex.service and rex.socket to %s, to run %s.\n", dir, exe)
	}
	if !s.filesOnly {
		b.WriteString("rex.socket is listening. Your server starts the first time a openrex command connects.\n")
	}
	switch linger {
	case "already_on", "enabled":
		b.WriteString("Lingering is on for your account, so the server starts at boot and keeps running while you are logged out.\n")
	case "skipped":
		b.WriteString("The server stops when you log out, and starts again the next time you log in.\n")
	case "failed":
		fmt.Fprintf(&b, "warning: lingering could not be turned on for your account (%s). The server runs while you are logged in and stops when you log out. An administrator can turn lingering on with: sudo loginctl enable-linger %s\n", lingerErr, account)
	}
	_, err := fmt.Fprint(in.out, b.String())
	return 0, err
}

func uninstallSystemd(ctx context.Context, in *invocation, account, configHome string) (int, error) {
	s := systemd{ctx: ctx, in: in, filesOnly: in.on("files-only")}
	if err := s.reachUserManager(); err != nil {
		return 0, err
	}
	dir := filepath.Join(configHome, "systemd", "user")
	var ours, kept []string
	for _, name := range []string{"rex.service", "rex.socket"} {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return 0, err
		}
		if strings.HasPrefix(string(data), installMarker) {
			ours = append(ours, path)
		} else {
			kept = append(kept, path)
		}
	}
	lingerOn := lingering(account)
	type result struct {
		Disabled bool     `json:"disabled"`
		Removed  []string `json:"removed,omitempty"`
		Kept     []string `json:"kept,omitempty"`
		LingerOn bool     `json:"linger_on,omitempty"`
	}
	lingerLine := "Lingering stays on for your account, because other services may need it. Turn it off with: loginctl disable-linger\n"
	if len(kept) > 0 {
		if in.on("json") {
			return 0, encodeJSON(in.out, result{Kept: kept})
		}
		_, err := fmt.Fprintf(in.out, "Left %s alone, because openrex did not write it. It still sets up your server, so nothing was disabled.\n", kept[0])
		return 0, err
	}
	if len(ours) == 0 {
		if in.on("json") {
			return 0, encodeJSON(in.out, result{LingerOn: lingerOn})
		}
		msg := "No units for a personal server are installed, so there was nothing to undo.\n"
		if lingerOn {
			msg += lingerLine
		}
		_, err := fmt.Fprint(in.out, msg)
		return 0, err
	}
	if err := s.run("systemctl", "--user", "disable", "--now", "rex.socket", "rex.service"); err != nil {
		return 0, err
	}
	for _, path := range ours {
		s.announce("rm", path)
		if err := os.Remove(path); err != nil {
			return 0, err
		}
	}
	if err := s.run("systemctl", "--user", "daemon-reload"); err != nil {
		return 0, err
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, result{Disabled: true, Removed: ours, LingerOn: lingerOn})
	}
	msg := "Disabled and stopped rex.socket and rex.service.\nRemoved " + strings.Join(ours, " and ") + ".\n"
	if lingerOn {
		msg += lingerLine
	}
	_, err := fmt.Fprint(in.out, msg)
	return 0, err
}
