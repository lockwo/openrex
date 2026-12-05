package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func adminCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(""), &out, &errb)
	return out.String(), errb.String(), code
}

// isolate gives the test a home of its own, so nothing lands in the real one.
func isolate(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // the home directory on Windows
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("SUDO_USER", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	t.Setenv("PATH", t.TempDir())
	return home
}

func TestServerInstallSystemdUnit(t *testing.T) {
	home := isolate(t)
	dir := filepath.Join(home, ".config", "systemd", "user")
	// As on Rex, systemd starts the server, so install takes no server flags.
	if _, errOut, code := adminCLI(t, "server", "install", "--platform", "systemd", "--files-only", "--", "--restore=false"); code != 1 || !strings.Contains(errOut, "does not take server flags") {
		t.Fatalf("server flags were accepted: %d %s", code, errOut)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("a refused install wrote %s: %v", dir, err)
	}
	out, errOut, code := adminCLI(t, "server", "install", "--platform", "systemd", "--files-only", "--user")
	if code != 0 {
		t.Fatalf("install: %d %s", code, errOut)
	}
	service, err := os.ReadFile(filepath.Join(dir, "rex.service"))
	if err != nil {
		t.Fatal(err)
	}
	socket, err := os.ReadFile(filepath.Join(dir, "rex.socket"))
	if err != nil {
		t.Fatal(err)
	}
	exec := ""
	for _, line := range strings.Split(string(service), "\n") {
		if v, ok := strings.CutPrefix(line, "ExecStart="); ok {
			exec = v
		}
	}
	if !strings.HasSuffix(exec, " server run --log-format text") || !strings.Contains(string(service), "Type=notify") ||
		!strings.HasPrefix(string(service), installMarker) || !strings.Contains(string(socket), "ListenStream=%t/rex/server.sock") || !strings.HasPrefix(string(socket), installMarker) {
		t.Fatalf("units:\n%s\n%s", service, socket)
	}
	if !strings.Contains(out, "Wrote rex.service and rex.socket to "+dir+", to run ") || !strings.Contains(errOut, "+ systemctl --user enable --now rex.socket") || strings.Contains(errOut, "loginctl") {
		t.Fatalf("install output:\n%s\n%s", out, errOut)
	}
	if out, _, _ := adminCLI(t, "server", "install", "--platform", "systemd", "--files-only", "--user"); !strings.Contains(out, "The units in "+dir+" already run ") {
		t.Fatalf("second install:\n%s", out)
	}
	out, errOut, code = adminCLI(t, "server", "uninstall", "--platform", "systemd", "--files-only")
	if code != 0 || !strings.Contains(out, "Disabled and stopped rex.socket and rex.service.") || !strings.Contains(out, "Removed "+filepath.Join(dir, "rex.service")+" and "+filepath.Join(dir, "rex.socket")+".") {
		t.Fatalf("uninstall: %d %s %s", code, out, errOut)
	}
	for _, f := range []string{"rex.service", "rex.socket"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s left behind: %v", f, err)
		}
	}
}

func TestServerUninstallLeavesForeignUnit(t *testing.T) {
	home := isolate(t)
	unit := filepath.Join(home, ".config", "systemd", "user", "rex.service")
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte("[Service]\nExecStart=/usr/bin/rex server run\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := adminCLI(t, "server", "uninstall", "--platform", "systemd", "--files-only"); code != 0 || !strings.Contains(out, "Left "+unit+" alone, because openrex did not write it.") {
		t.Fatalf("uninstall: %d %s %s", code, out, errOut)
	}
	if _, errOut, code := adminCLI(t, "server", "install", "--platform", "systemd", "--files-only"); code != 1 || !strings.Contains(errOut, "does not replace it") {
		t.Fatalf("install over a foreign unit: %d %s", code, errOut)
	}
	if _, err := os.Stat(unit); err != nil {
		t.Fatalf("foreign unit removed: %v", err)
	}
}

// As on Rex, install starts a server at boot only through systemd and the
// Windows Service, and says what to run instead elsewhere.
func TestServerInstallUnsupportedPlatforms(t *testing.T) {
	home := isolate(t)
	for platform, want := range map[string]string{
		"darwin":     "openrex server install, which starts one at boot, is not supported on macOS yet",
		"freebsd":    "openrex server install, which starts one at boot, is not supported on FreeBSD yet",
		"no-systemd": "openrex server install, which starts one at boot, needs systemd, and this system has no systemctl",
	} {
		for _, cmd := range []string{"install", "uninstall"} {
			_, errOut, code := adminCLI(t, "server", cmd, "--platform", platform, "--files-only")
			if code != 1 || errOut != "Error: Run \"openrex server start\" for a server that runs until the machine restarts. "+want+"\n" {
				t.Fatalf("%s %s: %d %q", cmd, platform, code, errOut)
			}
		}
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Fatalf("files written: %v", entries)
	}
}

func TestWindowsCommandLineQuoting(t *testing.T) {
	got := windowsCommandLine([]string{`C:\Program Files\OpenRex\openrex.exe`, "server", "start", `--state-dir=C:\a b\`, `x"y`})
	want := `"C:\Program Files\OpenRex\openrex.exe" server start "--state-dir=C:\a b\\" "x\"y"`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestSkillSetupKeepsOtherSettings(t *testing.T) {
	home := isolate(t)
	settings := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
		t.Fatal(err)
	}
	other := `{"model":"x","hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo mine"}]}],"Stop":[]}}`
	if err := os.WriteFile(settings, []byte(other), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := adminCLI(t, "skill", "setup")
	if code != 0 {
		t.Fatalf("setup: %d %s", code, errOut)
	}
	// Claude Code is found by its config directory.
	if !strings.Contains(out, "Claude Code\n  skill  created      ~/.claude/skills/openrex\n") || !strings.Contains(out, "  hook   created      ~/.claude/settings.json") {
		t.Fatalf("setup output:\n%s", out)
	}
	var v struct {
		Model string `json:"model"`
		Hooks struct {
			SessionStart []json.RawMessage `json:"SessionStart"`
			Stop         []any             `json:"Stop"`
		} `json:"hooks"`
	}
	data, _ := os.ReadFile(settings)
	if err := json.Unmarshal(data, &v); err != nil || v.Model != "x" || v.Hooks.Stop == nil || len(v.Hooks.SessionStart) != 2 || !bytes.Contains(v.Hooks.SessionStart[1], []byte(hookMarker)) {
		t.Fatalf("settings: %v\n%s", err, data)
	}
	if out, _, _ := adminCLI(t, "skill", "setup"); strings.Contains(out, "created") || strings.Contains(out, "updated") {
		t.Fatalf("second setup changed something:\n%s", out)
	}
	if out, _, _ := adminCLI(t, "skill", "status"); !strings.Contains(out, "Claude Code (found)\n  skill  current") {
		t.Fatalf("status:\n%s", out)
	}
	if _, errOut, code := adminCLI(t, "skill", "remove"); code != 0 {
		t.Fatalf("remove: %d %s", code, errOut)
	}
	data, _ = os.ReadFile(settings)
	if bytes.Contains(data, []byte(hookMarker)) || !bytes.Contains(data, []byte("echo mine")) {
		t.Fatalf("after remove:\n%s", data)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "skills", "openrex")); !os.IsNotExist(err) {
		t.Fatalf("skill left behind: %v", err)
	}
}

func TestSkillSetupLeavesForeignSkill(t *testing.T) {
	home := isolate(t)
	dir := filepath.Join(home, ".claude", "skills", "openrex")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := adminCLI(t, "skill", "setup", "--agent", "claude")
	if code != 1 || !strings.Contains(out, "skill  conflict") || !strings.Contains(errOut, "could not finish for Claude Code") {
		t.Fatalf("setup: %d\n%s\n%s", code, out, errOut)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "SKILL.md")); string(data) != "mine\n" {
		t.Fatalf("foreign skill replaced: %q", data)
	}
	if _, _, code := adminCLI(t, "skill", "setup", "--agent", "claude", "--force"); code != 0 {
		t.Fatalf("--force: %d", code)
	}
}

func TestCompleteCommandsAndFlags(t *testing.T) {
	out, errOut, _ := adminCLI(t, "__complete", "se")
	if out != "send\tSend input to a terminal\nsend-key\tSend key presses to a terminal\nsession\tManage sessions\nserver\tManage the Rex server\n:4\n" || errOut != "Completion ended with directive: ShellCompDirectiveNoFileComp\n" {
		t.Fatalf("got %q %q", out, errOut)
	}
	// A flag already given is not offered again. Its value is not a command.
	out, _, _ = adminCLI(t, "__completeNoDesc", "-S", "server", "zoom", "--on", "--o")
	if out != "--off\n:4\n" {
		t.Fatalf("got %q", out)
	}
}
