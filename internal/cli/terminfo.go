package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/lockwo/openrex/internal/terminfo"
)

// The terminfo commands install Rex's terminal type, xterm-rex, and the ssh
// guard that keeps the name from reaching hosts without the entry, and
// report what a new terminal would be given.

const (
	terminfoSetupCmd  = "openrex terminfo setup"
	terminfoStatusCmd = "openrex terminfo status"
)

func init() {
	fJSONRun := flagSpec{name: "json", typ: boolFlag, usage: "output what the run did as JSON"}
	fDry := flagSpec{name: "dry-run", typ: boolFlag, usage: "report what would change without writing anything"}
	rexCommands = append(rexCommands,
		group("terminfo", "Set up and report Rex's terminal type", `Rex carries its own terminfo entry, xterm-rex, describing what its terminals support.

A terminal claims it wherever this account is set up for it, unless REX_TERM names another entry. Run "openrex terminfo setup" once per account, and "openrex terminfo status" to see what this machine would decide.`),
		&rexCommand{path: "terminfo status", use: "status", short: "Report the TERM a new terminal would be given, and why", offline: true, args: noArgs,
			long: `Report the TERM a new terminal would be given, what was examined to decide it, and, when this account is not set up, which command fixes it.

A server claims xterm-rex wherever that is safe and keeps xterm-256color everywhere else. Naming an entry in REX_TERM overrides that and gives every terminal that name, which makes REX_TERM=xterm-256color the off switch. The value "auto" asks for the rule the server already follows.

The report covers the terminfo entry, the ssh client, both guard files, the hosts that have been recorded, and which configuration is responsible for what ssh would actually send.

Nothing of yours is changed and no host is contacted. The one file written is a throwaway copy of Rex's guard, used to ask ssh what that guard would do on its own.`,
			flags: []flagSpec{{name: "json", typ: boolFlag, usage: "output the report as JSON"}},
			run:   runTerminfoStatus},
		&rexCommand{path: "terminfo setup", use: "setup", short: "Install Rex's terminfo entry and ssh guard", offline: true, args: noArgs,
			long: `Install xterm-rex where programs find it, and configure ssh so that the name is not sent to a host that does not have the entry.

The command installs the entry in ~/.terminfo, writes a guard to Rex's configuration directory, and adds one Include line at the top of ~/.ssh/config. The guard is ssh configuration that replaces the terminal type for hosts without the entry. The command then asks ssh what it would send to such a host, and reports the answer.

If your ssh configuration already includes a guard, as it does when home-manager manages it with Rex's module, the guard and the Include line are skipped, because they would add nothing.

The guard needs OpenSSH 7.8 or later, because an older ssh refuses any configuration that contains it. With an older ssh, only the entry is installed, and the command fails with a message that says why.

With --system the entry goes into /usr/share/terminfo and the guard into /etc/ssh/ssh_config.d/50-rex.conf, so that every account on this machine has both, root included. That needs root, and it is what makes programs started through sudo and su find the entry. On FreeBSD, where /etc/ssh/ssh_config reads no other files, it also adds an Include line for the guard's directory to the top of that file.

Run this once per account. It is safe to run again.

Two flags are meant for a program that sets an account up on someone's behalf. --entry-only installs the entry and leaves ssh configuration alone, so that the program can ask before it changes that. --json reports what the run did as one object instead of the lines a person reads.

A terminal uses the name only once both the entry and the guard are in place. REX_TERM can name another entry instead. "openrex terminfo status" reports what this machine would do.`,
			flags: []flagSpec{{name: "entry-only", typ: boolFlag, usage: "install the entry alone, for a program that adds the guard later (the name is claimed only once the guard is in place too)"},
				fDry, {name: "system", typ: boolFlag, usage: "install the entry and the guard for every account on this machine"}, fJSONRun},
			run: runTerminfoSetup},
		&rexCommand{path: "terminfo remove", use: "remove", short: "Remove the ssh guard, leaving the terminfo entry installed", offline: true, args: noArgs,
			long: `Remove Rex's ssh guard and the Include line that puts it into effect, so that ssh goes back to forwarding whatever TERM it is given.

With --system, the command removes the machine-wide guard /etc/ssh/ssh_config.d/50-rex.conf instead. On FreeBSD, it also removes the Include line that setup added to /etc/ssh/ssh_config. This needs root.

The terminfo entry stays installed in both cases. Programs in shells that are already running with TERM=xterm-rex need it, so no command deletes it. To remove it, delete the files by hand.

--json reports what the run did as one object instead of the lines a person reads, in the shape the setup uses.`,
			flags: []flagSpec{fDry, {name: "system", typ: boolFlag, usage: "remove the guard that every account on this machine shares"}, fJSONRun},
			run:   runTerminfoRemove},
		&rexCommand{path: "terminfo show", use: "show", short: "Print the terminfo source", offline: true, args: noArgs,
			long: "Print the terminfo source.\n\nCompile it on another machine with: openrex terminfo show | tic -x -",
			run: func(_ context.Context, _ *client, in *invocation) (int, error) {
				_, err := in.out.Write(terminfo.Source)
				return 0, err
			}},
		group("terminfo host", "Install Rex's terminfo entry on other machines", `Install xterm-rex on a remote host and record that it is there, so that ssh stops announcing xterm-256color to it.

A record is compared, as a whole and ignoring case, against the destination as ssh resolves it, so one machine can be recorded under more than one spelling. Only this account's own guard, written by "openrex terminfo setup", lets recorded hosts through.`),
		&rexCommand{path: "terminfo host install", use: "install DESTINATION [-- SSH_OPTIONS...]", short: "Install Rex's terminfo entry on a remote host", offline: true, dash: true, args: minArgs(1),
			long: `Install xterm-rex on DESTINATION over ssh, and record the host so that ssh stops announcing xterm-256color to it.

The entry's source is piped to the remote tic, which compiles it into ~/.terminfo there. Nothing else on the remote host is touched, and no interactive session is started. Options after -- are passed to ssh, so "-- -p 2222" and "-- -J jump.example.com" work as usual.

The entry lands in the home directory of the account you connect as, while the record is kept per host. Another account on that host will not have the entry. Use "openrex terminfo host forget" to undo a record.

What gets recorded is the spelling you typed, because that is what the guard compares against. When your ssh config rewrites it with HostName, that name is recorded as well, because a guard included after your Host blocks sees the rewritten one. Either way, other spellings of the same machine keep the old terminal type until you install to them too.`,
			run: runTerminfoHostInstall},
		&rexCommand{path: "terminfo host forget", use: "forget HOST", short: "Forget that a host has Rex's terminfo entry", offline: true, args: exactArgs(1),
			long: `Remove HOST from the hosts file, so that ssh goes back to announcing xterm-256color to it.

Use this when the entry is gone from that host, or when you connect to it as an account that does not have it.

HOST is the spelling that was recorded, in any case. Run "openrex terminfo host ls" to see them.`,
			run: runTerminfoHostForget},
		&rexCommand{path: "terminfo host ls", use: "ls", aliases: []string{"list"}, short: "List the hosts recorded as having Rex's terminfo entry", offline: true, args: noArgs,
			long: `List the hosts recorded as having Rex's terminfo entry, one per line, in the order they were added.

Each line is compared, as a whole and ignoring case, against the destination as ssh resolves it. One machine can appear under more than one spelling, and each spelling is its own record.`,
			flags: []flagSpec{{name: "json", typ: boolFlag, usage: "output the list as JSON"}},
			run:   runTerminfoHostList},
	)
}

// --- status ---------------------------------------------------------------

type terminfoStatusJSON struct {
	Term                  string   `json:"term"`
	Reason                string   `json:"reason"`
	Entry                 string   `json:"entry"`
	Searched              []string `json:"searched,omitempty"`
	Guard                 string   `json:"guard,omitempty"`
	GuardDetail           string   `json:"guard_detail,omitempty"`
	Client                string   `json:"ssh_client"`
	Version               string   `json:"ssh_version"`
	SetEnv                bool     `json:"ssh_supports_setenv"`
	GuardFile             string   `json:"guard_file"`
	GuardState            string   `json:"guard_file_state"`
	Include               string   `json:"include_line"`
	SystemFile            string   `json:"system_guard_file"`
	SystemState           string   `json:"system_guard_state"`
	SystemInclude         string   `json:"system_include_line,omitzero"`
	HostsFile             string   `json:"hosts_file"`
	Hosts                 []string `json:"hosts"`
	SystemGuardDefersTo   string   `json:"system_guard_defers_to"`
	UnusableHosts         []string `json:"unusable_hosts,omitzero"`
	UnsafeGuards          []string `json:"unsafe_guards,omitzero"`
	Downgraded            bool     `json:"downgrade_in_effect"`
	Unconditional         bool     `json:"downgrade_unconditional"`
	GuardWorksAlone       bool     `json:"guard_works_alone"`
	ExternalGuardInEffect bool     `json:"external_guard_in_effect"`
	ExternalGuardInclude  string   `json:"external_guard_include,omitzero"`
	EntryHomeOnly         bool     `json:"entry_home_only"`
	AutoTerm              string   `json:"auto_term"`
	AutoReason            string   `json:"auto_reason"`
	Mode                  string   `json:"mode"`
	ShellTerm             string   `json:"shell_term,omitempty"`
	Conclusion            string   `json:"conclusion"`
	Fix                   string   `json:"fix,omitempty"`
	Error                 string   `json:"error,omitempty"`
}

type terminfoReport struct {
	dec       terminfo.Decision
	diag      *terminfo.Diagnosis
	homeOnly  bool
	shellTerm string
}

func runTerminfoStatus(_ context.Context, _ *client, in *invocation) (int, error) {
	dec := terminfo.Decide()
	diag, err := terminfo.Diagnose()
	if err != nil {
		return 1, err
	}
	r := terminfoReport{dec: dec, diag: diag}
	r.homeOnly = r.dec.EntryHomeOnly()
	if os.Getenv("TERM_PROGRAM") == "rex" {
		r.shellTerm = os.Getenv("TERM")
	}
	conclusion, fix := r.conclusion()
	if in.on("json") {
		return 0, encodeJSON(in.out, r.json(conclusion, fix))
	}
	_, err = io.WriteString(in.out, r.text(conclusion, fix))
	return 0, err
}

func (r terminfoReport) modeSet() bool { return r.dec.Mode != "" && r.dec.Mode != "auto" }

func (r terminfoReport) json(conclusion, fix string) terminfoStatusJSON {
	d := r.diag
	j := terminfoStatusJSON{Term: r.dec.Term, Reason: r.dec.Reason, Entry: r.dec.Entry, Searched: r.dec.Searched,
		SetEnv: true, GuardFile: d.GuardFile(), GuardState: d.GuardState, Include: d.Include.Status.String(),
		SystemFile: d.SystemFile, SystemState: d.SystemState, HostsFile: d.HostsFile(), Hosts: d.Hosts,
		SystemGuardDefersTo: d.DefersTo(), UnusableHosts: d.Unusable, UnsafeGuards: d.Unsafe,
		Downgraded: d.Downgraded, Unconditional: d.Unconditional, GuardWorksAlone: d.WorksAlone,
		ExternalGuardInEffect: d.External, ExternalGuardInclude: d.ExternalInclude, EntryHomeOnly: r.homeOnly,
		AutoTerm: r.dec.AutoTerm, AutoReason: r.dec.AutoReason, Mode: r.dec.Mode, ShellTerm: r.shellTerm,
		Conclusion: conclusion, Fix: fix}
	if r.dec.Guard != nil {
		j.Guard, j.GuardDetail = r.dec.Guard.State, r.dec.Guard.Detail
	}
	if d.Client != nil {
		j.Client, j.Version, j.SetEnv = d.Client.Path, d.Client.Version, d.Client.SupportsSetEnv()
	}
	if d.Err != nil {
		j.Error = d.Err.Error()
	}
	return j
}

func fileStateText(state string, external bool) string {
	switch {
	case state == "missing" && external:
		return " is not needed, because the guard is already in effect"
	case state == "stale":
		return " is out of date"
	case state == "current":
		return " is current"
	case state == "unreadable":
		return " could not be read"
	}
	return " is missing"
}

func (r terminfoReport) text(conclusion, fix string) string {
	d := r.diag
	var lines []string
	add := func(format string, v ...any) { lines = append(lines, fmt.Sprintf(format, v...)) }
	add("term: %s (%s)", r.dec.AutoTerm, r.dec.AutoReason)
	if r.dec.Entry != "" {
		add("entry: %s", r.dec.Entry)
	} else {
		add("entry: %s is not installed here", terminfo.Name)
		for _, s := range r.dec.Searched {
			add("searched: %s", s)
		}
	}
	add("ssh: %s", r.clientLine())
	add("guard: %s%s", d.GuardFile(), fileStateText(d.GuardState, d.External))
	add("include: %s", r.includeLine())
	add("system guard: %s%s", d.SystemFile, fileStateText(d.SystemState, d.External))
	switch n := len(d.Hosts); n {
	case 0:
		add("hosts: none recorded in %s", d.HostsFile())
	case 1:
		add("hosts: 1 recorded in %s", d.HostsFile())
	default:
		add("hosts: %d recorded in %s", n, d.HostsFile())
	}
	add("downgrade: %s", r.downgradeLine())
	if r.modeSet() {
		add("%s: %s (given to every terminal started here, whatever the other lines say)", "REX_TERM", r.dec.Mode)
	}
	for _, w := range r.warnings() {
		add("warning: %s", w)
	}
	if r.homeOnly {
		add("warning: %s is under this account's home directory and no system database has the entry. sudo and su start a program with root's HOME, so programs run through them fail with \"'%s': unknown terminal type\". Run \"sudo %s --system\" to install the entry, and the guard, for every account on this machine", r.dec.Entry, terminfo.Name, terminfoSetupCmd)
	}
	if d.Err != nil {
		add("error: %s", d.Err)
	}
	var b strings.Builder
	b.WriteString(strings.Join(lines, "\n") + "\n")
	fmt.Fprintf(&b, "\n%s\n", conclusion)
	if fix != "" {
		fmt.Fprintf(&b, "Fix it with: %s\n", fix)
	}
	b.WriteString("\nThis is what a server started with this environment would decide. A running server\ndecides from its own environment, which can differ.\n")
	if r.shellTerm != "" {
		fmt.Fprintf(&b, "This shell was started by a Rex server, and it was given TERM=%s.\n", r.shellTerm)
	}
	return b.String()
}

func (r terminfoReport) clientLine() string {
	c := r.diag.Client
	switch {
	case c == nil:
		return "no client on PATH, so nothing can carry the name to another host"
	case !c.Known():
		return fmt.Sprintf("%s (%s), so whether SetEnv TERM works here is unknown", c.Path, c.Version)
	case !c.SupportsSetEnv():
		return fmt.Sprintf("%s (%s), too old: SetEnv TERM needs OpenSSH %s", c.Path, c.Version, terminfo.SetEnvTermVersion)
	}
	return fmt.Sprintf("%s (%s)", c.Path, c.Version)
}

func (r terminfoReport) includeLine() string {
	d := r.diag
	cfg := d.UserConfigFile()
	switch {
	case d.External && d.Include.Status == terminfo.IncludeAdded:
		return "not needed, because " + cfg + " already includes a guard"
	case d.Include.Status == terminfo.IncludeFirst:
		return "first in " + cfg
	case d.Include.Status == terminfo.IncludeNotFirst:
		return "present in " + cfg + " but not first, so a SetEnv above it wins"
	case d.Include.Status == terminfo.IncludeSkipped:
		return cfg + " cannot be edited by Rex: " + d.Include.Reason
	}
	return "missing from " + cfg
}

// includeInEffect reports whether the account guard is current and
// included.
func (r terminfoReport) includeInEffect() bool {
	s := r.diag.Include.Status
	return r.diag.GuardState == "current" && (s == terminfo.IncludeFirst || s == terminfo.IncludeNotFirst)
}

func (r terminfoReport) downgradeLine() string {
	d := r.diag
	switch {
	case d.Client == nil:
		return "not checked, because there is no ssh client to ask"
	case d.Client.Known() && !d.Client.SupportsSetEnv():
		return "reported by ssh, but this client ignores SetEnv TERM, so it would forward the name regardless"
	case d.Unconditional:
		s := "in effect for every terminal, so it is a SetEnv TERM of your own rather than Rex's guard"
		if d.ProbeHost != "" && d.ProbeHostDowngraded {
			s += fmt.Sprintf(", and it downgrades %s although it is recorded", d.ProbeHost)
		}
		return s
	case d.Downgraded:
		s := "in effect, from Rex's guard"
		if d.External {
			s = "in effect, from a guard your ssh configuration includes on its own"
			if d.ExternalInclude != "" {
				s += " (" + d.ExternalInclude + ")"
			}
		}
		if d.ProbeHost != "" {
			if d.ProbeHostDowngraded {
				s += fmt.Sprintf(", but %s is downgraded although it is recorded", d.ProbeHost)
			} else {
				s += fmt.Sprintf(", and %s is let through as recorded", d.ProbeHost)
			}
		}
		return s
	case d.AccountGuardIgnored() && d.SystemState == "current":
		return "not in effect, because the machine-wide guard defers to this account's guard, which ssh does not read"
	case (r.includeInEffect() || d.SystemState == "current") && d.WorksAlone:
		return "not in effect, although Rex's guard works when read on its own, so something parsed before it is winning"
	}
	return "not in effect: ssh would forward the name to hosts that may not have the entry"
}

func (r terminfoReport) warnings() []string {
	d := r.diag
	var w []string
	if len(d.Unsafe) > 0 {
		verb := "pass"
		if len(d.Unsafe) < 2 {
			verb = "passes"
		}
		w = append(w, fmt.Sprintf("%s %s the destination host to a shell, so an OpenSSH client older than 9.6 would run a command hidden in a host name such as \"x;cmd\". Run \"%s\" to rewrite an account's guard, and \"sudo %s --system\" or a package upgrade for the machine's", strings.Join(d.Unsafe, " and "), verb, terminfoSetupCmd, terminfoSetupCmd))
	}
	if s := r.hostsWarning(); s != "" {
		w = append(w, s)
	}
	if len(d.Unusable) > 0 {
		quoted := make([]string, len(d.Unusable))
		for i, h := range d.Unusable {
			quoted[i] = fmt.Sprintf("%q", h)
		}
		w = append(w, fmt.Sprintf("%s has records the guard cannot use: %s. A host may contain only letters, digits, '.', '-', '_' and ':', so ssh downgrades these like any host that is not recorded", d.HostsFile(), strings.Join(quoted, ", ")))
	}
	return w
}

func (r terminfoReport) hostsWarning() string {
	d := r.diag
	switch {
	case d.AccountGuardIgnored() && d.SystemState == "current":
		return fmt.Sprintf("the machine-wide guard defers to %s, but %s does not include it, so neither guard applies. Run \"%s\", or add its Include line yourself", d.GuardFile(), d.UserConfigFile(), terminfoSetupCmd)
	case len(d.Hosts) == 0:
		return ""
	case d.External && d.ProbeHostDowngraded:
		return fmt.Sprintf("the guard that %s includes downgrades every host, recorded or not. Include %s ahead of it, then run \"%s\", to let recorded hosts through", d.UserConfigFile(), d.GuardFile(), terminfoSetupCmd)
	case !r.includeInEffect() && d.GuardState != "stale":
		return fmt.Sprintf("only this account's own guard lets recorded hosts through, and it is not in effect. Run \"%s\" to give this account a current guard of its own", terminfoSetupCmd)
	case d.SystemState == "current" && d.GuardFile() != d.DefersTo():
		return fmt.Sprintf("the machine-wide guard defers only to %s, but this account's guard is %s, so recorded hosts are downgraded anyway. Unset XDG_CONFIG_HOME or remove the machine-wide guard", d.DefersTo(), d.GuardFile())
	}
	return ""
}

func (r terminfoReport) conclusion() (string, string) {
	d := r.diag
	switch {
	case d.Err != nil:
		return "This report is incomplete, because something could not be read.", ""
	case r.dec.Entry == "":
		return fmt.Sprintf("Not ready: the %s entry is not installed for this account.", terminfo.Name), terminfoSetupCmd
	case d.Client != nil && d.Client.Known() && !d.Client.SupportsSetEnv():
		return fmt.Sprintf("Not ready: this ssh client cannot be told to send another TERM, so Rex keeps every terminal on %s here. Upgrading to OpenSSH %s or later is the only fix.", terminfo.Fallback, terminfo.SetEnvTermVersion), ""
	case d.Unconditional:
		return fmt.Sprintf("Working, but every ssh connection is downgraded by a SetEnv TERM of your own rather than by Rex's guard, so no recorded host will ever be sent %s. Remove it from %s to use the records.", terminfo.Name, d.UserConfigFile()), ""
	case r.dec.AutoTerm == terminfo.Name && r.modeSet():
		return fmt.Sprintf("Ready, but %s names %s, so that is what a terminal started here is given. Remove the variable to use what this account is set up for.", "REX_TERM", r.dec.Mode), ""
	case r.dec.AutoTerm == terminfo.Name:
		return fmt.Sprintf("Ready: a terminal started here is given TERM=%s.", terminfo.Name), ""
	case d.Client == nil || d.Downgraded:
		return fmt.Sprintf("Not ready: %s.", r.dec.AutoReason), terminfoSetupCmd
	}
	return "Not ready: ssh would forward Rex's terminal type to hosts that may not have the entry.", terminfoSetupCmd
}

// --- setup and remove ------------------------------------------------------

type terminfoEntryJSON struct {
	Directory string `json:"directory"`
	Status    string `json:"status"`
}

type terminfoFileJSON struct {
	Path   string `json:"path"`
	Status string `json:"status"`
}

type terminfoIncludeJSON struct {
	ConfigFile  string `json:"config_file"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	CommentLine string `json:"comment_line"`
	IncludeLine string `json:"include_line"`
}

type terminfoSkipJSON struct {
	Version    string `json:"ssh_version"`
	MinVersion string `json:"min_ssh_version"`
	Message    string `json:"message"`
}

type terminfoVerificationJSON struct {
	Downgraded bool   `json:"downgrade_in_effect"`
	Version    string `json:"ssh_version"`
	SetEnv     bool   `json:"ssh_supports_setenv"`
	Message    string `json:"message"`
}

type terminfoSetupJSON struct {
	DryRun                bool                      `json:"dry_run"`
	Entry                 *terminfoEntryJSON        `json:"entry,omitempty"`
	Guard                 *terminfoFileJSON         `json:"guard,omitempty"`
	Include               *terminfoIncludeJSON      `json:"include,omitempty"`
	SystemGuard           *terminfoFileJSON         `json:"system_guard,omitempty"`
	SystemInclude         *terminfoIncludeJSON      `json:"system_include,omitempty"`
	ExternalGuardInEffect bool                      `json:"external_guard_in_effect,omitzero"`
	ExternalGuardInclude  string                    `json:"external_guard_include,omitzero"`
	GuardSkipped          *terminfoSkipJSON         `json:"guard_skipped,omitempty"`
	Verification          *terminfoVerificationJSON `json:"verification,omitempty"`
}

// terminfoRun collects what setup or remove did, for the lines a person
// reads and for --json.
type terminfoRun struct {
	in    *invocation
	text  strings.Builder
	json  terminfoSetupJSON
	dry   bool
	isSys bool
}

func newTerminfoRun(in *invocation) (*terminfoRun, error) {
	r := &terminfoRun{in: in, dry: in.on("dry-run"), isSys: in.on("system")}
	r.json.DryRun = r.dry
	if runtime.GOOS == "windows" {
		return nil, fail(1, "openrex terminfo setup and remove are not supported on Windows, where Rex terminals keep TERM=%s", terminfo.Fallback)
	}
	if r.dry && !in.on("json") {
		_, _ = io.WriteString(in.out, "dry run: nothing below is written\n")
	}
	return r, nil
}

func (r *terminfoRun) printf(format string, v ...any) { fmt.Fprintf(&r.text, format, v...) }

// finish prints what the run did, then fails with err when there is one.
func (r *terminfoRun) finish(err error) (int, error) {
	if r.in.on("json") {
		if werr := encodeJSON(r.in.out, r.json); werr != nil {
			return 1, werr
		}
	} else if _, werr := io.WriteString(r.in.out, r.text.String()); werr != nil {
		return 1, werr
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// systemWriteError tells the user to rerun with sudo when root is needed.
func systemWriteError(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fail(1, "%s. Rerun with sudo", err)
	}
	return err
}

func (r *terminfoRun) installEntry(dir string, system bool) error {
	status := "already installed"
	if !terminfo.IsInstalled(dir) {
		status = "installed"
		if r.dry {
			status = "would install"
		} else if err := terminfo.Install(dir); err != nil {
			if system {
				return systemWriteError(err)
			}
			return err
		}
	}
	r.json.Entry = &terminfoEntryJSON{Directory: dir, Status: status}
	if status == "already installed" {
		r.printf("%s is already installed in %s\n", terminfo.Name, dir)
	} else {
		r.printf("installed %s in %s\n", terminfo.Name, dir)
	}
	return nil
}

func runTerminfoSetup(_ context.Context, _ *client, in *invocation) (int, error) {
	r, err := newTerminfoRun(in)
	if err != nil {
		return 1, err
	}
	if r.isSys {
		if runtime.GOOS == "darwin" {
			return 1, errors.New("macOS has no writable system terminfo database, so the entry is installed per account. sudo there keeps HOME, so \"openrex terminfo setup\" on its own is enough")
		}
		return r.finish(r.setUpSystem())
	}
	return r.finish(r.setUpAccount(in.on("entry-only")))
}

func (r *terminfoRun) setUpAccount(entryOnly bool) error {
	p, err := terminfo.DefaultPaths()
	if err != nil {
		return err
	}
	if err := r.installEntry(terminfo.DefaultDir(p.Home), false); err != nil {
		return err
	}
	if entryOnly {
		return nil
	}
	c := terminfo.FindClient()
	if skip := guardSkip(c, "ssh guard"); skip != "" {
		r.json.GuardSkipped = &terminfoSkipJSON{Version: c.Version, MinVersion: terminfo.SetEnvVersion, Message: skip}
		return errors.New(skip)
	}
	if external, include := terminfo.FindExternalGuard(c, p); external {
		r.json.ExternalGuardInEffect, r.json.ExternalGuardInclude = true, include
		if include != "" {
			include = ", which includes " + include
		}
		r.printf("the ssh guard is already in effect from your ssh configuration%s, so nothing was added\n", include)
	} else if err := r.setUpAccountGuard(p); err != nil {
		return err
	}
	if r.dry {
		return nil
	}
	return r.verify(terminfo.FindClient())
}

func (r *terminfoRun) setUpAccountGuard(p terminfo.Paths) error {
	if err := terminfo.CheckIncludePath(p.GuardFile()); err != nil {
		return err
	}
	inc, err := p.AddInclude(r.dry)
	if err != nil {
		return err
	}
	status := "not written"
	if inc.Status != terminfo.IncludeSkipped {
		wrote, err := p.WriteGuard(r.dry)
		if err != nil {
			return err
		}
		status = "already current"
		if wrote {
			status = "written"
		}
	}
	r.json.Guard = &terminfoFileJSON{Path: p.GuardFile(), Status: status}
	r.renderGuard("ssh guard", p.GuardFile(), status)
	r.json.Include = &terminfoIncludeJSON{ConfigFile: p.UserConfigFile(), Status: inc.Status.String(), Reason: inc.Reason, CommentLine: terminfo.IncludeComment, IncludeLine: p.IncludeLine()}
	r.renderInclude(p.UserConfigFile(), inc, terminfo.IncludeComment, p.IncludeLine())
	return nil
}

func (r *terminfoRun) renderGuard(kind, path, status string) {
	switch status {
	case "written":
		r.printf("wrote the %s %s\n", kind, path)
	case "already current":
		r.printf("the %s is already current: %s\n", kind, path)
	case "not written":
		r.printf("did not write the %s %s, because ssh would not read it yet. Run \"%s\" again once the Include line below is in place\n", kind, path, terminfoSetupCmd)
	case "removed":
		r.printf("removed the %s %s\n", kind, path)
	case "absent":
		r.printf("there is no %s at %s\n", kind, path)
	}
}

func (r *terminfoRun) renderInclude(file string, inc terminfo.IncludeResult, comment, include string) {
	switch inc.Status {
	case terminfo.IncludeAdded:
		r.printf("added the Include line to %s\n", file)
	case terminfo.IncludeFirst:
		r.printf("the Include line is already first in %s\n", file)
	case terminfo.IncludeNotFirst:
		r.printf("the Include line is in %s, but not first. Move it above every other line, because ssh keeps the first SetEnv it parses\n", file)
	case terminfo.IncludeSkipped:
		r.printf("%s was left alone: %s\nadd these lines at the top of it yourself:\n\n    %s\n    %s\n\n", file, inc.Reason, comment, include)
	}
}

func (r *terminfoRun) renderRemovedInclude(file string, inc terminfo.IncludeResult, include string) {
	switch inc.Status {
	case terminfo.IncludeRemoved:
		r.printf("removed the Include line from %s\n", file)
	case terminfo.IncludeAbsent:
		r.printf("there is no Include line in %s\n", file)
	case terminfo.IncludeSkipped:
		r.printf("%s was left alone: %s\nremove this line yourself:\n\n    %s\n\n", file, inc.Reason, include)
	}
}

// guardSkip explains why the guard is left out for an ssh that cannot
// read it, or returns "".
func guardSkip(c *terminfo.Client, kind string) string {
	if c == nil || !c.Known() || c.AcceptsSetEnv() {
		return ""
	}
	return fmt.Sprintf("skipped the %s, because this ssh cannot read it. This ssh is %s, and the guard uses the SetEnv keyword, which arrived in OpenSSH %s. An older ssh refuses any configuration that contains it, so the guard would break every ssh command. ssh still sends TERM unchanged. The guard works with OpenSSH %s or later", kind, c.Version, terminfo.SetEnvVersion, terminfo.SetEnvTermVersion)
}

// verify asks ssh what it now sends to a host without the entry.
func (r *terminfoRun) verify(c *terminfo.Client) error {
	v := &terminfoVerificationJSON{SetEnv: true}
	r.json.Verification = v
	if c == nil {
		v.Message = "no ssh client on PATH, so the guard is installed but unverified"
		r.printf("%s\n", v.Message)
		return nil
	}
	v.Version, v.SetEnv = c.Version, c.SupportsSetEnv()
	res, err := c.Resolve(terminfo.Name, nil, "rex-guard-probe.invalid")
	switch {
	case err != nil:
		v.Message = fmt.Sprintf("%s. If ssh cannot read the guard, \"openrex terminfo remove\" takes it out again", err)
	case res.DowngradesTERM():
		v.Downgraded = true
		v.Message = fmt.Sprintf("verified: ssh sends TERM=%s to hosts without the entry", terminfo.Fallback)
		r.printf("%s\n", v.Message)
		return nil
	case c.Known() && !c.SupportsSetEnv():
		v.Message = fmt.Sprintf("this ssh cannot carry out the downgrade, because SetEnv TERM needs OpenSSH %s or later and this is %s", terminfo.SetEnvTermVersion, c.Version)
	default:
		v.Message = fmt.Sprintf("ssh does not send TERM=%s to hosts without the entry. The usual cause is a SetEnv of your own parsed before the Include line, because ssh keeps the first one it sees", terminfo.Fallback)
	}
	return errors.New(v.Message)
}

func (r *terminfoRun) setUpSystem() error {
	if err := r.installEntry(terminfo.SystemDir, true); err != nil {
		return err
	}
	c := terminfo.FindClient()
	if skip := guardSkip(c, "system ssh guard"); skip != "" {
		r.json.GuardSkipped = &terminfoSkipJSON{Version: c.Version, MinVersion: terminfo.SetEnvVersion, Message: skip}
		return errors.New(skip)
	}
	wrote, err := terminfo.WriteSystemFile(r.dry)
	if err != nil {
		return systemWriteError(err)
	}
	status := "already current"
	if wrote {
		status = "written"
	}
	r.json.SystemGuard = &terminfoFileJSON{Path: terminfo.SystemGuardFile, Status: status}
	r.renderGuard("system ssh guard", terminfo.SystemGuardFile, status)
	if runtime.GOOS == "freebsd" {
		inc, err := terminfo.AddSystemInclude(r.dry)
		if err != nil {
			return systemWriteError(err)
		}
		r.json.SystemInclude = &terminfoIncludeJSON{ConfigFile: terminfo.SystemSSHConfig, Status: inc.Status.String(), Reason: inc.Reason, CommentLine: terminfo.SystemIncludeComment, IncludeLine: terminfo.SystemIncludeLine()}
		r.renderInclude(terminfo.SystemSSHConfig, inc, terminfo.SystemIncludeComment, terminfo.SystemIncludeLine())
	}
	return nil
}

func runTerminfoRemove(_ context.Context, _ *client, in *invocation) (int, error) {
	r, err := newTerminfoRun(in)
	if err != nil {
		return 1, err
	}
	if r.isSys {
		return r.finish(r.removeSystemGuard())
	}
	return r.finish(r.removeAccountGuard())
}

func (r *terminfoRun) removeAccountGuard() error {
	p, err := terminfo.DefaultPaths()
	if err != nil {
		return err
	}
	inc, err := p.RemoveInclude(r.dry)
	if err != nil {
		return err
	}
	removed, err := terminfo.RemoveFile(p.GuardFile(), r.dry)
	if err != nil {
		return err
	}
	status := "absent"
	if removed {
		status = "removed"
	}
	r.json.Guard = &terminfoFileJSON{Path: p.GuardFile(), Status: status}
	r.json.Include = &terminfoIncludeJSON{ConfigFile: p.UserConfigFile(), Status: inc.Status.String(), Reason: inc.Reason, CommentLine: terminfo.IncludeComment, IncludeLine: p.IncludeLine()}
	r.renderRemovedInclude(p.UserConfigFile(), inc, p.IncludeLine())
	r.renderGuard("ssh guard", p.GuardFile(), status)
	r.printf("left the terminfo entry alone, so running shells keep working\n")
	return nil
}

func (r *terminfoRun) removeSystemGuard() error {
	removed, err := terminfo.RemoveFile(terminfo.SystemGuardFile, r.dry)
	if err != nil {
		return systemWriteError(err)
	}
	status := "absent"
	if removed {
		status = "removed"
	}
	r.json.SystemGuard = &terminfoFileJSON{Path: terminfo.SystemGuardFile, Status: status}
	r.renderGuard("system ssh guard", terminfo.SystemGuardFile, status)
	if runtime.GOOS == "freebsd" {
		inc, err := terminfo.RemoveSystemInclude(r.dry)
		if err != nil {
			return systemWriteError(err)
		}
		r.json.SystemInclude = &terminfoIncludeJSON{ConfigFile: terminfo.SystemSSHConfig, Status: inc.Status.String(), Reason: inc.Reason, CommentLine: terminfo.SystemIncludeComment, IncludeLine: terminfo.SystemIncludeLine()}
		r.renderRemovedInclude(terminfo.SystemSSHConfig, inc, terminfo.SystemIncludeLine())
	}
	r.printf("left the terminfo entry in %s alone, so running shells keep working\n", terminfo.SystemDir)
	return nil
}

// --- hosts -----------------------------------------------------------------

func runTerminfoHostList(_ context.Context, _ *client, in *invocation) (int, error) {
	p, err := terminfo.DefaultPaths()
	if err != nil {
		return 1, err
	}
	hosts, err := terminfo.ReadHosts(p.HostsFile())
	if err != nil {
		return 1, err
	}
	if in.on("json") {
		return 0, encodeJSON(in.out, struct {
			File  string   `json:"file"`
			Hosts []string `json:"hosts"`
		}{p.HostsFile(), hosts})
	}
	if len(hosts) == 0 {
		_, err = fmt.Fprintf(in.out, "no hosts are recorded in %s\n", p.HostsFile())
		return 0, err
	}
	_, err = io.WriteString(in.out, strings.Join(hosts, "\n")+"\n")
	return 0, err
}

func runTerminfoHostForget(_ context.Context, _ *client, in *invocation) (int, error) {
	p, err := terminfo.DefaultPaths()
	if err != nil {
		return 1, err
	}
	removed, err := p.RemoveHost(in.args[0])
	if err != nil {
		return 1, err
	}
	if !removed {
		_, err = fmt.Fprintf(in.out, "%s was not recorded in %s\n", in.args[0], p.HostsFile())
		return 0, err
	}
	_, err = fmt.Fprintf(in.out, "forgot %s\n", in.args[0])
	return 0, err
}

// terminfoInstallScript compiles the entry piped to it into ~/.terminfo on
// the remote host, and confirms with a marker line.
const terminfoInstallScript = `sh -c 'mkdir -p "$HOME/.terminfo" || exit; out=$(tic -x -o "$HOME/.terminfo" - 2>&1) || { status=$?; printf "%s\n" "$out" >&2; exit $status; }; echo rex-terminfo-installed'`

func runTerminfoHostInstall(_ context.Context, _ *client, in *invocation) (int, error) {
	if len(in.args) != 1 {
		return 2, usage(in.cmd, "expected one destination, got %d. Put ssh's own options after --, as in \"openrex terminfo host install %s -- -p 2222\"", len(in.args), in.args[0])
	}
	dest, opts := in.args[0], in.argv
	host, destArgs, err := parseDestination(dest)
	if err != nil {
		return 1, err
	}
	opts = append(append([]string(nil), opts...), destArgs...)
	if err := installEntryOverSSH(in, host, dest, opts); err != nil {
		return 1, err
	}
	fmt.Fprintf(in.out, "installed %s on %s\n", terminfo.Name, host)
	p, err := terminfo.DefaultPaths()
	if err != nil {
		return 1, err
	}
	c := terminfo.LookClient()
	if err := recordInstalledHost(in, p, c, host, dest, opts); err != nil {
		return 1, err
	}
	reportInstallGuard(in, c, dest, opts)
	return 0, nil
}

func installEntryOverSSH(in *invocation, host, dest string, opts []string) error {
	argv := append([]string{"-T", "-o", "ControlMaster=no", "-o", "ControlPath=none"}, opts...)
	argv = append(argv, "--", dest, terminfoInstallScript)
	cmd := exec.Command("ssh", argv...)
	cmd.Stdin = strings.NewReader(string(terminfo.Source))
	cmd.Stderr = in.stderr
	out, err := cmd.Output()
	if strings.Contains(string(out), "rex-terminfo-installed") {
		return nil
	}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit) && exit.ExitCode() == 127, err == nil:
		return fmt.Errorf("%s has no tic, so the entry cannot be compiled there. Install ncurses (ncurses-bin on Debian and Ubuntu, ncurses on Fedora and RHEL) and try again. Nothing was recorded, so sessions to that host keep TERM=%s, which is safe", host, terminfo.Fallback)
	case errors.As(err, &exit) && exit.ExitCode() < 0:
		return fmt.Errorf("%s did not confirm the install, so nothing was recorded", host)
	}
	return fmt.Errorf("ssh %s: %w", dest, err)
}

func recordInstalledHost(in *invocation, p terminfo.Paths, c *terminfo.Client, host, dest string, opts []string) error {
	names := []string{host}
	if c != nil {
		if res, err := c.Resolve(terminfo.Name, opts, dest); err == nil {
			if h := res.Field("hostname"); h != "" && !strings.EqualFold(h, host) {
				names = append(names, h)
			}
		}
	}
	for _, h := range names {
		added, err := p.AddHost(h)
		if err != nil {
			return err
		}
		if added {
			fmt.Fprintf(in.out, "recorded %s in %s\n", h, p.HostsFile())
		} else {
			fmt.Fprintf(in.out, "%s was already recorded in %s\n", h, p.HostsFile())
		}
	}
	if len(names) > 1 {
		fmt.Fprintln(in.out, "the second spelling is the one a guard included after your own Host blocks compares against")
	}
	fmt.Fprintln(in.out, "other spellings of this machine are still downgraded; install to each one you use")
	if _, err := os.Lstat(p.GuardFile()); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(in.out, "this account has no ssh guard of its own at %s, and only that guard lets recorded hosts through. Run \"%s\" to write it\n", p.GuardFile(), terminfoSetupCmd)
	}
	return nil
}

func reportInstallGuard(in *invocation, c *terminfo.Client, dest string, opts []string) {
	if c == nil {
		return
	}
	res, err := c.Resolve(terminfo.Name, opts, dest)
	if err != nil {
		return
	}
	if !res.DowngradesTERM() {
		fmt.Fprintf(in.out, "verified: ssh sends TERM=%s to %s\n", terminfo.Name, dest)
		return
	}
	fmt.Fprintf(in.out, "ssh still sends TERM=%s to %s. A SetEnv TERM of your own is parsed before Rex's guard, and ssh keeps the first one it sees. Run \"%s\" to see which configuration that is\n", terminfo.Fallback, dest, terminfoStatusCmd)
}

// parseDestination finds the host in an ssh destination, [user@]host or
// ssh://[user@]host[:port], and the ssh options a URI's port becomes.
func parseDestination(dest string) (string, []string, error) {
	rest, uri := strings.CutPrefix(dest, "ssh://")
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	var opts []string
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return "", nil, fmt.Errorf("%q has no closing bracket", dest)
		}
		host, port := rest[1:end], strings.TrimPrefix(rest[end+1:], ":")
		if uri && port != "" {
			opts = []string{"-p", port}
		}
		rest = strings.ReplaceAll(host, "%25", "%")
	} else if uri {
		if h, port, ok := strings.Cut(rest, ":"); ok {
			rest = h
			if port != "" {
				opts = []string{"-p", port}
			}
		}
	}
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		return "", nil, fmt.Errorf("%q names no host", dest)
	}
	return rest, opts, nil
}
