package terminfo

import (
	"os"
	"strings"
)

// Diagnosis is what "terminfo status" examines besides the decision: the
// guard files, the Include line, the recorded hosts, and what ssh would
// actually send.
type Diagnosis struct {
	Paths
	Client *Client
	// GuardState and SystemState are FileState results for the account
	// guard and the machine-wide guard.
	GuardState, SystemState string
	Include                 IncludeResult
	Hosts, Unusable         []string
	// Unsafe lists guard files whose Match exec passes the destination
	// host to a shell.
	Unsafe []string
	// Downgraded: ssh sends xterm-256color to a host without the entry.
	// Unconditional: it does so whatever TERM is.
	Downgraded, Unconditional bool
	// WorksAlone: Rex's guard downgrades when it is the only configuration.
	WorksAlone bool
	// External: a guard that ssh reads without Rex's Include line, which
	// ExternalInclude names when the user's configuration includes it.
	External        bool
	ExternalInclude string
	// ProbeHost is the first usable recorded host, asked about separately.
	ProbeHost           string
	ProbeHostDowngraded bool
	Err                 error
}

// Diagnose examines this account's ssh setup.
func Diagnose() (*Diagnosis, error) {
	p, err := DefaultPaths()
	if err != nil {
		return nil, err
	}
	d := &Diagnosis{Paths: p}
	d.Hosts, d.Err = ReadHosts(p.HostsFile())
	want := GuardFileContent(p.HostsFile(), d.Hosts)
	d.GuardState = FileState(p.GuardFile(), want)
	d.SystemState = FileState(p.SystemFile, SystemFileContent())
	cfg, err := readConfig(p.UserConfigFile())
	switch {
	case err != nil:
		d.keep(err)
		d.Include = IncludeResult{Status: IncludeAdded}
	case cfg.skip != "":
		d.Include = IncludeResult{Status: IncludeSkipped, Reason: cfg.skip}
	default:
		d.Include = IncludeResult{Status: cfg.includeStatus(p.GuardFile())}
	}
	var usable []string
	usable, d.Unusable = guardHosts(d.Hosts)
	for _, f := range []string{p.GuardFile(), p.SystemFile} {
		if filePassesHostToShell(f) {
			d.Unsafe = append(d.Unsafe, f)
		}
	}
	d.Client = FindClient()
	if d.Client == nil {
		return d, nil
	}
	r, err := d.Client.Resolve(Name, nil, probeHost)
	if err != nil {
		d.keep(err)
		return d, nil
	}
	d.Downgraded = r.DowngradesTERM()
	if r, err = d.Client.Resolve(Fallback, nil, probeHost); err != nil {
		d.keep(err)
		return d, nil
	}
	d.Unconditional = r.DowngradesTERM()
	if len(usable) > 0 {
		if r, err = d.Client.Resolve(Name, nil, usable[0]); err != nil {
			d.keep(err)
			return d, nil
		}
		d.ProbeHost, d.ProbeHostDowngraded = usable[0], r.DowngradesTERM()
	}
	d.WorksAlone = d.guardWorksAlone(want)
	d.External, d.ExternalInclude = FindExternalGuard(d.Client, p)
	return d, nil
}

func (d *Diagnosis) keep(err error) {
	if d.Err == nil {
		d.Err = err
	}
}

// guardWorksAlone asks ssh what a throwaway copy of Rex's guard would do
// as the only configuration.
func (d *Diagnosis) guardWorksAlone(content string) bool {
	f, err := os.CreateTemp("", "rex-guard-*.conf")
	if err != nil {
		return false
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(content)
	if cerr := f.Close(); err != nil || cerr != nil {
		return false
	}
	r, err := d.Client.Resolve(Name, []string{"-F", f.Name()}, probeHost)
	return err == nil && r.DowngradesTERM()
}

// AccountGuardIgnored reports whether the machine-wide guard steps aside
// for this account's guard while ssh never reads it.
func (d *Diagnosis) AccountGuardIgnored() bool {
	if d.SystemState == "missing" || d.GuardFile() != d.DefersTo() {
		return false
	}
	return d.Include.Status == IncludeAdded || d.Include.Status == IncludeSkipped
}

// FindExternalGuard reports whether the user's own ssh configuration,
// without Rex's Include line, downgrades TERM for Rex terminals only, and
// which Include names the guard that does it.
func FindExternalGuard(c *Client, p Paths) (bool, string) {
	if c == nil {
		return false, ""
	}
	b, err := os.ReadFile(p.UserConfigFile())
	if err != nil {
		return false, ""
	}
	cfg := sshConfig{lines: strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")}
	if cfg.findInclude(p.GuardFile()) >= 0 {
		return false, ""
	}
	only := []string{"-F", p.UserConfigFile()}
	r, err := c.Resolve(Name, only, probeHost)
	if err != nil || !r.DowngradesTERM() {
		return false, ""
	}
	if v := FindClient(); v != nil && !v.SupportsSetEnv() {
		return false, ""
	}
	r, err = c.Resolve(Fallback, only, probeHost)
	if err != nil || r.DowngradesTERM() {
		return false, ""
	}
	return true, packagedGuardPath(cfg)
}

// packagedGuardPath is the first file an Include line names that a Rex
// package or module installs as a guard.
func packagedGuardPath(c sshConfig) string {
	for _, l := range c.lines {
		for _, p := range includedPaths(l) {
			if p == SystemGuardFile || strings.Contains(p, "share/rex/ssh_config.d") {
				return p
			}
		}
	}
	return ""
}

// filePassesHostToShell reports whether a guard file's Match exec hands
// the destination host to a shell, as guards before Rex 1.0 did.
func filePassesHostToShell(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, args := cutKeyword(l)
		if !strings.EqualFold(k, "match") {
			continue
		}
		low := strings.ToLower(args)
		if i := strings.Index(low, "exec"); i >= 0 && (strings.Contains(args[i:], "%h") || strings.Contains(args[i:], "%n")) {
			return true
		}
	}
	return false
}
