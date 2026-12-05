package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// EventSource is the Event Log source of the server's Windows Service.
const EventSource = "Rex Server"

// WindowsService names this account's Windows Service, RexServer-SID, and
// its display name, such as "Rex Server (PC\alice)".
func WindowsService() (name, display string, err error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", "", err
	}
	account := ""
	if cur, err := user.Current(); err == nil {
		account = cur.Username
	}
	return "RexServer-" + u.User.Sid.String(), "Rex Server (" + account + ")", nil
}

var errNeedsAdmin = errors.New("installing the Windows Service needs administrator rights: run this command from a terminal started with Run as administrator, or pass --user to start the server when you sign in")

// installWindowsService creates or updates the Windows Service that runs
// server run with flags as this account, at boot. Without --, it keeps the
// flags the service has.
func installWindowsService(ctx context.Context, in *invocation, exe string) (installPlan, error) {
	p := installPlan{Platform: "windows"}
	name, display, err := WindowsService()
	if err != nil {
		return p, err
	}
	m, err := mgr.Connect()
	if err != nil {
		return p, fail(1, "%v", errNeedsAdmin)
	}
	defer m.Disconnect()
	flags := in.argv
	existing, err := m.OpenService(name)
	if err == nil {
		defer existing.Close()
		if !in.dashed {
			if c, err := existing.Config(); err == nil {
				if args, err := windows.DecomposeCommandLine(c.BinaryPathName); err == nil && len(args) >= 3 {
					flags = args[3:]
				}
			}
		}
	}
	// Flags from the sign-in entry move to the service.
	if existing == nil && !in.dashed {
		if cmd, ok := readRunKey(); ok {
			if args, err := windows.DecomposeCommandLine(cmd); err == nil && len(args) >= 3 {
				flags = args[3:]
			}
		}
	}
	if err := checkServiceFlags(flags); err != nil {
		return p, err
	}
	u, err := user.Current()
	if err != nil {
		return p, err
	}
	password, err := askPassword(in, u.Username)
	if err != nil {
		return p, err
	}
	if err := grantServiceLogon(u.Username); err != nil {
		return p, fmt.Errorf("granting %s the right to log on as a service: %w", u.Username, err)
	}
	if err := eventlog.InstallAsEventCreate(EventSource, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil && !strings.Contains(err.Error(), "exists") {
		return p, fmt.Errorf("registering the event source %q: %w", EventSource, err)
	}
	args := append([]string{"server", "run"}, flags...)
	cfg := mgr.Config{DisplayName: display, Description: "Runs your Rex server at boot.", StartType: mgr.StartAutomatic, DelayedAutoStart: true, ServiceStartName: u.Username, Password: password}
	command := []string{"sc.exe", "create", name, "binPath=", windowsCommandLine(append([]string{exe}, args...)), "start=", "delayed-auto", "obj=", u.Username, "DisplayName=", display}
	if existing != nil {
		cfg.BinaryPathName = windowsCommandLine(append([]string{exe}, args...))
		if err := existing.UpdateConfig(cfg); err != nil {
			return p, err
		}
		command[1] = "config"
	} else {
		s, err := m.CreateService(name, exe, cfg, args...)
		if err != nil {
			return p, err
		}
		existing = s
		defer s.Close()
	}
	p.Commands = append(p.Commands, command)
	if removed, err := deleteRunKey(); err == nil && removed {
		p.Removed = append(p.Removed, `HKCU\`+runKeyPath+`\`+runKeyValue)
	}
	// A running server that nothing uses makes way for the service now;
	// one with sessions or clients keeps running until the next boot.
	if c, err := dial(); err == nil {
		defer c.close()
		if err := c.rpc(ctx, "server.stop", map[string]any{"if_idle": true}, nil); err != nil {
			fmt.Fprintln(in.stderr, "A server is running with sessions or clients, so it keeps running. The service starts at the next boot.")
			p.Ran = true
			return p, nil
		}
		time.Sleep(time.Second)
	}
	if err := existing.Start(); err != nil {
		return p, fmt.Errorf("starting the service: %w", err)
	}
	p.Commands = append(p.Commands, []string{"sc.exe", "start", name})
	p.Ran = true
	return p, nil
}

// checkServiceFlags refuses the server flags that do not work for a server
// that Windows starts.
func checkServiceFlags(flags []string) error {
	in, _, err := parseRex(command("server run"), flags)
	if err != nil {
		return err
	}
	switch {
	case in.set["listen"]:
		return fail(2, "a Windows Service cannot take --listen: openrex commands look for the server on its named pipe. Use --extra-listen to add an endpoint")
	case in.on("exit-empty"):
		return fail(2, "a Windows Service cannot take --exit-empty: the service would stop once it is idle, and Windows would not start it again until the next boot")
	case in.str("tailscale-auth-key-file") == "-":
		return fail(2, "a Windows Service cannot take --tailscale-auth-key-file -: Windows gives the server no standard input. Give the path of a file instead")
	}
	return nil
}

// askPassword reads the account's Windows password without echo. The
// service keeps it; OpenRex does not.
func askPassword(in *invocation, account string) (string, error) {
	fmt.Fprintf(in.stderr, "Windows password for %s (stored with the service): ", account)
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) == nil {
		_ = windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT)
		defer windows.SetConsoleMode(h, mode)
	}
	line, err := bufio.NewReader(in.stdin).ReadString('\n')
	fmt.Fprintln(in.stderr)
	if err != nil && line == "" {
		return "", fmt.Errorf("reading the password: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

var (
	advapi32               = windows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy      = advapi32.NewProc("LsaOpenPolicy")
	procLsaAddAccountRight = advapi32.NewProc("LsaAddAccountRights")
	procLsaClose           = advapi32.NewProc("LsaClose")
	procLsaNtStatusToWin   = advapi32.NewProc("LsaNtStatusToWinError")
)

type lsaUnicodeString struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

type lsaObjectAttributes struct {
	Length                   uint32
	RootDirectory            windows.Handle
	ObjectName               *lsaUnicodeString
	Attributes               uint32
	SecurityDescriptor       uintptr
	SecurityQualityOfService uintptr
}

func lsaError(status uintptr) error {
	code, _, _ := procLsaNtStatusToWin.Call(status)
	return windows.Errno(code)
}

// grantServiceLogon gives account the right to log on as a service.
func grantServiceLogon(account string) error {
	sid, _, _, err := windows.LookupSID("", account)
	if err != nil {
		return err
	}
	const policyCreateAccount, policyLookupNames = 0x10, 0x800
	var attrs lsaObjectAttributes
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var policy windows.Handle
	if st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs)), policyCreateAccount|policyLookupNames, uintptr(unsafe.Pointer(&policy))); st != 0 {
		return lsaError(st)
	}
	defer procLsaClose.Call(uintptr(policy))
	right, err := windows.UTF16FromString("SeServiceLogonRight")
	if err != nil {
		return err
	}
	us := lsaUnicodeString{Length: uint16((len(right) - 1) * 2), MaximumLength: uint16(len(right) * 2), Buffer: &right[0]}
	if st, _, _ := procLsaAddAccountRight.Call(uintptr(policy), uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&us)), 1); st != 0 {
		return lsaError(st)
	}
	return nil
}

// uninstallWindowsService stops and deletes the service, if there is one,
// and its event source unless another account's service still uses it.
func uninstallWindowsService(p *installPlan) error {
	name, _, err := WindowsService()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		// Without administrator rights there can be no service to remove;
		// only a service needs them.
		return nil
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return nil
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err == nil {
			for range 40 {
				if st, err := s.Query(); err != nil || st.State == svc.Stopped {
					break
				}
				time.Sleep(500 * time.Millisecond)
			}
		}
	}
	if err := s.Delete(); err != nil {
		return err
	}
	p.Commands = append(p.Commands, []string{"sc.exe", "stop", name}, []string{"sc.exe", "delete", name})
	p.Removed = append(p.Removed, name)
	others := false
	if names, err := m.ListServices(); err == nil {
		for _, n := range names {
			if strings.HasPrefix(n, "RexServer-") && n != name {
				others = true
			}
		}
	}
	if !others {
		_ = eventlog.Remove(EventSource)
	}
	p.Ran = true
	return nil
}

// windowsServiceExists reports whether this account's service exists.
func windowsServiceExists() bool {
	name, _, err := WindowsService()
	if err != nil {
		return false
	}
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(h)
	n, _ := windows.UTF16PtrFromString(name)
	s, err := windows.OpenService(h, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	windows.CloseServiceHandle(s)
	return true
}
