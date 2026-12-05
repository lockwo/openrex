// Package macos reads the macOS privacy decisions that apply to the server
// and consumes the sandbox extensions a Mac app passes on with dropped files.
package macos

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// Service is a privacy service the server reports, with the TCC service
// that decides it.
type Service struct {
	Name, TCC string
}

// Services lists what server.apple.privacy_status reports, in its order.
var Services = []Service{
	{"full_disk_access", "kTCCServiceSystemPolicyAllFiles"},
	{"screen_recording", "kTCCServiceScreenCapture"},
	{"microphone", "kTCCServiceMicrophone"},
	{"camera", "kTCCServiceCamera"},
}

// statusName spells a TCCAccessPreflight result.
func statusName(result int) string {
	switch result {
	case 0:
		return "granted"
	case 1:
		return "denied"
	case 2:
		return "not_determined"
	}
	return "unknown"
}

// RunInternal serves the hidden "__internal" command. "tcc-preflight
// SERVICE..." prints one "SERVICE STATUS" line for each TCC service, as the
// decisions apply to this process.
func RunInternal(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "tcc-preflight" {
		fmt.Fprintln(stderr, "usage: openrex __internal tcc-preflight SERVICE...")
		return 2
	}
	results, err := Preflight(args[1:])
	if err != nil {
		fmt.Fprintln(stderr, "Error:", err)
		return 1
	}
	for i, service := range args[1:] {
		fmt.Fprintf(stdout, "%s %s\n", service, statusName(results[i]))
	}
	return 0
}

// PreflightInChild asks a child process, started as exe __internal
// tcc-preflight, for the privacy decisions. A child gets the decisions every
// program the server runs gets, and keeps the frameworks that read them out
// of the server. A service the child doesn't answer is "unknown".
func PreflightInChild(ctx context.Context, exe string) []string {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := []string{"__internal", "tcc-preflight"}
	for _, s := range Services {
		args = append(args, s.TCC)
	}
	answers := map[string]string{}
	if exe != "" {
		cmd := exec.CommandContext(ctx, exe, args...)
		if out, err := cmd.Output(); err == nil {
			answers = parseReport(string(out))
		}
	}
	statuses := make([]string, len(Services))
	for i, s := range Services {
		statuses[i] = answers[s.TCC]
		if statuses[i] == "" {
			statuses[i] = "unknown"
		}
	}
	return statuses
}

func parseReport(out string) map[string]string {
	answers := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		service, status, ok := strings.Cut(sc.Text(), " ")
		switch status {
		case "granted", "denied", "not_determined":
		default:
			ok = false
		}
		if ok {
			answers[service] = status
		}
	}
	return answers
}
