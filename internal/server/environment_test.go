package server

import (
	"strings"
	"testing"
)

func TestPaneReceivesNoDaemonEnrollmentSecrets(t *testing.T) {
	for _, k := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_ID_TOKEN", "TS_CLIENT_SECRET", "OSC7577_TOKEN", "OPENREX_TOKEN"} {
		t.Setenv(k, "daemon-only-value")
	}
	t.Setenv("OPENREX_TEST_ORDINARY", "preserved")
	var fresh, ordinary bool
	for _, item := range environment(ids{}, t.TempDir(), "pane-value", nil) {
		k, v, _ := strings.Cut(item, "=")
		switch k {
		case "TS_AUTHKEY", "TS_AUTH_KEY", "TS_ID_TOKEN", "TS_CLIENT_SECRET", "OPENREX_TOKEN":
			t.Errorf("daemon enrollment variable %s present", k)
		case "OSC7577_TOKEN":
			if v != "pane-value" {
				t.Error("inherited parent resume token")
			}
			fresh = true
		case "OPENREX_TEST_ORDINARY":
			ordinary = v == "preserved"
		}
	}
	if !fresh || !ordinary {
		t.Fatal("missing pane token or ordinary environment variable")
	}
}
