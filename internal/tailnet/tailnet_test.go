package tailnet

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

func TestPeerAdmission(t *testing.T) {
	tags := views.SliceOf([]string{"tag:service"})
	host := &ipnstate.PeerStatus{UserID: 7}
	node := tailcfg.Node{ID: 1, User: 7}
	identity := func(node tailcfg.Node, user tailcfg.UserID) *apitype.WhoIsResponse {
		return &apitype.WhoIsResponse{Node: &node, UserProfile: &tailcfg.UserProfile{ID: user}}
	}
	peer := identity(node, 7)
	for _, tc := range []struct {
		name           string
		host           *ipnstate.PeerStatus
		peer           *apitype.WhoIsResponse
		owner, members bool
	}{
		{"same owner", host, peer, true, true},
		{"different owner", &ipnstate.PeerStatus{UserID: 8}, peer, false, true},
		{"no owner", &ipnstate.PeerStatus{}, peer, false, true},
		{"tagged host", &ipnstate.PeerStatus{UserID: 7, Tags: &tags}, peer, false, true},
		{"tagged peer", host, identity(tailcfg.Node{ID: 1, User: 7, Tags: []string{"tag:peer"}}, 7), false, true},
		{"missing self", nil, peer, false, false},
		{"no identity", host, nil, false, false},
		{"no node", host, &apitype.WhoIsResponse{UserProfile: peer.UserProfile}, false, false},
		{"no profile", host, &apitype.WhoIsResponse{Node: &node}, false, false},
		{"no node ID", host, identity(tailcfg.Node{User: 7}, 7), false, false},
		{"expired", host, identity(tailcfg.Node{ID: 1, User: 7, Expired: true}, 7), false, false},
		{"shared", host, identity(tailcfg.Node{ID: 1, User: 7, Sharer: 8}, 7), false, false},
		{"profile mismatch", host, identity(node, 8), false, false},
		{"zero identity", host, identity(tailcfg.Node{ID: 1}, 0), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, policy := range []struct{ members, want bool }{{false, tc.owner}, {true, tc.members}} {
				if got := permitted(tc.host, tc.peer, policy.members); got != policy.want {
					t.Errorf("allow members=%t: got %t, want %t", policy.members, got, policy.want)
				}
			}
		})
	}
}

func TestInvalidConfig(t *testing.T) {
	base := Config{Dir: t.TempDir(), Hostname: "fixture"}
	for _, url := range []string{"https:///missing", "https://user@control.invalid", "https://control.invalid/#frag", "https://control.invalid/?token=x", "file:///tmp/control", "control.invalid"} {
		c := base
		c.ControlURL = url
		if c.validate() == nil {
			t.Errorf("accepted URL %q", url)
		}
	}
	for _, url := range []string{"https://headscale.example.com", "http://control.invalid:8080"} {
		c := base
		c.ControlURL = url
		if err := c.validate(); err != nil {
			t.Errorf("rejected URL %q: %v", url, err)
		}
	}
	c := base
	c.Dir = "relative"
	if c.validate() == nil {
		t.Error("accepted relative state directory")
	}
	c = base
	c.Tags = []string{"tag:fixture"}
	if c.validate() == nil {
		t.Error("accepted owner-only policy on tagged host")
	}
	c.AllowMembers = true
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	c.Tags = []string{"fixture"}
	if c.validate() == nil {
		t.Error("accepted missing tag prefix")
	}
}

func TestInvalidKeyFile(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ name, content string }{{"empty", "\n"}, {"two keys", "first\nsecond"}, {"space", "a b"}, {"control", "key\x00"}, {"non ASCII", "keyé"}, {"oversize", strings.Repeat("a", 8193)}} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readKey(path); err == nil {
			t.Errorf("accepted %s", tc.name)
		}
	}
	for _, path := range []string{dir, filepath.Join(dir, "missing")} {
		if _, err := readKey(path); err == nil {
			t.Errorf("accepted non-key path %s", path)
		}
	}
	if runtime.GOOS != "windows" {
		path := filepath.Join(dir, "exposed")
		if err := os.WriteFile(path, []byte("private"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := readKey(path); err == nil {
			t.Error("accepted readable key file")
		}
		state := filepath.Join(dir, "state")
		if err := os.Mkdir(state, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(state, 0755); err != nil {
			t.Fatal(err)
		}
		n, err := Open(Config{Dir: state, Hostname: "fixture", ControlURL: "http://127.0.0.1:1"}, io.Discard)
		if err == nil {
			n.Close()
			t.Fatal("accepted readable state directory")
		}
	}
}
