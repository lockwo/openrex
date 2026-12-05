package tunnel

import (
	"encoding/base64"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lockwo/openrex/internal/pairing/relaylist"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

// rexAddress is the a= of a link from Rex 1.0.1. Its server private key,
// from the reference's tunnel.json, derives its discovery key.
const (
	rexAddress = "rxAQEg-l1UeC48Uk1vUCZyXfaRzDc__sUZ1eBbLQdQFWVu2X0CIJxtCxNLwVhVIkFnM3GWMLYbe-R2LNaJOI5C3uyimhNcAyA5KGetTAIPdTO9ipGrbgtGTnb-FijZkIy56DTS9jZ-XQQEA4UDhg"
	rexKey     = "privkey:c8881d057dc1526793015db56b48ff671ff918d3bc39b885c723e25b32f2b142"
	rexPSK     = "psk:392867ad4c020f7533bd8a91ab6e0b464e76fe1628d9908cb9e834d2f6367e5d"
)

func TestRexAddress(t *testing.T) {
	var priv key.NodePrivate
	var psk tailcat.PresharedKey
	if err := priv.UnmarshalText([]byte(rexKey)); err != nil {
		t.Fatal(err)
	}
	if err := psk.UnmarshalText([]byte(rexPSK)); err != nil {
		t.Fatal(err)
	}
	a := Address{Server: priv.Public(), Disco: tailcat.DiscoPublicForNode(priv).DiscoPublic, PresharedKey: psk, Relays: []int{901, 902}}
	if got := a.String(); got != rexAddress {
		t.Errorf("encoded\n%s\nwant\n%s", got, rexAddress)
	}
	parsed, err := ParseAddress(rexAddress)
	if err != nil || parsed.Server != a.Server || parsed.Disco != a.Disco || !parsed.PresharedKey.Equal(psk) || !slices.Equal(parsed.Relays, a.Relays) {
		t.Errorf("parsed %+v %v", parsed, err)
	}
}

func TestBadAddresses(t *testing.T) {
	good, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(rexAddress, "rx"))
	enc := func(b []byte) string { return "rx" + base64.RawURLEncoding.EncodeToString(b) }
	without := func(field byte) []byte {
		out := []byte{good[0]}
		for b := good[1:]; len(b) > 0; b = b[2+int(b[1]):] {
			if b[0] != field {
				out = append(out, b[:2+int(b[1])]...)
			}
		}
		return out
	}
	for in, want := range map[string]string{
		"tc" + rexAddress[2:]:               `it doesn't start with "rx"`,
		"rx!!":                              "it is not base64url",
		"rx":                                "it is empty",
		enc(append([]byte{2}, good[1:]...)): "(version 2)",
		enc(good[:len(good)-3]):             "it is cut short",
		enc(without(fieldServer)):           "it has no server key",
		enc(without(fieldDisco)):            "it has no discovery key",
		enc(without(fieldPSK)):              "it has no pre-shared key",
		enc(without(fieldRelays)):           "it names no relay",
		enc(append(without(fieldRelays), fieldRelays, 2, 0, 0)): "relay number 0 is out of range",
	} {
		if _, err := ParseAddress(in); !errors.Is(err, ErrAddress) || !strings.Contains(err.Error(), want) {
			t.Errorf("%.20q: %v, want %q", in, err, want)
		}
	}
}

func TestPlanRelays(t *testing.T) {
	list := relaylist.List{Relays: []relaylist.Relay{
		{ID: 901, Host: "a", State: relaylist.Active},
		{ID: 902, Host: "b", State: relaylist.Active},
		{ID: 903, Host: "c", State: relaylist.Active},
		{ID: 904, Host: "d", State: "draining"},
		{ID: 905, Host: "e", State: relaylist.Retired},
	}}
	// The picker prefers the highest number, so the plans show its hand.
	pick := func(c []relaylist.Relay) int {
		return slices.MaxFunc(c, func(a, b relaylist.Relay) int { return a.ID - b.ID }).ID
	}
	for _, tt := range []struct {
		name               string
		relays, previous   []int
		want, wantPrevious []int
		changed            bool
	}{
		{"new", nil, nil, []int{903, 902}, nil, true},
		{"kept", []int{901, 902}, nil, []int{901, 902}, nil, false},
		{"draining is replaced and kept", []int{904, 901}, nil, []int{903, 901}, []int{904}, true},
		{"retired is replaced and dropped", []int{905, 901}, nil, []int{903, 901}, nil, true},
		{"one is topped up", []int{901}, nil, []int{901, 903}, nil, true},
		{"an unlisted relay stays", []int{999, 901}, nil, []int{999, 901}, nil, false},
		{"previous that retired is dropped", []int{901, 902}, []int{905, 904}, []int{901, 902}, []int{904}, true},
	} {
		got, changed := planRelays(state{Relays: tt.relays, Previous: tt.previous}, list, pick)
		if !slices.Equal(got.Relays, tt.want) || !slices.Equal(got.Previous, tt.wantPrevious) || changed != tt.changed {
			t.Errorf("%s: %v %v %v, want %v %v %v", tt.name, got.Relays, got.Previous, changed, tt.want, tt.wantPrevious, tt.changed)
		}
	}
}

func TestState(t *testing.T) {
	path := filepath.Join(t.TempDir(), StateFile)
	s := newState()
	s.Relays = []int{901, 902}
	if err := writeState(path, s); err != nil {
		t.Fatal(err)
	}
	got, err := readState(path)
	if err != nil || !got.equal(s) {
		t.Errorf("read back %+v %v", got, err)
	}
}
