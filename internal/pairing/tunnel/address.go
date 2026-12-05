// Package tunnel runs the server end of Rex's pairing tunnel: a WireGuard
// tunnel relayed through DERP, the same tailcat tunnel the stock Rex app
// dials. A server keeps one node key for good, so the address a link gives
// keeps working across restarts.
package tunnel

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/tailscale/tailcat"
	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// An Address is what a device needs to reach a server's tunnel: the
// server's node and discovery keys, the WireGuard pre-shared key and the
// relays the server waits on. Its text form, the a= of a pairing link, is
// "rx" and the base64url of a version byte followed by numbered fields,
// each a field number, a length and the value.
type Address struct {
	Server       key.NodePublic
	Disco        key.DiscoPublic
	PresharedKey tailcat.PresharedKey
	Relays       []int
}

const (
	addressPrefix  = "rx"
	addressVersion = 1

	fieldServer = 1
	fieldDisco  = 2
	fieldPSK    = 3
	fieldRelays = 4
)

// ErrAddress is the error every malformed address wraps.
var ErrAddress = errors.New("the pairing address is not valid")

func (a Address) validate() error {
	switch {
	case a.Server.IsZero():
		return fmt.Errorf("%w: it has no server key", ErrAddress)
	case a.Disco.IsZero():
		return fmt.Errorf("%w: it has no discovery key", ErrAddress)
	case a.PresharedKey.IsZero():
		return fmt.Errorf("%w: it has no pre-shared key", ErrAddress)
	case len(a.Relays) == 0:
		return fmt.Errorf("%w: it names no relay", ErrAddress)
	}
	for _, r := range a.Relays {
		if r <= 0 || r > 0xffff {
			return fmt.Errorf("%w: relay number %d is out of range", ErrAddress, r)
		}
	}
	return nil
}

// Encode returns the address's binary form.
func (a Address) Encode() ([]byte, error) {
	if err := a.validate(); err != nil {
		return nil, err
	}
	b := []byte{addressVersion}
	field := func(n byte, v []byte) { b = append(append(b, n, byte(len(v))), v...) }
	field(fieldServer, a.Server.AppendTo(nil))
	field(fieldDisco, a.Disco.AppendTo(nil))
	field(fieldPSK, a.PresharedKey[:])
	relays := make([]byte, 0, 2*len(a.Relays))
	for _, r := range a.Relays {
		relays = binary.BigEndian.AppendUint16(relays, uint16(r))
	}
	field(fieldRelays, relays)
	return b, nil
}

// MarshalText returns the address's text form.
func (a Address) MarshalText() ([]byte, error) {
	b, err := a.Encode()
	if err != nil {
		return nil, err
	}
	return []byte(addressPrefix + base64.RawURLEncoding.EncodeToString(b)), nil
}

// UnmarshalText reads the address's text form.
func (a *Address) UnmarshalText(text []byte) error {
	v, err := ParseAddress(string(text))
	if err != nil {
		return err
	}
	*a = v
	return nil
}

// String returns the text form, or "" for an address that isn't complete.
func (a Address) String() string {
	t, err := a.MarshalText()
	if err != nil {
		return ""
	}
	return string(t)
}

// ParseAddress reads an address's text form.
func ParseAddress(s string) (Address, error) {
	rest, ok := strings.CutPrefix(s, addressPrefix)
	if !ok {
		return Address{}, fmt.Errorf("%w: it doesn't start with %q", ErrAddress, addressPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return Address{}, fmt.Errorf("%w: it is not base64url", ErrAddress)
	}
	return decodeAddress(b)
}

func decodeAddress(b []byte) (Address, error) {
	if len(b) == 0 {
		return Address{}, fmt.Errorf("%w: it is empty", ErrAddress)
	}
	if b[0] != addressVersion {
		return Address{}, fmt.Errorf("%w (version %d)", ErrAddress, b[0])
	}
	var a Address
	for b = b[1:]; len(b) > 0; {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return Address{}, fmt.Errorf("%w: it is cut short", ErrAddress)
		}
		n, v := b[0], b[2:2+int(b[1])]
		b = b[2+len(v):]
		switch n {
		case fieldServer, fieldDisco, fieldPSK:
			if len(v) != 32 {
				return Address{}, fmt.Errorf("%w (field %d)", ErrAddress, n)
			}
			switch n {
			case fieldServer:
				a.Server = key.NodePublicFromRaw32(mem.B(v))
			case fieldDisco:
				a.Disco = key.DiscoPublicFromRaw32(mem.B(v))
			default:
				copy(a.PresharedKey[:], v)
			}
		case fieldRelays:
			if len(v)%2 != 0 {
				return Address{}, fmt.Errorf("%w (field %d)", ErrAddress, n)
			}
			for i := 0; i < len(v); i += 2 {
				a.Relays = append(a.Relays, int(binary.BigEndian.Uint16(v[i:])))
			}
		}
	}
	if err := a.validate(); err != nil {
		return Address{}, err
	}
	return a, nil
}

// ConnInfo is how a tailcat client reaches the server through one relay.
// A client given several regions sends its meow through one it picks at
// random and its WireGuard packets through another, also at random, so
// half the time the server admits it on one relay while its traffic goes
// to the other, where the server doesn't know it. A device tries the
// address's relays one at a time instead.
func (a Address) ConnInfo(region *tailcfg.DERPRegion) tailcat.ConnInfo {
	return tailcat.ConnInfo{
		ServerPublic:      tailcat.NodePublic{NodePublic: a.Server},
		ServerDiscoPublic: tailcat.DiscoPublic{DiscoPublic: a.Disco},
		PresharedKey:      a.PresharedKey,
		Region:            []*tailcfg.DERPRegion{region},
	}
}
