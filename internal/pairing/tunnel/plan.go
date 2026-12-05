package tunnel

import (
	"slices"

	"github.com/lockwo/openrex/internal/pairing/relaylist"
)

// wantRelays is how many relays a tunnel waits on, so that a device can
// reach it when one of them is down.
const wantRelays = 2

// A picker chooses one of the candidate relays, usually the nearest, and
// returns its number, or 0 to choose none.
type picker func(candidates []relaylist.Relay) int

// planRelays decides which relays the tunnel waits on. A relay that stops
// being active is replaced by another active one, and kept in Previous
// until it is retired. The tunnel waits on up to wantRelays relays,
// chosen by pick. It reports whether the plan changed.
func planRelays(s state, list relaylist.List, pick picker) (state, bool) {
	next := s
	next.Relays = slices.Clone(s.Relays)
	next.Previous = slices.Clone(s.Previous)
	candidates := func() []relaylist.Relay {
		var c []relaylist.Relay
		for _, r := range list.Relays {
			if r.State == relaylist.Active && !slices.Contains(next.Relays, r.ID) && !slices.Contains(next.Previous, r.ID) {
				c = append(c, r)
			}
		}
		return c
	}
	choose := func() int {
		if c := candidates(); len(c) > 0 {
			return pick(c)
		}
		return 0
	}
	for i := 0; i < len(next.Relays); i++ {
		r, ok := list.Relay(next.Relays[i])
		if !ok || r.State == relaylist.Active {
			continue
		}
		id := choose()
		if id == 0 {
			if r.State == relaylist.Retired && len(next.Relays) > 1 {
				next.Relays = slices.Delete(next.Relays, i, i+1)
				i--
			}
			continue
		}
		next.Relays[i] = id
		if r.State != relaylist.Retired {
			next.Previous = append(next.Previous, r.ID)
		}
	}
	for len(next.Relays) < wantRelays {
		id := choose()
		if id == 0 {
			break
		}
		next.Relays = append(next.Relays, id)
	}
	next.Previous = slices.DeleteFunc(next.Previous, func(id int) bool {
		r, ok := list.Relay(id)
		return !ok || r.State == relaylist.Retired
	})
	if len(next.Previous) == 0 {
		next.Previous = nil
	}
	return next, !next.equal(s)
}
