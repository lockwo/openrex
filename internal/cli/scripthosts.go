package cli

import (
	"context"
	"time"

	"github.com/lockwo/openrex/internal/transport"
)

// HostLabels lists the labels of the hosts this device knows, for a rex do
// script's rex.servers. A host directory that cannot be read lists none.
func HostLabels() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d, err := openHosts(ctx, directoryOptions{lookup: true})
	if err != nil {
		return nil
	}
	defer d.close()
	labels := make([]string, 0, len(d.entries))
	for _, e := range d.entries {
		labels = append(labels, e.rec.Label)
	}
	return labels
}

// HostServer finds the host labeled label for a rex do script's
// rex.server. reach connects to it when the script first calls it.
func HostServer(label string) (reach func() (*transport.Server, func(context.Context, *transport.ClientInfo, string) (*transport.Control, error), error), ok bool) {
	r := knownHost(label)
	if r == nil {
		return nil, false
	}
	return func() (*transport.Server, func(context.Context, *transport.ClientInfo, string) (*transport.Control, error), error) {
		s, err := reachHost(r)
		if err != nil {
			return nil, nil, err
		}
		c := &client{srv: s, info: cliInfo()}
		return c.srv, c.open, nil
	}, true
}
