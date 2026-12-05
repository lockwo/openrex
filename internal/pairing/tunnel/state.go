package tunnel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

// StateFile is the name of the tunnel's state in the pairing directory.
const StateFile = "tunnel.json"

// state is what the tunnel keeps across restarts: its keys, the relays its
// address names and the relays it left, which it keeps serving until they
// are retired so that devices that haven't heard of the move can still
// reach it.
type state struct {
	Key          key.NodePrivate      `json:"key"`
	PresharedKey tailcat.PresharedKey `json:"preshared_key"`
	Relays       []int                `json:"relays"`
	Previous     []int                `json:"previous,omitempty"`
}

func newState() state {
	return state{Key: key.NewNode(), PresharedKey: tailcat.NewPresharedKey()}
}

func (s state) equal(o state) bool {
	return s.Key.Equal(o.Key) && s.PresharedKey.Equal(o.PresharedKey) && slices.Equal(s.Relays, o.Relays) && slices.Equal(s.Previous, o.Previous)
}

// readState reads the state in path. It reports fs.ErrNotExist when there is
// none.
func readState(path string) (state, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return state{}, err
		}
		return state{}, fmt.Errorf("reading tunnel state: %w", err)
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return state{}, fmt.Errorf("tunnel state %s is not valid (it may have been written by a different version of OpenRex)", path)
	}
	if s.Key.IsZero() || s.PresharedKey.IsZero() {
		return state{}, fmt.Errorf("tunnel state %s has no key (it may have been written by a different version of OpenRex)", path)
	}
	if !validRelayIDs(s.Relays) || !validRelayIDs(s.Previous) {
		return state{}, fmt.Errorf("tunnel state %s is not valid (it may have been written by a different version of OpenRex)", path)
	}
	return s, nil
}

func validRelayIDs(ids []int) bool {
	for i, id := range ids {
		if id <= 0 || id > 0xffff || slices.Contains(ids[:i], id) {
			return false
		}
	}
	return true
}

// writeState replaces the state in path.
func writeState(path string, s state) error {
	if s.Relays == nil {
		s.Relays = []int{}
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("saving tunnel state: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("saving tunnel state: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("saving tunnel state: %w", err)
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return fmt.Errorf("saving tunnel state: %w", err)
	}
	return nil
}
