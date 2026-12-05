package transport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/lockwo/openrex/internal/settings"
)

var sshCacheMu sync.Mutex

// The endpoint history belongs to the client, beside home.json. "hosts"
// remembers the last endpoint that answered for a host ID. SSH discovery
// only changes ssh_sockets, leaving that history and other fields intact.
func sshCachePath() string {
	dir, err := settings.Dir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "state", "host-endpoints.json")
}

func readSSHCache() (map[string]json.RawMessage, bool) {
	b, err := os.ReadFile(sshCachePath())
	if err != nil {
		return make(map[string]json.RawMessage), !os.IsNotExist(err)
	}
	var fields map[string]json.RawMessage
	var version struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(b, &fields) != nil || json.Unmarshal(b, &version) != nil {
		return make(map[string]json.RawMessage), false
	}
	if fields == nil {
		fields = make(map[string]json.RawMessage)
	}
	return fields, version.Version > 1
}

func cachedSSHSocket(dest string) string {
	sshCacheMu.Lock()
	defer sshCacheMu.Unlock()
	fields, newer := readSSHCache()
	if newer {
		return ""
	}
	var sockets map[string]string
	_ = json.Unmarshal(fields["ssh_sockets"], &sockets)
	p := sockets[dest]
	if !validSocket(p) {
		return ""
	}
	return p
}

func storeSSHSocket(dest, socket string) {
	updateSSHCache(func(fields map[string]json.RawMessage) bool {
		var sockets map[string]string
		_ = json.Unmarshal(fields["ssh_sockets"], &sockets)
		if sockets[dest] == socket {
			return false
		}
		if sockets == nil {
			sockets = make(map[string]string)
		}
		sockets[dest] = socket
		if len(fields["hosts"]) == 0 || string(fields["hosts"]) == "null" {
			fields["hosts"] = json.RawMessage("{}")
		}
		fields["ssh_sockets"], _ = json.Marshal(sockets)
		return true
	})
}

// RememberedEndpoint is the endpoint that last answered for a host ID, or
// "" when none is remembered.
func RememberedEndpoint(hostID string) string {
	sshCacheMu.Lock()
	defer sshCacheMu.Unlock()
	fields, newer := readSSHCache()
	if newer {
		return ""
	}
	var hosts map[string]string
	_ = json.Unmarshal(fields["hosts"], &hosts)
	return hosts[hostID]
}

// RememberEndpoint records the endpoint that answered for a host ID, so the
// next connection to the host tries it first.
func RememberEndpoint(hostID, endpoint string) {
	updateSSHCache(func(fields map[string]json.RawMessage) bool {
		var hosts map[string]string
		_ = json.Unmarshal(fields["hosts"], &hosts)
		if old, ok := hosts[hostID]; ok && old == endpoint {
			return false
		}
		if hosts == nil {
			hosts = make(map[string]string)
		}
		hosts[hostID] = endpoint
		fields["hosts"], _ = json.Marshal(hosts)
		return true
	})
}

// updateSSHCache rewrites the endpoint history when change reports that it
// changed the fields. A file from a newer client is left alone.
func updateSSHCache(change func(fields map[string]json.RawMessage) bool) {
	sshCacheMu.Lock()
	defer sshCacheMu.Unlock()
	fields, newer := readSSHCache()
	if newer || !change(fields) {
		return
	}
	fields["version"] = json.RawMessage("1")
	// Keep Rex's field order, including its two-space indentation and final
	// newline. Unknown fields survive writes by a newer or different client.
	order := []string{"version", "hosts", "ssh_sockets", "ssh_forward_refused", "ssh_stdio_hosts"}
	var extra []string
	for k := range fields {
		if !slices.Contains(order, k) {
			extra = append(extra, k)
		}
	}
	slices.Sort(extra)
	order = append(order, extra...)
	var raw bytes.Buffer
	raw.WriteByte('{')
	for _, k := range order {
		v, ok := fields[k]
		if !ok {
			continue
		}
		if raw.Len() > 1 {
			raw.WriteByte(',')
		}
		key, _ := json.Marshal(k)
		raw.Write(key)
		raw.WriteByte(':')
		raw.Write(v)
	}
	raw.WriteByte('}')
	var out bytes.Buffer
	if json.Indent(&out, raw.Bytes(), "", "  ") != nil {
		return
	}
	out.WriteByte('\n')
	p := sshCachePath()
	if p == "" || os.MkdirAll(filepath.Dir(p), 0700) != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".host-endpoints-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = f.Write(out.Bytes())
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		_ = os.Rename(f.Name(), p)
	}
}
