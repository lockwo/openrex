// Package tunnel mirrors the argument types of Rex's tunnel block methods.
package tunnel

// InfoReq is info's arguments.
type InfoReq struct{}

// ListenOptions are the options of a com.superlogical.tunnel.listen block.
type ListenOptions struct {
	Address      string `json:"address"`
	Port         uint16 `json:"port"`
	Path         string `json:"path"`
	SSHAgent     bool   `json:"ssh_agent"`
	ClientTarget string `json:"client_target"`
}

// DialOptions are the options of a com.superlogical.tunnel.dial block.
type DialOptions struct {
	Host          string `json:"host"`
	Port          uint16 `json:"port"`
	Path          string `json:"path"`
	ClientAddress string `json:"client_address"`
}
