package loginserver

import (
	"log/slog"

	"github.com/lockwo/openrex/internal/endpoint"
)

// defaultPAMService names the PAM policy the packages install.
const defaultPAMService = "rex-login-server"

// Options are the flags of "login-server".
type Options struct {
	Listen           endpoint.Endpoint // the root-only Unix socket
	ExtraListen      []endpoint.Endpoint
	TailscaledSocket string
	Accounts         string
	RuntimeRoot      string
	PAM              bool
	PAMService       string
	Log              *slog.Logger
}
