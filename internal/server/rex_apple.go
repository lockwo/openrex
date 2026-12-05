package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/macos"
)

// UseInternalCommand names the executable that serves "openrex __internal",
// which reads macOS privacy decisions in a child process.
func (s *Server) UseInternalCommand(exe string) {
	s.mu.Lock()
	s.internalExe = exe
	s.mu.Unlock()
}

const fileAccessLimit = 256

type privacyService struct {
	Service string `json:"service"`
	Status  string `json:"status"`
}

type privacyStatusResult struct {
	Services        []privacyService `json:"services"`
	ResponsiblePath string           `json:"responsible_path,omitempty"`
}

type fileAccessResult struct {
	Path    string `json:"path"`
	Access  string `json:"access"`
	Message string `json:"message,omitempty"`
}

func (s *Server) rexApple(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	if err := localOnly(ctx, name); err != nil {
		return nil, err
	}
	switch name {
	case "server.apple.privacy_status":
		if err := rexNetapiStruct(name, raw, &apitypes.ServerApplePrivacyStatusInput{}); err != nil {
			return nil, err
		}
		return s.privacyStatus(ctx), nil
	default:
		var in apitypes.ServerAppleGrantFileAccessInput
		if err := rexNetapiStruct(name, raw, &in); err != nil {
			return nil, err
		}
		if len(in.Files) > fileAccessLimit {
			return nil, &fault{400, fmt.Sprintf("%s names %d files, more than the %d it accepts", name, len(in.Files), fileAccessLimit)}
		}
		out := make([]fileAccessResult, len(in.Files))
		for i, f := range in.Files {
			out[i] = grantFileAccess(f)
		}
		return map[string][]fileAccessResult{"files": out}, nil
	}
}

// privacyStatus lists the decisions every program the server runs gets. A
// server that isn't on macOS lists none.
func (s *Server) privacyStatus(ctx context.Context) privacyStatusResult {
	if runtime.GOOS != "darwin" {
		return privacyStatusResult{Services: []privacyService{}}
	}
	s.mu.RLock()
	exe := s.internalExe
	s.mu.RUnlock()
	statuses := macos.PreflightInChild(ctx, exe)
	res := privacyStatusResult{Services: make([]privacyService, len(statuses)), ResponsiblePath: macos.ResponsiblePath()}
	for i, st := range statuses {
		res.Services[i] = privacyService{macos.Services[i].Name, st}
	}
	return res
}

// grantFileAccess lets the server read a file a Mac app was given. The token
// is used only when the server can't already open the file.
func grantFileAccess(f apitypes.FileAccessRequest) fileAccessResult {
	res := fileAccessResult{Path: f.Path, Access: "denied"}
	if !filepath.IsAbs(f.Path) {
		res.Message = "the path is not absolute"
		return res
	}
	err := canRead(f.Path)
	if err == nil {
		res.Access = "readable"
		return res
	}
	if f.Token == "" {
		res.Message = err.Error() + ", and the request has no token"
		return res
	}
	if err := macos.ConsumeToken(f.Token); err != nil {
		res.Message = err.Error()
		return res
	}
	if err := canRead(f.Path); err != nil {
		res.Message = err.Error()
		return res
	}
	res.Access = "granted"
	return res
}

func canRead(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return f.Close()
}
