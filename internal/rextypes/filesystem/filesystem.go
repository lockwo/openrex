// Package filesystem mirrors the argument types of Rex's fs block methods.
package filesystem

import "github.com/lockwo/openrex/internal/rextypes/data"

// DownloadBeginReq is download_begin's arguments.
type DownloadBeginReq struct {
	Ref       data.Ref `json:"ref"`
	Paths     []string `json:"paths"`
	Recursive bool     `json:"recursive"`
}

// UploadBeginReq is upload_begin's arguments.
type UploadBeginReq struct {
	Ref     data.Ref `json:"ref"`
	Path    string   `json:"path"`
	Roots   int      `json:"roots"`
	Entries int      `json:"entries"`
	Size    int64    `json:"size"`
}
