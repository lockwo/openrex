// Package terminal mirrors the argument types of Rex's terminal block
// methods.
package terminal

import (
	"encoding/json"

	"github.com/lockwo/openrex/internal/rextypes/data"
)

// EnvVars is the shell flavor's env option: each variable's value as sent,
// a string, a number, or null or false to remove it, checked after the
// options decode.
type EnvVars map[string]json.RawMessage

// BlobReadReq is blob_read's arguments.
type BlobReadReq struct {
	ID       uint64 `json:"id"`
	Offset   int    `json:"offset"`
	MaxBytes int    `json:"max_bytes"`
}

// ClipboardReadReq is clipboard_read's arguments.
type ClipboardReadReq struct {
	ID       uint64 `json:"id"`
	Offset   int    `json:"offset"`
	MaxBytes int    `json:"max_bytes"`
}

// DownloadBeginReq is download_begin's arguments.
type DownloadBeginReq struct {
	Ref         data.Ref `json:"ref"`
	Path        string   `json:"path"`
	IfNoneMatch string   `json:"if_none_match"`
}

// FormatKind is a format's output kind: text, html or vt.
type FormatKind string

// FormatReq is format's arguments.
type FormatReq struct {
	Format               FormatKind `json:"format"`
	Trim                 bool       `json:"trim"`
	Unwrap               bool       `json:"unwrap"`
	ExtraCharsets        bool       `json:"extra_charsets"`
	ExtraCursor          bool       `json:"extra_cursor"`
	ExtraHyperlink       bool       `json:"extra_hyperlink"`
	ExtraKeyboard        bool       `json:"extra_keyboard"`
	ExtraKittyKeyboard   bool       `json:"extra_kitty_keyboard"`
	ExtraModes           bool       `json:"extra_modes"`
	ExtraPalette         bool       `json:"extra_palette"`
	ExtraProtection      bool       `json:"extra_protection"`
	ExtraPWD             bool       `json:"extra_pwd"`
	ExtraScrollingRegion bool       `json:"extra_scrolling_region"`
	ExtraStyle           bool       `json:"extra_style"`
	ExtraTabstops        bool       `json:"extra_tabstops"`
	MaxBytes             int        `json:"max_bytes"`
}

// ListDirReq is list_dir's arguments.
type ListDirReq struct {
	Path   string `json:"path"`
	Prefix string `json:"prefix"`
	Limit  int    `json:"limit"`
	Files  bool   `json:"files"`
}

// ResizeReq is resize's arguments.
type ResizeReq struct {
	Columns      uint32  `json:"columns"`
	Rows         uint32  `json:"rows"`
	CellWidthPx  *uint32 `json:"cell_width_px"`
	CellHeightPx *uint32 `json:"cell_height_px"`
}

// UploadBeginReq is upload_begin's arguments.
type UploadBeginReq struct {
	Ref   data.Ref `json:"ref"`
	Name  string   `json:"name"`
	Size  int64    `json:"size"`
	Batch string   `json:"batch"`
	Index int      `json:"index"`
	Count int      `json:"count"`
}

// WriteReq is write's arguments.
type WriteReq struct {
	Data string `json:"data"`
}

// The methods without arguments.
type (
	ClearReq                struct{}
	InputModeReq            struct{}
	ModesReq                struct{}
	PortsReq                struct{}
	ProcessReq              struct{}
	ProgramResumeRecordsReq struct{}
	ProgramStatusReq        struct{}
	PwdReq                  struct{}
	ResetReq                struct{}
	SizeReq                 struct{}
	TitleReq                struct{}
)
