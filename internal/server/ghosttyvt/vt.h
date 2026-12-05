// C glue for package ghosttyvt. Each terminal owns one openrex_vt. Its
// callbacks run inside ghostty_terminal_vt_write on the calling thread and
// touch only this struct, so no Go code runs from C and C never holds Go
// memory after a call returns.
#ifndef OPENREX_GHOSTTYVT_H
#define OPENREX_GHOSTTYVT_H

#include <ghostty/vt.h>

enum { OPENREX_XTVERSION_MAX = 128 };

typedef struct {
	GhosttyTerminal term;
	// What Ghostty wrote back to the program since TakeReplies.
	uint8_t *replies;
	size_t replies_len, replies_cap;
	bool replies_failed;
	// What the XTVERSION, size and color scheme callbacks answer.
	uint8_t xtversion[OPENREX_XTVERSION_MAX];
	size_t xtversion_len;
	GhosttySizeReportSize size;
	bool light;
	// Created on first use.
	GhosttySelectionGesture gesture;
	GhosttyMouseEncoder mouse;
	GhosttyKeyEncoder key;
} openrex_vt;

// Each function returns a GhosttyResult and, when it is not
// GHOSTTY_SUCCESS, sets *fn to the name of the call that failed.
GhosttyResult openrex_vt_new(uint16_t cols, uint16_t rows, openrex_vt **out, const char **fn);
void openrex_vt_free(openrex_vt *vt);
GhosttyResult openrex_set_string(openrex_vt *vt, GhosttyTerminalOption option, const uint8_t *ptr, size_t len);
GhosttyResult openrex_format(GhosttyTerminal term, int emit, bool unwrap, bool trim, uint32_t extras,
	const GhosttySelection *selection, uint8_t **out, size_t *out_len, const char **fn);
GhosttyResult openrex_grid_ref(GhosttyTerminal term, uint16_t col, uint32_t row, GhosttyGridRef *out);
GhosttyResult openrex_gesture(openrex_vt *vt, int kind, uint16_t col, uint32_t row, double x, double y,
	uint64_t now, GhosttySelectionGestureGeometry geometry, GhosttySelection *out, const char **fn);
GhosttyResult openrex_encode_mouse(openrex_vt *vt, int action, int button, GhosttyMods mods, float x, float y,
	bool any_pressed, uint32_t width, uint32_t height, uint32_t cell_width, uint32_t cell_height,
	uint8_t *buf, size_t cap, size_t *written, const char **fn);
GhosttyResult openrex_encode_key(openrex_vt *vt, int action, int key, GhosttyMods mods, GhosttyMods consumed,
	bool composing, const uint8_t *text, size_t text_len, uint32_t unshifted,
	uint8_t *buf, size_t cap, size_t *written, const char **fn);

#endif
