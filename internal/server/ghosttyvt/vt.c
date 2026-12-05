#include <stdlib.h>
#include <string.h>

#include "vt.h"

// Rex 1.0.1's terminals (term.(*Terminal).newEmulator) keep 64 MiB of
// scrollback and track up to 64 KiB of an unfinished VT sequence.
enum { MAX_SCROLLBACK = 64 << 20, CONTINUATION_MAX = 64 << 10 };

static void on_write_pty(GhosttyTerminal term, void *userdata, const uint8_t *data, size_t len) {
	openrex_vt *vt = userdata;
	(void)term;
	if (vt->replies_failed || len == 0) {
		return;
	}
	if (len > vt->replies_cap - vt->replies_len) {
		size_t cap = vt->replies_cap ? vt->replies_cap : 256;
		while (len > cap - vt->replies_len) {
			if (cap > SIZE_MAX / 2) {
				vt->replies_failed = true;
				return;
			}
			cap *= 2;
		}
		uint8_t *p = realloc(vt->replies, cap);
		if (p == NULL) {
			vt->replies_failed = true;
			return;
		}
		vt->replies = p;
		vt->replies_cap = cap;
	}
	memcpy(vt->replies + vt->replies_len, data, len);
	vt->replies_len += len;
}

// An empty string makes Ghostty answer with its own name.
static GhosttyString on_xtversion(GhosttyTerminal term, void *userdata) {
	openrex_vt *vt = userdata;
	(void)term;
	return (GhosttyString){.ptr = vt->xtversion, .len = vt->xtversion_len};
}

static bool on_size(GhosttyTerminal term, void *userdata, GhosttySizeReportSize *out) {
	openrex_vt *vt = userdata;
	(void)term;
	*out = vt->size;
	return true;
}

static bool on_color_scheme(GhosttyTerminal term, void *userdata, GhosttyColorScheme *out) {
	openrex_vt *vt = userdata;
	(void)term;
	*out = vt->light ? GHOSTTY_COLOR_SCHEME_LIGHT : GHOSTTY_COLOR_SCHEME_DARK;
	return true;
}

// Set so Ghostty answers the protocol's query. The server reads the
// reports from the output.
static void on_program_status(GhosttyTerminal term, void *userdata, const GhosttyTerminalProgramStatus *report) {
	(void)term;
	(void)userdata;
	(void)report;
}

#define CHECK(call, name)            \
	do {                             \
		r = (call);                  \
		if (r != GHOSTTY_SUCCESS) {  \
			*fn = (name);            \
			goto done;               \
		}                            \
	} while (0)

GhosttyResult openrex_vt_new(uint16_t cols, uint16_t rows, openrex_vt **out, const char **fn) {
	GhosttyResult r;
	openrex_vt *vt = calloc(1, sizeof(*vt));
	if (vt == NULL) {
		*fn = "calloc";
		return GHOSTTY_OUT_OF_MEMORY;
	}
	vt->size.rows = rows;
	vt->size.columns = cols;
	CHECK(ghostty_terminal_new(NULL, &vt->term, cols, rows), "ghostty_terminal_new");
	size_t max_scrollback = MAX_SCROLLBACK, continuation = CONTINUATION_MAX;
	CHECK(ghostty_terminal_set(vt->term, GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES, &max_scrollback), "ghostty_terminal_set");
	CHECK(ghostty_terminal_set(vt->term, GHOSTTY_TERMINAL_OPT_CONTINUATION_MAX_BYTES, &continuation), "ghostty_terminal_set");
	CHECK(ghostty_terminal_set(vt->term, GHOSTTY_TERMINAL_OPT_WRITE_PTY, (const void *)on_write_pty), "ghostty_terminal_set");
	CHECK(ghostty_terminal_set(vt->term, GHOSTTY_TERMINAL_OPT_XTVERSION, (const void *)on_xtversion), "ghostty_terminal_set");
	CHECK(ghostty_terminal_set(vt->term, GHOSTTY_TERMINAL_OPT_SIZE, (const void *)on_size), "ghostty_terminal_set");
	CHECK(ghostty_terminal_set(vt->term, GHOSTTY_TERMINAL_OPT_COLOR_SCHEME, (const void *)on_color_scheme), "ghostty_terminal_set");
	CHECK(ghostty_terminal_set(vt->term, GHOSTTY_TERMINAL_OPT_PROGRAM_STATUS, (const void *)on_program_status), "ghostty_terminal_set");
	CHECK(ghostty_terminal_set(vt->term, GHOSTTY_TERMINAL_OPT_USERDATA, vt), "ghostty_terminal_set");
done:
	if (r != GHOSTTY_SUCCESS) {
		openrex_vt_free(vt);
		vt = NULL;
	}
	*out = vt;
	return r;
}

void openrex_vt_free(openrex_vt *vt) {
	ghostty_selection_gesture_free(vt->gesture, vt->term);
	ghostty_mouse_encoder_free(vt->mouse);
	ghostty_key_encoder_free(vt->key);
	ghostty_terminal_free(vt->term);
	free(vt->replies);
	free(vt);
}

GhosttyResult openrex_set_string(openrex_vt *vt, GhosttyTerminalOption option, const uint8_t *ptr, size_t len) {
	GhosttyString s = {.ptr = ptr, .len = len};
	return ghostty_terminal_set(vt->term, option, &s);
}

GhosttyResult openrex_format(GhosttyTerminal term, int emit, bool unwrap, bool trim, uint32_t extras,
	const GhosttySelection *selection, uint8_t **out, size_t *out_len, const char **fn) {
	GhosttyResult r;
	GhosttyFormatter f = NULL;
	CHECK(ghostty_formatter_terminal_new(NULL, &f, term), "ghostty_formatter_terminal_new");
	GhosttyFormatterFormat format = (GhosttyFormatterFormat)emit;
	GhosttyFormatterExtras x = extras;
	CHECK(ghostty_formatter_set(f, GHOSTTY_FORMATTER_OPT_EMIT, &format), "ghostty_formatter_set");
	CHECK(ghostty_formatter_set(f, GHOSTTY_FORMATTER_OPT_UNWRAP, &unwrap), "ghostty_formatter_set");
	CHECK(ghostty_formatter_set(f, GHOSTTY_FORMATTER_OPT_TRIM, &trim), "ghostty_formatter_set");
	CHECK(ghostty_formatter_set(f, GHOSTTY_FORMATTER_OPT_EXTRAS, &x), "ghostty_formatter_set");
	if (selection != NULL) {
		CHECK(ghostty_formatter_set(f, GHOSTTY_FORMATTER_OPT_SELECTION, selection), "ghostty_formatter_set");
	}
	CHECK(ghostty_formatter_format_alloc(f, NULL, out, out_len), "ghostty_formatter_format_alloc");
done:
	ghostty_formatter_free(f);
	return r;
}

GhosttyResult openrex_grid_ref(GhosttyTerminal term, uint16_t col, uint32_t row, GhosttyGridRef *out) {
	GhosttyPoint point = {.tag = GHOSTTY_POINT_TAG_VIEWPORT, .value = {.coordinate = {.x = col, .y = row}}};
	return ghostty_terminal_grid_ref(term, point, out);
}

GhosttyResult openrex_gesture(openrex_vt *vt, int kind, uint16_t col, uint32_t row, double x, double y,
	uint64_t now, GhosttySelectionGestureGeometry geometry, GhosttySelection *out, const char **fn) {
	GhosttyResult r;
	GhosttySelectionGestureEvent ev = NULL;
	if (vt->gesture == NULL) {
		CHECK(ghostty_selection_gesture_new(NULL, &vt->gesture), "ghostty_selection_gesture_new");
	}
	CHECK(ghostty_selection_gesture_event_new(NULL, &ev, (GhosttySelectionGestureEventType)kind), "ghostty_selection_gesture_event_new");
	GhosttyGridRef ref;
	CHECK(openrex_grid_ref(vt->term, col, row, &ref), "ghostty_terminal_grid_ref");
	const char *set = "ghostty_selection_gesture_event_set";
	CHECK(ghostty_selection_gesture_event_set(ev, GHOSTTY_SELECTION_GESTURE_EVENT_OPT_REF, &ref), set);
	if (kind != GHOSTTY_SELECTION_GESTURE_EVENT_TYPE_RELEASE) {
		GhosttySurfacePosition position = {.x = x, .y = y};
		CHECK(ghostty_selection_gesture_event_set(ev, GHOSTTY_SELECTION_GESTURE_EVENT_OPT_POSITION, &position), set);
	}
	if (kind == GHOSTTY_SELECTION_GESTURE_EVENT_TYPE_PRESS) {
		uint64_t interval = 500000000;
		double distance = 0;
		// Cell, word and line selection for one, two and three clicks.
		GhosttySelectionGestureBehaviors behaviors = {
			.single_click = GHOSTTY_SELECTION_GESTURE_BEHAVIOR_CELL,
			.double_click = GHOSTTY_SELECTION_GESTURE_BEHAVIOR_WORD,
			.triple_click = GHOSTTY_SELECTION_GESTURE_BEHAVIOR_LINE,
		};
		CHECK(ghostty_selection_gesture_event_set(ev, GHOSTTY_SELECTION_GESTURE_EVENT_OPT_TIME_NS, &now), set);
		CHECK(ghostty_selection_gesture_event_set(ev, GHOSTTY_SELECTION_GESTURE_EVENT_OPT_REPEAT_INTERVAL_NS, &interval), set);
		CHECK(ghostty_selection_gesture_event_set(ev, GHOSTTY_SELECTION_GESTURE_EVENT_OPT_REPEAT_DISTANCE, &distance), set);
		CHECK(ghostty_selection_gesture_event_set(ev, GHOSTTY_SELECTION_GESTURE_EVENT_OPT_BEHAVIORS, &behaviors), set);
	}
	if (kind == GHOSTTY_SELECTION_GESTURE_EVENT_TYPE_DRAG) {
		bool rectangle = false;
		CHECK(ghostty_selection_gesture_event_set(ev, GHOSTTY_SELECTION_GESTURE_EVENT_OPT_GEOMETRY, &geometry), set);
		CHECK(ghostty_selection_gesture_event_set(ev, GHOSTTY_SELECTION_GESTURE_EVENT_OPT_RECTANGLE, &rectangle), set);
	}
	// GHOSTTY_NO_VALUE means the gesture selects nothing.
	r = ghostty_selection_gesture_event(vt->gesture, vt->term, ev, out);
	if (r != GHOSTTY_SUCCESS) {
		*fn = "ghostty_selection_gesture_event";
	}
done:
	ghostty_selection_gesture_event_free(ev);
	return r;
}

GhosttyResult openrex_encode_mouse(openrex_vt *vt, int action, int button, GhosttyMods mods, float x, float y,
	bool any_pressed, uint32_t width, uint32_t height, uint32_t cell_width, uint32_t cell_height,
	uint8_t *buf, size_t cap, size_t *written, const char **fn) {
	GhosttyResult r;
	GhosttyMouseEvent ev = NULL;
	const char *set = "ghostty_mouse_encoder_set";
	if (vt->mouse == NULL) {
		CHECK(ghostty_mouse_encoder_new(NULL, &vt->mouse), "ghostty_mouse_encoder_new");
		bool track = true;
		CHECK(ghostty_mouse_encoder_set(vt->mouse, GHOSTTY_MOUSE_ENCODER_OPT_TRACK_LAST_CELL, &track), set);
	}
	CHECK(ghostty_mouse_encoder_set_from_terminal(vt->mouse, vt->term), "ghostty_mouse_encoder_set_from_terminal");
	GhosttyMouseEncoderSize size = {
		.size = sizeof(GhosttyMouseEncoderSize),
		.screen_width = width,
		.screen_height = height,
		.cell_width = cell_width,
		.cell_height = cell_height,
	};
	CHECK(ghostty_mouse_encoder_set(vt->mouse, GHOSTTY_MOUSE_ENCODER_OPT_SIZE, &size), set);
	CHECK(ghostty_mouse_encoder_set(vt->mouse, GHOSTTY_MOUSE_ENCODER_OPT_ANY_BUTTON_PRESSED, &any_pressed), set);
	CHECK(ghostty_mouse_event_new(NULL, &ev), "ghostty_mouse_event_new");
	CHECK(ghostty_mouse_event_set_action(ev, (GhosttyMouseAction)action), "ghostty_mouse_event_set_action");
	if (button != 0) {
		CHECK(ghostty_mouse_event_set_button(ev, (GhosttyMouseButton)button), "ghostty_mouse_event_set_button");
	} else {
		CHECK(ghostty_mouse_event_clear_button(ev), "ghostty_mouse_event_clear_button");
	}
	CHECK(ghostty_mouse_event_set_mods(ev, mods), "ghostty_mouse_event_set_mods");
	CHECK(ghostty_mouse_event_set_position(ev, (GhosttyMousePosition){.x = x, .y = y}), "ghostty_mouse_event_set_position");
	CHECK(ghostty_mouse_encoder_encode(vt->mouse, ev, buf, cap, written), "ghostty_mouse_encoder_encode");
done:
	ghostty_mouse_event_free(ev);
	return r;
}

GhosttyResult openrex_encode_key(openrex_vt *vt, int action, int key, GhosttyMods mods, GhosttyMods consumed,
	bool composing, const uint8_t *text, size_t text_len, uint32_t unshifted,
	uint8_t *buf, size_t cap, size_t *written, const char **fn) {
	GhosttyResult r;
	GhosttyKeyEvent ev = NULL;
	if (vt->key == NULL) {
		CHECK(ghostty_key_encoder_new(NULL, &vt->key), "ghostty_key_encoder_new");
	}
	CHECK(ghostty_key_encoder_set_from_terminal(vt->key, vt->term), "ghostty_key_encoder_set_from_terminal");
	// Rex (terminal.(*Block).handleKey) then treats macOS's option key as
	// alt. Only macOS builds of Ghostty read the setting.
	GhosttyOptionAsAlt option_as_alt = GHOSTTY_OPTION_AS_ALT_TRUE;
	CHECK(ghostty_key_encoder_set(vt->key, GHOSTTY_KEY_ENCODER_OPT_MACOS_OPTION_AS_ALT, &option_as_alt), "ghostty_key_encoder_set");
	CHECK(ghostty_key_event_new(NULL, &ev), "ghostty_key_event_new");
	CHECK(ghostty_key_event_set_action(ev, (GhosttyKeyAction)action), "ghostty_key_event_set_action");
	CHECK(ghostty_key_event_set_key(ev, (GhosttyKey)key), "ghostty_key_event_set_key");
	CHECK(ghostty_key_event_set_mods(ev, mods), "ghostty_key_event_set_mods");
	CHECK(ghostty_key_event_set_consumed_mods(ev, consumed), "ghostty_key_event_set_consumed_mods");
	CHECK(ghostty_key_event_set_composing(ev, composing), "ghostty_key_event_set_composing");
	CHECK(ghostty_key_event_set_utf8(ev, (GhosttyString){.ptr = text, .len = text_len}), "ghostty_key_event_set_utf8");
	CHECK(ghostty_key_event_set_unshifted_codepoint(ev, unshifted), "ghostty_key_event_set_unshifted_codepoint");
	CHECK(ghostty_key_encoder_encode(vt->key, ev, buf, cap, written), "ghostty_key_encoder_encode");
done:
	ghostty_key_event_free(ev);
	return r;
}
