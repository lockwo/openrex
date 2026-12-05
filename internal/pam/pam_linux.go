//go:build linux && cgo

package pam

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

// The declarations Linux-PAM's headers would give, so that building needs
// no libpam development package.
struct pam_message { int msg_style; const char *msg; };
struct pam_response { char *resp; int resp_retcode; };
struct pam_conv {
	int (*conv)(int, const struct pam_message **, struct pam_response **, void *);
	void *appdata_ptr;
};
typedef struct pam_handle pam_handle_t;

enum { REX_PAM_PROMPT_ECHO_OFF = 1, REX_PAM_PROMPT_ECHO_ON = 2, REX_PAM_ERROR_MSG = 3, REX_PAM_TEXT_INFO = 4 };
enum { REX_PAM_SUCCESS = 0, REX_PAM_BUF_ERR = 5, REX_PAM_CONV_ERR = 19 };

static void *rex_pam_lib;
static int (*p_start)(const char *, const char *, const struct pam_conv *, pam_handle_t **);
static int (*p_end)(pam_handle_t *, int);
static int (*p_set_item)(pam_handle_t *, int, const void *);
static int (*p_acct_mgmt)(pam_handle_t *, int);
static int (*p_setcred)(pam_handle_t *, int);
static int (*p_open_session)(pam_handle_t *, int);
static int (*p_close_session)(pam_handle_t *, int);
static char **(*p_getenvlist)(pam_handle_t *);
static const char *(*p_strerror)(pam_handle_t *, int);

// rex_pam_load opens libpam.so.0 and returns NULL, or dlerror's text.
static const char *rex_pam_load(void) {
	if (rex_pam_lib) return NULL;
	void *lib = dlopen("libpam.so.0", RTLD_NOW | RTLD_GLOBAL);
	if (!lib) return dlerror();
#define SYM(var, name) if (!(*(void **)&var = dlsym(lib, name))) { const char *e = dlerror(); dlclose(lib); return e; }
	SYM(p_start, "pam_start")
	SYM(p_end, "pam_end")
	SYM(p_set_item, "pam_set_item")
	SYM(p_acct_mgmt, "pam_acct_mgmt")
	SYM(p_setcred, "pam_setcred")
	SYM(p_open_session, "pam_open_session")
	SYM(p_close_session, "pam_close_session")
	SYM(p_getenvlist, "pam_getenvlist")
	SYM(p_strerror, "pam_strerror")
#undef SYM
	rex_pam_lib = lib;
	return NULL;
}

// Messages that modules show, kept for the caller's log. Prompts are
// refused: the login server never asks for a password.
struct rex_pam_messages { char **text; int n, cap; };

static int rex_pam_conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data) {
	struct rex_pam_messages *m = data;
	if (n <= 0) return REX_PAM_CONV_ERR;
	struct pam_response *r = calloc(n, sizeof *r);
	if (!r) return REX_PAM_BUF_ERR;
	for (int i = 0; i < n; i++) {
		switch (msg[i]->msg_style) {
		case REX_PAM_ERROR_MSG:
		case REX_PAM_TEXT_INFO:
			if (m->n == m->cap) {
				int cap = m->cap ? 2 * m->cap : 4;
				char **t = realloc(m->text, cap * sizeof *t);
				if (!t) break;
				m->text = t, m->cap = cap;
			}
			m->text[m->n] = strdup(msg[i]->msg ? msg[i]->msg : "");
			if (m->text[m->n]) m->n++;
			break;
		default:
			free(r);
			return REX_PAM_CONV_ERR;
		}
	}
	*resp = r;
	return REX_PAM_SUCCESS;
}

static struct rex_pam_messages *rex_pam_messages_new(void) { return calloc(1, sizeof(struct rex_pam_messages)); }

static char *rex_pam_take_message(struct rex_pam_messages *m, int i) {
	char *s = m->text[i];
	m->text[i] = NULL;
	return s;
}

static void rex_pam_messages_clear(struct rex_pam_messages *m) {
	for (int i = 0; i < m->n; i++) free(m->text[i]);
	m->n = 0;
}

static void rex_pam_messages_free(struct rex_pam_messages *m) {
	rex_pam_messages_clear(m);
	free(m->text);
	free(m);
}

static int rex_pam_start(const char *service, const char *user, struct rex_pam_messages *m, pam_handle_t **h) {
	struct pam_conv conv = { rex_pam_conv, m };
	return p_start(service, user, &conv, h);
}

static int rex_pam_end(pam_handle_t *h, int status) { return p_end(h, status); }
static int rex_pam_set_item(pam_handle_t *h, int item, const char *v) { return p_set_item(h, item, v); }
static int rex_pam_acct_mgmt(pam_handle_t *h, int flags) { return p_acct_mgmt(h, flags); }
static int rex_pam_setcred(pam_handle_t *h, int flags) { return p_setcred(h, flags); }
static int rex_pam_open_session(pam_handle_t *h, int flags) { return p_open_session(h, flags); }
static int rex_pam_close_session(pam_handle_t *h, int flags) { return p_close_session(h, flags); }
static char **rex_pam_getenvlist(pam_handle_t *h) { return p_getenvlist(h); }
static const char *rex_pam_strerror(pam_handle_t *h, int code) { return p_strerror(h, code); }
static char *rex_pam_env_at(char **env, int i) { return env[i]; }
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"
)

var loadErr = sync.OnceValue(func() error {
	if e := C.rex_pam_load(); e != nil {
		return errors.New("loading libpam.so.0: " + C.GoString(e))
	}
	return nil
})

// Available reports why PAM cannot be used here, or nil.
func Available() error { return loadErr() }

// Handle is one PAM transaction.
type Handle struct {
	h        *C.pam_handle_t
	messages *C.struct_rex_pam_messages
	last     C.int
}

// Start begins a transaction for user under service's policy.
func Start(service, user string) (*Handle, error) {
	if err := loadErr(); err != nil {
		return nil, err
	}
	cs, cu := C.CString(service), C.CString(user)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(cu))
	h := &Handle{messages: C.rex_pam_messages_new()}
	if h.messages == nil {
		return nil, errors.New("pam_start: out of memory")
	}
	if code := C.rex_pam_start(cs, cu, h.messages, &h.h); code != 0 {
		C.rex_pam_messages_free(h.messages)
		return nil, &Error{Op: "pam_start", Code: int(code), Text: "cannot start the transaction"}
	}
	return h, nil
}

func (h *Handle) result(op string, code C.int) error {
	h.last = code
	if code == 0 {
		return nil
	}
	return &Error{Op: op, Code: int(code), Text: C.GoString(C.rex_pam_strerror(h.h, code))}
}

// SetItem sets a string item, such as RHost.
func (h *Handle) SetItem(item int, value string) error {
	cv := C.CString(value)
	defer C.free(unsafe.Pointer(cv))
	return h.result("pam_set_item", C.rex_pam_set_item(h.h, C.int(item), cv))
}

// AccountManagement runs the account stack: is the account allowed in now.
func (h *Handle) AccountManagement() error {
	return h.result("pam_acct_mgmt", C.rex_pam_acct_mgmt(h.h, 0))
}

// SetCredentials establishes the account's credentials.
func (h *Handle) SetCredentials() error {
	return h.result("pam_setcred", C.rex_pam_setcred(h.h, EstablishCred))
}

// DeleteCredentials undoes SetCredentials.
func (h *Handle) DeleteCredentials() error {
	return h.result("pam_setcred", C.rex_pam_setcred(h.h, DeleteCred))
}

// OpenSession runs the session stack's open half.
func (h *Handle) OpenSession() error {
	return h.result("pam_open_session", C.rex_pam_open_session(h.h, 0))
}

// CloseSession runs the session stack's close half.
func (h *Handle) CloseSession() error {
	return h.result("pam_close_session", C.rex_pam_close_session(h.h, 0))
}

// Environment is the environment that the modules set, as KEY=VALUE.
func (h *Handle) Environment() []string {
	env := C.rex_pam_getenvlist(h.h)
	if env == nil {
		return nil
	}
	var out []string
	for i := C.int(0); ; i++ {
		p := C.rex_pam_env_at(env, i)
		if p == nil {
			break
		}
		out = append(out, C.GoString(p))
		C.free(unsafe.Pointer(p))
	}
	C.free(unsafe.Pointer(env))
	return out
}

// Messages returns, and forgets, what the modules have shown so far.
func (h *Handle) Messages() []string {
	n := int(h.messages.n)
	out := make([]string, 0, n)
	for i := range n {
		p := C.rex_pam_take_message(h.messages, C.int(i))
		out = append(out, C.GoString(p))
		C.free(unsafe.Pointer(p))
	}
	C.rex_pam_messages_clear(h.messages)
	return out
}

// End finishes the transaction with the status of the last call.
func (h *Handle) End() error {
	code := C.rex_pam_end(h.h, h.last)
	C.rex_pam_messages_free(h.messages)
	h.messages = nil
	if code != 0 {
		return &Error{Op: "pam_end", Code: int(code), Text: "cannot end the transaction"}
	}
	return nil
}
