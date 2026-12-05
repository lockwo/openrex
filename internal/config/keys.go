package config

import (
	"fmt"
	"strconv"
	"strings"
)

// Keys are spelled the way Rex spells them: modifiers in the order ctrl,
// alt, shift, cmd, then one key, joined with +. A key follows the keyboard
// layout unless it is a bracketed W3C KeyboardEvent code such as [KeyA].

var modifierNames = map[string]string{
	"cmd": "cmd", "command": "cmd", "super": "cmd", "meta": "cmd", "win": "cmd",
	"ctrl": "ctrl", "control": "ctrl",
	"alt": "alt", "opt": "alt", "option": "alt",
	"shift": "shift",
}

var modifierOrder = []string{"ctrl", "alt", "shift", "cmd"}

var namedKeys = map[string]string{
	"esc": "esc", "escape": "esc", "enter": "enter", "tab": "tab", "space": "space",
	"backspace": "backspace", "delete": "delete", "insert": "insert",
	"left": "left", "right": "right", "up": "up", "down": "down",
	"home": "home", "end": "end", "pageup": "pageup", "pagedown": "pagedown",
	"plus": "+", "bracketleft": "[", "bracketright": "]",
}

// physicalKeys maps the lower-case form of each W3C code Rex accepts to its
// canonical spelling.
var physicalKeys = func() map[string]string {
	codes := strings.Fields(`Escape Tab Backspace Delete Insert Home End PageUp PageDown Space Enter
		CapsLock Pause ArrowLeft ArrowRight ArrowUp ArrowDown Minus Equal BracketLeft BracketRight
		Backslash Semicolon Quote Backquote Comma Period Slash IntlBackslash IntlYen IntlRo
		NumpadAdd NumpadSubtract NumpadMultiply NumpadDivide NumpadDecimal NumpadEqual NumpadComma NumpadEnter`)
	for c := 'A'; c <= 'Z'; c++ {
		codes = append(codes, "Key"+string(c))
	}
	for d := '0'; d <= '9'; d++ {
		codes = append(codes, "Digit"+string(d), "Numpad"+string(d))
	}
	for f := 1; f <= 25; f++ {
		codes = append(codes, fmt.Sprintf("F%d", f))
	}
	m := make(map[string]string, len(codes))
	for _, c := range codes {
		m[strings.ToLower(c)] = c
	}
	return m
}()

// keyName returns the canonical spelling of one key without modifiers.
func keyName(tok string) (string, error) {
	if strings.HasPrefix(tok, "[") {
		if len(tok) < 3 || !strings.HasSuffix(tok, "]") {
			return "", fmt.Errorf("invalid physical key %q", tok)
		}
		if c, ok := physicalKeys[strings.ToLower(tok[1:len(tok)-1])]; ok {
			return "[" + c + "]", nil
		}
		return "", fmt.Errorf("unknown physical key %q", tok)
	}
	low := strings.ToLower(tok)
	if n, ok := namedKeys[low]; ok {
		return n, nil
	}
	if len(low) >= 2 && low[0] == 'f' {
		if n, err := strconv.Atoi(low[1:]); err == nil && strconv.Itoa(n) == low[1:] && n >= 1 && n <= 25 {
			return low, nil
		}
	}
	if len(low) == 1 {
		c := low[0]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("`-=[]\\;',./+>", c) >= 0 {
			return low, nil
		}
	}
	return "", fmt.Errorf("unknown key %q", tok)
}

// ParseKey returns the canonical spelling of a single key with modifiers,
// such as "Cmd+Shift+D" -> "shift+cmd+d".
func ParseKey(spec string) (string, error) {
	s := strings.TrimSpace(spec)
	var key string
	rest := s
	switch {
	case s == "+":
		return "+", nil
	case strings.HasSuffix(s, "++"):
		key, rest = "+", strings.TrimSuffix(s, "++")
	case strings.HasSuffix(s, "+"):
		return "", fmt.Errorf("invalid key binding %q", spec)
	}
	mods := map[string]bool{}
	keys := 0
	if key != "" {
		keys = 1
	}
	if rest != "" || key == "" {
		for _, tok := range strings.Split(rest, "+") {
			tok = strings.TrimSpace(tok)
			if m, ok := modifierNames[strings.ToLower(tok)]; ok {
				mods[m] = true
				continue
			}
			if tok == "" {
				return "", fmt.Errorf("invalid key binding %q", spec)
			}
			k, err := keyName(tok)
			if err != nil {
				return "", err
			}
			keys++
			key = k
		}
	}
	switch {
	case keys == 0:
		return "", fmt.Errorf("key binding %q is missing a key", spec)
	case keys > 1:
		return "", fmt.Errorf("key binding %q has multiple keys", spec)
	}
	var b strings.Builder
	for _, m := range modifierOrder {
		if mods[m] {
			b.WriteString(m)
			b.WriteByte('+')
		}
	}
	b.WriteString(key)
	return b.String(), nil
}

// splitSequence splits a sequence written with > into its keys. A > that
// starts a key, or follows a +, is the > key itself.
func splitSequence(s string) []string {
	var parts []string
	start := 0
	for i := range len(s) {
		if s[i] != '>' || i == start || s[i-1] == '+' {
			continue
		}
		parts = append(parts, s[start:i])
		start = i + 1
	}
	return append(parts, s[start:])
}

// ParseSequence reads a key or a sequence written with >.
func ParseSequence(spec string) ([]string, error) {
	parts := splitSequence(spec)
	keys := make([]string, len(parts))
	for i, p := range parts {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("key sequence %q has an empty key", spec)
		}
		k, err := ParseKey(p)
		if err != nil {
			return nil, err
		}
		keys[i] = k
	}
	return keys, nil
}

// ValidMode reports a mode name Rex accepts: lowercase letters, digits,
// underscores and hyphens, and not root.
func ValidMode(name string) error {
	if name == "" || strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-')
	}) >= 0 {
		return fmt.Errorf("mode name %q may contain only lowercase letters, digits, underscores and hyphens", name)
	}
	if name == "root" {
		return fmt.Errorf("mode name %q is reserved for bindings outside every mode", name)
	}
	return nil
}

// ParseBinding reads a configuration file key: a key or sequence, optionally
// after a mode and a slash, such as resize/left.
func ParseBinding(spec string) (mode string, keys []string, err error) {
	rest := spec
	if i := strings.IndexByte(spec, '/'); i > 0 && !strings.ContainsAny(spec[:i], "+>") {
		mode, rest = spec[:i], spec[i+1:]
		if rest == "" {
			return "", nil, fmt.Errorf("%q names mode %q but no key after the slash", spec, mode)
		}
		if err := ValidMode(mode); err != nil {
			return "", nil, err
		}
	}
	keys, err = ParseSequence(rest)
	return mode, keys, err
}

// SpellKeys returns a request's keys in standard spelling. A sequence with any
// key the server can't read is kept exactly as written.
func SpellKeys(keys []string) ([]string, bool) {
	out := make([]string, len(keys))
	for i, k := range keys {
		c, err := ParseKey(k)
		if err != nil {
			return keys, false
		}
		out[i] = c
	}
	return out, len(keys) > 0
}

// JoinKeys spells a sequence the way diagnostics name keys.
func JoinKeys(keys []string) string { return strings.Join(keys, " ") }
