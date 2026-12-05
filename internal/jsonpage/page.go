// Package jsonpage measures UTF-8 chunks using encoding/json's HTML-safe
// escaping. The caller advances its cursor in source bytes, not JSON bytes.
package jsonpage

import "unicode/utf8"

const (
	Default = 48 << 10
	Max     = 960 << 10
)

// Prefix returns the length of a whole-rune prefix. As on Rex, a single
// scalar can exceed the budget: a valid cursor must always make progress.
func Prefix(s string, budget int) int {
	i := 0
	for i < len(s) {
		r, n := utf8.DecodeRuneInString(s[i:])
		cost := n
		switch r {
		case '\\', '"', '\n', '\r', '\t', '\b', '\f':
			cost = 2
		case '<', '>', '&', '\u2028', '\u2029':
			cost = 6
		default:
			if r < 0x20 || r == utf8.RuneError && n == 1 {
				cost = 6
			}
		}
		if i != 0 && cost > budget {
			break
		}
		i += n
		budget -= cost
	}
	return i
}
