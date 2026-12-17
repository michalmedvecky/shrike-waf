// Package peertext makes text a peer sent safe to log, quote or store
// (C10: peer text is logged truncated, control characters replaced).
package peertext

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clip makes peer text safe to quote. It replaces by '?' control
// characters (C0, DEL, C1), format characters (Unicode Cf: bidi overrides
// and isolates, zero-width characters), the line and paragraph separators
// U+2028 and U+2029, and invalid UTF-8, so that the text cannot reorder,
// hide or break the lines it is quoted in. It cuts the result on a rune
// boundary so that, with the "..." that marks a cut, it is at most max
// bytes. max is at least 4.
func Clip(s string, max int) string {
	clean := len(s) <= max
	for i := 0; clean && i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x7f { // anything but printable ASCII: check by runes
			clean = false
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	cut := len(s) > max
	limit := max
	if cut {
		limit = max - len("...")
	}
	for _, r := range s {
		if replaced(r) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > limit {
			cut = true
			break
		}
		b.WriteRune(r)
	}
	if cut {
		b.WriteString("...")
	}
	return b.String()
}

// replaced reports whether Clip replaces r.
func replaced(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' ||
		r == utf8.RuneError
}
