// Package peertext makes text a peer sent safe to log, quote or store
// (C10: peer text is logged truncated, control characters replaced).
package peertext

import (
	"strings"
	"unicode/utf8"
)

// Clip returns s with control characters (C0, DEL, C1) and invalid UTF-8
// replaced by '?', cut on a rune boundary so that the result, including
// the "..." that marks a cut, is at most max bytes. max is at least 4.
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
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == utf8.RuneError {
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
