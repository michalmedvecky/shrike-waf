package peertext

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClip(t *testing.T) {
	for in, want := range map[string]string{
		"0.6.0":                          "0.6.0",
		"a\x1bb\nc\x7f":                  "a?b?c?",
		"\xff\xfe":                       "??",
		"é\u0085":                        "é?",
		strings.Repeat("v", 64):          strings.Repeat("v", 64),
		strings.Repeat("v", 65):          strings.Repeat("v", 61) + "...",
		strings.Repeat("é", 40):          strings.Repeat("é", 30) + "...",
		"\x00" + strings.Repeat("v", 70): "?" + strings.Repeat("v", 60) + "...",
	} {
		got := Clip(in, 64)
		if got != want {
			t.Errorf("Clip(%q) = %q, want %q", in, got, want)
		}
		if len(got) > 64 || !utf8.ValidString(got) {
			t.Errorf("Clip(%q) = %q: %d bytes", in, got, len(got))
		}
	}
}
