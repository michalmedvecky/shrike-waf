package creds

import (
	"strings"
	"testing"
)

func TestTokenFormat(t *testing.T) {
	tok := NewToken()
	if !WellFormedToken(tok) || len(tok) != len(TokenPrefix)+43 || NewToken() == tok {
		t.Fatalf("NewToken: %d characters", len(tok))
	}
	for _, s := range []string{"", TokenPrefix, TokenPrefix + "short", "shrk_x_" + strings.Repeat("a", 43),
		TokenPrefix + strings.Repeat("a", 42) + "=", TokenPrefix + strings.Repeat("a", 512)} {
		if WellFormedToken(s) {
			t.Errorf("%q is well formed", s)
		}
	}
}

func TestVerify(t *testing.T) {
	s := strings.Repeat("a", 43)
	if !Verify(s, Hash(s)) || Verify(s, Hash(s+"b")) || Verify(s, nil) {
		t.Fatal("Verify")
	}
}
