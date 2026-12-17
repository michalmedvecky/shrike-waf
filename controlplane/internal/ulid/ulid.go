// Package ulid makes and checks ULIDs: the ids of instances, tokens and
// link messages (C3 Ulid).
package ulid

import (
	"crypto/rand"
	"regexp"
	"time"
)

var canonical = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)

// Valid reports whether s is a ULID in canonical form.
func Valid(s string) bool { return canonical.MatchString(s) }

// New returns a ULID: 48 bits of milliseconds, 80 random bits, in
// Crockford base32.
func New(now time.Time) string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var b [16]byte
	ms := uint64(now.UnixMilli())
	for i := 0; i < 6; i++ {
		b[i] = byte(ms >> (40 - 8*i))
	}
	_, _ = rand.Read(b[6:])
	out := make([]byte, 26)
	// 26 characters of 5 bits hold 130 bits: the first holds the top 3.
	for i := 25; i >= 0; i-- {
		bit := (25 - i) * 5
		var v byte
		for j := 0; j < 5; j++ {
			pos := bit + j // bit position from the least significant end
			if pos < 128 && b[15-pos/8]>>(pos%8)&1 == 1 {
				v |= 1 << j
			}
		}
		out[i] = alphabet[v]
	}
	return string(out)
}
