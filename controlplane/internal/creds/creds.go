// Package creds holds the formats of the two secrets of the control plane
// link (C10): enrolment tokens and instance credentials. The control plane
// keeps only their SHA-256 hashes.
package creds

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"regexp"
	"strings"
)

// TokenPrefix starts every enrolment token, so that secret scanners find
// leaked tokens (C10, "Enrolment and the credential" rule 1).
const TokenPrefix = "shrk_enrol_"

// maxTokenBytes is the token file limit of C10: a longer bearer cannot be
// a token a daemon sends.
const maxTokenBytes = 512

var (
	tokenBody = regexp.MustCompile(`^[A-Za-z0-9_-]{22,}$`)
	ulid      = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	secret    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// NewToken returns a new enrolment token: the prefix and 256 random bits
// in base64url without padding (C10 asks for at least 128).
func NewToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24).
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// WellFormedToken reports whether s has the token format of C10.
func WellFormedToken(s string) bool {
	return len(s) <= maxTokenBytes && strings.HasPrefix(s, TokenPrefix) &&
		tokenBody.MatchString(s[len(TokenPrefix):])
}

// WellFormedSecret reports whether s is 43 base64url characters (256 bits).
func WellFormedSecret(s string) bool { return secret.MatchString(s) }

// Hash is the SHA-256 the store keeps for a token or a secret.
func Hash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// Bearer returns the bearer token of an Authorization header value.
func Bearer(header string) (string, bool) {
	scheme, value, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	value = strings.TrimSpace(value)
	return value, value != ""
}

// ParseCredential splits an instance credential `<instance id>.<secret>`.
func ParseCredential(s string) (instanceID, secretPart string, ok bool) {
	id, sec, found := strings.Cut(s, ".")
	if !found || !ulid.MatchString(id) || !WellFormedSecret(sec) {
		return "", "", false
	}
	return id, sec, true
}

// Verify compares SHA-256(secret) with a stored hash in constant time. A
// missing hash (nil) never matches, but costs the same comparison.
func Verify(secretPart string, stored []byte) bool {
	got := Hash(secretPart)
	if len(stored) != len(got) {
		stored = make([]byte, len(got))
		subtle.ConstantTimeCompare(got, stored)
		return false
	}
	return subtle.ConstantTimeCompare(got, stored) == 1
}
