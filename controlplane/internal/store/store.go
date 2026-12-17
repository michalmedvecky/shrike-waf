// Package store is the control plane's database. Store is the interface
// the rest of shrike-cp uses; SQLite (Open) is its only implementation so
// far. Spec 15.5 adds PostgreSQL for larger setups: keep the interface
// narrow, in domain terms, with no SQL in it.
package store

import (
	"context"
	"crypto/rand"
	"errors"
	"time"
)

// Store holds enrolment tokens and instances. Methods that take a time take
// it from the caller, so that tests control the clock.
type Store interface {
	// CreateToken stores a token by its hash. A token for an existing
	// instance (InstanceID set) fails with ErrNotFound if there is none.
	CreateToken(ctx context.Context, t NewToken) (Token, error)
	// Tokens lists every token, newest first.
	Tokens(ctx context.Context) ([]Token, error)
	// RevokeToken stops a token from being used again.
	RevokeToken(ctx context.Context, id string, now time.Time) error
	// Enrol exchanges a token for an instance id in one transaction, or
	// fails with a *Rejected.
	Enrol(ctx context.Context, e Enrolment) (Enrolled, error)
	// Instances lists every instance, oldest first.
	Instances(ctx context.Context) ([]Instance, error)
	// RevokeInstance deletes the instance's credential hash and, in the
	// same transaction, revokes its unused re-enrolment tokens, so that a
	// token created before the revoke cannot restore it. Its history
	// stays. Revoking twice is not an error.
	RevokeInstance(ctx context.Context, id string, now time.Time) error
	// CredentialHash is the SHA-256 of an active instance's secret, or
	// ErrNotFound for an unknown or revoked instance.
	CredentialHash(ctx context.Context, instanceID string) ([]byte, error)
	Close() error
}

// ErrNotFound is returned for an unknown token or instance.
var ErrNotFound = errors.New("not found")

// NewToken is a token to create.
type NewToken struct {
	Hash        []byte
	InstanceID  string // "" for new instances
	UsesAllowed int    // 1 when InstanceID is set
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// Token is a stored token. The token itself is never stored.
type Token struct {
	ID          string
	InstanceID  string
	UsesAllowed int
	Uses        int
	CreatedAt   time.Time
	ExpiresAt   time.Time
	RevokedAt   *time.Time
}

// Instance is an enrolled instance.
type Instance struct {
	ID      string
	Name    string
	Labels  map[string]string
	Version string
	Commit  string
	// CreatedAt is the first enrolment, EnrolledAt the latest.
	CreatedAt  time.Time
	EnrolledAt time.Time
	RevokedAt  *time.Time
	// LastSource is the source address of the latest enrolment.
	LastSource string
}

// Enrolment is one call of POST /v1/enrol, with hashes only.
type Enrolment struct {
	TokenHash  []byte
	SecretHash []byte
	Name       string
	Labels     map[string]string
	Version    string
	Commit     string
	Source     string
	Now        time.Time
}

// Enrolled is the outcome of a successful enrolment.
type Enrolled struct {
	InstanceID string
	// Reenrolled: the token was for an existing instance, whose old
	// credential no longer works.
	Reenrolled bool
	// Repeated: the same token and secret enrolled before; nothing changed.
	Repeated bool
}

// Reasons of a rejected enrolment: the `reason` of C10's problem.
const (
	ReasonInvalid        = "invalid"
	ReasonExpired        = "expired"
	ReasonUsed           = "used"
	ReasonSecretMismatch = "secret_mismatch"
)

// Rejected is an enrolment refused for Reason.
type Rejected struct {
	Reason    string
	ExpiresAt time.Time // ReasonExpired only
}

func (r *Rejected) Error() string { return "enrolment rejected: " + r.Reason }

// newID returns a ULID: 48 bits of milliseconds, 80 random bits, in
// Crockford base32.
func newID(now time.Time) string {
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
