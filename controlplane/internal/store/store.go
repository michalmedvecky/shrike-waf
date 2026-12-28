// Package store is the control plane's database. Store is the interface
// the rest of shrike-cp uses; SQLite (Open) is its only implementation so
// far. Spec 15.5 adds PostgreSQL for larger setups: keep the interface
// narrow, in domain terms, with no SQL in it.
package store

import (
	"context"
	"errors"
	"time"
)

// Store holds enrolment tokens, instances, their links and config sets. Methods that take a time take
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
	// Instance is one instance, or ErrNotFound.
	Instance(ctx context.Context, id string) (Instance, error)
	// RevokeInstance deletes the instance's credential hash and, in the
	// same transaction, revokes its unused re-enrolment tokens, so that a
	// token created before the revoke cannot restore it. Its history
	// stays. Revoking twice is not an error.
	RevokeInstance(ctx context.Context, id string, now time.Time) error
	// CredentialHash is the SHA-256 of an active instance's secret, or
	// ErrNotFound for an unknown or revoked instance.
	CredentialHash(ctx context.Context, instanceID string) ([]byte, error)
	// ClearConflict clears an instance's conflict (C10 enrolment rule
	// 12). It reports whether there was one; ErrNotFound for an unknown
	// instance. Re-enrolment clears it too.
	ClearConflict(ctx context.Context, instanceID string) (bool, error)
	LinkStore
	ConfigStore
	DeliveryStore
	Close() error
}

// LinkStore is the state of the WebSocket links (internal/link). Every
// write about a link names it by LinkID and changes nothing once another
// link of the instance has opened. Link ids only grow within a serving
// process (ResetLinks clears them at start).
//
// Hello and config_result (DeliveryStore) are the only writes per
// message; the rest of a link's state (last status and its revision,
// last contact, its end) is written by LinkFlush every 10 s, so the
// store's load does not grow with the messages instances send.
type LinkStore interface {
	// LinkChecks reads, in one query, what open links depend on: per
	// instance id, the credential hash (nil once revoked) and the
	// conflict. Unknown ids are absent from the map.
	LinkChecks(ctx context.Context, instanceIDs []string) (map[string]LinkCheck, error)
	// LinkOpened records a link after a valid hello: it is the instance's
	// open link from now on, and the hello's version and commit replace
	// the enrolment's. It fails with ErrNotFound, changing nothing, when
	// the instance's open link is newer (a greater LinkID), or the
	// instance is unknown, revoked, re-enrolled (its credential hash is
	// not SecretHash) or in conflict.
	// See LinkOpenResult for what new labels did.
	LinkOpened(ctx context.Context, o LinkOpen) (LinkOpenResult, error)
	// LinkFlush writes, in one transaction, the last status of links
	// that sent one, the last contact of open links, and the end of
	// links that closed.
	LinkFlush(ctx context.Context, f LinkFlush) error
	// SetConflict marks an instance in conflict and records that it has
	// no open link.
	SetConflict(ctx context.Context, instanceID string, c Conflict) error
	// ResetLinks records that no link is open: at start, so that a
	// process that ended without closing its links shows none online.
	ResetLinks(ctx context.Context) error
}

// LinkCheck is what LinkChecks reads for one instance.
type LinkCheck struct {
	SecretHash []byte // nil once revoked
	Conflict   bool
}

// LinkOpen is a link that completed hello. Version and commit are stored
// cut to 64 bytes, control characters replaced. Labels, when not nil,
// replace the instance's (hello is authoritative: the daemon's
// shriked.yaml owns them); a change rewrites its desired bundle.
type LinkOpen struct {
	InstanceID, LinkID string
	SecretHash         []byte // the credential the link authenticated with
	Source             string
	Version, Commit    string
	Labels             map[string]string
	At                 time.Time
	// Revision and Delivered are hello's revision and delivery (nil:
	// none). They replace what the store knew, and the instance's
	// outstanding offer is forgotten (a new link abandons it, C10 rule 5).
	Revision  *int64
	Delivered *Delivered
	// Capabilities are hello's, stored with the link (instance show).
	Capabilities []string
}

// LinkOpenResult is what a hello's new labels did to the instance's
// desired delivery. Neither stops the link.
type LinkOpenResult struct {
	// Blocked is set when the new labels moved the instance from ready
	// or none to overlap or too_large: a hello cannot be refused, so the
	// caller logs it.
	Blocked *InstanceDesired
	// RecomputeErr is set when rewriting the desired bundle failed. The
	// labels are stored and the old desired bundle stays until the next
	// config set put or delete rewrites every instance's.
	RecomputeErr error
}

// MaxLabels bounds an instance's labels as JSON. Enrolment bodies are
// limited to 64 KiB; a hello whose labels are larger keeps the stored
// ones (internal/link logs it).
const MaxLabels = 64 << 10

// LinkStatus is a link's last status message.
type LinkStatus struct {
	InstanceID, LinkID string
	Status             []byte // the C3 Status, JSON
	ClockOffset        time.Duration
	At                 time.Time
	// Revision is the status's C3 revision, written as the instance's
	// known revision when HasRevision (C10 rule 6). The link clears
	// HasRevision when a config_result came after the status.
	Revision    *int64
	HasRevision bool
}

// LinkContact is a link's last contact.
type LinkContact struct {
	InstanceID, LinkID string
	At                 time.Time
}

// LinkFlush is what LinkFlush writes.
type LinkFlush struct {
	Statuses []LinkStatus
	Contacts []LinkContact // links still open
	Closed   []LinkContact // links that ended, at their last contact
}

// OnlineWithin bounds how old an open link's last contact may be for the
// instance to count as online. The server writes the last contact of
// open links, and the end of closed ones, every 10 s and drops a link
// silent for 45 s (C10), so only a server that stopped without closing
// its links, or whose writes failed, leaves an older one.
const OnlineWithin = 60 * time.Second

// Conflict is an instance's sticky conflict (C10 enrolment rule 12): the
// source addresses and hello names of the two links that made it.
type Conflict struct {
	At      time.Time
	Sources [2]string
	Names   [2]string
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
	// LinkOpenedAt is set while a link is open (LinkSource its address).
	LinkOpenedAt  *time.Time
	LinkSource    string
	LastContactAt *time.Time
	LastStatusAt  *time.Time
	// ClockOffset is the daemon's clock minus the control plane's at the
	// last status.
	ClockOffset *time.Duration
	Conflict    *Conflict
	// Desired is the bundle the control plane would deliver.
	Desired Desired
	// Delivery is what it knows of the instance's delivery.
	Delivery Delivery
	// Capabilities are those of its latest hello; nil before it first
	// linked.
	Capabilities []string
}

// Online reports whether the instance has an open link at now.
func (i Instance) Online(now time.Time) bool {
	return i.LinkOpenedAt != nil && i.LastContactAt != nil && now.Sub(*i.LastContactAt) <= OnlineWithin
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
	// Blocked is set when the enrolment's labels moved the instance from
	// ready or none to overlap or too_large: an enrolment is not refused
	// for it, so the caller logs it (as a hello's, LinkOpenResult).
	Blocked *InstanceDesired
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
