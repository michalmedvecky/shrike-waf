package server

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/creds"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// authWait bounds the credential read of one request.
const authWait = 5 * time.Second

// authLogEvery: a failing store is logged at error at most this often,
// so that a fleet retrying against it does not flood the log.
const authLogEvery = time.Minute

// authResult is the outcome of a credential check.
type authResult int

const (
	// authInvalid: a missing, malformed, unknown or revoked credential,
	// or a wrong secret (401 `unauthorized`).
	authInvalid authResult = iota
	// authValid: the credential is the instance's.
	authValid
	// authUnavailable: the store could not be read, so the credential is
	// neither valid nor invalid (503, never 401: a short store failure
	// must not make a fleet drop its credentials).
	authUnavailable
)

// authenticate checks the instance credential of a link request (C10,
// Transport rule 4): `Authorization: Bearer <instance id>.<secret>`,
// SHA-256 of the secret compared in constant time with the stored hash.
// It returns the instance id and the SHA-256 of the secret, which an open
// link compares with the store to notice a revocation or re-enrolment.
func (s *Server) authenticate(r *http.Request) (string, []byte, authResult) {
	bearer, ok := creds.Bearer(r.Header.Get("Authorization"))
	if !ok {
		return "", nil, authInvalid
	}
	id, secret, ok := creds.ParseCredential(bearer)
	if !ok {
		return "", nil, authInvalid
	}
	ctx, cancel := context.WithTimeout(r.Context(), authWait)
	stored, err := s.store.CredentialHash(ctx, id)
	cancel()
	switch {
	case errors.Is(err, store.ErrNotFound):
		stored = nil // still compare, so the time does not tell
	case err != nil:
		s.logCredentialReadFailure(id, err)
		return "", nil, authUnavailable
	}
	if !creds.Verify(secret, stored) {
		return "", nil, authInvalid
	}
	return id, creds.Hash(secret), authValid
}

// authLog limits the error lines of failed credential reads.
type authLog struct {
	mu         sync.Mutex
	last       time.Time // of the last line logged; zero before the first
	suppressed int       // failures not logged since then
}

// logCredentialReadFailure logs a failed credential read: at debug when
// the client went away (its request context was canceled), otherwise at
// error at most once per authLogEvery, with the count of the failures
// suppressed since the previous line.
func (s *Server) logCredentialReadFailure(id string, err error) {
	if errors.Is(err, context.Canceled) {
		s.log.Debug("reading an instance credential canceled: the client went away",
			"instance", id, "error", err)
		return
	}
	now := s.now()
	l := &s.authLog
	l.mu.Lock()
	if !l.last.IsZero() && now.Sub(l.last) < authLogEvery {
		l.suppressed++
		l.mu.Unlock()
		return
	}
	suppressed := l.suppressed
	l.last, l.suppressed = now, 0
	l.mu.Unlock()
	s.log.Error("reading an instance credential failed", "instance", id, "error", err,
		"suppressed", suppressed)
}
