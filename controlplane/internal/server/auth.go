package server

import (
	"net/http"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/creds"
)

// Authenticate checks the instance credential of a link request (C10,
// Transport rule 4): `Authorization: Bearer <instance id>.<secret>`,
// SHA-256 of the secret compared in constant time with the stored hash. It
// returns the instance id, or false for a missing, malformed, unknown or
// revoked credential (all answered 401 `unauthorized`).
func (s *Server) Authenticate(r *http.Request) (string, bool) {
	id, _, ok := s.authenticate(r)
	return id, ok
}

// authenticate is Authenticate that also returns the SHA-256 of the
// secret, which an open link compares with the store to notice a
// revocation or re-enrolment.
func (s *Server) authenticate(r *http.Request) (string, []byte, bool) {
	bearer, ok := creds.Bearer(r.Header.Get("Authorization"))
	if !ok {
		return "", nil, false
	}
	id, secret, ok := creds.ParseCredential(bearer)
	if !ok {
		return "", nil, false
	}
	stored, err := s.store.CredentialHash(r.Context(), id)
	if err != nil {
		stored = nil // still compare, so the time does not tell
	}
	if !creds.Verify(secret, stored) {
		return "", nil, false
	}
	return id, creds.Hash(secret), true
}
