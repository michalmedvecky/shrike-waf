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
	bearer, ok := creds.Bearer(r.Header.Get("Authorization"))
	if !ok {
		return "", false
	}
	id, secret, ok := creds.ParseCredential(bearer)
	if !ok {
		return "", false
	}
	stored, err := s.store.CredentialHash(r.Context(), id)
	if err != nil {
		stored = nil // still compare, so the time does not tell
	}
	if !creds.Verify(secret, stored) {
		return "", false
	}
	return id, true
}
