package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/creds"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

type enrolStore interface {
	Enrol(ctx context.Context, e store.Enrolment) (store.Enrolled, error)
}

// maxEnrolBody bounds the request body. C10 lists no 413 for /v1/enrol, so
// a larger body is a 400.
const maxEnrolBody = 64 << 10

var name = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// enrolRequest is EnrolRequest of the C10 openapi; pointers tell a missing
// key from an empty value.
type enrolRequest struct {
	Secret  *string            `json:"secret"`
	Name    *string            `json:"name"`
	Labels  *map[string]string `json:"labels"`
	Version *string            `json:"version"`
	Commit  *string            `json:"commit"`
}

// enrol serves POST /v1/enrol. Every refusal except 429 and 500 takes one
// token from the source's bucket of failures; an empty bucket answers 429
// before anything else is read.
func (s *Server) enrol(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.problem(w, http.StatusMethodNotAllowed, "method-not-allowed", r.Method+" "+r.URL.Path+": use POST", "")
		return
	}
	source := sourceAddr(r)
	now := s.now()
	key, wait := s.fails.take(source, now)
	if wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		s.problem(w, http.StatusTooManyRequests, "rate-limited",
			fmt.Sprintf("too many failed enrolments from %s: retry in %d s", source, secs), "")
		return
	}
	status, typ, detail, reason := s.tryEnrol(w, r, source, now)
	// A success, and a store failure (not the source's fault), give the
	// reserved token back.
	if status == http.StatusCreated || status == http.StatusInternalServerError {
		s.fails.refund(key, s.now())
	}
	if status == http.StatusCreated {
		return
	}
	if status != http.StatusInternalServerError {
		s.log.Info("enrolment refused", "source", source, "status", status, "reason", reason, "detail", detail)
	}
	s.problem(w, status, typ, detail, reason)
}

// maxPeerText bounds peer-supplied text quoted in a detail, which is also
// logged.
const maxPeerText = 64

// clip cuts s to maxPeerText bytes, on a rune boundary, marking the cut,
// and replaces control characters (the link and the store use the same).
func clip(s string) string { return peertext.Clip(s, maxPeerText) }

// tryEnrol answers 201 itself, or returns the problem to send.
func (s *Server) tryEnrol(w http.ResponseWriter, r *http.Request, source string, now time.Time) (int, string, string, string) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return http.StatusUnsupportedMediaType, "unsupported-media-type",
			fmt.Sprintf("Content-Type %q: send application/json", clip(r.Header.Get("Content-Type"))), ""
	}
	// The real clock: s.now may be a test's.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
	body, err := io.ReadAll(io.LimitReader(r.Body, maxEnrolBody+1))
	if err != nil {
		return http.StatusBadRequest, "bad-request", "cannot read the request body", ""
	}
	if len(body) > maxEnrolBody {
		return http.StatusBadRequest, "bad-request", fmt.Sprintf("the request body is over %d bytes", maxEnrolBody), ""
	}
	req, msg := parseEnrol(body)
	if msg != "" {
		return http.StatusBadRequest, "bad-request", msg, ""
	}
	bearer, _ := creds.Bearer(r.Header.Get("Authorization"))
	if !creds.WellFormedToken(bearer) {
		return http.StatusUnauthorized, "enrolment-rejected",
			"missing or malformed enrolment token: send Authorization: Bearer shrk_enrol_... with a token created on the control plane",
			store.ReasonInvalid
	}
	res, err := s.store.Enrol(r.Context(), store.Enrolment{
		TokenHash: creds.Hash(bearer), SecretHash: creds.Hash(*req.Secret),
		Name: *req.Name, Labels: *req.Labels, Version: *req.Version, Commit: *req.Commit,
		Source: source, Now: now,
	})
	var rej *store.Rejected
	switch {
	case errors.As(err, &rej):
		return http.StatusUnauthorized, "enrolment-rejected", rejectDetail(rej), rej.Reason
	case err != nil:
		s.log.Error("enrolment failed", "source", source, "err", err.Error())
		return http.StatusInternalServerError, "internal-error", "the control plane could not store the enrolment: retry later", ""
	}
	if !res.Repeated {
		s.log.Info("enrolled", "instance", res.InstanceID, "name", *req.Name, "source", source, "reenrolled", res.Reenrolled)
		logBlocked(s.log, res.Blocked)
	}
	// A re-enrolled instance's open link is closed with 4001 (C10,
	// enrolment rule 8) by the link hub's next re-check.
	writeJSON(w, http.StatusCreated, "application/json", map[string]string{"instance_id": res.InstanceID})
	return http.StatusCreated, "", "", ""
}

func rejectDetail(r *store.Rejected) string {
	switch r.Reason {
	case store.ReasonExpired:
		return "the enrolment token expired at " + r.ExpiresAt.Format("2006-01-02T15:04:05.000Z") + ": create a new token on the control plane"
	case store.ReasonUsed:
		return "the enrolment token has no uses left: create a new token on the control plane"
	case store.ReasonSecretMismatch:
		return "the enrolment token was used by an instance of this name with another secret (state directory reset during enrolment?): create a new token on the control plane"
	}
	return "unknown or revoked enrolment token: create a new token on the control plane"
}

var enrolKeys = map[string]bool{"secret": true, "name": true, "labels": true, "version": true, "commit": true}

// parseEnrol decodes and checks an EnrolRequest; msg says what is wrong.
func parseEnrol(body []byte) (enrolRequest, string) {
	var req enrolRequest
	var keys map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&keys); err != nil {
		return req, "invalid JSON body: " + err.Error()
	}
	if dec.More() {
		return req, "invalid JSON body: data after the object"
	}
	// encoding/json matches keys case-insensitively; the contract does not.
	for k := range keys {
		if !enrolKeys[k] {
			return req, fmt.Sprintf("%q: unknown key", clip(k))
		}
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return req, "invalid JSON body: " + err.Error()
	}
	switch {
	case req.Secret == nil:
		return req, "secret: required"
	case req.Name == nil:
		return req, "name: required"
	case req.Labels == nil || *req.Labels == nil:
		return req, "labels: required (an object, {} for none)"
	case req.Version == nil:
		return req, "version: required"
	case req.Commit == nil:
		return req, "commit: required"
	case !creds.WellFormedSecret(*req.Secret):
		return req, "secret: must be 43 base64url characters"
	case !name.MatchString(*req.Name):
		return req, fmt.Sprintf("name: %q must be an RFC 1123 label", clip(*req.Name))
	case utf8.RuneCountInString(*req.Version) > 64:
		return req, "version: must be at most 64 characters"
	case utf8.RuneCountInString(*req.Commit) > 64:
		return req, "commit: must be at most 64 characters"
	}
	return req, ""
}

// logBlocked warns when an enrolment's labels leave the instance without
// a new bundle, as the link hub does for a hello's: an enrolment is not
// refused for it.
func logBlocked(log *slog.Logger, b *store.InstanceDesired) {
	if b == nil {
		return
	}
	d := b.Desired
	if d.State == delivery.StateTooLarge {
		log.Warn("enrolment: the instance's labels make its bundle too large; it keeps its current delivery",
			"instance", b.ID, "size_bytes", d.SizeBytes, "limit", delivery.MaxBundle)
	}
	for _, c := range d.Overlaps {
		log.Warn("enrolment: the instance's labels select config sets that define the same resource; it keeps its current delivery",
			"instance", b.ID, "kind", c.Kind, "name", c.Name, "config_sets", strings.Join(c.ConfigSets, ","))
	}
}
