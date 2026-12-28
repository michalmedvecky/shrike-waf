package server

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/link"
)

// link serves GET /v1/link (C10 "Transport"). The refusals come before the
// upgrade, each a problem detail, cheapest first: method, Origin, not a
// WebSocket upgrade over HTTP/1.1, credential (401, or 429 after
// repeated 401 from the source; 503 when the store cannot be read), link
// version (426), shutting down or full (503). Then link.Hub upgrades and
// runs the link.
func (s *Server) link(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.problem(w, http.StatusMethodNotAllowed, "method-not-allowed", r.Method+" "+r.URL.Path+": use GET", "")
		return
	}
	// A daemon never sends Origin; a browser always does on a WebSocket.
	// Refused as the admin API refuses it (C3 forgery defence).
	if r.Header.Get("Origin") != "" {
		s.problem(w, http.StatusForbidden, "forbidden-origin",
			"request has an Origin header: the link refuses browser cross-origin requests", "")
		return
	}
	if msg := upgradeProblem(r); msg != "" {
		s.problem(w, http.StatusBadRequest, "bad-request", msg, "")
		return
	}
	id, hash, ok := s.authorizeInstance(w, r)
	if !ok {
		return
	}
	if !hasToken(r.Header, "Sec-WebSocket-Protocol", link.Subprotocol) {
		s.problem(w, http.StatusUpgradeRequired, "unsupported-link-version",
			"this control plane speaks "+link.Subprotocol+"; offered: "+clip(r.Header.Get("Sec-WebSocket-Protocol")), "")
		return
	}
	release, wait := s.links.Reserve()
	if release == nil {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())))
		detail := "the control plane is stopping; retry in " + strconv.Itoa(int(wait.Seconds())) + " s"
		if wait != link.RetryShutdown {
			detail = "the control plane has its maximum of open links; retry in " + strconv.Itoa(int(wait.Seconds())) + " s"
		}
		s.problem(w, http.StatusServiceUnavailable, "control-plane-unavailable", detail, "")
		return
	}
	defer release()
	s.links.Serve(w, r, link.Peer{InstanceID: id, SecretHash: hash, Source: peerAddr(r)})
}

// authorizeInstance checks the instance credential of a link request
// and answers the refusal itself when it fails (ok false).
//
// Credential (401). Repeated 401 from one source turn into 429, sharing
// the enrolment's failure buckets (C10 Transport rule 6). Only an
// invalid credential is refused that way: a valid one is never slowed
// down, so one bad instance behind a NAT or load balancer does not lock
// out the others.
//
// A store failure is neither: 503 with the shutdown Retry-After, no
// charge, so a short database failure never makes a fleet treat its
// credentials as rejected.
func (s *Server) authorizeInstance(w http.ResponseWriter, r *http.Request) (id string, hash []byte, ok bool) {
	source := sourceAddr(r)
	id, hash, res := s.authenticate(r)
	if res == authUnavailable {
		s.unavailable(w)
		return "", nil, false
	}
	if res != authValid {
		if wait := s.fails.wait(source, s.now()); wait > 0 {
			secs := int((wait + time.Second - 1) / time.Second)
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			s.problem(w, http.StatusTooManyRequests, "slow-down",
				fmt.Sprintf("credential rejected (401) too often from %s: retry in %d s", source, secs), "")
			return "", nil, false
		}
		s.fails.take(source, s.now())
		s.log.Info("link request refused: credential rejected", "source", source, "path", clip(r.URL.Path))
		s.problem(w, http.StatusUnauthorized, "unauthorized",
			"This instance's credential is not valid on this control plane. Enrol the instance again.", "")
		return "", nil, false
	}
	return id, hash, true
}

// unavailable answers 503 for a store that cannot be read, with the
// shutdown Retry-After.
func (s *Server) unavailable(w http.ResponseWriter) {
	retry := strconv.Itoa(int(link.RetryShutdown.Seconds()))
	w.Header().Set("Retry-After", retry)
	s.problem(w, http.StatusServiceUnavailable, "control-plane-unavailable",
		"the control plane cannot read its database; retry in "+retry+" s", "")
}

// upgradeProblem says what makes r not a WebSocket upgrade the link
// accepts, or "" (RFC 6455 section 4.2.1, C10 Transport rule 5). Checked
// here so that the refusal is a problem detail, not the library's text.
func upgradeProblem(r *http.Request) string {
	const what = "GET /v1/link is a WebSocket upgrade over HTTP/1.1 (C10): "
	switch {
	case r.ProtoMajor != 1 || r.ProtoMinor != 1:
		return what + r.Proto + " is not HTTP/1.1; a proxy in front of the control plane may speak only h2 to it"
	case !hasToken(r.Header, "Connection", "upgrade") || !hasToken(r.Header, "Upgrade", "websocket"):
		return what + "no Connection: Upgrade and Upgrade: websocket; a proxy in front of the control plane may drop them"
	case r.Header.Get("Sec-WebSocket-Version") != "13":
		return what + "send Sec-WebSocket-Version: 13"
	}
	key, err := base64.StdEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	if err != nil || len(key) != 16 {
		return what + "send a Sec-WebSocket-Key of 16 random bytes in base64"
	}
	return ""
}

// peerAddr is the TCP peer's address, whole (sourceAddr groups IPv6 per
// /64 for rate limits); the link records it as the source.
func peerAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// hasToken reports whether a comma-separated header (every occurrence)
// lists tok. Connection and Upgrade compare without case; subprotocols
// are case-sensitive (RFC 6455).
func hasToken(h http.Header, name, tok string) bool {
	fold := name != "Sec-WebSocket-Protocol"
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			t = strings.TrimSpace(t)
			if t == tok || (fold && strings.EqualFold(t, tok)) {
				return true
			}
		}
	}
	return false
}
