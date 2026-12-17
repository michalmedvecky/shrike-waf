package server

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/link"
)

// link serves GET /v1/link (C10 "Transport"). The refusals come before the
// upgrade, cheapest first: method, Origin, not an upgrade, shutting down
// or full (503), credential (401), link version (426). Then link.Hub
// upgrades and runs the link.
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
	if !hasToken(r.Header, "Connection", "upgrade") || !hasToken(r.Header, "Upgrade", "websocket") {
		s.problem(w, http.StatusBadRequest, "bad-request", "GET /v1/link is a WebSocket upgrade (C10)", "")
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
	id, hash, ok := s.authenticate(r)
	if !ok {
		s.problem(w, http.StatusUnauthorized, "unauthorized",
			"This instance's credential is not valid on this control plane. Enrol the instance again.", "")
		return
	}
	if !hasToken(r.Header, "Sec-WebSocket-Protocol", link.Subprotocol) {
		s.problem(w, http.StatusUpgradeRequired, "unsupported-link-version",
			"this control plane speaks "+link.Subprotocol+"; offered: "+clip(r.Header.Get("Sec-WebSocket-Protocol")), "")
		return
	}
	s.links.Serve(w, r, link.Peer{InstanceID: id, SecretHash: hash, Source: peerAddr(r)})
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
