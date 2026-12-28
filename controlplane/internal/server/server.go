// Package server is the HTTPS side of shrike-cp: the link endpoints of
// contract C10 (dev-docs/contracts/control-plane-link.md). So far it serves
// POST /v1/enrol, the WebSocket upgrade GET /v1/link, whose links
// internal/link runs, and the bundle and artifact fetches of delivery.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/link"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// Server serves the link API.
type Server struct {
	store Store
	log   *slog.Logger
	now   func() time.Time
	fails *limiter
	links *link.Hub
	arts  *delivery.Artifacts
	// bundleReads is the semaphore of bundle body reads (maxBundleReads).
	bundleReads chan struct{}
	// authLog limits the error lines of failed credential reads.
	authLog authLog
	// onShutdown runs when ServeTLS starts shutting down (OnShutdown).
	onShutdown []func()
}

// Store is what the server needs from the store (store.Store has it).
type Store interface {
	enrolStore
	CredentialHash(ctx context.Context, instanceID string) ([]byte, error)
	link.Store
	BundleInScope(ctx context.Context, instanceID, digest string) (bool, error)
	ScopedBundle(ctx context.Context, instanceID, digest string) ([]byte, error)
	ScopedArtifact(ctx context.Context, instanceID, ref string) (store.Artifact, error)
}

// New returns a server over st and the artifact directory arts, logging
// to log.
func New(st Store, arts *delivery.Artifacts, log *slog.Logger) *Server {
	return newServer(st, arts, log, link.Options{})
}

func newServer(st Store, arts *delivery.Artifacts, log *slog.Logger, opt link.Options) *Server {
	s := &Server{store: st, arts: arts, log: log, now: time.Now, fails: newLimiter(), links: link.New(st, log, opt),
		bundleReads: make(chan struct{}, maxBundleReads)}
	s.OnShutdown(s.links.Shutdown)
	return s
}

// OnShutdown registers f to run, in its own goroutine, when ServeTLS
// starts shutting down; ServeTLS returns once every f has returned.
// http.Server.Shutdown does not close hijacked connections: the link hub
// registers here to close each open link with 1001 (C10). Call it before
// ServeTLS.
func (s *Server) OnShutdown(f func()) { s.onShutdown = append(s.onShutdown, f) }

// Handler routes every request. Tests serve it over plain HTTP with
// httptest; production serves it only through ServeTLS.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/enrol", s.enrol)
	mux.HandleFunc("/v1/link", s.link)
	mux.HandleFunc("/v1/link/bundles/", s.bundle)
	mux.HandleFunc("/v1/link/artifacts/", s.artifact)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.problem(w, http.StatusNotFound, "not-found", "no operation at "+r.URL.Path, "")
	})
	return mux
}

// ServeTLS serves on ln with the certificate and key files until ctx
// ends, then shuts down gracefully, and closes ln. TLS 1.3 only (C10,
// Transport rule 2) and HTTP/1.1 only (rule 5: no h2 in ALPN, since a
// WebSocket upgrade needs HTTP/1.1). There is deliberately no plain-HTTP
// variant. A renewed certificate is picked up without a restart
// (certReloader).
func (s *Server) ServeTLS(ctx context.Context, ln net.Listener, certFile, keyFile string) error {
	certs, err := newCertReloader(certFile, keyFile, s.log)
	if err != nil {
		ln.Close()
		return err
	}
	srv := &http.Server{
		Handler:   s.Handler(),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: certs.get},
		// Not nil: net/http then does not add h2.
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	s.log.Info("listening", "listen", ln.Addr().String())
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	// The hooks run beside Shutdown, which neither closes hijacked
	// connections nor waits for RegisterOnShutdown functions.
	var hooks sync.WaitGroup
	for _, f := range s.onShutdown {
		hooks.Go(f)
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = srv.Shutdown(shutdown)
	hooks.Wait()
	if e := <-done; !errors.Is(e, http.ErrServerClosed) {
		return e
	}
	return err
}

// titles are the fixed problem titles (C3 Problem, C10 LinkProblem).
var titles = map[string]string{
	"bad-request":            "The request is malformed",
	"unauthorized":           "Authentication is required",
	"not-found":              "The resource does not exist",
	"method-not-allowed":     "The method is not allowed here",
	"unsupported-media-type": "The content type is not supported",
	"rate-limited":           "Too many failed authentication attempts",
	"internal-error":         "Internal error",
	"enrolment-rejected":     "The enrolment token was rejected",
	"forbidden-origin":       "Cross-origin requests are refused",
	// C10 LinkProblem.
	"unsupported-link-version":  "The link version is not supported",
	"control-plane-unavailable": "The control plane cannot serve this now",
	"slow-down":                 "Send fewer requests",
	"range-not-satisfiable":     "The range cannot be served",
}

// problem writes an RFC 9457 problem. reason is set for enrolment-rejected.
func (s *Server) problem(w http.ResponseWriter, status int, typ, detail, reason string) {
	p := map[string]any{"type": "urn:shrike:problem:" + typ, "title": titles[typ], "status": status, "detail": detail}
	if reason != "" {
		p["reason"] = reason
	}
	writeJSON(w, status, "application/problem+json", p)
}

func writeJSON(w http.ResponseWriter, status int, contentType string, v any) {
	body, _ := json.Marshal(v)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
