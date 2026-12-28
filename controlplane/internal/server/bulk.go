package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// Bundle and artifact fetches of delivery (C10 "Configuration delivery"
// rules 1 and 2): GET /v1/link/bundles/<digest> and
// GET /v1/link/artifacts/<ref>. Refusals in the order of GET /v1/link:
// method (405), Origin (403), credential (503, 429, 401); then scope: an
// instance gets only the bundle of its outstanding offer and the
// artifacts it lists; anything else is 404, never 403.

// noProgress bounds each write of a fetch (C10 "Limits": an HTTPS bulk
// request without progress, 60 s).
const noProgress = 60 * time.Second

// chunk is how much an artifact fetch writes between deadline resets.
const chunk = 1 << 20

// maxBundleReads bounds the bundle bodies read at once: each is held in
// memory (at most 4 MiB) while it is read, so 16 hold at most 64 MiB.
// The scope is checked before a place is taken, so only fetches of an
// outstanding offer wait for one (the outstanding offer cap, 64, bounds
// how many can wait).
const maxBundleReads = 16

// bulkPrelude runs the refusals every fetch shares and returns the
// authenticated instance and the digest from the path after prefix.
func (s *Server) bulkPrelude(w http.ResponseWriter, r *http.Request, prefix string) (id, digest string, ok bool) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.problem(w, http.StatusMethodNotAllowed, "method-not-allowed", r.Method+" "+clip(r.URL.Path)+": use GET", "")
		return "", "", false
	}
	if r.Header.Get("Origin") != "" {
		s.problem(w, http.StatusForbidden, "forbidden-origin",
			"request has an Origin header: the link refuses browser cross-origin requests", "")
		return "", "", false
	}
	id, _, ok = s.authorizeInstance(w, r)
	if !ok {
		return "", "", false
	}
	return id, strings.TrimPrefix(r.URL.Path, prefix), true
}

// bundle serves GET /v1/link/bundles/<digest>: the exact bytes stored.
func (s *Server) bundle(w http.ResponseWriter, r *http.Request) {
	id, digest, ok := s.bulkPrelude(w, r, "/v1/link/bundles/")
	if !ok {
		return
	}
	body, err := s.readBundle(r.Context(), id, digest)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.problem(w, http.StatusNotFound, "not-found", "No bundle "+clip(digest)+" for this instance.", "")
		return
	case r.Context().Err() != nil: // the client is gone
		return
	case err != nil:
		s.log.Error("reading a bundle failed", "instance", id, "error", err)
		s.unavailable(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Cache-Control", "no-store")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(noProgress)) // not every writer supports it
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// readBundle reads the bundle of the instance's outstanding offer when
// it is digest, or fails with store.ErrNotFound. The cheap scope query
// runs first; a place in bundleReads is taken only for the body read.
func (s *Server) readBundle(ctx context.Context, id, digest string) ([]byte, error) {
	if !delivery.ValidDigest(digest) {
		return nil, store.ErrNotFound
	}
	sctx, cancel := context.WithTimeout(ctx, authWait)
	in, err := s.store.BundleInScope(sctx, id, digest)
	cancel()
	if err != nil {
		return nil, err
	}
	if !in {
		return nil, store.ErrNotFound
	}
	select {
	case s.bundleReads <- struct{}{}:
		defer func() { <-s.bundleReads }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	rctx, cancel := context.WithTimeout(ctx, authWait)
	defer cancel()
	return s.store.ScopedBundle(rctx, id, digest)
}

// rangeFrom is the one Range form C10 allows: bytes=<first>-.
var rangeFrom = regexp.MustCompile(`^bytes=([0-9]+)-$`)

// artifact serves GET /v1/link/artifacts/<ref>, streamed from its file,
// whole (200) or from the first byte of a `bytes=<first>-` range (206);
// a range starting at or after the end is 416. Other Range forms are
// ignored (RFC 9110 allows it): the whole artifact.
func (s *Server) artifact(w http.ResponseWriter, r *http.Request) {
	id, ref, ok := s.bulkPrelude(w, r, "/v1/link/artifacts/")
	if !ok {
		return
	}
	var a store.Artifact
	// An invalid ref has no file and no artifact: 404.
	path, err := s.arts.Path(ref)
	if err != nil {
		err = store.ErrNotFound
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), authWait)
		a, err = s.store.ScopedArtifact(ctx, id, ref)
		cancel()
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.problem(w, http.StatusNotFound, "not-found", "No artifact "+clip(ref)+" for this instance.", "")
		return
	case err != nil:
		s.log.Error("reading an artifact failed", "instance", id, "error", err)
		s.unavailable(w)
		return
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		// Deleted since the scope read (artifact delete after the offer
		// ended): no longer the instance's.
		s.problem(w, http.StatusNotFound, "not-found", "No artifact "+clip(ref)+" for this instance.", "")
		return
	}
	var fi os.FileInfo
	if err == nil {
		defer f.Close()
		fi, err = f.Stat()
	}
	if err == nil && fi.Size() != a.SizeBytes {
		err = fmt.Errorf("the file has %d bytes, the database says %d", fi.Size(), a.SizeBytes)
	}
	if err != nil {
		s.log.Error("artifact file unusable: put it again with shrike-cp artifact put", "ref", a.Ref, "error", err)
		s.problem(w, http.StatusInternalServerError, "internal-error",
			"the control plane cannot read artifact "+a.Ref+": retry later", "")
		return
	}
	first, status := int64(0), http.StatusOK
	if m := rangeFrom.FindStringSubmatch(r.Header.Get("Range")); m != nil {
		n, perr := strconv.ParseInt(m[1], 10, 64)
		if perr != nil || n >= a.SizeBytes {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", a.SizeBytes))
			s.problem(w, http.StatusRequestedRangeNotSatisfiable, "range-not-satisfiable",
				fmt.Sprintf("The artifact has %d bytes; the range starts at %s.", a.SizeBytes, clip(m[1])), "")
			return
		}
		first, status = n, http.StatusPartialContent
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, a.SizeBytes-1, a.SizeBytes))
		if _, err := f.Seek(first, io.SeekStart); err != nil {
			s.log.Error("seeking an artifact failed", "ref", a.Ref, "error", err)
			s.problem(w, http.StatusInternalServerError, "internal-error", "the control plane cannot read artifact "+a.Ref, "")
			return
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(a.SizeBytes-first, 10))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	rc := http.NewResponseController(w)
	for left := a.SizeBytes - first; left > 0; {
		_ = rc.SetWriteDeadline(time.Now().Add(noProgress)) // not every writer supports it
		n, err := io.CopyN(w, f, min(left, chunk))
		left -= n
		if err != nil {
			s.log.Debug("artifact fetch ended early", "instance", id, "ref", a.Ref, "left", left, "error", err)
			return
		}
	}
}
