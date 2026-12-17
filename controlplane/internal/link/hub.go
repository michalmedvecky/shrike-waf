// Package link is the control plane side of the C10 WebSocket link,
// GET /v1/link (dev-docs/contracts/control-plane-link.md, "Messages").
//
// The server (internal/server) answers the HTTP refusals (Origin, 503,
// 401, 426) and hands an authenticated upgrade to Hub.Serve. The Hub
// keeps one link per instance: a new link supersedes the old (4002), more
// than 3 supersedes in 10 min mark the instance in conflict (4009). A
// session per link runs hello, status and liveness. Later message types
// (config_offer, event_label, api_request) are sent through a session and
// handled in session.handle.
package link

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

// Subprotocol is the only link version this control plane speaks.
const Subprotocol = "shrike-link.1"

// MaxMessage is the C10 message limit, for each frame and the reassembled
// message. A longer message closes the link with 1009.
const MaxMessage = 2 << 20

// Close codes of C10 ("Messages").
const (
	CodeGoingAway  websocket.StatusCode = 1001
	CodeTooBig     websocket.StatusCode = 1009
	CodeRejected   websocket.StatusCode = 4001
	CodeSuperseded websocket.StatusCode = 4002
	CodeProtocol   websocket.StatusCode = 4003
	CodeConflict   websocket.StatusCode = 4009
)

// Supersedes before conflict (C10 "Limits": more than 3 in 10 min).
const (
	supersedeLimit  = 3
	supersedeWindow = 10 * time.Minute
)

// Inbound message rate per link: a bucket of rateBurst messages refilled
// one per rateEvery. A v1 daemon sends hello once and status at most once
// per 5 s (C10 "Limits"); over the bucket the link closes with 4003.
const (
	rateBurst = 10
	rateEvery = 5 * time.Second
)

// Options are the hub's timings and limits. Zero values take the
// defaults; tests shorten the timings.
type Options struct {
	// HelloWait: an upgraded link without hello is closed with 4003.
	HelloWait time.Duration
	// Silence: a link without any frame (pings included) for this long
	// is dropped without a close frame (C10: 45 s; the daemon sees 1006).
	Silence time.Duration
	// Recheck: how often each open link's credential and conflict are
	// read again and the last contacts written.
	Recheck time.Duration
	// Write bounds sending one message.
	Write time.Duration
	// MaxLinks bounds open links plus upgrades in progress.
	MaxLinks int
}

// Defaults.
const (
	DefaultHelloWait = 10 * time.Second // C10 "Limits": hello_ack after hello
	DefaultSilence   = 45 * time.Second // C10 "Limits"
	DefaultRecheck   = 10 * time.Second
	DefaultWrite     = 10 * time.Second
	DefaultMaxLinks  = 4096
)

// Retry-After of a 503 on the upgrade.
const (
	RetryShutdown = 10 * time.Second // a restart is usually that quick
	RetryFull     = 60 * time.Second
)

// Store is what the hub needs from the store.
type Store = store.LinkStore

// Peer is an authenticated upgrade request.
type Peer struct {
	InstanceID string
	SecretHash []byte // SHA-256 of the credential's secret, as authenticated
	Source     string // the TCP peer address
}

// Hub holds the open links.
type Hub struct {
	st  Store
	log *slog.Logger
	opt Options

	mu         sync.Mutex
	links      map[string]*session    // by instance id
	supersedes map[string][]time.Time // recent supersedes by instance id
	reserved   int                    // open links plus upgrades in progress
	closing    bool
	wg         sync.WaitGroup // one per reservation

	loop sync.Once
	stop chan struct{}
}

// New returns a hub over st.
func New(st Store, log *slog.Logger, opt Options) *Hub {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&opt.HelloWait, DefaultHelloWait)
	def(&opt.Silence, DefaultSilence)
	def(&opt.Recheck, DefaultRecheck)
	def(&opt.Write, DefaultWrite)
	if opt.MaxLinks == 0 {
		opt.MaxLinks = DefaultMaxLinks
	}
	return &Hub{st: st, log: log, opt: opt, links: map[string]*session{},
		supersedes: map[string][]time.Time{}, stop: make(chan struct{})}
}

// Reserve takes a place for one upgrade. It returns release, to call when
// the upgrade or the link ends, or nil and how long the client should
// wait (503 Retry-After) when the hub is shutting down or full.
func (h *Hub) Reserve() (release func(), retryAfter time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.closing:
		return nil, RetryShutdown
	case h.reserved >= h.opt.MaxLinks:
		return nil, RetryFull
	}
	h.reserved++
	h.wg.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			h.mu.Lock()
			h.reserved--
			h.mu.Unlock()
			h.wg.Done()
		})
	}, 0
}

// Serve upgrades an authenticated request (the caller checked the
// subprotocol) and runs the link until it ends. Call it with a
// reservation held.
func (h *Hub) Serve(w http.ResponseWriter, r *http.Request, p Peer) {
	h.loop.Do(func() { go h.recheckLoop() })
	s := &session{h: h, peer: p, id: ulid.New(time.Now()), done: make(chan struct{})}
	s.touch()
	touch := func(context.Context, []byte) { s.touch() }
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:    []string{Subprotocol},
		CompressionMode: websocket.CompressionDisabled, // C10: no extensions
		// The server refused any request with an Origin header already.
		InsecureSkipVerify: true,
		OnPingReceived:     func(ctx context.Context, b []byte) bool { touch(ctx, b); return true },
		OnPongReceived:     touch,
	})
	if err != nil {
		h.log.Debug("link upgrade failed", "instance", p.InstanceID, "source", p.Source, "error", err)
		return
	}
	s.conn = conn
	conn.SetReadLimit(MaxMessage)
	defer conn.CloseNow()

	// The credential may have changed since the request was authenticated;
	// an instance in conflict is closed right after the upgrade (C10).
	ctx, cancel := context.WithTimeout(context.Background(), h.opt.Write)
	check, err := h.st.LinkCheck(ctx, p.InstanceID)
	cancel()
	switch {
	case err != nil && !errors.Is(err, store.ErrNotFound):
		h.log.Error("link: reading the instance failed", "instance", p.InstanceID, "error", err)
		s.close(CodeGoingAway, "control plane unavailable")
		return
	case err != nil || !bytes.Equal(check.SecretHash, p.SecretHash):
		s.close(CodeRejected, "credential revoked or replaced")
		return
	case check.Conflict:
		s.close(CodeConflict, conflictReason)
		return
	}

	old, conflict, closing := h.register(s)
	if closing {
		s.close(CodeGoingAway, "control plane stopping")
		return
	}
	if conflict {
		sources := [2]string{old.peer.Source, p.Source}
		h.log.Warn("link conflict: instance marked conflict, every link is refused until cleared",
			"instance", p.InstanceID, "sources", sources[:])
		ctx, cancel := context.WithTimeout(context.Background(), h.opt.Write)
		if err := h.st.SetConflict(ctx, p.InstanceID, sources, time.Now()); err != nil {
			h.log.Error("link: storing the conflict failed", "instance", p.InstanceID, "error", err)
		}
		cancel()
		go old.close(CodeConflict, conflictReason)
		s.close(CodeConflict, conflictReason)
		return
	}
	if old != nil {
		h.log.Warn("link superseded by a newer link of the instance", "instance", p.InstanceID,
			"old_source", old.peer.Source, "source", p.Source)
		go old.close(CodeSuperseded, "superseded by a newer link of this instance")
	}
	defer h.unregister(s)
	s.run()
}

const conflictReason = "instance in conflict (cloned credential): enrol the copy as a new instance"

// register makes s the instance's link. It returns the link s supersedes,
// and conflict when that is one supersede too many: then neither link
// stays. While shutting down it registers nothing and returns closing.
func (h *Hub) register(s *session) (old *session, conflict, closing bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closing {
		return nil, false, true
	}
	id := s.peer.InstanceID
	old = h.links[id]
	if old != nil {
		now := time.Now()
		recent := h.supersedes[id][:0]
		for _, t := range h.supersedes[id] {
			if now.Sub(t) < supersedeWindow {
				recent = append(recent, t)
			}
		}
		recent = append(recent, now)
		if len(recent) > supersedeLimit {
			delete(h.supersedes, id)
			delete(h.links, id)
			return old, true, false
		}
		h.supersedes[id] = recent
	}
	h.links[id] = s
	return old, false, false
}

func (h *Hub) unregister(s *session) {
	h.mu.Lock()
	if h.links[s.peer.InstanceID] == s {
		delete(h.links, s.peer.InstanceID)
	}
	h.mu.Unlock()
	if !s.helloDone.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), h.opt.Write)
	defer cancel()
	if err := h.st.LinkClosed(ctx, s.contact()); err != nil {
		h.log.Error("link: recording the close failed", "instance", s.peer.InstanceID, "error", err)
	}
}

func (h *Hub) open() []*session {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*session, 0, len(h.links))
	for _, s := range h.links {
		out = append(out, s)
	}
	return out
}

// recheckLoop notices what the CLI changed in the database: a revoked or
// replaced credential closes the link with 4001 (C10 enrolment rules 8
// and 9), a conflict with 4009. It also writes the last contacts.
func (h *Hub) recheckLoop() {
	t := time.NewTicker(h.opt.Recheck)
	defer t.Stop()
	for {
		select {
		case <-h.stop:
			return
		case <-t.C:
			h.recheck()
		}
	}
}

func (h *Hub) recheck() {
	ctx, cancel := context.WithTimeout(context.Background(), h.opt.Recheck)
	defer cancel()
	var contacts []store.LinkContact
	for _, s := range h.open() {
		check, err := h.st.LinkCheck(ctx, s.peer.InstanceID)
		switch {
		case err != nil && !errors.Is(err, store.ErrNotFound):
			h.log.Error("link: re-checking the credential failed", "instance", s.peer.InstanceID, "error", err)
			continue
		case err != nil || !bytes.Equal(check.SecretHash, s.peer.SecretHash):
			h.log.Info("link closed: credential revoked or replaced", "instance", s.peer.InstanceID)
			go s.close(CodeRejected, "credential revoked or replaced")
			continue
		case check.Conflict:
			go s.close(CodeConflict, conflictReason)
			continue
		}
		if s.helloDone.Load() {
			contacts = append(contacts, s.contact())
		}
	}
	if err := h.st.LinkContact(ctx, contacts); err != nil {
		h.log.Error("link: writing last contacts failed", "error", err)
	}
}

// Shutdown refuses new links (503), closes every open link with 1001
// (C10: the daemon then waits its wider first window) and returns when
// every link has ended, dropping those still open after shutdownWait.
func (h *Hub) Shutdown() {
	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		return
	}
	h.closing = true
	h.mu.Unlock()
	close(h.stop)
	for _, s := range h.open() {
		go s.close(CodeGoingAway, "control plane stopping")
	}
	done := make(chan struct{})
	go func() { h.wg.Wait(); close(done) }()
	select {
	case <-done:
		return
	case <-time.After(shutdownWait):
	}
	for _, s := range h.open() {
		s.drop()
	}
	<-done
}

// shutdownWait bounds the close handshakes at shutdown.
const shutdownWait = 5 * time.Second
