// Package link is the control plane side of the C10 WebSocket link,
// GET /v1/link (dev-docs/contracts/control-plane-link.md, "Messages").
//
// The server (internal/server) answers the HTTP refusals (Origin, 429,
// 401, 503, 426) and hands an authenticated upgrade to Hub.Serve. The Hub
// keeps one link per instance: a new link supersedes the old (4002) once
// its hello is recorded, and more than 3 supersedes in 10 min that the
// old link answered mark the instance in conflict (4009). A session per
// link runs hello, status and liveness. Later message types
// (config_offer, event_label, api_request) are sent through a session and
// handled in session.handle.
package link

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// Subprotocol is the only link version this control plane speaks.
const Subprotocol = "shrike-link.1"

// MaxMessage is the C10 message limit, for each frame and the reassembled
// message. A longer message closes the link with 1009.
const MaxMessage = 2 << 20

// MaxStatus bounds the body of a status message the control plane keeps;
// a larger one is answered error bad_request and not stored. A C3 Status
// is a few KiB.
const MaxStatus = 64 << 10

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

// Inbound limits per link after hello (C10: above its inbound limits a
// side answers error busy; 4003 only for a protocol error). status is not
// limited: only the newest is kept, in memory, so more status overwrites.
// Messages the control plane would answer (an unknown type) take one from
// a bucket of answerBurst refilled one per answerEvery; over it they are
// answered error busy. Answers to nothing are ignored. More than
// floodLimit messages of any type within floodWindow is a sustained
// flood, which no daemon keeping C10 sends (status at most once per 5 s):
// the link closes with 4003.
const (
	answerBurst = 10
	answerEvery = 5 * time.Second
	floodLimit  = 100
	floodWindow = 10 * time.Second
)

// storeWait bounds each store step of the hub: the hello write and the
// read that may follow it together (under the daemon's 10 s hello_ack
// wait), the check after the upgrade, and the two calls of each re-check.
const storeWait = 5 * time.Second

// Options are the hub's timings and limits. Zero values take the
// defaults; tests shorten the timings.
type Options struct {
	// HelloWait: an upgraded link without hello is closed with 4003.
	HelloWait time.Duration
	// Silence: a link without any frame (pings included) for this long
	// is dropped without a close frame (C10: 45 s; the daemon sees 1006).
	Silence time.Duration
	// Recheck: how often each open link's credential and conflict are
	// read again and the links' state written (LinkFlush).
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
	// DefaultMaxLinks: see "Memory and store load" in
	// dev-docs/control-plane.md for what a link costs.
	DefaultMaxLinks = 4096
)

// Retry-After of a 503 on the upgrade.
const (
	RetryShutdown = 10 * time.Second // a restart is usually that quick
	RetryFull     = 60 * time.Second
)

// Store is what the hub needs from the store.
type Store interface {
	store.LinkStore
	DeliveryStates(ctx context.Context, instanceIDs []string) (map[string]store.DeliveryState, error)
	RecordOffer(ctx context.Context, o store.Offer) error
	RecordResult(ctx context.Context, r store.OfferResult) error
}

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
	links      map[string]*session    // after hello, by instance id
	all        map[*session]struct{}  // every upgraded link, for Shutdown
	ended      []*session             // recorded at hello, ended since the last flush
	supersedes map[string][]time.Time // answered supersedes by instance id
	conflicted map[string]bool        // marked in conflict by this process, not seen cleared yet
	seq        uint64                 // the last link id
	reserved   int                    // open links plus upgrades in progress
	fullLogged time.Time
	closing    bool
	wg         sync.WaitGroup // one per reservation

	loop     sync.Once
	stop     chan struct{}
	loopDone chan struct{}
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
	return &Hub{st: st, log: log, opt: opt, links: map[string]*session{}, all: map[*session]struct{}{},
		supersedes: map[string][]time.Time{}, conflicted: map[string]bool{},
		stop: make(chan struct{}), loopDone: make(chan struct{})}
}

// Reserve takes a place for one authenticated upgrade. It returns
// release, to call when the upgrade or the link ends, or nil and how long
// the client should wait (503 Retry-After) when the hub is shutting down
// or full. A full hub logs a warning at most once a minute.
func (h *Hub) Reserve() (release func(), retryAfter time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.closing:
		return nil, RetryShutdown
	case h.reserved >= h.opt.MaxLinks:
		if now := time.Now(); now.Sub(h.fullLogged) >= time.Minute {
			h.fullLogged = now
			h.log.Warn("link limit reached: new links are refused with 503 until one ends", "max_links", h.opt.MaxLinks)
		}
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
// upgrade headers and the subprotocol) and runs the link until it ends.
// Call it with a reservation held.
func (h *Hub) Serve(w http.ResponseWriter, r *http.Request, p Peer) {
	h.loop.Do(func() { go h.recheckLoop() })
	s := &session{h: h, peer: p, done: make(chan struct{})}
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
	if !h.track(s) {
		s.close(CodeGoingAway, "control plane stopping")
		return
	}
	defer h.untrack(s)

	// The credential may have changed since the request was authenticated;
	// an instance in conflict is closed right after the upgrade (C10).
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	code, reason := h.check(ctx, p)
	cancel()
	if code != 0 {
		s.close(code, reason)
		return
	}
	h.cleared(p.InstanceID)
	s.run()
}

// check reads the instance of p again and returns the close code and
// reason for a link of p, or 0 when it may link: 4001 when its credential
// is revoked or not the one p authenticated with, 4009 when it is in
// conflict, 1001 when the store fails. ctx bounds the read.
func (h *Hub) check(ctx context.Context, p Peer) (websocket.StatusCode, string) {
	checks, err := h.st.LinkChecks(ctx, []string{p.InstanceID})
	check, known := checks[p.InstanceID]
	switch {
	case err != nil:
		h.log.Error("link: reading the instance failed", "instance", p.InstanceID, "error", err)
		return CodeGoingAway, "control plane unavailable"
	case !known || !bytes.Equal(check.SecretHash, p.SecretHash):
		return CodeRejected, rejectedReason
	case check.Conflict:
		return CodeConflict, conflictReason
	}
	return 0, ""
}

const (
	conflictReason   = "instance in conflict (cloned credential): enrol the copy as a new instance"
	rejectedReason   = "credential revoked or replaced"
	supersededReason = "superseded by a newer link of this instance"
)

// track adds an upgraded link, unless the hub is shutting down.
func (h *Hub) track(s *session) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closing {
		return false
	}
	h.all[s] = struct{}{}
	return true
}

// untrack removes an ended link. One whose hello was recorded is written
// as ended at the next flush.
func (h *Hub) untrack(s *session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.all, s)
	if h.links[s.peer.InstanceID] == s {
		delete(h.links, s.peer.InstanceID)
	}
	if s.id != "" {
		h.ended = append(h.ended, s)
	}
}

// nextID numbers links in the order of their hello. Fixed width, so the
// store's string comparison is this order (store.LinkOpened).
func (h *Hub) nextID() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	return fmt.Sprintf("%020d", h.seq)
}

// register makes s, whose hello is recorded, the instance's link. It
// returns the link s supersedes, or a close code for s: 1001 while
// shutting down, 4002 when a newer link of the instance registered first.
func (h *Hub) register(s *session) (old *session, refuse websocket.StatusCode) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closing {
		return nil, CodeGoingAway
	}
	id := s.peer.InstanceID
	old = h.links[id]
	if old != nil && old.id > s.id {
		return nil, CodeSuperseded
	}
	h.links[id] = s
	return old, 0
}

// supersede closes old, which s replaced, with 4002. Only a link that
// answers the close handshake counts toward conflict (C10 enrolment rule
// 12): a half-open link left by a network flap does not answer.
func (h *Hub) supersede(old, s *session) {
	h.log.Warn("link superseded by a newer link of the instance", "instance", s.peer.InstanceID,
		"old_source", old.peer.Source, "source", s.peer.Source)
	if !old.close(CodeSuperseded, supersededReason) {
		h.log.Debug("superseded link did not answer the close: not counted", "instance", s.peer.InstanceID,
			"old_source", old.peer.Source)
		return
	}
	if h.countSupersede(s.peer.InstanceID, time.Now()) {
		h.conflict(old, s)
	}
}

// cleared notes that an instance this process marked in conflict is no
// longer in conflict (the operator cleared it, or re-enrolled it): its
// supersede count starts again from zero.
func (h *Hub) cleared(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conflicted[id] {
		delete(h.conflicted, id)
		delete(h.supersedes, id)
	}
}

// countSupersede records an answered supersede and reports whether it is
// one too many. Until the conflict is seen cleared, answers (of links
// superseded before the conflict, still closing) are not counted.
func (h *Hub) countSupersede(id string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conflicted[id] {
		return false
	}
	recent := append(within(h.supersedes[id], now), now)
	if len(recent) > supersedeLimit {
		delete(h.supersedes, id)
		h.conflicted[id] = true
		return true
	}
	h.supersedes[id] = recent
	return false
}

// within returns the times of ts inside the supersede window, in place.
func within(ts []time.Time, now time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < supersedeWindow {
			out = append(out, t)
		}
	}
	return out
}

// conflict marks the instance in conflict with the two links that made
// it and closes its open link with 4009. Later links are closed with
// 4009 after the upgrade until the operator clears it.
func (h *Hub) conflict(old, s *session) {
	id := s.peer.InstanceID
	c := store.Conflict{At: time.Now(), Sources: [2]string{old.peer.Source, s.peer.Source},
		Names: [2]string{old.name, s.name}}
	h.log.Warn("link conflict: two hosts use the instance's credential; every link is refused until cleared",
		"instance", id, "sources", c.Sources[:], "names", c.Names[:])
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	if err := h.st.SetConflict(ctx, id, c); err != nil {
		h.log.Error("link: storing the conflict failed", "instance", id, "error", err)
	}
	cancel()
	h.mu.Lock()
	cur := h.links[id]
	delete(h.links, id)
	h.mu.Unlock()
	if cur != nil {
		cur.close(CodeConflict, conflictReason)
	}
}

// recheckLoop notices what the CLI changed in the database and writes
// the links' state, every Recheck.
func (h *Hub) recheckLoop() {
	defer close(h.loopDone)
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

// tick prunes the supersede memory and returns the registered links and
// those that ended since the last tick.
func (h *Hub) tick(now time.Time) (open, ended []*session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, ts := range h.supersedes {
		if ts = within(ts, now); len(ts) == 0 {
			delete(h.supersedes, id)
		} else {
			h.supersedes[id] = ts
		}
	}
	open = make([]*session, 0, len(h.links))
	for _, s := range h.links {
		open = append(open, s)
	}
	ended, h.ended = h.ended, nil
	return open, ended
}

// recheck reads every open link's credential and conflict in one query:
// a revoked or replaced credential closes the link with 4001 (C10
// enrolment rules 8 and 9), a conflict with 4009. Then it writes the
// links' state in one transaction.
func (h *Hub) recheck() {
	open, ended := h.tick(time.Now())
	ids := make([]string, len(open))
	for i, s := range open {
		ids[i] = s.peer.InstanceID
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	checks, err := h.st.LinkChecks(ctx, ids)
	cancel()
	var keep []*session
	if err != nil {
		h.log.Error("link: re-checking open links failed", "links", len(open), "error", err)
	} else {
		for _, s := range open {
			c, ok := checks[s.peer.InstanceID]
			switch {
			case !ok || !bytes.Equal(c.SecretHash, s.peer.SecretHash):
				h.log.Info("link closed: credential revoked or replaced", "instance", s.peer.InstanceID)
				go s.close(CodeRejected, rejectedReason)
			case c.Conflict:
				go s.close(CodeConflict, conflictReason)
			default:
				keep = append(keep, s)
			}
		}
	}
	h.flush(open, ended)
	h.deliver(keep)
}

// deliver reads the delivery state of the given links in one query and
// offers each its desired bundle where needed (delivery.go).
func (h *Hub) deliver(links []*session) {
	var ids []string
	gens := map[*session]uint64{}
	for _, s := range links {
		if s.config {
			ids = append(ids, s.peer.InstanceID)
			gens[s] = s.deliveryGen()
		}
	}
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	states, err := h.st.DeliveryStates(ctx, ids)
	cancel()
	if err != nil {
		h.log.Error("link: reading delivery states failed", "links", len(ids), "error", err)
		return
	}
	for s, gen := range gens {
		if st, ok := states[s.peer.InstanceID]; ok {
			// Concurrently: a slow peer's write (up to Write) must not
			// hold up the others' offers. dmu orders each session's own.
			go s.deliver(st, gen)
		}
	}
}

// flush writes the newest status of each link that sent one, the last
// contact of open links and the end of ended ones. A failed write loses
// them: the daemon sends status at least every 60 s, and an ended link
// whose end was not written counts as offline once its last contact is
// older than store.OnlineWithin.
func (h *Hub) flush(open, ended []*session) {
	var f store.LinkFlush
	for _, s := range open {
		if st := s.takeStatus(); st != nil {
			f.Statuses = append(f.Statuses, *st)
		}
		f.Contacts = append(f.Contacts, s.contact())
	}
	for _, s := range ended {
		if st := s.takeStatus(); st != nil {
			f.Statuses = append(f.Statuses, *st)
		}
		f.Closed = append(f.Closed, s.contact())
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	defer cancel()
	if err := h.st.LinkFlush(ctx, f); err != nil {
		h.log.Error("link: writing the links' state failed", "statuses", len(f.Statuses),
			"open", len(f.Contacts), "ended", len(f.Closed), "error", err)
	}
}

// Shutdown refuses new links (503), closes every link with 1001 (C10:
// the daemon then waits its wider first window), waits for every link to
// end and writes their state. Each close is bounded by the WebSocket
// library's close handshake (5 s to write the close frame, then 5 s for
// the answer), so Shutdown returns within about 10 s even when peers do
// not answer.
func (h *Hub) Shutdown() {
	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		return
	}
	h.closing = true
	all := make([]*session, 0, len(h.all))
	for s := range h.all {
		all = append(all, s)
	}
	h.mu.Unlock()
	close(h.stop)
	for _, s := range all {
		go s.close(CodeGoingAway, "control plane stopping")
	}
	h.wg.Wait()
	h.loop.Do(func() { close(h.loopDone) }) // the loop never started
	<-h.loopDone
	_, ended := h.tick(time.Now())
	h.flush(nil, ended)
}
