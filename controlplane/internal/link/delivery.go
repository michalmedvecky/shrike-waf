package link

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

// Delivery over the link (C10 "Configuration delivery"; dev-docs/
// control-plane.md, "Delivery over the link"). The store is the
// authority: it holds the desired bundle, what the daemon reported, the
// outstanding offer and what holds a re-offer back. Offers are made only
// by the hub's tick (Hub.deliver), every Recheck, so a change made by the
// CLI is offered within one tick; a session keeps only the id of its
// outstanding offer, to tell an answer to it from one to nothing without
// a store read.

// maxResultErrors is C10's cap on config_result.errors; more are counted
// as omitted. maxItems caps the other lists kept from a peer: a result's
// replaced and hello's delivery config_sets.
const (
	maxResultErrors = 100
	maxItems        = 100
)

// maxPeerString bounds each string of a stored result (C10 "Limits":
// logged peer text, 512 B).
const maxPeerString = 512

// maxOutstanding caps outstanding offers fleet-wide. 64 bounds what one
// configuration change costs at once: egress (64 bundles of at most
// 4 MiB plus their artifacts in flight), store load (64 results and
// fetch scope reads at a time over SQLite's one connection), and blast
// radius (a bad bundle reaches at most 64 instances before their
// results show it). Instances over the cap are offered at later ticks,
// as results free places; a fleet of 4096 at 10 s ticks takes at least
// 64 ticks only when each offer needs a whole tick.
const maxOutstanding = 64

// configOffer is ConfigOfferBody.
type configOffer struct {
	Digest     string                `json:"digest"`
	SizeBytes  int64                 `json:"size_bytes"`
	ConfigSets []delivery.SetVersion `json:"config_sets"`
}

// outstanding is the id of the session's outstanding offer, or "".
func (s *session) outstanding() string {
	s.omu.Lock()
	defer s.omu.Unlock()
	return s.offerID
}

// setOutstanding makes id the outstanding offer's. Only the tick calls
// it, once the store recorded the offer: the store's compare-and-set
// proved the state, so whatever the session held is replaced.
func (s *session) setOutstanding(id string) {
	s.omu.Lock()
	defer s.omu.Unlock()
	s.offerID = id
}

// clearOutstanding forgets the outstanding offer if it is still id. An
// answer to offer A must not clear an offer B that the tick recorded
// meanwhile.
func (s *session) clearOutstanding(id string) {
	s.omu.Lock()
	defer s.omu.Unlock()
	if s.offerID == id {
		s.offerID = ""
	}
}

// tickOffer is one offer the tick decided on.
type tickOffer struct {
	s     *session
	offer store.Offer
	size  int64
}

// deliver is the delivery part of a tick, for the open links whose
// daemon announced config: in one read, the pause and every link's
// state; offers past their deadline end as failed; then SyncOf decides
// each link, within maxOutstanding; the offers are recorded in one
// transaction and sent concurrently. No lock is held across a store or
// network write.
func (h *Hub) deliver(links []*session) {
	var ids []string
	byID := map[string]*session{}
	for _, s := range links {
		if s.config {
			ids = append(ids, s.peer.InstanceID)
			byID[s.peer.InstanceID] = s
		}
	}
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	defer cancel()
	paused, err := h.st.DeliveryPaused(ctx)
	if err != nil {
		h.log.Error("link: reading the delivery pause failed", "error", err)
		return
	}
	states, err := h.st.DeliveryStates(ctx, ids)
	if err != nil {
		h.log.Error("link: reading delivery states failed", "links", len(ids), "error", err)
		return
	}
	sort.Strings(ids) // a stable order, so the cap serves instances in turn
	now := time.Now()
	timedOut, outstanding := 0, 0
	var supersede, fresh []tickOffer
	for _, id := range ids {
		s, st := byID[id], states[id]
		if o := st.Delivery.Offer; o != nil && !now.Before(o.Deadline) {
			if h.timeout(ctx, s, *o, now) {
				timedOut++
			}
			continue
		}
		if st.Delivery.Offer != nil {
			outstanding++
		}
		verdict, offer := store.SyncOf(store.SyncInput{Desired: st.Desired, Delivery: st.Delivery, Linked: true,
			Config: true, Paused: paused != nil, Now: now})
		if !offer || verdict != store.SyncPending {
			continue
		}
		o := tickOffer{s: s, size: st.Desired.SizeBytes, offer: store.Offer{InstanceID: id, LinkID: s.id,
			OfferID: ulid.New(now), Digest: st.Desired.Digest, ConfigSets: st.Desired.ConfigSets, At: now}}
		if st.Delivery.Offer != nil {
			o.offer.PrevOfferID = st.Delivery.Offer.ID
			supersede = append(supersede, o)
		} else {
			fresh = append(fresh, o)
		}
	}
	// A superseding offer takes no new place; new ones fill the rest.
	room := max(maxOutstanding-outstanding, 0)
	waiting := max(len(fresh)-room, 0)
	todo := append(supersede, fresh[:len(fresh)-waiting]...)
	offers := make([]store.Offer, len(todo))
	for i, o := range todo {
		offers[i] = o.offer
	}
	recorded, err := h.st.RecordOffers(ctx, offers)
	if err != nil {
		h.log.Error("link: recording offers failed", "offers", len(offers), "error", err)
		return
	}
	sent := 0
	for i, o := range todo {
		// Not recorded: the link, the bundle or the outstanding offer
		// changed since the read; the next tick decides again.
		if !recorded[i] {
			continue
		}
		o.s.setOutstanding(o.offer.OfferID)
		sent++
		h.goTracked(func() { o.s.sendOffer(o.offer, o.size) })
	}
	if sent+timedOut+waiting > 0 {
		h.log.Info("delivery tick", "offered", sent, "superseding", len(supersede), "timed_out", timedOut,
			"waiting_for_cap", waiting, "outstanding_before", outstanding, "paused", paused != nil)
	}
}

// sendOffer sends a recorded offer. Concurrently with the tick's other
// sends: a slow peer's write (up to Write) holds up only its own.
func (s *session) sendOffer(o store.Offer, size int64) {
	s.sendID(o.OfferID, "config_offer", nil, configOffer{Digest: o.Digest, SizeBytes: size,
		ConfigSets: nonNilSets(o.ConfigSets)})
	s.h.log.Debug("config offered", "instance", o.InstanceID, "digest", o.Digest, "superseding", o.PrevOfferID != "")
}

func nonNilSets(sets []delivery.SetVersion) []delivery.SetVersion {
	if sets == nil {
		return []delivery.SetVersion{}
	}
	return sets
}

// timeout ends an offer that outlived its deadline as failed, and
// reports whether it did. The daemon is not told (C10 has no withdraw);
// its late answer no longer matches and is ignored.
func (h *Hub) timeout(ctx context.Context, s *session, o store.OfferRef, now time.Time) bool {
	wait := o.Deadline.Sub(o.At).Round(time.Second)
	errs, _ := json.Marshal([]validationError{{Message: "no config_result within " + wait.String()}})
	ok, err := h.st.RecordResult(ctx, store.OfferResult{InstanceID: s.peer.InstanceID, LinkID: o.LinkID, OfferID: o.ID,
		Outcome: store.OutcomeFailed, Errors: errs, Replaced: json.RawMessage("[]"), At: now})
	if err != nil {
		h.log.Error("link: recording an offer timeout failed", "instance", s.peer.InstanceID, "error", err)
		return false
	}
	if ok {
		s.clearOutstanding(o.ID)
		h.log.Warn("config not delivered", "instance", s.peer.InstanceID, "digest", o.Digest, "outcome", store.OutcomeFailed,
			"error", "no config_result within "+wait.String())
	}
	return ok
}

// resultBody is ConfigResultBody. Errors keep the C3 ValidationError
// fields the control plane shows; unknown fields are dropped.
type resultBody struct {
	Outcome       *string           `json:"outcome"`
	Revision      json.RawMessage   `json:"revision"`
	Replaced      []referrer        `json:"replaced"`
	Errors        []validationError `json:"errors"`
	ErrorsOmitted *int              `json:"errors_omitted"`
}

type referrer struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type validationError struct {
	Path    string  `json:"path"`
	Kind    *string `json:"kind,omitempty"`
	Name    *string `json:"name,omitempty"`
	File    *string `json:"file,omitempty"`
	Line    *int64  `json:"line,omitempty"`
	Message string  `json:"message"`
}

// parsedResult is a config_result made ready to store.
type parsedResult struct {
	outcome  string
	revision *int64
	errors   []validationError
	omitted  int
	replaced []referrer
}

// parseRevision reads a revision that is null or an integer.
func parseRevision(raw json.RawMessage) (*int64, error) {
	if raw == nil {
		return nil, errors.New("no revision")
	}
	var r *int64
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, errors.New("revision is neither null nor an integer")
	}
	return r, nil
}

// parseResult checks a ConfigResultBody. An unknown outcome reads as
// failed (C10 rule 4). Errors past 100 count as omitted; every string
// kept is clipped like other peer text.
func parseResult(body json.RawMessage) (parsedResult, error) {
	var b resultBody
	if err := json.Unmarshal(body, &b); err != nil {
		return parsedResult{}, errors.New("config_result body does not match ConfigResultBody")
	}
	if b.Outcome == nil {
		return parsedResult{}, errors.New("config_result body has no outcome")
	}
	rev, err := parseRevision(b.Revision)
	if err != nil {
		return parsedResult{}, errors.New("config_result " + err.Error())
	}
	r := parsedResult{outcome: *b.Outcome, revision: rev, replaced: b.Replaced}
	switch r.outcome {
	case store.OutcomeActivated, store.OutcomeUnchanged, store.OutcomeRejected, store.OutcomeFailed, store.OutcomeSuperseded:
	default:
		r.outcome = store.OutcomeFailed
	}
	if b.ErrorsOmitted != nil && *b.ErrorsOmitted > 0 {
		r.omitted = *b.ErrorsOmitted
	}
	if len(b.Errors) > maxResultErrors {
		r.omitted += len(b.Errors) - maxResultErrors
		b.Errors = b.Errors[:maxResultErrors]
	}
	cl := func(p *string) {
		if p != nil {
			*p = peertext.Clip(*p, maxPeerString)
		}
	}
	for i := range b.Errors {
		e := &b.Errors[i]
		cl(&e.Path)
		cl(&e.Message)
		cl(e.Kind)
		cl(e.Name)
		cl(e.File)
	}
	r.errors = b.Errors
	if len(r.replaced) > maxItems {
		r.replaced = r.replaced[:maxItems]
	}
	for i := range r.replaced {
		r.replaced[i].Kind, r.replaced[i].Name = clip(r.replaced[i].Kind), clip(r.replaced[i].Name)
	}
	return r, nil
}

// result handles a config_result. One that does not answer the
// outstanding offer is ignored (a superseded offer's answer, usually).
// A malformed one that does is recorded as failed, so that the offer
// ends and is retried with backoff. Never answered (C10).
func (s *session) result(env envelope) {
	id := s.outstanding()
	if id == "" || env.ReplyTo == nil || *env.ReplyTo != id {
		s.h.log.Debug("link: config_result for no outstanding offer ignored", "instance", s.peer.InstanceID)
		return
	}
	r, err := parseResult(env.Body)
	known := err == nil
	if err != nil {
		s.h.log.Warn("link: malformed config_result, counted as failed", "instance", s.peer.InstanceID, "error", err)
		r = parsedResult{outcome: store.OutcomeFailed,
			errors: []validationError{{Message: "the control plane could not read the config_result: " + err.Error()}}}
	}
	s.finish(id, r, known)
}

// offerError handles an error message answering the outstanding offer:
// the offer ends as failed, with the error's message.
func (s *session) offerError(env envelope) {
	id := s.outstanding()
	if id == "" || env.ReplyTo == nil || *env.ReplyTo != id {
		s.h.log.Debug("link: unexpected error ignored", "instance", s.peer.InstanceID)
		return
	}
	var e struct{ Code, Message string }
	_ = json.Unmarshal(env.Body, &e)
	s.finish(id, parsedResult{outcome: store.OutcomeFailed, errors: []validationError{{
		Message: peertext.Clip("the daemon answered the offer with error "+e.Code+": "+e.Message, maxPeerString)}}}, false)
}

// finish records r as the result of offer id. The store decides whether
// it still answers the instance's outstanding offer over this link.
// Either way the store no longer holds offer id, so the session forgets
// it, but only if it is still id: a superseding offer recorded since
// stays. A result whose store write fails leaves the offer outstanding
// until its deadline.
func (s *session) finish(id string, r parsedResult, revisionKnown bool) {
	errs := r.errors
	if errs == nil {
		errs = []validationError{}
	}
	replaced := r.replaced
	if replaced == nil {
		replaced = []referrer{}
	}
	ej, _ := json.Marshal(errs)
	rj, _ := json.Marshal(replaced)
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	ok, err := s.h.st.RecordResult(ctx, store.OfferResult{InstanceID: s.peer.InstanceID, LinkID: s.id, OfferID: id,
		Outcome: r.outcome, Revision: r.revision, RevisionKnown: revisionKnown, Errors: ej, ErrorsOmitted: r.omitted,
		Replaced: rj, At: time.Now()})
	cancel()
	if err != nil {
		s.h.log.Error("link: recording a config_result failed; the offer ends at its deadline", "instance", s.peer.InstanceID,
			"error", err)
		return
	}
	s.clearOutstanding(id)
	if !ok {
		s.h.log.Debug("link: config_result for an offer no longer outstanding ignored", "instance", s.peer.InstanceID)
		return
	}
	if revisionKnown {
		s.staleStatusRevision()
	}
	attrs := []any{"instance", s.peer.InstanceID, "outcome", r.outcome}
	if r.revision != nil {
		attrs = append(attrs, "revision", *r.revision)
	}
	switch r.outcome {
	case store.OutcomeActivated, store.OutcomeUnchanged:
		s.h.log.Debug("config delivered", attrs...)
	case store.OutcomeSuperseded:
		s.h.log.Debug("config offer superseded", attrs...)
	default:
		if len(errs) > 0 {
			attrs = append(attrs, "error", errs[0].Message)
		}
		attrs = append(attrs, "errors", len(errs)+r.omitted)
		s.h.log.Warn("config not delivered", attrs...)
	}
}

// staleStatusRevision keeps the pending status from writing its
// revision: a result came after it, and the result's revision is newer.
func (s *session) staleStatusRevision() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil {
		s.pending.HasRevision = false
	}
}

// statusRevision reads the C3 revision of a status (C10 rule 6: a local
// change on the instance makes a rejected digest eligible again).
func statusRevision(status json.RawMessage) (*int64, bool) {
	var st struct {
		Revision json.RawMessage `json:"revision"`
	}
	if json.Unmarshal(status, &st) != nil || st.Revision == nil {
		return nil, false
	}
	rev, err := parseRevision(st.Revision)
	return rev, err == nil
}

// helloDelivery reads hello's revision and delivery (C10 HelloBody). A
// malformed or missing one is read as null (none reported, revision
// unknown) with an error to log: the link stays up, and the desired
// bundle is offered over whatever the daemon holds. Only identity
// fields close a hello with 4003.
func helloDelivery(h helloBody) (*int64, *store.Delivered, error) {
	rev, revErr := parseRevision(h.Revision)
	if revErr != nil {
		revErr = errors.New("hello " + revErr.Error())
	}
	del, err := helloDelivered(h.Delivery)
	return rev, del, errors.Join(revErr, err)
}

func helloDelivered(raw json.RawMessage) (*store.Delivered, error) {
	var d *struct {
		Digest     *string                `json:"digest"`
		ConfigSets *[]delivery.SetVersion `json:"config_sets"`
	}
	if raw == nil || json.Unmarshal(raw, &d) != nil {
		return nil, errors.New("hello delivery does not match Delivery")
	}
	if d == nil {
		return nil, nil
	}
	if d.Digest == nil || !delivery.ValidDigest(*d.Digest) || d.ConfigSets == nil {
		return nil, errors.New("hello delivery needs a sha256 digest and config_sets")
	}
	sets := *d.ConfigSets
	if len(sets) > maxItems {
		sets = sets[:maxItems]
	}
	for i := range sets {
		sets[i].Name = clip(sets[i].Name)
	}
	return &store.Delivered{Digest: *d.Digest, ConfigSets: sets}, nil
}
