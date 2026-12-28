package link

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

// Delivery over the link (C10 "Configuration delivery"; dev-docs/
// control-plane.md, "Delivery over the link"). Each session holds its
// outstanding offer and what the daemon reported (hello, status,
// config_result); the store holds the desired bundle and what holds a
// re-offer back (a rejection, a failure backoff), which the CLI may
// change. A session is checked right after hello_ack and at every
// re-check tick, so a change made by the CLI is offered within one tick.

// maxResultErrors is C10's cap on config_result.errors; more are counted
// as omitted.
const maxResultErrors = 100

// maxPeerString bounds each string of a stored result (C10 "Limits":
// logged peer text, 512 B).
const maxPeerString = 512

// offer is a config_offer waiting for its config_result.
type offer struct {
	id     string
	digest string
	sets   []delivery.SetVersion
}

// configOffer is ConfigOfferBody.
type configOffer struct {
	Digest     string                `json:"digest"`
	SizeBytes  int64                 `json:"size_bytes"`
	ConfigSets []delivery.SetVersion `json:"config_sets"`
}

// wantOffer reports whether the desired bundle should be offered now: it
// is ready; it is neither the outstanding offer nor, with none
// outstanding, what the daemon holds; it was not rejected at the
// daemon's current revision (C10 rule 6); its failure backoff is over.
func wantOffer(st store.DeliveryState, out *offer, delivered string, revision *int64, now time.Time) bool {
	d := st.Desired
	switch {
	case d.State != delivery.StateReady:
		return false
	case out != nil && out.digest == d.Digest:
		return false
	case out == nil && delivered == d.Digest:
		return false
	}
	if r := st.Delivery.Rejected; r != nil && r.Digest == d.Digest && sameRevision(r.Revision, revision) {
		return false
	}
	if f := st.Delivery.Failed; f != nil && f.Digest == d.Digest && now.Before(f.RetryAt) {
		return false
	}
	return true
}

func sameRevision(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// deliveryGen returns the session's delivery generation, which counts
// every change of its offer or of what the daemon reported.
func (s *session) deliveryGen() uint64 {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	return s.gen
}

// deliverNow reads the instance's delivery state and offers if needed.
func (s *session) deliverNow() {
	if !s.config {
		return
	}
	gen := s.deliveryGen()
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	states, err := s.h.st.DeliveryStates(ctx, []string{s.peer.InstanceID})
	cancel()
	if err != nil {
		s.h.log.Error("link: reading the delivery state failed", "instance", s.peer.InstanceID, "error", err)
		return
	}
	if st, ok := states[s.peer.InstanceID]; ok {
		s.deliver(st, gen)
	}
}

// deliver sends the desired bundle of st if wantOffer says so. st was
// read when the session's generation was gen: if the session changed
// since (an offer or a result), st may be stale and the next tick
// decides instead. The offer is recorded before it is sent, so its
// bundle stays stored and in scope while the daemon fetches it.
func (s *session) deliver(st store.DeliveryState, gen uint64) {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	select {
	case <-s.done:
		return
	default:
	}
	now := time.Now()
	if s.gen != gen || !wantOffer(st, s.offer, s.delivered, s.revision, now) {
		return
	}
	d := st.Desired
	id := ulid.New(now)
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	err := s.h.st.RecordOffer(ctx, store.Offer{InstanceID: s.peer.InstanceID, LinkID: s.id, OfferID: id,
		Digest: d.Digest, At: now})
	cancel()
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.h.log.Debug("link: desired bundle changed or link replaced before the offer", "instance", s.peer.InstanceID)
		return
	case err != nil:
		s.h.log.Error("link: recording an offer failed", "instance", s.peer.InstanceID, "error", err)
		return
	}
	superseded := ""
	if s.offer != nil {
		superseded = s.offer.digest
	}
	s.offer = &offer{id: id, digest: d.Digest, sets: d.ConfigSets}
	s.gen++
	sets := d.ConfigSets
	if sets == nil {
		sets = []delivery.SetVersion{}
	}
	s.sendID(id, "config_offer", nil, configOffer{Digest: d.Digest, SizeBytes: d.SizeBytes, ConfigSets: sets})
	s.h.log.Info("config offered", "instance", s.peer.InstanceID, "digest", d.Digest, "superseding", superseded)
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
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if s.offer == nil || env.ReplyTo == nil || *env.ReplyTo != s.offer.id {
		s.h.log.Debug("link: config_result for no outstanding offer ignored", "instance", s.peer.InstanceID)
		return
	}
	r, err := parseResult(env.Body)
	if err != nil {
		s.h.log.Warn("link: malformed config_result, counted as failed", "instance", s.peer.InstanceID, "error", err)
		r = parsedResult{outcome: store.OutcomeFailed, revision: s.revision,
			errors: []validationError{{Message: "the control plane could not read the config_result: " + err.Error()}}}
	}
	s.finish(r)
}

// offerError handles an error message answering the outstanding offer:
// the offer ends as failed, with the error's message.
func (s *session) offerError(env envelope) {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if s.offer == nil || env.ReplyTo == nil || *env.ReplyTo != s.offer.id {
		s.h.log.Debug("link: unexpected error ignored", "instance", s.peer.InstanceID)
		return
	}
	var e struct{ Code, Message string }
	_ = json.Unmarshal(env.Body, &e)
	s.finish(parsedResult{outcome: store.OutcomeFailed, revision: s.revision, errors: []validationError{{
		Message: peertext.Clip("the daemon answered the offer with error "+e.Code+": "+e.Message, maxPeerString)}}})
}

// finish ends the outstanding offer with r: memory first, then the store.
// Called with dmu held.
func (s *session) finish(r parsedResult) {
	o := s.offer
	s.offer = nil
	s.gen++
	s.revision = r.revision
	if r.outcome == store.OutcomeActivated || r.outcome == store.OutcomeUnchanged {
		s.delivered = o.digest
	}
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
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	err := s.h.st.RecordResult(ctx, store.OfferResult{InstanceID: s.peer.InstanceID, OfferID: o.id, Digest: o.digest,
		ConfigSets: o.sets, Outcome: r.outcome, Revision: r.revision, Errors: ej, ErrorsOmitted: r.omitted,
		Replaced: rj, At: now})
	cancel()
	if err != nil {
		s.h.log.Error("link: recording a config_result failed", "instance", s.peer.InstanceID, "error", err)
	}
	attrs := []any{"instance", s.peer.InstanceID, "digest", o.digest, "outcome", r.outcome}
	if r.revision != nil {
		attrs = append(attrs, "revision", *r.revision)
	}
	switch r.outcome {
	case store.OutcomeActivated, store.OutcomeUnchanged:
		s.h.log.Info("config delivered", attrs...)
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

// statusRevision notes the revision of a status message: a local change
// on the instance makes a rejected digest eligible again (C10 rule 6).
func (s *session) statusRevision(status json.RawMessage) {
	var st struct {
		Revision json.RawMessage `json:"revision"`
	}
	if json.Unmarshal(status, &st) != nil || st.Revision == nil {
		return
	}
	rev, err := parseRevision(st.Revision)
	if err != nil {
		return
	}
	s.dmu.Lock()
	s.revision = rev
	s.dmu.Unlock()
}

// helloDelivery reads hello's revision and delivery (C10 HelloBody).
func helloDelivery(h helloBody) (*int64, *store.Delivered, error) {
	rev, err := parseRevision(h.Revision)
	if err != nil {
		return nil, nil, errors.New("hello " + err.Error())
	}
	var d *struct {
		Digest     *string                `json:"digest"`
		ConfigSets *[]delivery.SetVersion `json:"config_sets"`
	}
	if json.Unmarshal(h.Delivery, &d) != nil {
		return nil, nil, errors.New("hello delivery does not match Delivery")
	}
	if d == nil {
		return rev, nil, nil
	}
	if d.Digest == nil || !delivery.ValidDigest(*d.Digest) || d.ConfigSets == nil {
		return nil, nil, errors.New("hello delivery needs a sha256 digest and config_sets")
	}
	sets := *d.ConfigSets
	for i := range sets {
		sets[i].Name = clip(sets[i].Name)
	}
	return rev, &store.Delivered{Digest: *d.Digest, ConfigSets: sets}, nil
}
