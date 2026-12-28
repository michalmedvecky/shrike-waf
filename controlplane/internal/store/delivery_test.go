package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
)

func TestRetryAfter(t *testing.T) {
	for n, want := range map[int]time.Duration{1: time.Minute, 2: 2 * time.Minute, 6: 32 * time.Minute, 7: time.Hour, 50: time.Hour} {
		if got := RetryAfter(n); got != want {
			t.Errorf("RetryAfter(%d) = %s, want %s", n, got, want)
		}
	}
	lo, hi := time.Hour, time.Duration(0)
	for range 1000 {
		d := retryJitter(time.Minute)
		lo, hi = min(lo, d), max(hi, d)
	}
	if lo < 48*time.Second || hi > 72*time.Second || hi-lo < 15*time.Second {
		t.Errorf("jitter of 1 min spans %s to %s", lo, hi)
	}
}

func state(t *testing.T, s *SQLite, id string) DeliveryState {
	t.Helper()
	m, err := s.DeliveryStates(context.Background(), []string{id, "unknown"})
	if err != nil || len(m) != 1 {
		t.Fatalf("%v %v", m, err)
	}
	return m[id]
}

func rev(n int64) *int64 { return &n }

// offer records one offer and reports whether it was recorded.
func offer(t *testing.T, s *SQLite, o Offer) bool {
	t.Helper()
	if o.At.IsZero() {
		o.At = time.Now()
	}
	r, err := s.RecordOffers(context.Background(), []Offer{o})
	if err != nil {
		t.Fatal(err)
	}
	return r[0]
}

// result records one result and reports whether it was recorded.
func result(t *testing.T, s *SQLite, r OfferResult) bool {
	t.Helper()
	if r.At.IsZero() {
		r.At = time.Now()
	}
	ok, err := s.RecordResult(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// deliveryDB is a database with web-01 (env=prod) linked over link
// 0001, a set selecting it, and the desired digest.
func deliveryDB(t *testing.T, path string) (*SQLite, string, string) {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx, now := context.Background(), time.Now()
	id := enrolLabelled(t, s, "web-01", map[string]string{"env": "prod"})
	if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: "prod", Selector: selector(t, "env=prod"),
		Resources: resources(t, siteShop), Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "0001", SecretHash: []byte("sec-web-01"), At: now,
		Revision: rev(3), Capabilities: []string{"config", "events"}}); err != nil {
		t.Fatal(err)
	}
	return s, id, desired(t, s)["web-01"].Digest
}

// An offered bundle and a delivered one stay stored after the desired
// bundle changes, and keep their artifacts from being deleted; the end
// of the offer's link, a result or a revoke lets them go. Only the
// outstanding offer is in fetch scope (C10 rule 2).
func TestDeliveryKeepsOfferedAndDeliveredBundles(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	if _, err := s.PutArtifact(ctx, Artifact{Ref: refA, SizeBytes: 10, CreatedAt: now}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	ec := "kind: EngineConfig\nname: m\nengine: ml\nspec: {model: \"" + refA + "\"}\n"
	put := func(y string) string {
		t.Helper()
		if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: "prod", Selector: selector(t, "env=prod"),
			Resources: resources(t, y), Now: now}); err != nil {
			t.Fatal(err)
		}
		return desired(t, s)["web-01"].Digest
	}
	id := enrolLabelled(t, s, "web-01", map[string]string{"env": "prod"})
	d1 := put(ec)
	open := LinkOpen{InstanceID: id, LinkID: "0001", SecretHash: []byte("sec-web-01"), Source: "192.0.2.1", At: now}
	if _, err := s.LinkOpened(ctx, open); err != nil {
		t.Fatal(err)
	}
	// Not the open link, or a bundle no longer stored: nothing recorded.
	if offer(t, s, Offer{InstanceID: id, LinkID: "0002", OfferID: "o1", Digest: d1}) {
		t.Fatal("offer over another link recorded")
	}
	if offer(t, s, Offer{InstanceID: id, LinkID: "0001", OfferID: "o1", Digest: "sha256:" + strings.Repeat("0", 64)}) {
		t.Fatal("offer of an unknown bundle recorded")
	}
	if _, err := s.ScopedBundle(ctx, id, d1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("desired but not offered is in scope: %v", err)
	}
	if in, err := s.BundleInScope(ctx, id, d1); err != nil || in {
		t.Fatalf("desired but not offered: in scope %v, %v", in, err)
	}
	if !offer(t, s, Offer{InstanceID: id, LinkID: "0001", OfferID: "o1", Digest: d1, At: now}) {
		t.Fatal("offer not recorded")
	}
	// The deadline: 15 min plus 1 s per MiB of the bundle and artifacts.
	st := state(t, s, id)
	wantWait := OfferWait + time.Duration(st.Desired.SizeBytes+10)*time.Second/OfferRate
	if o := st.Delivery.Offer; o == nil || o.ID != "o1" || o.LinkID != "0001" ||
		(o.Deadline.Sub(o.At)-wantWait).Abs() > time.Millisecond {
		t.Fatalf("offer %+v", st.Delivery.Offer)
	}
	if b, err := s.ScopedBundle(ctx, id, d1); err != nil || len(b) == 0 {
		t.Fatalf("offered bundle: %v", err)
	}
	if in, err := s.BundleInScope(ctx, id, d1); err != nil || !in {
		t.Fatalf("offered bundle: in scope %v, %v", in, err)
	}
	if a, err := s.ScopedArtifact(ctx, id, refA); err != nil || a.SizeBytes != 10 {
		t.Fatalf("offered artifact: %+v %v", a, err)
	}
	// The set changes: d1 stays (offered), and so does its artifact.
	d2 := put(siteShop)
	if d2 == d1 || bundleCount(t, s) != 2 {
		t.Fatalf("bundles after a change: %d", bundleCount(t, s))
	}
	var inUse *ArtifactInUseError
	if err := s.DeleteArtifact(ctx, refA, func() (Tomb, error) { return &fakeTomb{}, nil }); !errors.As(err, &inUse) ||
		len(inUse.Instances) != 1 || inUse.Instances[0] != id {
		t.Fatalf("delete of an offered artifact: %v", err)
	}
	// Activated: d1 is the delivered bundle, still kept, no longer in
	// fetch scope.
	if !result(t, s, OfferResult{InstanceID: id, LinkID: "0001", OfferID: "o1", Outcome: OutcomeActivated,
		Revision: rev(4), RevisionKnown: true}) {
		t.Fatal("result not recorded")
	}
	st = state(t, s, id)
	if st.Delivery.Offer != nil || st.Delivery.Delivered == nil || st.Delivery.Delivered.Digest != d1 ||
		*st.Delivery.Revision != 4 || st.Delivery.LastResult.Outcome != OutcomeActivated || bundleCount(t, s) != 2 {
		t.Fatalf("after activated: %+v", st.Delivery)
	}
	if _, err := s.ScopedBundle(ctx, id, d1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the delivered bundle is in scope: %v", err)
	}
	if _, err := s.ScopedArtifact(ctx, id, refA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the delivered bundle's artifact is in scope: %v", err)
	}
	// Offer d2 over the link, then the link ends: the offer goes, d1 stays.
	if !offer(t, s, Offer{InstanceID: id, LinkID: "0001", OfferID: "o2", Digest: d2}) {
		t.Fatal("o2 not recorded")
	}
	if err := s.LinkFlush(ctx, LinkFlush{Closed: []LinkContact{{InstanceID: id, LinkID: "0001", At: now}}}); err != nil {
		t.Fatal(err)
	}
	if st := state(t, s, id); st.Delivery.Offer != nil {
		t.Fatalf("offer kept after the link ended: %+v", st.Delivery.Offer)
	}
	if _, err := s.ScopedBundle(ctx, id, d2); !errors.Is(err, ErrNotFound) {
		t.Fatal("an abandoned offer is in scope")
	}
	// Hello reports another delivery: d1 is no longer anyone's, and goes
	// at the next flush.
	open.LinkID, open.Delivered, open.Revision = "0003", &Delivered{Digest: d2}, rev(5)
	if _, err := s.LinkOpened(ctx, open); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkFlush(ctx, LinkFlush{}); err != nil {
		t.Fatal(err)
	}
	if bundleCount(t, s) != 1 {
		t.Fatalf("bundles after hello and flush: %d", bundleCount(t, s))
	}
	if err := s.DeleteArtifact(ctx, refA, func() (Tomb, error) { return &fakeTomb{}, nil }); err != nil {
		t.Fatalf("delete once no bundle lists it: %v", err)
	}
	// Revoked: its delivery holds nothing.
	put("kind: Site\nname: other\npolicy: shop\n")
	if bundleCount(t, s) != 2 {
		t.Fatalf("before revoke: %d", bundleCount(t, s))
	}
	if err := s.RevokeInstance(ctx, id, now); err != nil {
		t.Fatal(err)
	}
	if bundleCount(t, s) != 1 {
		t.Fatalf("after revoke: %d", bundleCount(t, s))
	}
}

// R1: a digest the daemon claims in hello never grants a fetch, even one
// this control plane stores (another instance's bundle).
func TestDeliveryHelloClaimGrantsNoFetch(t *testing.T) {
	s, id, digest := deliveryDB(t, t.TempDir()+"/cp.db")
	other := enrolLabelled(t, s, "web-02", nil)
	if _, err := s.LinkOpened(context.Background(), LinkOpen{InstanceID: other, LinkID: "0002", SecretHash: []byte("sec-web-02"),
		At: time.Now(), Delivered: &Delivered{Digest: digest}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScopedBundle(context.Background(), other, digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("claimed digest fetched: %v", err)
	}
	if !offer(t, s, Offer{InstanceID: id, LinkID: "0001", OfferID: "o1", Digest: digest}) {
		t.Fatal("offer not recorded")
	}
	if _, err := s.ScopedBundle(context.Background(), other, digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another instance's offer fetched: %v", err)
	}
}

func TestDeliveryResults(t *testing.T) {
	path := t.TempDir() + "/cp.db"
	s, id, dx := deliveryDB(t, path)
	ctx := context.Background()
	n := 0
	offerX := func() string {
		t.Helper()
		n++
		oid := fmt.Sprintf("o%d", n)
		prev := ""
		if o := state(t, s, id).Delivery.Offer; o != nil {
			prev = o.ID
		}
		if !offer(t, s, Offer{InstanceID: id, LinkID: "0001", OfferID: oid, PrevOfferID: prev, Digest: dx,
			ConfigSets: []delivery.SetVersion{{Name: "prod", Version: 1}}}) {
			t.Fatal("offer not recorded")
		}
		return oid
	}
	// An answer to no outstanding offer records nothing.
	if result(t, s, OfferResult{InstanceID: id, LinkID: "0001", OfferID: "none", Outcome: OutcomeActivated}) {
		t.Fatal("result without an offer recorded")
	}
	errs := json.RawMessage(`[{"path":"/resources/0","message":"bad"}]`)
	o := offerX()
	// A stale PrevOfferID (a result came in since the read): not recorded.
	if offer(t, s, Offer{InstanceID: id, LinkID: "0001", OfferID: "late", Digest: dx}) {
		t.Fatal("offer over an outstanding one it does not name recorded")
	}
	if !result(t, s, OfferResult{InstanceID: id, LinkID: "0001", OfferID: o, Outcome: OutcomeRejected,
		Revision: rev(9), RevisionKnown: true, Errors: errs, ErrorsOmitted: 3}) {
		t.Fatal("not recorded")
	}
	st := state(t, s, id).Delivery
	if st.Rejected == nil || st.Rejected.Digest != dx || *st.Rejected.Revision != 9 || st.LastResult.ErrorsOmitted != 3 ||
		string(st.LastResult.Errors) != string(errs) || st.Delivered != nil || *st.Revision != 9 {
		t.Fatalf("rejected: %+v %+v", st, st.LastResult)
	}
	// Failed twice: count and a jittered backoff; a result without a
	// known revision keeps the known one.
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute} {
		at := time.Now()
		if !result(t, s, OfferResult{InstanceID: id, LinkID: "0001", OfferID: offerX(), Outcome: OutcomeFailed, At: at}) {
			t.Fatal("not recorded")
		}
		st = state(t, s, id).Delivery
		wait := st.Failed.RetryAt.Sub(at)
		if st.Failed == nil || st.Failed.Count != i+1 || wait < want*8/10-time.Millisecond || wait > want*12/10+time.Millisecond ||
			st.Rejected != nil || *st.Revision != 9 {
			t.Fatalf("failed %d: %+v %s", i, st.Failed, wait)
		}
	}
	// The backoff survives a restart.
	s.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if st = state(t, s, id).Delivery; st.Failed == nil || st.Failed.Count != 2 {
		t.Fatalf("after reopening: %+v", st.Failed)
	}
	// Redeliver: holds forgotten, an offer asked for; the offer clears it.
	if err := s.Redeliver(ctx, []string{id}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if st = state(t, s, id).Delivery; st.Failed != nil || st.Rejected != nil || st.RedeliverAt == nil {
		t.Fatalf("after redeliver: %+v", st)
	}
	if err := s.Redeliver(ctx, []string{id, "nope"}, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("redeliver unknown: %v", err)
	}
	// The link went down and came back (ResetLinks clears it at start;
	// here a new hello).
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "0002", SecretHash: []byte("sec-web-01"), At: time.Now(),
		Revision: rev(9)}); err != nil {
		t.Fatal(err)
	}
	if !offer(t, s, Offer{InstanceID: id, LinkID: "0002", OfferID: "r1", Digest: dx}) {
		t.Fatal("not recorded")
	}
	if st = state(t, s, id).Delivery; st.RedeliverAt != nil {
		t.Fatalf("redeliver kept after the offer: %+v", st.RedeliverAt)
	}
	// C10/R3: a late result from a superseded link records nothing.
	if result(t, s, OfferResult{InstanceID: id, LinkID: "0001", OfferID: "r1", Outcome: OutcomeActivated}) {
		t.Fatal("a result over another link recorded")
	}
	if !result(t, s, OfferResult{InstanceID: id, LinkID: "0002", OfferID: "r1", Outcome: OutcomeUnchanged, Revision: rev(2),
		RevisionKnown: true}) {
		t.Fatal("not recorded")
	}
	if st = state(t, s, id).Delivery; st.Rejected != nil || st.Delivered.Digest != dx || len(st.Delivered.ConfigSets) != 0 {
		t.Fatalf("unchanged: %+v", st)
	}
	in, err := s.Instance(ctx, id)
	if err != nil || in.Delivery.Delivered == nil || in.Delivery.LastResult.Outcome != OutcomeUnchanged ||
		strings.Join(in.Capabilities, ",") != "" {
		t.Fatalf("instance: %+v %v", in, err)
	}
	if _, err := s.Instance(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown instance: %v", err)
	}
}

// The status revision is written by LinkFlush, for the open link only,
// and never over the revision of a result recorded after the status.
func TestDeliveryStatusRevision(t *testing.T) {
	s, id, digest := deliveryDB(t, t.TempDir()+"/cp.db")
	ctx := context.Background()
	in, _ := s.Instance(ctx, id)
	if strings.Join(in.Capabilities, ",") != "config,events" {
		t.Fatalf("capabilities %v", in.Capabilities)
	}
	flushAt := func(at time.Time, link string, r *int64, has bool) {
		t.Helper()
		if err := s.LinkFlush(ctx, LinkFlush{Statuses: []LinkStatus{{InstanceID: id, LinkID: link, Status: []byte(`{}`),
			At: at, Revision: r, HasRevision: has}}}); err != nil {
			t.Fatal(err)
		}
	}
	flush := func(link string, r *int64, has bool) { t.Helper(); flushAt(time.Now(), link, r, has) }
	flush("0001", rev(7), true)
	if r := state(t, s, id).Delivery.Revision; r == nil || *r != 7 {
		t.Fatalf("revision %v", r)
	}
	flush("0001", rev(8), false)
	flush("0009", rev(9), true)
	if r := state(t, s, id).Delivery.Revision; *r != 7 {
		t.Fatalf("revision written without HasRevision or over another link: %d", *r)
	}
	flush("0001", nil, true)
	if r := state(t, s, id).Delivery.Revision; r != nil {
		t.Fatalf("revision %d, want none", *r)
	}
	// A status taken before a result, flushed after it: the result's
	// revision stays. A status after the result is written.
	resultAt := time.Now().Add(time.Second)
	if !offer(t, s, Offer{InstanceID: id, LinkID: "0001", OfferID: "o1", Digest: digest}) {
		t.Fatal("offer not recorded")
	}
	if !result(t, s, OfferResult{InstanceID: id, LinkID: "0001", OfferID: "o1", Outcome: OutcomeActivated,
		Revision: rev(10), RevisionKnown: true, At: resultAt}) {
		t.Fatal("result not recorded")
	}
	flushAt(resultAt.Add(-time.Millisecond), "0001", rev(9), true)
	if r := state(t, s, id).Delivery.Revision; r == nil || *r != 10 {
		t.Fatalf("status older than the result wrote its revision: %v", r)
	}
	flushAt(resultAt.Add(time.Millisecond), "0001", rev(11), true)
	if r := state(t, s, id).Delivery.Revision; r == nil || *r != 11 {
		t.Fatalf("status newer than the result: revision %v", r)
	}
}

func TestDeliveryPause(t *testing.T) {
	s, _, _ := deliveryDB(t, t.TempDir()+"/cp.db")
	ctx, now := context.Background(), time.Now()
	if p, err := s.DeliveryPaused(ctx); err != nil || p != nil {
		t.Fatalf("%v %v", p, err)
	}
	for i, c := range []struct{ pause, changed bool }{{true, true}, {true, false}, {false, true}, {false, false}} {
		changed, err := s.SetDeliveryPaused(ctx, c.pause, now)
		if err != nil || changed != c.changed {
			t.Fatalf("%d: %v %v", i, changed, err)
		}
		p, _ := s.DeliveryPaused(ctx)
		if (p != nil) != c.pause || (p != nil && p.UnixMilli() != now.UnixMilli()) {
			t.Fatalf("%d: paused %v", i, p)
		}
	}
}

func TestSyncOf(t *testing.T) {
	now := time.Now()
	ready := Desired{State: delivery.StateReady, Digest: "X"}
	type in = SyncInput
	del := func(d Delivery) Delivery { return d }
	linked := func(d Delivery) in { return in{Desired: ready, Delivery: d, Linked: true, Config: true, Now: now} }
	at := &now
	for name, c := range map[string]struct {
		in    in
		want  Sync
		offer bool
	}{
		"none":                            {in{Desired: Desired{State: delivery.StateNone}, Linked: true, Config: true}, SyncNone, false},
		"overlap":                         {in{Desired: Desired{State: delivery.StateOverlap}, Linked: true, Config: true}, SyncOverlap, false},
		"too large":                       {in{Desired: Desired{State: delivery.StateTooLarge}}, SyncTooLarge, false},
		"differs":                         {linked(del(Delivery{Delivered: &Delivered{Digest: "D"}, Revision: rev(3)})), SyncPending, true},
		"nothing held":                    {linked(Delivery{}), SyncPending, true},
		"held already":                    {linked(Delivery{Delivered: &Delivered{Digest: "X"}}), SyncInSync, false},
		"held already, offline":           {in{Desired: ready, Delivery: Delivery{Delivered: &Delivered{Digest: "X"}}}, SyncInSync, false},
		"offline":                         {in{Desired: ready, Config: true}, SyncOffline, false},
		"unsupported":                     {in{Desired: ready, Linked: true}, SyncUnsupported, false},
		"outstanding same":                {linked(Delivery{Offer: &OfferRef{Digest: "X"}}), SyncPending, false},
		"outstanding other: supersede":    {linked(Delivery{Offer: &OfferRef{Digest: "Y"}}), SyncPending, true},
		"back to delivered: supersede":    {linked(Delivery{Offer: &OfferRef{Digest: "Y"}, Delivered: &Delivered{Digest: "X"}}), SyncPending, true},
		"rejected at this revision":       {linked(Delivery{Revision: rev(3), Rejected: &Rejection{Digest: "X", Revision: rev(3)}}), SyncHeldRejected, false},
		"rejected at another revision":    {linked(Delivery{Revision: rev(3), Rejected: &Rejection{Digest: "X", Revision: rev(2)}}), SyncPending, true},
		"rejected at none, still none":    {linked(Delivery{Rejected: &Rejection{Digest: "X"}}), SyncHeldRejected, false},
		"rejected at none, now one":       {linked(Delivery{Revision: rev(1), Rejected: &Rejection{Digest: "X"}}), SyncPending, true},
		"rejected another digest":         {linked(Delivery{Revision: rev(3), Rejected: &Rejection{Digest: "Y", Revision: rev(3)}}), SyncPending, true},
		"failed, backoff running":         {linked(Delivery{Failed: &Failure{Digest: "X", RetryAt: now.Add(time.Second)}}), SyncHeldFailed, false},
		"failed, backoff over":            {linked(Delivery{Failed: &Failure{Digest: "X", RetryAt: now}}), SyncPending, true},
		"failed another digest":           {linked(Delivery{Failed: &Failure{Digest: "Y", RetryAt: now.Add(time.Hour)}}), SyncPending, true},
		"outstanding, desired rejected":   {linked(Delivery{Revision: rev(3), Offer: &OfferRef{Digest: "Y"}, Rejected: &Rejection{Digest: "X", Revision: rev(3)}}), SyncHeldRejected, false},
		"paused":                          {in{Desired: ready, Linked: true, Config: true, Paused: true}, SyncPaused, false},
		"paused, outstanding same":        {in{Desired: ready, Delivery: Delivery{Offer: &OfferRef{Digest: "X"}}, Linked: true, Config: true, Paused: true}, SyncPending, false},
		"paused, in sync":                 {in{Desired: ready, Delivery: Delivery{Delivered: &Delivered{Digest: "X"}}, Linked: true, Config: true, Paused: true}, SyncInSync, false},
		"redeliver, held already":         {linked(Delivery{Delivered: &Delivered{Digest: "X"}, RedeliverAt: at}), SyncPending, true},
		"redeliver, outstanding same":     {linked(Delivery{Offer: &OfferRef{Digest: "X"}, RedeliverAt: at}), SyncPending, true},
		"redeliver, offline":              {in{Desired: ready, Delivery: Delivery{RedeliverAt: at}, Config: true}, SyncOffline, false},
		"redeliver, paused":               {in{Desired: ready, Delivery: Delivery{RedeliverAt: at}, Linked: true, Config: true, Paused: true}, SyncPaused, false},
		"redeliver, no bundle":            {in{Desired: Desired{State: delivery.StateNone}, Delivery: Delivery{RedeliverAt: at}, Linked: true, Config: true}, SyncNone, false},
		"redeliver, rejected at revision": {linked(Delivery{Revision: rev(3), Rejected: &Rejection{Digest: "X", Revision: rev(3)}, RedeliverAt: at}), SyncPending, true},
	} {
		got, offer := SyncOf(c.in)
		if got != c.want || offer != c.offer {
			t.Errorf("%s: %s %v, want %s %v", name, got, offer, c.want, c.offer)
		}
	}
}

// deliveryFleet is 4096 linked instances in 8 label groups, each group
// selected by its own config set.
func deliveryFleet(b *testing.B) (*SQLite, []string) {
	s, err := Open(b.TempDir() + "/cp.db")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	ctx, now := context.Background(), time.Now()
	tx, _ := s.db.Begin()
	ids := make([]string, 4096)
	for i := range ids {
		ids[i] = fmt.Sprintf("I%05d", i)
		if _, err := tx.Exec(`INSERT INTO instances (id, name, labels, version, build_commit, secret_sha256, created_at, enrolled_at)
			VALUES (?, ?, ?, '1', 'c', x'00', 1, 1)`, ids[i], fmt.Sprintf("web-%d", i),
			fmt.Sprintf(`{"group":"g%d"}`, i%8)); err != nil {
			b.Fatal(err)
		}
	}
	tx.Commit()
	for g := 0; g < 8; g++ {
		if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: fmt.Sprintf("set-%d", g), Selector: selector(b, fmt.Sprintf("group=g%d", g)),
			Resources: resources(b, siteShop), Now: now}); err != nil {
			b.Fatal(err)
		}
	}
	for i, id := range ids {
		if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: fmt.Sprintf("%020d", i+1), SecretHash: []byte{0}, At: now,
			Revision: rev(3), Delivered: &Delivered{Digest: "sha256:" + strings.Repeat("c", 64)}}); err != nil {
			b.Fatal(err)
		}
	}
	return s, ids
}

// The read of every re-check tick at the link cap.
func BenchmarkDeliveryStates(b *testing.B) {
	s, ids := deliveryFleet(b)
	for b.Loop() {
		m, err := s.DeliveryStates(context.Background(), ids)
		if err != nil || len(m) != len(ids) {
			b.Fatal(err)
		}
	}
}

// tickOffers is one tick's batch at the cap: 64 offers, each superseding
// the instance's previous one.
func tickOffers(s *SQLite, ids []string, desired map[string]DeliveryState, i int, prev map[string]string) ([]Offer, error) {
	offers := make([]Offer, 64)
	for k := range offers {
		id := ids[(i*64+k)%len(ids)]
		offers[k] = Offer{InstanceID: id, LinkID: fmt.Sprintf("%020d", (i*64+k)%len(ids)+1), OfferID: fmt.Sprintf("o%d-%d", i, k),
			PrevOfferID: prev[id], Digest: desired[id].Desired.Digest, At: time.Now()}
	}
	rec, err := s.RecordOffers(context.Background(), offers)
	for k, o := range offers {
		if err == nil && !rec[k] {
			return nil, fmt.Errorf("offer %d not recorded", k)
		}
		prev[o.InstanceID] = o.OfferID
	}
	return offers, err
}

// One tick's offers at the cap: 64 in one transaction, with one bundle
// cleanup.
func BenchmarkRecordOffers64(b *testing.B) {
	s, ids := deliveryFleet(b)
	states, err := s.DeliveryStates(context.Background(), ids)
	if err != nil {
		b.Fatal(err)
	}
	prev := map[string]string{}
	i := 0
	for b.Loop() {
		if _, err := tickOffers(s, ids, states, i, prev); err != nil {
			b.Fatal(err)
		}
		i++
	}
}

// A tick at the cap while a fleet change is in flight: 64 offers
// recorded and 64 results, each with its bundle fetch and its
// credential read, all concurrent, as the store sees them. ns/op is one
// whole tick's store work.
func BenchmarkDeliveryTickConcurrent(b *testing.B) {
	s, ids := deliveryFleet(b)
	ctx := context.Background()
	states, err := s.DeliveryStates(ctx, ids)
	if err != nil {
		b.Fatal(err)
	}
	prev := map[string]string{}
	i := 0
	for b.Loop() {
		if _, err := s.DeliveryStates(ctx, ids); err != nil {
			b.Fatal(err)
		}
		offers, err := tickOffers(s, ids, states, i, prev)
		if err != nil {
			b.Fatal(err)
		}
		var wg sync.WaitGroup
		errs := make(chan error, len(offers))
		for _, o := range offers {
			wg.Go(func() {
				if _, err := s.CredentialHash(ctx, o.InstanceID); err != nil {
					errs <- err
					return
				}
				if _, err := s.ScopedBundle(ctx, o.InstanceID, o.Digest); err != nil {
					errs <- err
					return
				}
				ok, err := s.RecordResult(ctx, OfferResult{InstanceID: o.InstanceID, LinkID: o.LinkID, OfferID: o.OfferID,
					Outcome: OutcomeActivated, Revision: rev(4), RevisionKnown: true, At: time.Now()})
				if err == nil && !ok {
					err = errors.New("result not recorded")
				}
				if err != nil {
					errs <- err
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			b.Fatal(err)
		}
		for _, o := range offers {
			prev[o.InstanceID] = ""
		}
		i++
	}
}
