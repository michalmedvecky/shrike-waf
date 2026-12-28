package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRetryAfter(t *testing.T) {
	for n, want := range map[int]time.Duration{1: time.Minute, 2: 2 * time.Minute, 6: 32 * time.Minute, 7: time.Hour, 50: time.Hour} {
		if got := RetryAfter(n); got != want {
			t.Errorf("RetryAfter(%d) = %s, want %s", n, got, want)
		}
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

// An offered bundle and a delivered one stay stored after the desired
// bundle changes, and keep their artifacts from being deleted; the end
// of the offer's link, a result or a revoke lets them go.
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
	if err := s.RecordOffer(ctx, Offer{InstanceID: id, LinkID: "0002", OfferID: "o1", Digest: d1, At: now}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("offer over another link: %v", err)
	}
	if err := s.RecordOffer(ctx, Offer{InstanceID: id, LinkID: "0001", OfferID: "o1", Digest: "sha256:" + strings.Repeat("0", 64), At: now}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("offer of an unknown bundle: %v", err)
	}
	if _, err := s.ScopedBundle(ctx, id, d1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("desired but not offered is in scope: %v", err)
	}
	if err := s.RecordOffer(ctx, Offer{InstanceID: id, LinkID: "0001", OfferID: "o1", Digest: d1, At: now}); err != nil {
		t.Fatal(err)
	}
	if b, err := s.ScopedBundle(ctx, id, d1); err != nil || len(b) == 0 {
		t.Fatalf("offered bundle: %v", err)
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
	// Activated: d1 is the delivered bundle, still kept.
	if err := s.RecordResult(ctx, OfferResult{InstanceID: id, OfferID: "o1", Digest: d1, Outcome: OutcomeActivated,
		Revision: rev(4), At: now}); err != nil {
		t.Fatal(err)
	}
	st := state(t, s, id)
	if st.Delivery.Offer != nil || st.Delivery.Delivered == nil || st.Delivery.Delivered.Digest != d1 ||
		*st.Delivery.Revision != 4 || st.Delivery.LastResult.Outcome != OutcomeActivated || bundleCount(t, s) != 2 {
		t.Fatalf("after activated: %+v", st.Delivery)
	}
	// Offer d2 over the link, then the link ends: the offer goes, d1 stays.
	if err := s.RecordOffer(ctx, Offer{InstanceID: id, LinkID: "0001", OfferID: "o2", Digest: d2, At: now}); err != nil {
		t.Fatal(err)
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
	// Hello reports another delivery: d1 is no longer anyone's.
	open.LinkID, open.Delivered, open.Revision = "0003", &Delivered{Digest: d2}, rev(5)
	if _, err := s.LinkOpened(ctx, open); err != nil {
		t.Fatal(err)
	}
	if bundleCount(t, s) != 1 {
		t.Fatalf("bundles after hello: %d", bundleCount(t, s))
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

func TestDeliveryResults(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	id := enrolLabelled(t, s, "web-01", nil)
	dx := "sha256:" + strings.Repeat("1", 64)
	errs := json.RawMessage(`[{"path":"/resources/0","message":"bad"}]`)
	if err := s.RecordResult(ctx, OfferResult{InstanceID: id, OfferID: "o1", Digest: dx, Outcome: OutcomeRejected,
		Revision: rev(9), Errors: errs, ErrorsOmitted: 3, At: now}); err != nil {
		t.Fatal(err)
	}
	st := state(t, s, id).Delivery
	if st.Rejected == nil || st.Rejected.Digest != dx || *st.Rejected.Revision != 9 || st.LastResult.ErrorsOmitted != 3 ||
		string(st.LastResult.Errors) != string(errs) || st.Delivered != nil {
		t.Fatalf("rejected: %+v %+v", st, st.LastResult)
	}
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute} {
		if err := s.RecordResult(ctx, OfferResult{InstanceID: id, OfferID: "o", Digest: dx, Outcome: OutcomeFailed,
			Revision: rev(9), At: now}); err != nil {
			t.Fatal(err)
		}
		st = state(t, s, id).Delivery
		if st.Failed == nil || st.Failed.Count != i+1 || st.Failed.RetryAt.Sub(now).Round(time.Second) != want || st.Rejected != nil {
			t.Fatalf("failed %d: %+v", i, st.Failed)
		}
	}
	held, err := s.Redeliver(ctx, id)
	if err != nil || !held {
		t.Fatalf("redeliver: %v %v", held, err)
	}
	if st = state(t, s, id).Delivery; st.Failed != nil || st.Rejected != nil {
		t.Fatalf("after redeliver: %+v", st)
	}
	if held, err := s.Redeliver(ctx, id); err != nil || held {
		t.Fatalf("redeliver again: %v %v", held, err)
	}
	if _, err := s.Redeliver(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("redeliver unknown: %v", err)
	}
	// Unchanged clears a rejection of that digest and sets the delivery.
	if err := s.RecordResult(ctx, OfferResult{InstanceID: id, OfferID: "o", Digest: dx, Outcome: OutcomeRejected, Revision: nil, At: now}); err != nil {
		t.Fatal(err)
	}
	if st = state(t, s, id).Delivery; st.Rejected == nil || st.Rejected.Revision != nil {
		t.Fatalf("rejected at no revision: %+v", st.Rejected)
	}
	if err := s.RecordResult(ctx, OfferResult{InstanceID: id, OfferID: "o", Digest: dx, Outcome: OutcomeUnchanged, Revision: rev(2), At: now}); err != nil {
		t.Fatal(err)
	}
	if st = state(t, s, id).Delivery; st.Rejected != nil || st.Delivered.Digest != dx || len(st.Delivered.ConfigSets) != 0 {
		t.Fatalf("unchanged: %+v", st)
	}
	list, err := s.Instances(ctx)
	if err != nil || list[0].Delivery.Delivered == nil || list[0].Delivery.LastResult.Outcome != OutcomeUnchanged {
		t.Fatalf("instances: %+v %v", list, err)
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

// One offer write; a change for the whole fleet makes 4096 of them.
func BenchmarkRecordOffer(b *testing.B) {
	s, ids := deliveryFleet(b)
	states, err := s.DeliveryStates(context.Background(), ids)
	if err != nil {
		b.Fatal(err)
	}
	i := 0
	for b.Loop() {
		id := ids[i%len(ids)]
		if err := s.RecordOffer(context.Background(), Offer{InstanceID: id, LinkID: fmt.Sprintf("%020d", i%len(ids)+1),
			OfferID: "o", Digest: states[id].Desired.Digest, At: time.Now()}); err != nil {
			b.Fatal(err)
		}
		i++
	}
}
