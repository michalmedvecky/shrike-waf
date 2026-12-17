package store

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func enrolOne(t *testing.T, s *SQLite, now time.Time) string {
	t.Helper()
	ctx := context.Background()
	if _, err := s.CreateToken(ctx, NewToken{Hash: []byte("tok"), UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	e, err := s.Enrol(ctx, Enrolment{TokenHash: []byte("tok"), SecretHash: []byte("sec"), Name: "web-01",
		Labels: map[string]string{}, Version: "0.5.0", Commit: "abc", Source: "192.0.2.1", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return e.InstanceID
}

func one(t *testing.T, s *SQLite) Instance {
	t.Helper()
	list, err := s.Instances(context.Background())
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	return list[0]
}

func TestLinkState(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.UnixMilli(1734426930123).UTC()
	id := enrolOne(t, s, now)

	if c, err := s.LinkCheck(ctx, id); err != nil || !bytes.Equal(c.SecretHash, []byte("sec")) || c.Conflict {
		t.Fatalf("check %+v %v", c, err)
	}
	if _, err := s.LinkCheck(ctx, "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if in := one(t, s); in.Online(now) || in.LastContactAt != nil {
		t.Fatalf("new instance: %+v", in)
	}

	// Link A opens; long values from hello are cut to 64 bytes.
	long := string(bytes.Repeat([]byte("v"), 100))
	if err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "A", Source: "198.51.100.7", Version: long, Commit: "c2", At: now}); err != nil {
		t.Fatal(err)
	}
	in := one(t, s)
	if !in.Online(now) || in.LinkSource != "198.51.100.7" || len(in.Version) != 64 || in.Commit != "c2" {
		t.Fatalf("opened: %+v", in)
	}
	if in.Online(now.Add(OnlineWithin + time.Millisecond)) {
		t.Error("online with a stale last contact")
	}
	// Status, with the clock offset.
	if err := s.LinkStatus(ctx, LinkStatus{InstanceID: id, LinkID: "A", Status: []byte(`{"revision":3}`),
		ClockOffset: -1500 * time.Millisecond, At: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	raw, at, err := s.InstanceStatus(ctx, id)
	if err != nil || string(raw) != `{"revision":3}` || !at.Equal(now.Add(time.Second)) {
		t.Fatalf("status %s %v %v", raw, at, err)
	}
	if in := one(t, s); in.ClockOffset == nil || *in.ClockOffset != -1500*time.Millisecond {
		t.Fatalf("offset %+v", in)
	}

	// Link B supersedes A: writes naming A change nothing any more.
	if err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "B", Source: "198.51.100.8", At: now.Add(2 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkClosed(ctx, LinkContact{InstanceID: id, LinkID: "A", At: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkStatus(ctx, LinkStatus{InstanceID: id, LinkID: "A", Status: []byte(`{"revision":2}`), At: now.Add(3 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if raw, _, _ := s.InstanceStatus(ctx, id); string(raw) != `{"revision":3}` {
		t.Fatalf("a superseded link's status was stored: %s", raw)
	}
	if in := one(t, s); !in.Online(now.Add(3*time.Second)) || in.LinkSource != "198.51.100.8" {
		t.Fatalf("A's close cleared B: %+v", in)
	}
	// Last contact only moves forward.
	if err := s.LinkContact(ctx, []LinkContact{{InstanceID: id, LinkID: "B", At: now.Add(10 * time.Second)}}); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkContact(ctx, []LinkContact{{InstanceID: id, LinkID: "B", At: now.Add(5 * time.Second)}}); err != nil {
		t.Fatal(err)
	}
	if in := one(t, s); !in.LastContactAt.Equal(now.Add(10 * time.Second)) {
		t.Fatalf("last contact %v", in.LastContactAt)
	}
	if err := s.LinkClosed(ctx, LinkContact{InstanceID: id, LinkID: "B", At: now.Add(11 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if in := one(t, s); in.Online(now.Add(11*time.Second)) || !in.LastContactAt.Equal(now.Add(11*time.Second)) {
		t.Fatalf("closed: %+v", in)
	}

	// ResetLinks: nothing online after a restart.
	if err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "C", At: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetLinks(ctx); err != nil {
		t.Fatal(err)
	}
	if in := one(t, s); in.Online(now) {
		t.Fatal("online after ResetLinks")
	}

	// Conflict: sticky, shown with both sources, cleared once.
	if err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "D", At: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetConflict(ctx, id, [2]string{"192.0.2.1", "192.0.2.2"}, now); err != nil {
		t.Fatal(err)
	}
	in = one(t, s)
	if in.Conflict == nil || in.Conflict.Sources != [2]string{"192.0.2.1", "192.0.2.2"} || in.Online(now) {
		t.Fatalf("conflict: %+v", in)
	}
	if c, _ := s.LinkCheck(ctx, id); !c.Conflict {
		t.Fatal("LinkCheck misses the conflict")
	}
	if was, err := s.ClearConflict(ctx, id); !was || err != nil {
		t.Fatalf("clear: %v %v", was, err)
	}
	if was, err := s.ClearConflict(ctx, id); was || err != nil {
		t.Fatalf("clear again: %v %v", was, err)
	}
	if _, err := s.ClearConflict(ctx, "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("clear unknown: %v", err)
	}

	// Re-enrolment clears a conflict too.
	if err := s.SetConflict(ctx, id, [2]string{"a", "b"}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateToken(ctx, NewToken{Hash: []byte("tok2"), InstanceID: id, UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enrol(ctx, Enrolment{TokenHash: []byte("tok2"), SecretHash: []byte("sec2"), Name: "web-01",
		Labels: map[string]string{}, Now: now}); err != nil {
		t.Fatal(err)
	}
	if in := one(t, s); in.Conflict != nil {
		t.Fatalf("conflict after re-enrolment: %+v", in.Conflict)
	}

	// Revoked: LinkCheck sees no hash.
	if err := s.RevokeInstance(ctx, id, now); err != nil {
		t.Fatal(err)
	}
	if c, err := s.LinkCheck(ctx, id); err != nil || c.SecretHash != nil {
		t.Fatalf("revoked: %+v %v", c, err)
	}
}
