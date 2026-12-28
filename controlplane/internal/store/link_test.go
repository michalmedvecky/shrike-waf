package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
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

// lastStatus reads the stored status directly: no command reads it yet.
func lastStatus(t *testing.T, s *SQLite, id string) string {
	t.Helper()
	var st sql.NullString
	if err := s.db.QueryRow("SELECT last_status FROM instances WHERE id = ?", id).Scan(&st); err != nil {
		t.Fatal(err)
	}
	return st.String
}

func check(t *testing.T, s *SQLite, id string) (LinkCheck, bool) {
	t.Helper()
	m, err := s.LinkChecks(context.Background(), []string{id})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := m[id]
	return c, ok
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

	if c, ok := check(t, s, id); !ok || !bytes.Equal(c.SecretHash, []byte("sec")) || c.Conflict {
		t.Fatalf("check %+v %v", c, ok)
	}
	if m, err := s.LinkChecks(ctx, []string{"01JF8Z3W5V9Q4H2N6M7K8P0R1S", id}); err != nil || len(m) != 1 {
		t.Fatalf("unknown id: %v %v", m, err)
	}
	if m, err := s.LinkChecks(ctx, nil); err != nil || len(m) != 0 {
		t.Fatalf("no ids: %v %v", m, err)
	}
	if in := one(t, s); in.Online(now) || in.LastContactAt != nil {
		t.Fatalf("new instance: %+v", in)
	}

	// Link 2 opens; long values and control characters from hello are
	// cut to 64 bytes and replaced.
	long := string(bytes.Repeat([]byte("v"), 100))
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "02", SecretHash: []byte("sec"), Source: "198.51.100.7", Version: long,
		Commit: "c2\x1b[31m", At: now}); err != nil {
		t.Fatal(err)
	}
	in := one(t, s)
	if !in.Online(now) || in.LinkSource != "198.51.100.7" || len(in.Version) != 64 || in.Commit != "c2?[31m" {
		t.Fatalf("opened: %+v", in)
	}
	if in.Online(now.Add(OnlineWithin + time.Millisecond)) {
		t.Error("online with a stale last contact")
	}
	// An older link's hello, recorded late, changes nothing.
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "01", SecretHash: []byte("sec"), Source: "198.51.100.9", At: now}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("older hello: %v", err)
	}
	if in := one(t, s); in.LinkSource != "198.51.100.7" {
		t.Fatalf("an older hello replaced the link: %+v", in)
	}
	// Status and contact, with the clock offset, in one flush.
	if err := s.LinkFlush(ctx, LinkFlush{
		Statuses: []LinkStatus{{InstanceID: id, LinkID: "02", Status: []byte(`{"revision":3}`),
			ClockOffset: -1500 * time.Millisecond, At: now.Add(time.Second)}},
		Contacts: []LinkContact{{InstanceID: id, LinkID: "02", At: now.Add(2 * time.Second)}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := lastStatus(t, s, id); got != `{"revision":3}` {
		t.Fatalf("status %s", got)
	}
	in = one(t, s)
	if in.ClockOffset == nil || *in.ClockOffset != -1500*time.Millisecond || !in.LastStatusAt.Equal(now.Add(time.Second)) ||
		!in.LastContactAt.Equal(now.Add(2*time.Second)) {
		t.Fatalf("after flush %+v", in)
	}

	// Link 03 supersedes 02: writes naming 02 change nothing any more.
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "03", SecretHash: []byte("sec"), Source: "198.51.100.8", At: now.Add(2 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkFlush(ctx, LinkFlush{
		Statuses: []LinkStatus{{InstanceID: id, LinkID: "02", Status: []byte(`{"revision":2}`), At: now.Add(3 * time.Second)}},
		Closed:   []LinkContact{{InstanceID: id, LinkID: "02", At: now.Add(time.Second)}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := lastStatus(t, s, id); got != `{"revision":3}` {
		t.Fatalf("a superseded link's status was stored: %s", got)
	}
	if in := one(t, s); !in.Online(now.Add(3*time.Second)) || in.LinkSource != "198.51.100.8" {
		t.Fatalf("02's close cleared 03: %+v", in)
	}
	// Last contact only moves forward.
	for _, at := range []time.Duration{10 * time.Second, 5 * time.Second} {
		if err := s.LinkFlush(ctx, LinkFlush{Contacts: []LinkContact{{InstanceID: id, LinkID: "03", At: now.Add(at)}}}); err != nil {
			t.Fatal(err)
		}
	}
	if in := one(t, s); !in.LastContactAt.Equal(now.Add(10 * time.Second)) {
		t.Fatalf("last contact %v", in.LastContactAt)
	}
	// A link's last status and its end in the same flush: both kept.
	if err := s.LinkFlush(ctx, LinkFlush{
		Statuses: []LinkStatus{{InstanceID: id, LinkID: "03", Status: []byte(`{"revision":5}`), At: now.Add(11 * time.Second)}},
		Closed:   []LinkContact{{InstanceID: id, LinkID: "03", At: now.Add(11 * time.Second)}},
	}); err != nil {
		t.Fatal(err)
	}
	if in := one(t, s); in.Online(now.Add(11*time.Second)) || !in.LastContactAt.Equal(now.Add(11*time.Second)) ||
		lastStatus(t, s, id) != `{"revision":5}` {
		t.Fatalf("closed: %+v", in)
	}

	// ResetLinks: nothing online after a restart, and a link id of any
	// value may open again.
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "09", SecretHash: []byte("sec"), At: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetLinks(ctx); err != nil {
		t.Fatal(err)
	}
	if in := one(t, s); in.Online(now) {
		t.Fatal("online after ResetLinks")
	}
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "01", SecretHash: []byte("sec"), At: now}); err != nil {
		t.Fatal(err)
	}

	// Conflict: sticky, shown with both sources and names, cleared once.
	c := Conflict{At: now, Sources: [2]string{"192.0.2.1", "192.0.2.2"}, Names: [2]string{"web-01", "web-01b"}}
	if err := s.SetConflict(ctx, id, c); err != nil {
		t.Fatal(err)
	}
	in = one(t, s)
	if in.Conflict == nil || *in.Conflict != c || in.Online(now) {
		t.Fatalf("conflict: %+v", in)
	}
	if c, _ := check(t, s, id); !c.Conflict {
		t.Fatal("LinkChecks misses the conflict")
	}
	// No hello is recorded for an instance in conflict.
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "20", SecretHash: []byte("sec"), At: now}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hello in conflict: %v", err)
	}
	if in := one(t, s); in.Online(now) {
		t.Fatal("a hello in conflict was recorded")
	}
	if was, err := s.ClearConflict(ctx, id); !was || err != nil {
		t.Fatalf("clear: %v %v", was, err)
	}
	if in := one(t, s); in.Conflict != nil {
		t.Fatalf("after clear: %+v", in.Conflict)
	}
	if was, err := s.ClearConflict(ctx, id); was || err != nil {
		t.Fatalf("clear again: %v %v", was, err)
	}
	if _, err := s.ClearConflict(ctx, "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("clear unknown: %v", err)
	}

	// Re-enrolment clears a conflict too.
	if err := s.SetConflict(ctx, id, Conflict{At: now, Sources: [2]string{"a", "b"}, Names: [2]string{"c", "d"}}); err != nil {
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
	// A hello on the replaced credential (re-enrolled between its upgrade
	// and its hello) is not recorded.
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "25", SecretHash: []byte("sec"), At: now}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hello on a stale credential: %v", err)
	}
	if in := one(t, s); in.Online(now) {
		t.Fatal("a hello on a stale credential was recorded")
	}

	// Revoked: LinkChecks sees no hash.
	if err := s.RevokeInstance(ctx, id, now); err != nil {
		t.Fatal(err)
	}
	if c, ok := check(t, s, id); !ok || c.SecretHash != nil {
		t.Fatalf("revoked: %+v %v", c, ok)
	}
	// No hello is recorded for a revoked instance.
	if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: "30", SecretHash: []byte("sec2"), At: now}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hello revoked: %v", err)
	}
	if in := one(t, s); in.Online(now) {
		t.Fatal("a revoked instance's hello was recorded")
	}
}

func TestLinkChecksManyIDs(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id := enrolOne(t, s, time.Now())
	ids := make([]string, 5000) // more than SQLite's default parameter limit of old versions
	for i := range ids {
		ids[i] = "unknown"
	}
	ids[4999] = id
	m, err := s.LinkChecks(context.Background(), ids)
	if err != nil || len(m) != 1 {
		t.Fatalf("%v %v", m, err)
	}
}

// BenchmarkLinkFlush is one re-check tick at the link cap (4096 links,
// link.DefaultMaxLinks): every link's last contact and a ~4 KiB status of
// every link, in one transaction. See "Memory and store load" in
// dev-docs/control-plane.md.
func BenchmarkLinkFlush(b *testing.B) {
	const n = 4096
	s, err := Open(b.TempDir() + "/cp.db")
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now()
	status := []byte(`{"padding":"` + strings.Repeat("x", 4096) + `"}`)
	var f LinkFlush
	for i := range n {
		id := fmt.Sprintf("01JF8Z3W5V9Q4H2N6M%08d", i)
		link := fmt.Sprintf("%020d", i+1)
		if _, err := s.db.Exec(`INSERT INTO instances (id, name, labels, version, build_commit, secret_sha256,
			created_at, enrolled_at) VALUES (?, ?, '{}', '0.5.0', 'abc', ?, ?, ?)`,
			id, fmt.Sprintf("web-%04d", i), []byte("sec"), ms(now), ms(now)); err != nil {
			b.Fatal(err)
		}
		if _, err := s.LinkOpened(ctx, LinkOpen{InstanceID: id, LinkID: link, SecretHash: []byte("sec"), Source: "192.0.2.1", At: now}); err != nil {
			b.Fatal(err)
		}
		f.Statuses = append(f.Statuses, LinkStatus{InstanceID: id, LinkID: link, Status: status, At: now})
		f.Contacts = append(f.Contacts, LinkContact{InstanceID: id, LinkID: link, At: now})
	}
	for b.Loop() {
		if err := s.LinkFlush(ctx, f); err != nil {
			b.Fatal(err)
		}
	}
}
