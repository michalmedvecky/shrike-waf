package link

import (
	"strings"
	"testing"
	"time"
)

// The link itself is tested end to end, with a client playing the daemon,
// in internal/server/link_test.go.

func TestClip(t *testing.T) {
	if got := clip("a\x1bb\nc"); got != "a?b?c" {
		t.Errorf("control characters: %q", got)
	}
	if got := clip(strings.Repeat("é", 100)); got != strings.Repeat("é", 64)+"…" {
		t.Errorf("long: %q", got)
	}
}

func TestRateBucket(t *testing.T) {
	s := &session{}
	for i := 0; i < rateBurst; i++ {
		if !s.allow() {
			t.Fatalf("message %d refused", i)
		}
	}
	if s.allow() {
		t.Fatal("over the burst allowed")
	}
	s.filled = s.filled.Add(-rateEvery) // one interval later: one more
	if !s.allow() || s.allow() {
		t.Fatal("refill")
	}
}

func TestParseStatus(t *testing.T) {
	at, st, err := parseStatus([]byte(`{"time":"2026-12-17T09:00:00.123Z","status":{"revision":1},"extra":1}`))
	if err != nil || !at.Equal(time.Date(2026, 12, 17, 9, 0, 0, 123e6, time.UTC)) || string(st) != `{"revision":1}` {
		t.Fatalf("%v %s %v", at, st, err)
	}
	for _, bad := range []string{`{}`, `{"time":"x","status":{}}`, `{"time":"2026-12-17T09:00:00Z","status":[]}`, `{"time":1,"status":{}}`} {
		if _, _, err := parseStatus([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
