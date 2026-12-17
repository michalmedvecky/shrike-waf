package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// errCredStore fails every CredentialHash with err.
type errCredStore struct {
	*store.SQLite
	err error
}

func (s *errCredStore) CredentialHash(context.Context, string) ([]byte, error) { return nil, s.err }

// A client that went away is logged at debug; other store failures at
// error at most once a minute, the next line counting the suppressed ones.
func TestCredentialReadFailureLogging(t *testing.T) {
	f := newFixture(t)
	es := &errCredStore{SQLite: f.st}
	f.srv.store = es
	var logs bytes.Buffer
	f.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	try := func() {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/v1/link", nil)
		r.Header.Set("Authorization", "Bearer 01JF8Z3W5V9Q4H2N6M7K8P0R1S."+secret(1))
		if _, _, res := f.srv.authenticate(r); res != authUnavailable {
			t.Fatalf("result %v", res)
		}
	}
	lines := func(level string) []string {
		var out []string
		for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
			if strings.Contains(l, "level="+level) {
				out = append(out, l)
			}
		}
		return out
	}

	es.err = context.Canceled
	try()
	if len(lines("DEBUG")) != 1 || len(lines("ERROR")) != 0 {
		t.Fatalf("canceled: %s", logs.String())
	}

	es.err = errors.New("database is locked")
	try() // logged
	for range 3 {
		f.clock = f.clock.Add(10 * time.Second)
		try() // suppressed
	}
	if got := lines("ERROR"); len(got) != 1 || !strings.Contains(got[0], "suppressed=0") {
		t.Fatalf("first minute: %q", got)
	}
	f.clock = f.clock.Add(30 * time.Second) // a minute after the first line
	try()
	if got := lines("ERROR"); len(got) != 2 || !strings.Contains(got[1], "suppressed=3") {
		t.Fatalf("after a minute: %q", got)
	}
}
