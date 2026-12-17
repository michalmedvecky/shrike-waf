package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/creds"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

var t0 = time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)

type fixture struct {
	t     *testing.T
	st    *store.SQLite
	srv   *Server
	c     *contract
	clock time.Time
}

func newFixture(t *testing.T) *fixture {
	st, err := store.Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fixture{t: t, st: st, c: loadContract(t), clock: t0}
	f.srv = New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.srv.now = func() time.Time { return f.clock }
	return f
}

// token creates a token for uses instances (or to re-enrol instance).
func (f *fixture) token(uses int, ttl time.Duration, instance string) string {
	tok := creds.NewToken()
	_, err := f.st.CreateToken(context.Background(), store.NewToken{Hash: creds.Hash(tok), InstanceID: instance,
		UsesAllowed: uses, CreatedAt: f.clock, ExpiresAt: f.clock.Add(ttl)})
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func secret(n int) string { return fmt.Sprintf("%043d", n) }

func body(sec, name string) string {
	return fmt.Sprintf(`{"secret":%q,"name":%q,"labels":{"env":"prod"},"version":"0.5.0","commit":"abc123"}`, sec, name)
}

type answer struct {
	status     int
	header     http.Header
	InstanceID string `json:"instance_id"`
	Reason     string `json:"reason"`
	Detail     string `json:"detail"`
}

// post sends POST /v1/enrol from source and checks the answer against C10.
func (f *fixture) post(source, token, ctype, b string) answer {
	f.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/enrol", strings.NewReader(b))
	r.RemoteAddr = source + ":40000"
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, r)
	if err := f.c.checkEnrol(w.Code, w.Header(), w.Body.Bytes()); err != nil {
		f.t.Errorf("answer %d %s breaks C10: %v", w.Code, w.Body, err)
	}
	a := answer{status: w.Code, header: w.Header()}
	_ = json.Unmarshal(w.Body.Bytes(), &a)
	if token != "" && strings.Contains(w.Body.String(), token) {
		f.t.Error("the answer quotes the token")
	}
	return a
}

func (f *fixture) authenticates(id, sec string) bool {
	r := httptest.NewRequest(http.MethodGet, "/v1/link", nil)
	r.Header.Set("Authorization", "Bearer "+id+"."+sec)
	got, ok := f.srv.Authenticate(r)
	return ok && got == id
}

const src = "192.0.2.10"

func TestEnrol(t *testing.T) {
	cases := []struct {
		name string
		// run sends earlier calls if needed and returns the last answer.
		run    func(f *fixture) answer
		status int
		reason string
	}{
		{"valid", func(f *fixture) answer {
			return f.post(src, f.token(1, time.Hour, ""), "application/json", body(secret(1), "web-01"))
		}, 201, ""},
		{"content type with charset", func(f *fixture) answer {
			return f.post(src, f.token(1, time.Hour, ""), "application/json; charset=utf-8", body(secret(1), "web-01"))
		}, 201, ""},
		{"expired", func(f *fixture) answer {
			tok := f.token(1, time.Hour, "")
			f.clock = f.clock.Add(time.Hour)
			return f.post(src, tok, "application/json", body(secret(1), "web-01"))
		}, 401, "expired"},
		{"used up by another instance", func(f *fixture) answer {
			tok := f.token(1, time.Hour, "")
			f.post(src, tok, "application/json", body(secret(1), "web-01"))
			return f.post(src, tok, "application/json", body(secret(2), "web-02"))
		}, 401, "used"},
		{"retry with another secret", func(f *fixture) answer {
			tok := f.token(1, time.Hour, "")
			f.post(src, tok, "application/json", body(secret(1), "web-01"))
			return f.post(src, tok, "application/json", body(secret(2), "web-01"))
		}, 401, "secret_mismatch"},
		{"unknown token", func(f *fixture) answer {
			return f.post(src, creds.NewToken(), "application/json", body(secret(1), "web-01"))
		}, 401, "invalid"},
		{"revoked token", func(f *fixture) answer {
			tok := f.token(1, time.Hour, "")
			id := mustTokens(f)[0].ID
			if err := f.st.RevokeToken(context.Background(), id, f.clock); err != nil {
				t.Fatal(err)
			}
			return f.post(src, tok, "application/json", body(secret(1), "web-01"))
		}, 401, "invalid"},
		{"malformed token", func(f *fixture) answer {
			return f.post(src, "shrk_enrol_short", "application/json", body(secret(1), "web-01"))
		}, 401, "invalid"},
		{"no token", func(f *fixture) answer {
			return f.post(src, "", "application/json", body(secret(1), "web-01"))
		}, 401, "invalid"},
		{"retry after revocation", func(f *fixture) answer {
			tok := f.token(1, time.Hour, "")
			a := f.post(src, tok, "application/json", body(secret(1), "web-01"))
			if err := f.st.RevokeInstance(context.Background(), a.InstanceID, f.clock); err != nil {
				t.Fatal(err)
			}
			return f.post(src, tok, "application/json", body(secret(1), "web-01"))
		}, 401, "used"},
		{"wrong content type", func(f *fixture) answer {
			return f.post(src, f.token(1, time.Hour, ""), "text/plain", body(secret(1), "web-01"))
		}, 415, ""},
		{"no content type", func(f *fixture) answer {
			return f.post(src, f.token(1, time.Hour, ""), "", body(secret(1), "web-01"))
		}, 415, ""},
	}
	bad := map[string]string{
		"not JSON":        `{"secret":`,
		"not an object":   `[]`,
		"unknown key":     `{"secret":"` + secret(1) + `","name":"a","labels":{},"version":"1","commit":"c","extra":1}`,
		"key in capitals": `{"SECRET":"` + secret(1) + `","name":"a","labels":{},"version":"1","commit":"c"}`,
		"null body":       `null`,
		"missing labels":  `{"secret":"` + secret(1) + `","name":"a","version":"1","commit":"c"}`,
		"null labels":     `{"secret":"` + secret(1) + `","name":"a","labels":null,"version":"1","commit":"c"}`,
		"missing commit":  `{"secret":"` + secret(1) + `","name":"a","labels":{},"version":"1"}`,
		"short secret":    body("abc", "web-01"),
		"secret padded":   body(secret(1)[:42]+"=", "web-01"),
		"bad name":        body(secret(1), "Web_01"),
		"wrong type":      `{"secret":"` + secret(1) + `","name":"a","labels":{"a":1},"version":"1","commit":"c"}`,
		"long version":    `{"secret":"` + secret(1) + `","name":"a","labels":{},"version":"` + strings.Repeat("v", 65) + `","commit":"c"}`,
		"trailing data":   body(secret(1), "web-01") + `{}`,
		"too large":       `{"secret":"` + secret(1) + `","name":"a","labels":{"k":"` + strings.Repeat("x", maxEnrolBody) + `"},"version":"1","commit":"c"}`,
	}
	for name, b := range bad {
		cases = append(cases, struct {
			name   string
			run    func(f *fixture) answer
			status int
			reason string
		}{"malformed body: " + name, func(f *fixture) answer {
			return f.post(src, f.token(1, time.Hour, ""), "application/json", b)
		}, 400, ""})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			a := tc.run(f)
			if a.status != tc.status || a.Reason != tc.reason {
				t.Fatalf("got %d %q (%s), want %d %q", a.status, a.Reason, a.Detail, tc.status, tc.reason)
			}
			if tc.status == 201 && !f.authenticates(a.InstanceID, secret(1)) {
				t.Error("the new credential does not authenticate")
			}
		})
	}
}

func mustTokens(f *fixture) []store.Token {
	tokens, err := f.st.Tokens(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return tokens
}

func TestEnrolRepeatedCallAnswersTheSameInstance(t *testing.T) {
	f := newFixture(t)
	tok := f.token(1, time.Hour, "")
	first := f.post(src, tok, "application/json", body(secret(1), "web-01"))
	f.clock = f.clock.Add(2 * time.Hour) // the answer was lost; the token expired meanwhile
	again := f.post(src, tok, "application/json", body(secret(1), "web-01"))
	if first.status != 201 || again.status != 201 || again.InstanceID != first.InstanceID {
		t.Fatalf("got %+v then %+v", first, again)
	}
	if tokens := mustTokens(f); tokens[0].Uses != 1 {
		t.Errorf("a repeated call counted as a use: %d", tokens[0].Uses)
	}
}

func TestEnrolTokenWithSeveralUses(t *testing.T) {
	f := newFixture(t)
	tok := f.token(2, time.Hour, "")
	a := f.post(src, tok, "application/json", body(secret(1), "web-01"))
	b := f.post(src, tok, "application/json", body(secret(2), "web-02"))
	c := f.post(src, tok, "application/json", body(secret(3), "web-03"))
	if a.status != 201 || b.status != 201 || a.InstanceID == b.InstanceID {
		t.Fatalf("got %+v and %+v", a, b)
	}
	if c.status != 401 || c.Reason != "used" {
		t.Fatalf("third use: %+v", c)
	}
	instances, _ := f.st.Instances(context.Background())
	if len(instances) != 2 || instances[0].LastSource != src || instances[0].Labels["env"] != "prod" {
		t.Fatalf("instances: %+v", instances)
	}
}

func TestReenrolmentRevokesTheOldCredential(t *testing.T) {
	f := newFixture(t)
	first := f.post(src, f.token(1, time.Hour, ""), "application/json", body(secret(1), "web-01"))
	tok := f.token(5, time.Hour, first.InstanceID) // the store does not check uses; the CLI does
	again := f.post("192.0.2.11", tok, "application/json", body(secret(2), "web-01"))
	if again.status != 201 || again.InstanceID != first.InstanceID {
		t.Fatalf("got %+v", again)
	}
	if f.authenticates(first.InstanceID, secret(1)) {
		t.Error("the old credential still works")
	}
	if !f.authenticates(first.InstanceID, secret(2)) {
		t.Error("the new credential does not work")
	}
	instances, _ := f.st.Instances(context.Background())
	if len(instances) != 1 || instances[0].LastSource != "192.0.2.11" {
		t.Fatalf("instances: %+v", instances)
	}
}

func TestEnrolRateLimit(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < failBurst; i++ {
		if a := f.post(src, creds.NewToken(), "application/json", body(secret(1), "web-01")); a.status != 401 {
			t.Fatalf("failure %d: %d", i, a.status)
		}
	}
	tok := f.token(1, time.Hour, "")
	a := f.post(src, tok, "application/json", body(secret(1), "web-01"))
	if a.status != 429 || a.header.Get("Retry-After") != "6" {
		t.Fatalf("got %d Retry-After %q", a.status, a.header.Get("Retry-After"))
	}
	if other := f.post("192.0.2.99", f.token(1, time.Hour, ""), "application/json", body(secret(2), "web-02")); other.status != 201 {
		t.Errorf("another source is limited too: %d", other.status)
	}
	f.clock = f.clock.Add(failRefill)
	if a := f.post(src, tok, "application/json", body(secret(1), "web-01")); a.status != 201 {
		t.Fatalf("after the refill: %d %s", a.status, a.Detail)
	}
}

func TestEnrolMethodAndPath(t *testing.T) {
	f := newFixture(t)
	for path, want := range map[string]int{"/v1/enrol": 405, "/v1/nothing": 404} {
		w := httptest.NewRecorder()
		f.srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != want || w.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("GET %s: %d %s", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
}

func TestAuthenticate(t *testing.T) {
	f := newFixture(t)
	a := f.post(src, f.token(1, time.Hour, ""), "application/json", body(secret(1), "web-01"))
	for header, want := range map[string]bool{
		"Bearer " + a.InstanceID + "." + secret(1):                  true,
		"bearer " + a.InstanceID + "." + secret(1):                  true,
		"Bearer " + a.InstanceID + "." + secret(2):                  false,
		"Bearer 01JF8Z3W5V9Q4H2N6M7K8P0R1S." + secret(1):            false, // unknown instance
		"Bearer " + a.InstanceID + secret(1):                        false,
		"Bearer " + strings.ToLower(a.InstanceID) + "." + secret(1): false,
		"Basic " + a.InstanceID + "." + secret(1):                   false,
		"": false,
	} {
		r := httptest.NewRequest(http.MethodGet, "/v1/link", nil)
		r.Header.Set("Authorization", header)
		if _, ok := f.srv.Authenticate(r); ok != want {
			t.Errorf("%q: got %v", header, ok)
		}
	}
	if err := f.st.RevokeInstance(context.Background(), a.InstanceID, f.clock); err != nil {
		t.Fatal(err)
	}
	if f.authenticates(a.InstanceID, secret(1)) {
		t.Error("a revoked credential works")
	}
}

func TestLimiterIsBounded(t *testing.T) {
	l := newLimiter()
	for i := 0; i < maxSources+10; i++ {
		l.fail(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), t0)
	}
	if len(l.buckets) > maxSources {
		t.Fatalf("%d buckets", len(l.buckets))
	}
	// Later, every bucket has refilled and is dropped for new sources.
	l.fail("192.0.2.1", t0.Add(time.Minute))
	if len(l.buckets) > 2 { // the new source and the overflow bucket
		t.Fatalf("%d buckets after the sweep", len(l.buckets))
	}
}

func TestSourceAddr(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.1:5000":              "192.0.2.1",
		"[2001:db8:1:2:3:4:5:6]:5000": "2001:db8:1:2::/64",
		"[::ffff:192.0.2.1]:5000":     "192.0.2.1",
	} {
		if got := sourceAddr(&http.Request{RemoteAddr: remote}); got != want {
			t.Errorf("%s: %s, want %s", remote, got, want)
		}
	}
}
