package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/creds"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

var t0 = time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)

type fixture struct {
	t     testing.TB
	st    *store.SQLite
	db    string // the database file
	srv   *Server
	c     *contract
	clock time.Time
	arts  *delivery.Artifacts
}

func newFixture(t testing.TB) *fixture {
	db := t.TempDir() + "/cp.db"
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	arts, err := delivery.OpenArtifacts(delivery.ArtifactsDir(db))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, st: st, db: db, c: loadContract(t), clock: t0, arts: arts}
	f.srv = New(st, arts, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	got, _, res := f.srv.authenticate(r)
	return res == authValid && got == id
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
	tok := f.token(1, time.Hour, first.InstanceID) // single use: the schema allows nothing else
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
		if _, _, res := f.srv.authenticate(r); (res == authValid) != want {
			t.Errorf("%q: got %v", header, res)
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
		l.take(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), t0)
	}
	if len(l.buckets) > maxSources {
		t.Fatalf("%d buckets", len(l.buckets))
	}
	// Later, every bucket has refilled and is dropped for new sources.
	l.take("192.0.2.1", t0.Add(time.Minute))
	if len(l.buckets) > 2 { // the new source and the overflow bucket
		t.Fatalf("%d buckets after the sweep", len(l.buckets))
	}
}

// fill gives the limiter maxSources-1 sources, each with one failure, so
// that none is dropped by a sweep.
func fill(l *limiter, at time.Time) {
	for i := 0; i < maxSources-1; i++ {
		l.take(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), at)
	}
}

func TestLimiterOverflow(t *testing.T) {
	l := newLimiter()
	fill(l, t0)
	// New sources now share the overflow bucket: 10 failures, then 429.
	for i := 0; i < failBurst; i++ {
		if key, wait := l.take(fmt.Sprintf("192.0.2.%d", i), t0); key != overflow || wait != 0 {
			t.Fatalf("new source %d: %q %v", i, key, wait)
		}
	}
	if _, wait := l.take("198.51.100.1", t0); wait != failRefill {
		t.Fatalf("an empty overflow bucket: wait %v", wait)
	}
	if l.buckets[overflow].tokens != 0 {
		t.Fatalf("overflow bucket at %v", l.buckets[overflow].tokens)
	}
	// A source with its own bucket is not affected.
	if _, wait := l.take("10.0.0.1", t0); wait != 0 {
		t.Fatalf("a known source waits %v", wait)
	}
	// The full map is swept at most once per refill period.
	swept := l.lastSweep
	l.take("198.51.100.2", t0.Add(time.Second))
	if l.lastSweep != swept {
		t.Error("the map was swept again within the refill period")
	}
}

func TestLimiterNeverGoesNegative(t *testing.T) {
	for _, source := range []string{src, "overflow source"} {
		l := newLimiter()
		if source != src {
			fill(l, t0)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		passed := 0
		for i := 0; i < 100; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, wait := l.take(source, t0); wait == 0 {
					mu.Lock()
					passed++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		key, _ := l.take(source, t0)
		if key == "" {
			key = source
			if source != src {
				key = overflow
			}
		}
		if passed != failBurst || l.buckets[key].tokens != 0 {
			t.Fatalf("%s: %d requests passed, bucket at %v", source, passed, l.buckets[key].tokens)
		}
		// One refill period later the source may try once again, not
		// after paying off a debt.
		if _, wait := l.take(source, t0.Add(failRefill)); wait != 0 {
			t.Fatalf("%s: still waits %v after one refill period", source, wait)
		}
	}
}

func TestLimiterRefund(t *testing.T) {
	l := newLimiter()
	for i := 0; i < 3*failBurst; i++ {
		key, wait := l.take(src, t0)
		if wait != 0 {
			t.Fatalf("request %d waits %v although every one was refunded", i, wait)
		}
		l.refund(key, t0)
	}
	if b := l.buckets[src]; b.tokens != failBurst {
		t.Fatalf("bucket at %v", b.tokens)
	}
}

// failingStore fails every enrolment as a broken database would.
type failingStore struct{ Store }

func (failingStore) Enrol(context.Context, store.Enrolment) (store.Enrolled, error) {
	return store.Enrolled{}, errors.New("disk I/O error")
}

func TestStoreFailureDoesNotCountAgainstTheSource(t *testing.T) {
	f := newFixture(t)
	f.srv.store = failingStore{f.st}
	for i := 0; i < 3*failBurst; i++ {
		if a := f.post(src, creds.NewToken(), "application/json", body(secret(1), "web-01")); a.status != 500 {
			t.Fatalf("request %d: %d", i, a.status)
		}
	}
}

func TestConcurrentEnrolmentOnASingleUseToken(t *testing.T) {
	f := newFixture(t)
	tok := f.token(1, time.Hour, "")
	var wg sync.WaitGroup
	statuses := make([]int, 20)
	for i := range statuses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodPost, "/v1/enrol", strings.NewReader(body(secret(i), fmt.Sprintf("web-%02d", i))))
			r.RemoteAddr = fmt.Sprintf("192.0.2.%d:40000", i)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			f.srv.Handler().ServeHTTP(w, r)
			statuses[i] = w.Code
		}()
	}
	wg.Wait()
	created := 0
	for _, s := range statuses {
		switch s {
		case 201:
			created++
		case 401:
		default:
			t.Errorf("status %d", s)
		}
	}
	if created != 1 {
		t.Fatalf("%d enrolments with a single-use token: %v", created, statuses)
	}
}

func TestReenrolmentRestoresARevokedInstance(t *testing.T) {
	f := newFixture(t)
	first := f.post(src, f.token(1, time.Hour, ""), "application/json", body(secret(1), "web-01"))
	if err := f.st.RevokeInstance(context.Background(), first.InstanceID, f.clock); err != nil {
		t.Fatal(err)
	}
	tok := f.token(1, time.Hour, first.InstanceID) // created after the revoke
	again := f.post(src, tok, "application/json", body(secret(2), "web-01"))
	if again.status != 201 || again.InstanceID != first.InstanceID || !f.authenticates(first.InstanceID, secret(2)) {
		t.Fatalf("got %+v", again)
	}
	if instances, _ := f.st.Instances(context.Background()); instances[0].RevokedAt != nil {
		t.Error("the instance is still revoked")
	}
	// The daemon lost the answer and repeats the call: same instance, no
	// new use.
	f.clock = f.clock.Add(2 * time.Hour)
	repeat := f.post(src, tok, "application/json", body(secret(2), "web-01"))
	if repeat.status != 201 || repeat.InstanceID != first.InstanceID || !f.authenticates(first.InstanceID, secret(2)) {
		t.Fatalf("repeat after re-enrolment: %+v", repeat)
	}
	for _, tk := range mustTokens(f) {
		if tk.Uses != 1 {
			t.Errorf("token %s: %d uses", tk.ID, tk.Uses)
		}
	}
}

func TestRevokeStopsAnEarlierReenrolmentToken(t *testing.T) {
	f := newFixture(t)
	first := f.post(src, f.token(1, time.Hour, ""), "application/json", body(secret(1), "web-01"))
	tok := f.token(1, time.Hour, first.InstanceID) // created before the revoke
	if err := f.st.RevokeInstance(context.Background(), first.InstanceID, f.clock); err != nil {
		t.Fatal(err)
	}
	if a := f.post(src, tok, "application/json", body(secret(2), "web-01")); a.status != 401 || a.Reason != "invalid" {
		t.Fatalf("got %+v", a)
	}
	if f.authenticates(first.InstanceID, secret(2)) {
		t.Error("the revoked instance was restored")
	}
}

func TestDetailClipsPeerText(t *testing.T) {
	f := newFixture(t)
	long := strings.Repeat("A", 10000)
	for _, b := range []string{body(secret(1), long),
		`{"` + long + `":1,"secret":"` + secret(1) + `","name":"a","labels":{},"version":"1","commit":"c"}`} {
		a := f.post(src, f.token(1, time.Hour, ""), "application/json", b)
		if a.status != 400 || len(a.Detail) > 200 {
			t.Errorf("%d, detail of %d bytes", a.status, len(a.Detail))
		}
	}
	if got := clip(strings.Repeat("é", 40)); len(got) > maxPeerText+3 || !utf8.ValidString(got) {
		t.Errorf("clip: %q", got)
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

// An enrolment whose labels select config sets that define the same
// resource succeeds and is logged as a warning.
func TestEnrolIntoOverlapIsLogged(t *testing.T) {
	f := newFixture(t)
	var logs bytes.Buffer
	f.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	ctx := context.Background()
	rs, err := delivery.ParseResources([]byte("kind: Site\nname: shop\npolicy: shop\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		sel := delivery.Selector{Labels: map[string]string{"env": "prod"}}
		if _, _, err := f.st.PutConfigSet(ctx, store.ConfigSetPut{Name: name, Selector: &sel, Resources: rs, Now: f.clock}); err != nil {
			t.Fatal(err)
		}
	}
	a := f.post(src, f.token(1, time.Hour, ""), "application/json", body(secret(1), "web-01"))
	if a.status != 201 {
		t.Fatalf("got %+v", a)
	}
	if out := logs.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "instance="+a.InstanceID) ||
		!strings.Contains(out, "kind=Site name=shop config_sets=a,b") {
		t.Errorf("log: %s", out)
	}
}
