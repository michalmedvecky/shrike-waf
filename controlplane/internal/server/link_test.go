package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/creds"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/link"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/testcert"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

// linkFixture serves the handler over a real listener (hijacking needs
// one) with the given link options.
type linkFixture struct {
	*fixture
	http *httptest.Server
	url  string
	mu   sync.Mutex
	open []*websocket.Conn // dropped at cleanup, so Shutdown does not wait on them
	skew atomic.Int64      // added to the server's clock
	logs *logBuffer        // the server's log, info and above
}

// logBuffer is a log destination safe for concurrent writes.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newLinkFixture(t testing.TB, opt link.Options) *linkFixture {
	return newLinkFixtureOver(t, opt, nil)
}

// newLinkFixtureOver serves over wrap(the store) when wrap is not nil.
func newLinkFixtureOver(t testing.TB, opt link.Options, wrap func(*store.SQLite) Store) *linkFixture {
	f := newFixture(t)
	f.clock = time.Now() // tokens are enrolled at the real time below
	var st Store = f.st
	if wrap != nil {
		st = wrap(f.st)
	}
	logs := &logBuffer{}
	f.srv = newServer(st, f.arts, slog.New(slog.NewTextHandler(logs, nil)), opt)
	lf := &linkFixture{fixture: f, logs: logs}
	f.srv.now = func() time.Time { return time.Now().Add(time.Duration(lf.skew.Load())) }
	hs := httptest.NewServer(f.srv.Handler())
	lf.http, lf.url = hs, "ws"+strings.TrimPrefix(hs.URL, "http")+"/v1/link"
	t.Cleanup(func() {
		lf.mu.Lock()
		for _, c := range lf.open {
			c.CloseNow()
		}
		lf.mu.Unlock()
		f.srv.links.Shutdown()
		hs.Close()
	})
	return lf
}

// enrol creates an instance and returns its id and credential.
func (f *linkFixture) enrol(name string) (string, string) {
	f.t.Helper()
	tok := f.token(1, time.Hour, "")
	sec := creds.NewToken()[len(creds.TokenPrefix):][:43]
	e, err := f.st.Enrol(context.Background(), store.Enrolment{TokenHash: creds.Hash(tok), SecretHash: creds.Hash(sec),
		Name: name, Labels: map[string]string{}, Version: "0.5.0", Commit: "abc", Source: "192.0.2.1", Now: time.Now()})
	if err != nil {
		f.t.Fatal(err)
	}
	return e.InstanceID, e.InstanceID + "." + sec
}

// daemon is a test client that plays shriked's side of the link.
type daemon struct {
	t    testing.TB
	f    *linkFixture
	id   string
	name string // hello's name
	conn *websocket.Conn
}

func (f *linkFixture) dialRaw(credential string, protocols ...string) (*websocket.Conn, *http.Response, error) {
	h := http.Header{}
	if credential != "" {
		h.Set("Authorization", "Bearer "+credential)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, f.url, &websocket.DialOptions{HTTPHeader: h, Subprotocols: protocols,
		CompressionMode: websocket.CompressionContextTakeover}) // offered; the CP must not accept it
	if err == nil {
		f.mu.Lock()
		f.open = append(f.open, conn)
		f.mu.Unlock()
	}
	return conn, resp, err
}

// connect upgrades with the credential; hello is not sent yet.
func (f *linkFixture) connect(id, credential string) *daemon {
	f.t.Helper()
	conn, resp, err := f.dialRaw(credential, link.Subprotocol)
	if err != nil {
		f.t.Fatalf("dial: %v", err)
	}
	if got := conn.Subprotocol(); got != link.Subprotocol {
		f.t.Fatalf("subprotocol %q", got)
	}
	if ext := resp.Header.Get("Sec-WebSocket-Extensions"); ext != "" {
		f.t.Fatalf("extensions negotiated: %q", ext)
	}
	conn.SetReadLimit(link.MaxMessage)
	return &daemon{t: f.t, f: f, id: id, name: "web-01", conn: conn}
}

// link connects and completes hello.
func (f *linkFixture) link(id, credential string) *daemon {
	f.t.Helper()
	return f.linkAs(id, credential, "web-01")
}

// linkAs is link with another name in hello.
func (f *linkFixture) linkAs(id, credential, name string) *daemon {
	f.t.Helper()
	d := f.connect(id, credential)
	d.name = name
	hid := d.send("hello", d.helloBody())
	ack := d.recv()
	if ack["type"] != "hello_ack" || ack["reply_to"] != hid {
		f.t.Fatalf("hello answered with %v", ack)
	}
	return d
}

func (d *daemon) helloBody() map[string]any {
	return map[string]any{"instance_id": d.id, "name": d.name, "labels": map[string]string{"env": "prod"},
		"version": "0.6.0", "commit": "def456", "capabilities": []string{"config", "events", "labels", "api"},
		"revision": 3, "delivery": nil, "future_field": true}
}

func statusBody(revision int) map[string]any {
	return map[string]any{"time": "2026-12-17T09:00:02.000Z", "status": map[string]any{
		"version": "0.6.0", "commit": "def456", "instance": map[string]any{"name": "web-01", "labels": map[string]string{}},
		"started_at": "2026-12-17T08:00:00.000Z", "revision": revision, "connectors": []any{}, "engines": []any{}}}
}

// daemonSchemas validate what the test daemon sends, so the test plays a
// daemon that keeps the contract.
var daemonSchemas = map[string]string{"hello": "HelloMessage", "status": "StatusMessage"}

// send sends a message and returns its id.
func (d *daemon) send(typ string, body any) string {
	d.t.Helper()
	id := ulid.New(time.Now())
	raw, _ := json.Marshal(map[string]any{"type": typ, "id": id, "reply_to": nil, "body": body})
	if name, ok := daemonSchemas[typ]; ok {
		if err := d.f.c.checkMessage(name, raw); err != nil {
			d.t.Fatalf("the test daemon's %s breaks C10: %v", typ, err)
		}
	}
	d.sendRaw(raw)
	return id
}

func (d *daemon) sendRaw(raw []byte) {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.conn.Write(ctx, websocket.MessageText, raw); err != nil {
		d.t.Fatalf("write: %v", err)
	}
}

// cpSchemas name the C10 schema of each message the control plane sends.
var cpSchemas = map[string]string{"hello_ack": "HelloAckMessage", "error": "ErrorMessage"}

// recv reads one message and checks it against its C10 schema.
func (d *daemon) recv() map[string]any {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	typ, raw, err := d.conn.Read(ctx)
	if err != nil {
		d.t.Fatalf("read: %v", err)
	}
	if typ != websocket.MessageText {
		d.t.Fatalf("message type %v", typ)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		d.t.Fatal(err)
	}
	name, ok := cpSchemas[m["type"].(string)]
	if !ok {
		d.t.Fatalf("the control plane sent a type this test does not know: %s", raw)
	}
	if err := d.f.c.checkMessage(name, raw); err != nil {
		d.t.Fatalf("%s breaks C10: %v", raw, err)
	}
	return m
}

// closeCode reads until the link ends and returns the close code: -1
// when it was dropped without a close frame (the daemon's 1006). ok is
// false when it did not end within the time. Safe in any goroutine.
func (d *daemon) closeCode(within time.Duration) (websocket.StatusCode, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	for {
		_, _, err := d.conn.Read(ctx)
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			return 0, false
		}
		return websocket.CloseStatus(err), true
	}
}

func (d *daemon) closed(within time.Duration) websocket.StatusCode {
	d.t.Helper()
	code, ok := d.closeCode(within)
	if !ok {
		d.t.Fatalf("the link did not end within %s", within)
	}
	return code
}

func (d *daemon) closedWith(code websocket.StatusCode) {
	d.t.Helper()
	if got := d.closed(5 * time.Second); got != code {
		d.t.Fatalf("closed with %d, want %d", got, code)
	}
}

func (f *linkFixture) instance(id string) store.Instance {
	f.t.Helper()
	list, err := f.st.Instances(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	for _, in := range list {
		if in.ID == id {
			return in
		}
	}
	f.t.Fatalf("no instance %s", id)
	return store.Instance{}
}

// eventually polls cond for up to 5 s.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("not within 5 s: %s", what)
}

// column reads one column of an instance straight from the database: the
// last status and the link id have no reader yet.
func (f *linkFixture) column(id, col string) string {
	f.t.Helper()
	db, err := sql.Open("sqlite", "file:"+f.db+"?mode=ro")
	if err != nil {
		f.t.Fatal(err)
	}
	defer db.Close()
	var v sql.NullString
	if err := db.QueryRow("SELECT "+col+" FROM instances WHERE id = ?", id).Scan(&v); err != nil {
		f.t.Fatal(err)
	}
	return v.String
}

func TestLinkHelloAndStatus(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	d := f.link(id, cred)
	in := f.instance(id)
	if !in.Online(time.Now()) || in.Version != "0.6.0" || in.Commit != "def456" || in.LinkSource != "127.0.0.1" {
		t.Fatalf("after hello: %+v", in)
	}
	// Status is kept in memory, newest wins, and written at the next tick.
	d.send("status", statusBody(3))
	d.send("status", statusBody(4))
	eventually(t, "status stored", func() bool { return strings.Contains(f.column(id, "last_status"), `"revision":4`) })
	in = f.instance(id)
	if in.LastStatusAt == nil || in.ClockOffset == nil || in.LastContactAt == nil {
		t.Fatalf("after status: %+v", in)
	}
	// A status sent just before the link ends is written with its end.
	d.send("status", statusBody(5))
	d.conn.Close(websocket.StatusNormalClosure, "")
	eventually(t, "offline after close", func() bool { return !f.instance(id).Online(time.Now()) })
	if got := f.column(id, "last_status"); !strings.Contains(got, `"revision":5`) {
		t.Fatalf("last status before the close: %s", got)
	}
}

func TestLinkHelloSanitised(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	d := f.connect(id, cred)
	b := d.helloBody()
	b["version"] = "0.6.0\x1b[2J" + strings.Repeat("é", 40)
	b["commit"] = "abc\ndef"
	d.send("hello", b)
	if ack := d.recv(); ack["type"] != "hello_ack" {
		t.Fatalf("%v", ack)
	}
	in := f.instance(id)
	if strings.ContainsAny(in.Version+in.Commit, "\x1b\n") || len(in.Version) > 64 || !utf8.ValidString(in.Version) ||
		in.Commit != "abc?def" {
		t.Fatalf("stored %q %q", in.Version, in.Commit)
	}
}

// Hello's labels replace the enrolment's (the daemon's shriked.yaml owns
// them); labels over store.MaxLabels keep the stored ones.
func TestLinkHelloLabels(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01") // enrolled with {}
	d := f.link(id, cred)
	if got := f.instance(id).Labels; len(got) != 1 || got["env"] != "prod" {
		t.Fatalf("labels after hello: %v", got)
	}
	d.conn.Close(websocket.StatusNormalClosure, "")
	d = f.connect(id, cred)
	b := d.helloBody()
	b["labels"] = map[string]string{"big": strings.Repeat("x", store.MaxLabels)}
	d.send("hello", b)
	if ack := d.recv(); ack["type"] != "hello_ack" {
		t.Fatalf("oversized labels refused the link: %v", ack)
	}
	if got := f.instance(id).Labels; len(got) != 1 || got["env"] != "prod" {
		t.Fatalf("oversized labels stored: %d labels", len(got))
	}
}

func TestLinkStatusLimits(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	d := f.link(id, cred)
	// Over 64 KiB: error bad_request, not stored, link kept.
	big := statusBody(9)
	big["status"].(map[string]any)["padding"] = strings.Repeat("a", link.MaxStatus)
	d.send("status", big)
	if e := d.recv(); e["type"] != "error" || e["body"].(map[string]any)["code"] != "bad_request" {
		t.Fatalf("big status: %v", e)
	}
	// Status is not limited by rate below the flood limit: 98 in a row
	// are accepted, the newest is stored.
	for i := 0; i < 98; i++ {
		d.send("status", statusBody(i+1))
	}
	eventually(t, "newest status stored", func() bool { return strings.Contains(f.column(id, "last_status"), `"revision":98,`) })
	if strings.Contains(f.column(id, "last_status"), "padding") {
		t.Fatal("the big status was stored")
	}
}

func TestLinkHelloAckBody(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	d := f.connect(id, cred)
	d.send("hello", d.helloBody())
	ack := d.recv()
	body := ack["body"].(map[string]any)
	caps := body["capabilities"].([]any)
	if body["instance_id"] != id || body["events_cursor"] != nil || len(caps) != 1 || caps[0] != "config" {
		t.Fatalf("hello_ack %v", ack)
	}
}

// upgrade sends GET /v1/link by hand and checks a refusal against C10.
func (f *linkFixture) refusal(h http.Header, status int, typ string) http.Header {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.http.URL+"/v1/link", nil)
	req.Header = h
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != status {
		f.t.Fatalf("status %d, want %d: %s", resp.StatusCode, status, raw)
	}
	if err := f.c.checkProblem(typ, status, raw); err != nil {
		f.t.Fatalf("%s: %v", raw, err)
	}
	return resp.Header
}

func upgradeHeader(credential string, protocols string) http.Header {
	h := http.Header{}
	h.Set("Connection", "Upgrade")
	h.Set("Upgrade", "websocket")
	h.Set("Sec-WebSocket-Version", "13")
	h.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if credential != "" {
		h.Set("Authorization", "Bearer "+credential)
	}
	if protocols != "" {
		h.Set("Sec-WebSocket-Protocol", protocols)
	}
	return h
}

func TestLinkRefusals(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	f.refusal(upgradeHeader("", link.Subprotocol), 401, "unauthorized")
	f.refusal(upgradeHeader(id+"."+secret(1), link.Subprotocol), 401, "unauthorized")
	f.refusal(upgradeHeader("garbage", link.Subprotocol), 401, "unauthorized")
	f.refusal(upgradeHeader(cred, "shrike-link.2"), 426, "unsupported-link-version")
	f.refusal(upgradeHeader(cred, ""), 426, "unsupported-link-version")
	f.refusal(upgradeHeader(cred, "SHRIKE-LINK.1"), 426, "unsupported-link-version")
	h := upgradeHeader(cred, link.Subprotocol)
	h.Set("Origin", "https://evil.example")
	f.refusal(h, 403, "forbidden-origin")
	f.refusal(http.Header{"Authorization": {"Bearer " + cred}}, 400, "bad-request")
	for name, change := range map[string]func(http.Header){
		"version 8":   func(h http.Header) { h.Set("Sec-WebSocket-Version", "8") },
		"no key":      func(h http.Header) { h.Del("Sec-WebSocket-Key") },
		"short key":   func(h http.Header) { h.Set("Sec-WebSocket-Key", "c2hvcnQ=") },
		"no upgrade":  func(h http.Header) { h.Del("Upgrade") },
		"not base64!": func(h http.Header) { h.Set("Sec-WebSocket-Key", "!!!!!!!!!!!!!!!!!!!!!!!!") },
	} {
		h := upgradeHeader(cred, link.Subprotocol)
		change(h)
		t.Log(name)
		f.refusal(h, 400, "bad-request")
	}
	// HTTP/1.0 (the test client speaks 1.1, so straight to the handler).
	r := httptest.NewRequest(http.MethodGet, "/v1/link", nil)
	r.Proto, r.ProtoMinor = "HTTP/1.0", 0
	r.Header = upgradeHeader(cred, link.Subprotocol)
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, r)
	if err := f.c.checkProblem("bad-request", 400, w.Body.Bytes()); w.Code != 400 || err != nil {
		t.Errorf("HTTP/1.0: %d %s %v", w.Code, w.Body, err)
	}

	// The real client: 401 and 426 surface as dial errors.
	if _, resp, err := f.dialRaw(id+"."+secret(2), link.Subprotocol); err == nil || resp.StatusCode != 401 {
		t.Errorf("bad credential: %v", err)
	}
	if _, resp, err := f.dialRaw(cred, "shrike-link.9"); err == nil || resp.StatusCode != 426 {
		t.Errorf("wrong subprotocol: %v", err)
	}
	// Several offered, highest first: the CP picks the one it speaks.
	conn, _, err := f.dialRaw(cred, "shrike-link.2", link.Subprotocol)
	if err != nil || conn.Subprotocol() != link.Subprotocol {
		t.Fatalf("offering 2 and 1: %v", err)
	}
	conn.CloseNow()
	// A revoked instance cannot link.
	if err := f.st.RevokeInstance(context.Background(), id, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.refusal(upgradeHeader(cred, link.Subprotocol), 401, "unauthorized")
}

func TestLinkRepeated401IsSlowedDown(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	for i := 0; i < failBurst; i++ {
		f.refusal(upgradeHeader(id+"."+secret(i), link.Subprotocol), 401, "unauthorized")
	}
	// An invalid credential now gets 429 ...
	h := f.refusal(upgradeHeader(id+"."+secret(99), link.Subprotocol), 429, "slow-down")
	if h.Get("Retry-After") != "6" {
		t.Errorf("Retry-After %q", h.Get("Retry-After"))
	}
	// ... but a valid one from the same source is never slowed down
	// (C10 Transport rule 6), however often it comes.
	for i := 0; i < 2*failBurst; i++ {
		f.link(id, cred)
	}
	f.skew.Store(int64(failRefill))
	f.refusal(upgradeHeader(id+"."+secret(98), link.Subprotocol), 401, "unauthorized")
}

// failingCredStore fails every CredentialHash while fail is set.
type failingCredStore struct {
	*store.SQLite
	fail     atomic.Bool
	deadline atomic.Bool // the read had a deadline
}

func (s *failingCredStore) CredentialHash(ctx context.Context, id string) ([]byte, error) {
	_, ok := ctx.Deadline()
	s.deadline.Store(ok)
	if s.fail.Load() {
		return nil, errors.New("database is locked")
	}
	return s.SQLite.CredentialHash(ctx, id)
}

// A store failure is not a rejected credential: 503, never 401 or 429,
// and the source's bucket is not charged.
func TestLinkCredentialStoreFailureIs503(t *testing.T) {
	fs := &failingCredStore{}
	f := newLinkFixtureOver(t, link.Options{}, func(st *store.SQLite) Store { fs.SQLite = st; return fs })
	id, cred := f.enrol("web-01")
	fs.fail.Store(true)
	for i := 0; i < 2*failBurst; i++ {
		for _, c := range []string{cred, id + "." + secret(i)} {
			h := f.refusal(upgradeHeader(c, link.Subprotocol), 503, "control-plane-unavailable")
			if h.Get("Retry-After") != strconv.Itoa(int(link.RetryShutdown.Seconds())) {
				t.Fatalf("Retry-After %q", h.Get("Retry-After"))
			}
		}
	}
	if !fs.deadline.Load() {
		t.Error("the credential read has no deadline")
	}
	fs.fail.Store(false)
	// The bucket is full: a bad credential is 401, not 429.
	f.refusal(upgradeHeader(id+"."+secret(99), link.Subprotocol), 401, "unauthorized")
	f.link(id, cred)
}

func TestLinkOverLimitAndShuttingDown(t *testing.T) {
	f := newLinkFixture(t, link.Options{MaxLinks: 1})
	id, cred := f.enrol("web-01")
	_, cred2 := f.enrol("web-02")
	d := f.link(id, cred)
	h := f.refusal(upgradeHeader(cred2, link.Subprotocol), 503, "control-plane-unavailable")
	if h.Get("Retry-After") != strconv.Itoa(int(link.RetryFull.Seconds())) {
		t.Errorf("Retry-After %q", h.Get("Retry-After"))
	}
	go d.closeCode(5 * time.Second) // answers the close handshake
	f.srv.links.Shutdown()
	h = f.refusal(upgradeHeader(cred2, link.Subprotocol), 503, "control-plane-unavailable")
	if h.Get("Retry-After") != strconv.Itoa(int(link.RetryShutdown.Seconds())) {
		t.Errorf("Retry-After %q", h.Get("Retry-After"))
	}
}

func TestLinkMessageLimits(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")

	// Exactly the limit passes; one byte more closes with 1009.
	d := f.link(id, cred)
	pad := func(n int) []byte {
		head := `{"type":"x-padding","id":"` + ulid.New(time.Now()) + `","body":{"p":"`
		tail := `"}}`
		return []byte(head + strings.Repeat("a", n-len(head)-len(tail)) + tail)
	}
	d.sendRaw(pad(link.MaxMessage))
	if e := d.recv(); e["type"] != "error" {
		t.Fatalf("%v", e)
	}
	d.sendRaw(pad(link.MaxMessage + 1))
	d.closedWith(link.CodeTooBig)
}

func TestLinkUnknownTypeAndBadMessages(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	d := f.link(id, cred)
	mid := d.send("telemetry", map[string]any{})
	e := d.recv()
	body := e["body"].(map[string]any)
	if e["type"] != "error" || e["reply_to"] != mid || body["code"] != "unsupported" {
		t.Fatalf("unknown type: %v", e)
	}
	// A status that does not match StatusBody: error bad_request, link kept.
	raw, _ := json.Marshal(map[string]any{"type": "status", "id": ulid.New(time.Now()), "body": map[string]any{"time": "yesterday"}})
	d.sendRaw(raw)
	if e := d.recv(); e["body"].(map[string]any)["code"] != "bad_request" {
		t.Fatalf("bad status: %v", e)
	}
	// Answers to nothing are ignored, never answered.
	// (Malformed too: no reply_to, no revision, so sent raw.)
	raw, _ = json.Marshal(map[string]any{"type": "config_result", "id": ulid.New(time.Now()), "body": map[string]any{"outcome": "activated"}})
	d.sendRaw(raw)
	d.send("telemetry", map[string]any{})
	if e := d.recv(); e["body"].(map[string]any)["code"] != "unsupported" {
		t.Fatalf("after an answer: %v", e)
	}

	for name, msg := range map[string]string{
		"not JSON":     `{"type":`,
		"no id":        `{"type":"status","body":{}}`,
		"id not ULID":  `{"type":"status","id":"1","body":{}}`,
		"body missing": `{"type":"status","id":"` + ulid.New(time.Now()) + `"}`,
		"body array":   `{"type":"status","id":"` + ulid.New(time.Now()) + `","body":[]}`,
		"bad reply_to": `{"type":"status","id":"` + ulid.New(time.Now()) + `","reply_to":"x","body":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			d := f.link(id, cred)
			d.t = t
			d.sendRaw([]byte(msg))
			d.closedWith(link.CodeProtocol)
		})
	}
	t.Run("binary", func(t *testing.T) {
		d := f.link(id, cred)
		d.t = t
		d.conn.Write(context.Background(), websocket.MessageBinary, []byte("{}"))
		d.closedWith(link.CodeProtocol)
	})
	t.Run("status before hello", func(t *testing.T) {
		d := f.connect(id, cred)
		d.t = t
		d.send("status", statusBody(1))
		d.closedWith(link.CodeProtocol)
	})
	t.Run("hello for another instance", func(t *testing.T) {
		d := f.connect(id, cred)
		d.t = t
		b := d.helloBody()
		b["instance_id"] = ulid.New(time.Now())
		d.send("hello", b)
		d.closedWith(link.CodeProtocol)
	})
	t.Run("hello lacking a key", func(t *testing.T) {
		d := f.connect(id, cred)
		d.t = t
		b := d.helloBody()
		delete(b, "name") // identity: 4003 (a malformed delivery is not, TestDeliveryMalformedHelloDelivery)
		raw, _ := json.Marshal(map[string]any{"type": "hello", "id": ulid.New(time.Now()), "body": b})
		d.sendRaw(raw)
		d.closedWith(link.CodeProtocol)
	})
	t.Run("second hello", func(t *testing.T) {
		d := f.link(id, cred)
		d.t = t
		d.send("hello", d.helloBody())
		d.closedWith(link.CodeProtocol)
	})
	t.Run("busy", func(t *testing.T) {
		d := f.link(id, cred)
		d.t = t
		for i := 0; i < 10; i++ {
			d.send("telemetry", map[string]any{})
			if e := d.recv(); e["body"].(map[string]any)["code"] != "unsupported" {
				t.Fatalf("message %d: %v", i, e)
			}
		}
		d.send("telemetry", map[string]any{})
		if e := d.recv(); e["body"].(map[string]any)["code"] != "busy" {
			t.Fatalf("over the bucket: %v", e)
		}
	})
	t.Run("flood", func(t *testing.T) {
		d := f.link(id, cred)
		d.t = t
		for i := 0; i < 101; i++ {
			d.send("status", statusBody(i+1))
		}
		d.closedWith(link.CodeProtocol)
	})
}

func TestLinkHelloTimeout(t *testing.T) {
	f := newLinkFixture(t, link.Options{HelloWait: 100 * time.Millisecond})
	id, cred := f.enrol("web-01")
	d := f.connect(id, cred)
	d.closedWith(link.CodeProtocol)
}

func TestLinkSilence(t *testing.T) {
	const silence = 300 * time.Millisecond
	f := newLinkFixture(t, link.Options{Silence: silence})
	id, cred := f.enrol("web-01")
	d := f.link(id, cred)

	// Pings keep the link up past the silence limit. Ping needs a reader.
	ended := make(chan websocket.StatusCode, 1)
	go func() {
		_, _, err := d.conn.Read(context.Background())
		ended <- websocket.CloseStatus(err)
	}()
	var last time.Time
	for i := 0; i < 6; i++ {
		last = time.Now() // before the ping reaches the control plane
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if err := d.conn.Ping(ctx); err != nil {
			t.Fatalf("ping %d: %v", i, err)
		}
		cancel()
		time.Sleep(silence / 3)
	}
	// Then silence: dropped without a close frame (-1, the daemon's 1006),
	// not before the limit.
	select {
	case code := <-ended:
		if code != -1 {
			t.Fatalf("closed with %d, want a drop", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a silent link was not dropped")
	}
	if quiet := time.Since(last); quiet < silence {
		t.Errorf("dropped after %s of silence", quiet)
	}
}

// supersedeAnswered links again count times, each link superseding the
// previous, which answers the 4002 close. It returns the newest link.
func (f *linkFixture) supersedeAnswered(id, cred string, prev *daemon, count int) *daemon {
	f.t.Helper()
	for i := 0; i < count; i++ {
		next := f.link(id, cred)
		prev.closedWith(link.CodeSuperseded)
		prev = next
	}
	return prev
}

func TestLinkSupersedeAndConflict(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	// Four links: each of the three later ones supersedes the previous
	// (4002), which answers: 3 supersedes, not yet a conflict.
	prev := f.supersedeAnswered(id, cred, f.link(id, cred), 3)
	time.Sleep(50 * time.Millisecond) // the third answer is counted
	if in := f.instance(id); in.Conflict != nil || !in.Online(time.Now()) {
		t.Fatalf("after 3 supersedes: %+v", in)
	}
	// The fourth answered supersede within 10 min: conflict. The new link
	// has its hello_ack, then 4009.
	last := f.linkAs(id, cred, "web-01-copy")
	prev.closedWith(link.CodeSuperseded)
	last.closedWith(link.CodeConflict)
	in := f.instance(id)
	want := store.Conflict{At: in.Conflict.At, Sources: [2]string{"127.0.0.1", "127.0.0.1"}, Names: [2]string{"web-01", "web-01-copy"}}
	if *in.Conflict != want || in.Online(time.Now()) {
		t.Fatalf("after the 4th supersede: %+v", in.Conflict)
	}
	// Sticky: every link is closed with 4009 after the upgrade.
	f.connect(id, cred).closedWith(link.CodeConflict)

	// Cleared: the next link is accepted, and the count starts again:
	// 3 supersedes are no conflict, the 4th is.
	if was, err := f.st.ClearConflict(context.Background(), id); err != nil || !was {
		t.Fatalf("clear: %v %v", was, err)
	}
	prev = f.supersedeAnswered(id, cred, f.link(id, cred), 3)
	time.Sleep(50 * time.Millisecond)
	if in := f.instance(id); in.Conflict != nil || !in.Online(time.Now()) {
		t.Fatalf("3 supersedes after clearing: %+v", in.Conflict)
	}
	last = f.link(id, cred)
	prev.closedWith(link.CodeSuperseded)
	last.closedWith(link.CodeConflict)
}

// rawLink plays a daemon by hand that never answers a close frame: a
// half-open link, as a network flap leaves one.
type rawLink struct {
	t    testing.TB
	conn net.Conn
	br   *bufio.Reader
}

func (f *linkFixture) rawLink(id, cred string) *rawLink {
	f.t.Helper()
	addr := strings.TrimPrefix(f.http.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { conn.Close() })
	req := "GET /v1/link HTTP/1.1\r\nHost: " + addr + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Protocol: " + link.Subprotocol + "\r\nAuthorization: Bearer " + cred + "\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		f.t.Fatal(err)
	}
	r := &rawLink{t: f.t, conn: conn, br: bufio.NewReaderSize(conn, 16)}
	resp, err := http.ReadResponse(r.br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		f.t.Fatalf("raw upgrade: %v %v", resp, err)
	}
	d := &daemon{id: id, name: "web-01"}
	hello, _ := json.Marshal(map[string]any{"type": "hello", "id": ulid.New(time.Now()), "body": d.helloBody()})
	r.write(hello)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if op, payload, err := r.frame(); err != nil || op != 1 || !bytes.Contains(payload, []byte(`"hello_ack"`)) {
		f.t.Fatalf("raw hello: %d %s %v", op, payload, err)
	}
	return r
}

// write sends one masked text frame (the mask key is zero).
func (r *rawLink) write(p []byte) {
	h := []byte{0x81}
	switch {
	case len(p) < 126:
		h = append(h, 0x80|byte(len(p)))
	default:
		h = append(h, 0x80|126, byte(len(p)>>8), byte(len(p)))
	}
	h = append(h, 0, 0, 0, 0)
	if _, err := r.conn.Write(append(h, p...)); err != nil {
		r.t.Fatal(err)
	}
}

// frame reads one frame from the control plane: opcode and payload.
func (r *rawLink) frame() (int, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r.br, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[1] & 0x7f)
	switch n {
	case 126:
		var l [2]byte
		if _, err := io.ReadFull(r.br, l[:]); err != nil {
			return 0, nil, err
		}
		n = int(l[0])<<8 | int(l[1])
	case 127:
		return 0, nil, errors.New("frame over 64 KiB")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r.br, p)
	return int(h[0] & 0x0f), p, err
}

// ended reads, without answering, until the control plane ends the
// connection, and returns the close code it sent (0 for none).
func (r *rawLink) ended(within time.Duration) websocket.StatusCode {
	r.t.Helper()
	r.conn.SetReadDeadline(time.Now().Add(within))
	var code websocket.StatusCode
	for {
		op, p, err := r.frame()
		var ne net.Error
		switch {
		case errors.As(err, &ne) && ne.Timeout():
			r.t.Errorf("the connection did not end within %s", within)
			return code
		case err != nil:
			return code
		case op == 8 && len(p) >= 2:
			code = websocket.StatusCode(int(p[0])<<8 | int(p[1]))
		}
	}
}

func TestLinkHalfOpenSupersedeIsNotCounted(t *testing.T) {
	t.Parallel() // waits for the library's close handshake
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	// Six links, none answering the close: five supersedes, none counted.
	var raws []*rawLink
	for i := 0; i < 6; i++ {
		raws = append(raws, f.rawLink(id, cred))
	}
	var wg sync.WaitGroup
	for _, r := range raws[:5] {
		wg.Go(func() {
			if code := r.ended(15 * time.Second); code != link.CodeSuperseded {
				t.Errorf("closed with %d, want 4002", code)
			}
		})
	}
	wg.Wait()
	if in := f.instance(id); in.Conflict != nil || !in.Online(time.Now()) {
		t.Fatalf("after 5 unanswered supersedes: %+v", in)
	}
	// Live links still count from zero: 3 answered supersedes are no
	// conflict (the first supersedes the last raw link, which does not
	// answer either).
	d := f.link(id, cred)
	f.supersedeAnswered(id, cred, d, 3)
	time.Sleep(50 * time.Millisecond)
	if in := f.instance(id); in.Conflict != nil {
		t.Fatalf("conflict: %+v", in.Conflict)
	}
}

// answerClose reads until the control plane's close frame and answers it
// with a close frame of code (not an echo), as C10 allows. It returns the
// code received.
func (r *rawLink) answerClose(code websocket.StatusCode, within time.Duration) websocket.StatusCode {
	r.conn.SetReadDeadline(time.Now().Add(within))
	for {
		op, p, err := r.frame()
		if err != nil {
			r.t.Errorf("no close frame: %v", err)
			return 0
		}
		if op == 8 && len(p) >= 2 {
			// Masked (zero key) close frame with only a code.
			if _, err := r.conn.Write([]byte{0x88, 0x82, 0, 0, 0, 0, byte(code >> 8), byte(code)}); err != nil {
				r.t.Error(err)
			}
			return websocket.StatusCode(int(p[0])<<8 | int(p[1]))
		}
	}
}

// C10 rev 4: a close frame of any code answers the 4002 handshake, so a
// peer answering 1000 counts toward conflict.
func TestLinkSupersedeAnsweredWithAnyCodeCounts(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	prev := f.rawLink(id, cred)
	for i := 0; i < 3; i++ {
		next := f.rawLink(id, cred)
		if got := prev.answerClose(websocket.StatusNormalClosure, 5*time.Second); got != link.CodeSuperseded {
			t.Errorf("closed with %d, want 4002", got)
		}
		prev = next
	}
	time.Sleep(50 * time.Millisecond) // the third answer is counted
	if in := f.instance(id); in.Conflict != nil {
		t.Fatalf("after 3 supersedes: %+v", in.Conflict)
	}
	last := f.link(id, cred)
	if got := prev.answerClose(websocket.StatusNormalClosure, 5*time.Second); got != link.CodeSuperseded {
		t.Errorf("closed with %d, want 4002", got)
	}
	last.closedWith(link.CodeConflict)
	if f.instance(id).Conflict == nil {
		t.Fatal("no conflict after 4 supersedes answered with 1000")
	}
}

// gateStore holds the first LinkOpened until gate is closed.
type gateStore struct {
	*store.SQLite
	once    sync.Once
	entered chan struct{}
	gate    chan struct{}
}

func (g *gateStore) LinkOpened(ctx context.Context, o store.LinkOpen) (store.LinkOpenResult, error) {
	first := false
	g.once.Do(func() { first = true })
	if first {
		close(g.entered)
		<-g.gate
	}
	return g.SQLite.LinkOpened(ctx, o)
}

func TestLinkLateHelloNeverReplacesANewerLink(t *testing.T) {
	g := &gateStore{entered: make(chan struct{}), gate: make(chan struct{})}
	f := newLinkFixtureOver(t, link.Options{}, func(st *store.SQLite) Store { g.SQLite = st; return g })
	id, cred := f.enrol("web-01")
	a := f.connect(id, cred)
	a.send("hello", a.helloBody())
	<-g.entered // a's hello is numbered and its write held
	b := f.linkAs(id, cred, "web-02")
	newer := f.column(id, "link_id")
	close(g.gate)
	a.closedWith(link.CodeSuperseded)
	if got := f.column(id, "link_id"); got != newer || !f.instance(id).Online(time.Now()) {
		t.Fatalf("link_id %s, want %s", got, newer)
	}
	// b is still the open link.
	b.send("telemetry", map[string]any{})
	if e := b.recv(); e["body"].(map[string]any)["code"] != "unsupported" {
		t.Fatalf("%v", e)
	}
}

// A hello is not recorded for an instance revoked or marked in conflict
// after the upgrade's check: the link closes with 4001 or 4009, not 4002.
func TestLinkHelloOfRevokedOrConflictedInstance(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(st *store.SQLite, id string) error
		want   websocket.StatusCode
	}{
		"revoked": {func(st *store.SQLite, id string) error {
			return st.RevokeInstance(context.Background(), id, time.Now())
		}, link.CodeRejected},
		"conflict": {func(st *store.SQLite, id string) error {
			return st.SetConflict(context.Background(), id, store.Conflict{At: time.Now(),
				Sources: [2]string{"a", "b"}, Names: [2]string{"c", "d"}})
		}, link.CodeConflict},
	} {
		t.Run(name, func(t *testing.T) {
			g := &gateStore{entered: make(chan struct{}), gate: make(chan struct{})}
			f := newLinkFixtureOver(t, link.Options{}, func(st *store.SQLite) Store { g.SQLite = st; return g })
			id, cred := f.enrol("web-01")
			d := f.connect(id, cred)
			d.send("hello", d.helloBody())
			<-g.entered // upgraded and checked; the hello's write held
			if err := tc.change(f.st, id); err != nil {
				t.Fatal(err)
			}
			close(g.gate)
			d.closedWith(tc.want)
			if f.column(id, "link_id") != "" {
				t.Errorf("hello recorded: link_id %s", f.column(id, "link_id"))
			}
		})
	}
}

func TestLinkConflictClearedByReenrolment(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	if err := f.st.SetConflict(context.Background(), id, store.Conflict{At: time.Now(),
		Sources: [2]string{"192.0.2.1", "192.0.2.2"}, Names: [2]string{"web-01", "web-01"}}); err != nil {
		t.Fatal(err)
	}
	f.connect(id, cred).closedWith(link.CodeConflict)
	tok := f.token(1, time.Hour, id)
	sec := secret(7)
	if _, err := f.st.Enrol(context.Background(), store.Enrolment{TokenHash: creds.Hash(tok), SecretHash: creds.Hash(sec),
		Name: "web-01", Labels: map[string]string{}, Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f.link(id, id+"."+sec)
}

func TestLinkRevokeAndReenrolClose(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	d := f.link(id, cred)
	if err := f.st.RevokeInstance(context.Background(), id, time.Now()); err != nil {
		t.Fatal(err)
	}
	d.closedWith(link.CodeRejected)

	// Re-enrolment replaces the credential: the old link is closed too.
	id2, cred2 := f.enrol("web-02")
	d2 := f.link(id2, cred2)
	tok := f.token(1, time.Hour, id2)
	if _, err := f.st.Enrol(context.Background(), store.Enrolment{TokenHash: creds.Hash(tok), SecretHash: creds.Hash(secret(8)),
		Name: "web-02", Labels: map[string]string{}, Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	d2.closedWith(link.CodeRejected)
}

func TestLinkRecheckWritesLastContact(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	d := f.link(id, cred)
	first := *f.instance(id).LastContactAt
	go d.conn.Read(context.Background()) // Ping needs a reader
	time.Sleep(20 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := d.conn.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, "last contact advanced by a ping", func() bool { return f.instance(id).LastContactAt.After(first) })
}

func TestLinkShutdownClosesWith1001(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	var ds []*daemon
	for _, n := range []string{"web-01", "web-02", "web-03"} {
		id, cred := f.enrol(n)
		ds = append(ds, f.link(id, cred))
	}
	codes := make(chan websocket.StatusCode, len(ds))
	var wg sync.WaitGroup
	for _, d := range ds {
		wg.Go(func() {
			code, _ := d.closeCode(5 * time.Second)
			codes <- code
		})
	}
	done := make(chan struct{})
	go func() { f.srv.links.Shutdown(); close(done) }()
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != link.CodeGoingAway {
			t.Errorf("closed with %d, want 1001", c)
		}
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not return")
	}
	for _, d := range ds {
		if f.instance(d.id).Online(time.Now()) {
			t.Errorf("%s online after shutdown", d.id)
		}
	}
}

// checkMessage validates a WebSocket message against a C10 schema.
func (c *contract) checkMessage(schema string, raw []byte) error {
	sch, err := c.compiler.Compile(c10URL + "#/components/schemas/" + schema)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	return sch.Validate(inst)
}

// linkTitles are the titles of the upgrade's problem types (C3 and the
// C10 LinkProblem description).
var linkTitles = map[string]string{
	"unauthorized":              "Authentication is required",
	"unsupported-link-version":  "The link version is not supported",
	"control-plane-unavailable": "The control plane cannot serve this now",
	"forbidden-origin":          "Cross-origin requests are refused",
	"bad-request":               "The request is malformed",
	"slow-down":                 "Send fewer requests",
	"not-found":                 "The resource does not exist",
	"range-not-satisfiable":     "The range cannot be served",
}

// checkProblem validates an upgrade refusal: LinkProblem, its type,
// status and title.
func (c *contract) checkProblem(typ string, status int, raw []byte) error {
	if err := c.checkMessage("LinkProblem", raw); err != nil {
		return err
	}
	var p struct {
		Type, Title string
		Status      int
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	if p.Type != "urn:shrike:problem:"+typ || p.Status != status || p.Title != linkTitles[typ] {
		return errors.New("problem " + p.Type + " / " + p.Title + " / " + strconv.Itoa(p.Status))
	}
	return nil
}

func TestContractCheckerRejectsMessages(t *testing.T) {
	c := loadContract(t)
	id := ulid.New(time.Now())
	for name, msg := range map[string]string{
		"hello_ack without reply_to": `{"type":"hello_ack","id":"` + id + `","body":{"instance_id":"` + id + `","capabilities":[],"events_cursor":null,"time":"2026-12-17T09:00:00.000Z"}}`,
		"hello_ack bad cursor":       `{"type":"hello_ack","id":"` + id + `","reply_to":"` + id + `","body":{"instance_id":"` + id + `","capabilities":[],"events_cursor":"x","time":"2026-12-17T09:00:00.000Z"}}`,
		"error without message":      `{"type":"error","id":"` + id + `","reply_to":"` + id + `","body":{"code":"unsupported"}}`,
	} {
		schema := "HelloAckMessage"
		if strings.HasPrefix(name, "error") {
			schema = "ErrorMessage"
		}
		if c.checkMessage(schema, []byte(msg)) == nil {
			t.Errorf("%s passed", name)
		}
	}
}

func TestLinkShutdownWithAPeerThatNeverAnswers(t *testing.T) {
	t.Parallel() // waits for the library's close handshake
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	r := f.rawLink(id, cred)
	start := time.Now()
	f.srv.links.Shutdown()
	// Bounded by the close handshake: 5 s to write, 5 s for the answer.
	if took := time.Since(start); took > 12*time.Second {
		t.Errorf("Shutdown took %s", took)
	}
	if code := r.ended(5 * time.Second); code != link.CodeGoingAway {
		t.Errorf("closed with %d, want 1001", code)
	}
	if f.instance(id).Online(time.Now()) {
		t.Error("online after shutdown")
	}
}

// TestServeTLSOffersOnlyHTTP11: a client offering h2 first still gets
// HTTP/1.1, so a client that would use h2 still upgrades (C10 Transport
// rule 5).
func TestServeTLSOffersOnlyHTTP11(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	certFile, keyFile := testcert.Write(t, t.TempDir(), "localhost")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.srv.ServeTLS(ctx, ln, certFile, keyFile) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	pem, _ := os.ReadFile(certFile)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	cfg := &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"h2", "http/1.1"}}

	c, err := tls.Dial("tcp", ln.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p := c.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Errorf("ALPN %q, want http/1.1", p)
	}
	c.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
	dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dcancel()
	conn, _, err := websocket.Dial(dctx, "wss://"+ln.Addr().String()+"/v1/link", &websocket.DialOptions{
		HTTPClient: client, Subprotocols: []string{link.Subprotocol},
		HTTPHeader: http.Header{"Authorization": {"Bearer " + cred}}})
	if err != nil {
		t.Fatalf("upgrade over TLS with h2 offered: %v", err)
	}
	d := &daemon{t: t, f: f, id: id, name: "web-01", conn: conn}
	d.send("hello", d.helloBody())
	if ack := d.recv(); ack["type"] != "hello_ack" {
		t.Fatalf("%v", ack)
	}
	go d.closeCode(15 * time.Second) // answers the 1001 at shutdown
}

// BenchmarkLinkIdleMemory opens b.N idle links (after hello) and reports
// the control plane's heap and stack per link. The clients are raw
// connections with a 16-byte read buffer, so nearly all of it is the
// server's. Run: go test -run - -bench LinkIdleMemory -benchtime 2000x ./internal/server
func BenchmarkLinkIdleMemory(b *testing.B) {
	f := newLinkFixture(b, link.Options{MaxLinks: b.N + 1})
	id, cred := f.enrol("web-01")
	ids := make([]string, b.N)
	creds := make([]string, b.N)
	for i := range ids {
		ids[i], creds[i] = id, cred
		if i > 0 {
			ids[i], creds[i] = f.enrol(fmt.Sprintf("web-%d", i))
		}
	}
	inUse := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse + m.StackInuse
	}
	before := inUse()
	b.ResetTimer()
	raws := make([]*rawLink, b.N)
	for i := range raws {
		raws[i] = f.rawLink(ids[i], creds[i])
	}
	b.StopTimer()
	after := inUse()
	b.ReportMetric(float64(after-before)/float64(b.N), "B/link")
	for _, r := range raws {
		r.conn.Close()
	}
}
