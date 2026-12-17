package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/creds"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/link"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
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
}

func newLinkFixture(t *testing.T, opt link.Options) *linkFixture {
	f := newFixture(t)
	f.clock = time.Now() // tokens are enrolled at the real time below
	f.srv = newServer(f.st, slog.New(slog.NewTextHandler(io.Discard, nil)), opt)
	hs := httptest.NewServer(f.srv.Handler())
	lf := &linkFixture{fixture: f, http: hs, url: "ws" + strings.TrimPrefix(hs.URL, "http") + "/v1/link"}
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
	t    *testing.T
	f    *linkFixture
	id   string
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
	return &daemon{t: f.t, f: f, id: id, conn: conn}
}

// link connects and completes hello.
func (f *linkFixture) link(id, credential string) *daemon {
	f.t.Helper()
	d := f.connect(id, credential)
	hid := d.send("hello", d.helloBody())
	ack := d.recv()
	if ack["type"] != "hello_ack" || ack["reply_to"] != hid {
		f.t.Fatalf("hello answered with %v", ack)
	}
	return d
}

func (d *daemon) helloBody() map[string]any {
	return map[string]any{"instance_id": d.id, "name": "web-01", "labels": map[string]string{"env": "prod"},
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

func TestLinkHelloAndStatus(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	d := f.link(id, cred)
	in := f.instance(id)
	if !in.Online(time.Now()) || in.Version != "0.6.0" || in.Commit != "def456" || in.LinkSource != "127.0.0.1" {
		t.Fatalf("after hello: %+v", in)
	}
	d.send("status", statusBody(3))
	d.send("status", statusBody(4)) // the newest is kept
	eventually(t, "status stored", func() bool {
		raw, _, err := f.st.InstanceStatus(context.Background(), id)
		return err == nil && bytes.Contains(raw, []byte(`"revision":4`))
	})
	in = f.instance(id)
	if in.LastStatusAt == nil || in.ClockOffset == nil || in.LastContactAt == nil {
		t.Fatalf("after status: %+v", in)
	}
	d.conn.Close(websocket.StatusNormalClosure, "")
	eventually(t, "offline after close", func() bool { return !f.instance(id).Online(time.Now()) })
}

func TestLinkHelloAckBody(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	d := f.connect(id, cred)
	d.send("hello", d.helloBody())
	ack := d.recv()
	body := ack["body"].(map[string]any)
	if body["instance_id"] != id || body["events_cursor"] != nil || len(body["capabilities"].([]any)) != 0 {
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
	h := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-WebSocket-Version": {"13"},
		"Sec-WebSocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}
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
	d.send("config_result", map[string]any{"outcome": "activated"})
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
		delete(b, "delivery")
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
	t.Run("rate", func(t *testing.T) {
		d := f.link(id, cred)
		d.t = t
		for i := 0; i < 11; i++ {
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

func TestLinkSupersedeAndConflict(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	// Four links: each of the three later ones supersedes the previous
	// (4002), which is 3 supersedes: not yet a conflict.
	prev := f.link(id, cred)
	for i := 0; i < 3; i++ {
		next := f.link(id, cred)
		prev.closedWith(link.CodeSuperseded)
		prev = next
	}
	if in := f.instance(id); in.Conflict != nil || !in.Online(time.Now()) {
		t.Fatalf("after 3 supersedes: %+v", in)
	}
	// The fourth supersede within 10 min: conflict, both links 4009.
	last := f.connect(id, cred)
	last.closedWith(link.CodeConflict)
	prev.closedWith(link.CodeConflict)
	in := f.instance(id)
	if in.Conflict == nil || in.Conflict.Sources != [2]string{"127.0.0.1", "127.0.0.1"} || in.Online(time.Now()) {
		t.Fatalf("after the 4th supersede: %+v", in)
	}
	// Sticky: every link is closed with 4009 after the upgrade.
	f.connect(id, cred).closedWith(link.CodeConflict)

	// Cleared: the next link is accepted, and the count starts again.
	if was, err := f.st.ClearConflict(context.Background(), id); err != nil || !was {
		t.Fatalf("clear: %v %v", was, err)
	}
	d := f.link(id, cred)
	next := f.link(id, cred)
	d.closedWith(link.CodeSuperseded)
	_ = next
}

func TestLinkConflictClearedByReenrolment(t *testing.T) {
	f := newLinkFixture(t, link.Options{})
	id, cred := f.enrol("web-01")
	if err := f.st.SetConflict(context.Background(), id, [2]string{"192.0.2.1", "192.0.2.2"}, time.Now()); err != nil {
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
