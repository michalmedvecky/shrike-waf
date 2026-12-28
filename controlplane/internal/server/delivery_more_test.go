package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/link"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

// exec runs a statement on the database from another connection, as the
// CLI would, to set a time the test cannot wait for.
func (f *linkFixture) exec(query string, args ...any) {
	f.t.Helper()
	db, err := sql.Open("sqlite", "file:"+f.db+"?_pragma=busy_timeout(5000)")
	if err != nil {
		f.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		f.t.Fatal(err)
	}
}

// rawGet fetches a link path without the contract check: for answers
// C10 does not list yet (#239).
func (f *linkFixture) rawGet(cred, path string) (*http.Response, []byte) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.http.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+cred)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

// A malformed delivery in hello is read as null: the link stays up and
// the desired bundle is offered over it (C8).
func TestDeliveryMalformedHelloDelivery(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	f.putSet("prod", siteYAML("shop"), "env=prod", id)
	d := f.connect(id, cred)
	hb := d.helloBody()
	hb["delivery"] = map[string]any{"digest": "md5:x"}
	hb["revision"] = "three"
	// (Not valid for HelloMessage, so sent raw.)
	raw, _ := json.Marshal(map[string]any{"type": "hello", "id": ulid.New(time.Now()), "body": hb})
	d.sendRaw(raw)
	if m := d.recv(); m["type"] != "hello_ack" {
		t.Fatal(m)
	}
	d.offer(f.instance(id).Desired.Digest)
	if !strings.Contains(f.logs.String(), "hello revision or delivery malformed") {
		t.Fatalf("no warning logged:\n%s", f.logs)
	}
	if del := f.instance(id).Delivery; del.Delivered != nil || del.Revision != nil {
		t.Fatalf("delivery %+v", del)
	}
}

// A malformed config_result answering the offer ends it as failed, with
// the reason, and keeps the known revision.
func TestDeliveryMalformedResult(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	f.putSet("prod", siteYAML("shop"), "env=prod", id)
	d := f.link(id, cred)
	digest := f.instance(id).Desired.Digest
	o := d.offer(digest)
	raw, _ := json.Marshal(map[string]any{"type": "config_result", "id": ulid.New(time.Now()), "reply_to": o["id"],
		"body": map[string]any{"outcome": "activated"}}) // no revision
	d.sendRaw(raw)
	eventually(t, "failed recorded", func() bool {
		del := f.instance(id).Delivery
		return del.LastResult != nil && del.LastResult.Outcome == "failed" && del.Failed != nil &&
			strings.Contains(string(del.LastResult.Errors), "could not read the config_result")
	})
	if r := f.instance(id).Delivery.Revision; r == nil || *r != 3 {
		t.Fatalf("revision %v, want hello's 3", r)
	}
	d.quiet(150 * time.Millisecond) // backoff: no re-offer yet
	// The backoff ends: offered again at the next tick.
	f.exec("UPDATE instance_delivery SET retry_at = 1 WHERE instance_id = ?", id)
	d.offer(digest)
}

// An offer without a result by its deadline ends as failed; the late
// answer is ignored; the next offer comes after the backoff (C3/R5).
func TestDeliveryOfferTimeout(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	f.putSet("prod", siteYAML("shop"), "env=prod", id)
	d := f.link(id, cred)
	digest := f.instance(id).Desired.Digest
	o := d.offer(digest)
	f.exec("UPDATE instance_delivery SET offer_deadline = 1 WHERE instance_id = ?", id)
	eventually(t, "timeout recorded", func() bool {
		del := f.instance(id).Delivery
		return del.Offer == nil && del.Failed != nil && del.Failed.Count == 1 &&
			strings.Contains(string(del.LastResult.Errors), "no config_result within")
	})
	if resp, _ := f.get(cred, "/v1/link/bundles/"+digest, nil); resp.StatusCode != 404 {
		t.Fatalf("a timed-out offer's bundle: %d", resp.StatusCode)
	}
	d.result(o, "activated", 4, nil)
	d.quiet(150 * time.Millisecond)
	if del := f.instance(id).Delivery; del.Delivered != nil || del.LastResult.Outcome != "failed" {
		t.Fatalf("late answer recorded: %+v", del)
	}
	f.redeliver(id)
	d.offer(digest)
}

// Pause stops new offers; outstanding ones finish; resume sends what is
// due. Redeliver supersedes an outstanding offer of the same digest and
// re-offers one already held.
func TestDeliveryPauseAndRedeliver(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	f.putSet("prod", siteYAML("a"), "env=prod", id)
	d := f.link(id, cred)
	a := f.instance(id).Desired.Digest
	oa := d.offer(a)
	// Redeliver while A is outstanding: A again, superseding.
	f.redeliver(id)
	oa2 := d.offer(a)
	if oa2["id"] == oa["id"] {
		t.Fatal("same offer id")
	}
	if _, err := f.st.SetDeliveryPaused(context.Background(), true, time.Now()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // a tick reads the pause
	b := f.putSet("prod", siteYAML("b"), "", id).Digest
	d.quiet(200 * time.Millisecond) // paused: B is not offered, A is not superseded
	d.result(oa2, "activated", 4, nil)
	eventually(t, "outstanding offer finished", func() bool {
		del := f.instance(id).Delivery
		return del.Delivered != nil && del.Delivered.Digest == a
	})
	d.quiet(150 * time.Millisecond)
	if _, err := f.st.SetDeliveryPaused(context.Background(), false, time.Now()); err != nil {
		t.Fatal(err)
	}
	ob := d.offer(b)
	d.result(ob, "activated", 5, nil)
	eventually(t, "b delivered", func() bool {
		del := f.instance(id).Delivery
		return del.Delivered != nil && del.Delivered.Digest == b
	})
	// Redeliver of a bundle it holds: offered once more.
	f.redeliver(id)
	ob = d.offer(b)
	d.result(ob, "unchanged", 5, nil)
	d.quiet(150 * time.Millisecond)
}

// Fetch answers C10 does not list yet (#239): 503 when the store
// fails, 429 after repeated 401; and 404 for an artifact whose file is
// gone (R8).
func TestDeliveryFetchRefusals(t *testing.T) {
	fs := &failingCredStore{}
	f := newLinkFixtureOver(t, link.Options{Recheck: 50 * time.Millisecond}, func(st *store.SQLite) Store { fs.SQLite = st; return fs })
	id, cred := f.enrol("web-01")
	ref := f.putArtifact([]byte("model bytes"))
	f.putSet("prod", siteYAML("s")+"---\nkind: EngineConfig\nname: m\nengine: ml\nspec: {model: \""+ref+"\"}\n", "env=prod", id)
	d := f.link(id, cred)
	digest := f.instance(id).Desired.Digest
	d.offer(digest)
	fs.fail.Store(true)
	for _, p := range []string{"/v1/link/bundles/" + digest, "/v1/link/artifacts/" + ref} {
		if resp, raw := f.rawGet(cred, p); resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "10" ||
			f.c.checkProblem("control-plane-unavailable", 503, raw) != nil {
			t.Fatalf("%s with the store failing: %d %s", p, resp.StatusCode, raw)
		}
	}
	fs.fail.Store(false)
	for i := 0; i < failBurst; i++ {
		f.rawGet(id+"."+secret(i), "/v1/link/bundles/"+digest)
	}
	if resp, raw := f.rawGet(id+"."+secret(99), "/v1/link/artifacts/"+ref); resp.StatusCode != 429 ||
		f.c.checkProblem("slow-down", 429, raw) != nil {
		t.Fatalf("after repeated 401: %d %s", resp.StatusCode, raw)
	}
	path, err := f.arts.Path(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if resp, raw := f.get(cred, "/v1/link/artifacts/"+ref, nil); resp.StatusCode != 404 || f.c.checkProblem("not-found", 404, raw) != nil {
		t.Fatalf("missing file: %d %s", resp.StatusCode, raw)
	}
}

// A digest claimed in hello grants no fetch (R1), even one stored as
// another instance's offer.
func TestDeliveryHelloClaimIsNotScope(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	other, otherCred := f.enrol("web-02")
	digest := f.putSet("prod", siteYAML("s"), "--all", id).Digest
	d := f.link(id, cred)
	d.offer(digest)
	o := f.connect(other, otherCred)
	hb := o.helloBody()
	hb["capabilities"] = []string{} // never offered anything
	hb["delivery"] = map[string]any{"digest": digest, "config_sets": []any{}}
	o.send("hello", hb)
	o.recv()
	if resp, _ := f.get(otherCred, "/v1/link/bundles/"+digest, nil); resp.StatusCode != 404 {
		t.Fatalf("claimed digest: %d", resp.StatusCode)
	}
}

// A fleet-wide change over many links (C1): every instance gets its
// offer and activates it within a few ticks, at most 64 offers are
// outstanding at once, every fetch is served (no 503), and no store
// write misses its deadline.
func TestDeliveryFleet(t *testing.T) {
	if testing.Short() {
		t.Skip("500 links")
	}
	const n = 500
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond, MaxLinks: n, Silence: 10 * time.Minute})
	t0 := time.Now()
	ids, creds := make([]string, n), make([]string, n)
	for i := range ids {
		ids[i], creds[i] = f.enrol("web")
	}
	t.Logf("%d enrolled in %s", n, time.Since(t0))
	// Linked 50 at a time: one by one takes a minute under -race.
	daemons := make([]*daemon, n)
	linkErrs := make(chan error, n)
	sem := make(chan struct{}, 50)
	var lwg sync.WaitGroup
	for i := range daemons {
		lwg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			var err error
			if daemons[i], err = fleetLink(f, ids[i], creds[i]); err != nil {
				linkErrs <- err
			}
		})
	}
	lwg.Wait()
	close(linkErrs)
	for err := range linkErrs {
		t.Fatal(err)
	}
	t.Logf("%d linked in %s", n, time.Since(t0))
	digest := f.putSet("all", siteYAML("shop"), "--all", ids[0]).Digest
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	var inflight, peak atomic.Int64
	errs := make(chan error, n)
	var wg sync.WaitGroup
	start := time.Now()
	for i, d := range daemons {
		wg.Go(func() {
			if err := fleetDaemon(f, client, d, creds[i], digest, &inflight, &peak); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	took := time.Since(start)
	eventually(t, "every result recorded", func() bool {
		list, err := f.st.Instances(context.Background())
		if err != nil {
			return false
		}
		for _, in := range list {
			if in.Delivery.Delivered == nil || in.Delivery.Delivered.Digest != digest {
				return false
			}
		}
		return true
	})
	if p := peak.Load(); p > 64 {
		t.Errorf("%d offers in flight at once, cap 64", p)
	}
	if logs := f.logs.String(); strings.Contains(logs, "level=ERROR") {
		t.Errorf("errors logged:\n%s", logs)
	}
	if !strings.Contains(f.logs.String(), "waiting_for_cap=") {
		t.Error("no tick summary logged")
	}
	t.Logf("%d instances delivered in %s (peak %d in flight)", n, took, peak.Load())
}

// schemaMu serialises schema checks from goroutines: the contract
// compiles schemas on first use.
var schemaMu sync.Mutex

func checkLocked(f *linkFixture, name string, raw []byte) error {
	schemaMu.Lock()
	defer schemaMu.Unlock()
	return f.c.checkMessage(name, raw)
}

// fleetLink connects and completes hello; safe in a goroutine.
func fleetLink(f *linkFixture, id, cred string) (*daemon, error) {
	conn, _, err := f.dialRaw(cred, link.Subprotocol)
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(link.MaxMessage)
	d := &daemon{t: f.t, f: f, id: id, name: "web", conn: conn}
	hid := ulid.New(time.Now())
	hello, _ := json.Marshal(map[string]any{"type": "hello", "id": hid, "reply_to": nil, "body": d.helloBody()})
	if err := checkLocked(f, "HelloMessage", hello); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, hello); err != nil {
		return nil, err
	}
	_, raw, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	var ack struct{ Type string }
	if json.Unmarshal(raw, &ack) != nil || ack.Type != "hello_ack" {
		return nil, errors.New("hello answered with " + string(raw))
	}
	return d, nil
}

// fleetDaemon plays one daemon of TestDeliveryFleet: it waits for the
// offer, fetches the bundle and answers activated. Safe in a goroutine
// (no t.Fatal).
func fleetDaemon(f *linkFixture, client *http.Client, d *daemon, cred, digest string, inflight, peak *atomic.Int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, raw, err := d.conn.Read(ctx)
	if err != nil {
		return err
	}
	if err := checkLocked(f, "ConfigOfferMessage", raw); err != nil {
		return err
	}
	var m struct {
		ID   string `json:"id"`
		Body struct {
			Digest string `json:"digest"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &m); err != nil || m.Body.Digest != digest {
		return errors.New("unexpected message: " + string(raw))
	}
	cur := inflight.Add(1)
	for p := peak.Load(); cur > p && !peak.CompareAndSwap(p, cur); p = peak.Load() {
	}
	req, _ := http.NewRequest(http.MethodGet, f.http.URL+"/v1/link/bundles/"+digest, nil)
	req.Header.Set("Authorization", "Bearer "+cred)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || digestOf(body) != digest {
		return errors.New("fetch: " + resp.Status + " " + string(body))
	}
	inflight.Add(-1)
	res, _ := json.Marshal(map[string]any{"type": "config_result", "id": ulid.New(time.Now()), "reply_to": m.ID,
		"body": map[string]any{"outcome": "activated", "revision": 4}})
	if err := checkLocked(f, "ConfigResultMessage", res); err != nil {
		return err
	}
	return d.conn.Write(ctx, websocket.MessageText, res)
}

// raceStore holds a config_result for offer A until the tick recorded
// an offer superseding A, and holds that tick until the result was
// recorded and the session had time to act on it.
type raceStore struct {
	*store.SQLite
	prev       atomic.Value  // the id of offer A, once armed
	superseded chan struct{} // closed once the superseding offer is recorded
	answered   chan struct{} // closed once A's result returned
}

func (s *raceStore) RecordOffers(ctx context.Context, offers []store.Offer) ([]bool, error) {
	r, err := s.SQLite.RecordOffers(ctx, offers)
	prev, _ := s.prev.Load().(string)
	for i, o := range offers {
		if prev != "" && o.PrevOfferID == prev && err == nil && r[i] {
			close(s.superseded)
			<-s.answered
			time.Sleep(100 * time.Millisecond) // the session clears what it holds after RecordResult
			break
		}
	}
	return r, err
}

func (s *raceStore) RecordResult(ctx context.Context, r store.OfferResult) (bool, error) {
	if prev, _ := s.prev.Load().(string); prev != "" && r.OfferID == prev {
		<-s.superseded
		defer close(s.answered)
	}
	return s.SQLite.RecordResult(ctx, r)
}

// A result for offer A recorded after a superseding offer B (so the
// store ignores it) must not keep B from being sent: B would hold a cap
// place until its deadline.
func TestDeliveryResultRacesSupersede(t *testing.T) {
	rs := &raceStore{superseded: make(chan struct{}), answered: make(chan struct{})}
	f := newLinkFixtureOver(t, link.Options{Recheck: 50 * time.Millisecond},
		func(st *store.SQLite) Store { rs.SQLite = st; return rs })
	id, cred := f.enrol("web-01")
	f.putSet("prod", siteYAML("a"), "env=prod", id)
	d := f.link(id, cred)
	a := d.offer(f.instance(id).Desired.Digest)
	rs.prev.Store(a["id"].(string))
	d.result(a, "activated", 3, nil) // held until B is recorded
	bDigest := f.putSet("prod", siteYAML("b"), "", id).Digest
	b := d.offer(bDigest)
	if o := f.instance(id).Delivery.Offer; o == nil || o.ID != b["id"] {
		t.Fatalf("outstanding %+v, sent %v", o, b["id"])
	}
	d.result(b, "activated", 4, nil)
	eventually(t, "b delivered", func() bool {
		del := f.instance(id).Delivery.Delivered
		return del != nil && del.Digest == bDigest
	})
}

// A bundle fetch out of scope is refused without waiting for a place
// among the bundle reads.
func TestDeliveryBundleScopeBeforeSemaphore(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	digest := f.putSet("prod", siteYAML("s"), "env=prod", id).Digest
	for range maxBundleReads {
		f.srv.bundleReads <- struct{}{}
	}
	done := make(chan int, 1)
	go func() { // desired, never offered (not linked): out of scope
		req, _ := http.NewRequest(http.MethodGet, f.http.URL+"/v1/link/bundles/"+digest, nil)
		req.Header.Set("Authorization", "Bearer "+cred)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	select {
	case code := <-done:
		if code != 404 {
			t.Fatalf("out of scope: %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an out-of-scope fetch waited for a bundle read place")
	}
	for range maxBundleReads {
		<-f.srv.bundleReads
	}
}
