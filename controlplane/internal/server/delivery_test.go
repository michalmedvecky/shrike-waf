package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/link"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

// The test daemon's messages and the control plane's answers are checked
// against their C10 schemas (daemonSchemas, cpSchemas).
func init() {
	daemonSchemas["config_result"] = "ConfigResultMessage"
	daemonSchemas["error"] = "ErrorMessage"
	cpSchemas["config_offer"] = "ConfigOfferMessage"
}

// putArtifact stores content as an artifact and returns its ref.
func (f *linkFixture) putArtifact(content []byte) string {
	f.t.Helper()
	st, err := f.arts.Stage(bytes.NewReader(content))
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.st.PutArtifact(context.Background(), store.Artifact{Ref: st.Ref, SizeBytes: st.SizeBytes,
		CreatedAt: time.Now()}, st.Commit); err != nil {
		f.t.Fatal(err)
	}
	return st.Ref
}

// putSet puts a config set with selector sel ("" keeps it, "--all"
// selects every instance) and returns the instance's desired bundle. The
// test daemon's hello labels are env=prod.
func (f *linkFixture) putSet(name, yaml, sel, id string) store.Desired {
	f.t.Helper()
	rs, err := delivery.ParseResources([]byte(yaml))
	if err != nil {
		f.t.Fatal(err)
	}
	var s *delivery.Selector // "": keep the set's selector
	switch sel {
	case "--all":
		s = &delivery.Selector{All: true}
	case "":
	default:
		v, err := delivery.ParseSelector(sel)
		if err != nil {
			f.t.Fatal(err)
		}
		s = &v
	}
	if _, _, err := f.st.PutConfigSet(context.Background(), store.ConfigSetPut{Name: name, Selector: s, Resources: rs,
		Now: time.Now()}); err != nil {
		f.t.Fatal(err)
	}
	return f.instance(id).Desired
}

// redeliver asks for the instance's desired bundle to be offered again.
func (f *linkFixture) redeliver(id string) {
	f.t.Helper()
	if err := f.st.Redeliver(context.Background(), []string{id}, time.Now()); err != nil {
		f.t.Fatal(err)
	}
}

func siteYAML(site string) string {
	return "kind: Policy\nname: p\nengines: []\n---\nkind: Site\nname: " + site + "\npolicy: p\n"
}

// answer sends an answer to the message with id replyTo.
func (d *daemon) answer(replyTo, typ string, body any) {
	d.t.Helper()
	raw, _ := json.Marshal(map[string]any{"type": typ, "id": ulid.New(time.Now()), "reply_to": replyTo, "body": body})
	if err := d.f.c.checkMessage(daemonSchemas[typ], raw); err != nil {
		d.t.Fatalf("the test daemon's %s breaks C10: %v", typ, err)
	}
	d.sendRaw(raw)
}

func (d *daemon) result(offer map[string]any, outcome string, revision any, extra map[string]any) {
	d.t.Helper()
	body := map[string]any{"outcome": outcome, "revision": revision}
	for k, v := range extra {
		body[k] = v
	}
	d.answer(offer["id"].(string), "config_result", body)
}

// offer reads the next message, which must be a config_offer of digest.
func (d *daemon) offer(digest string) map[string]any {
	d.t.Helper()
	m := d.recv()
	if m["type"] != "config_offer" || m["body"].(map[string]any)["digest"] != digest {
		d.t.Fatalf("want an offer of %s, got %v", digest, m)
	}
	return m
}

// quiet checks that nothing was sent since the last message read, after
// waiting wait: an unknown type is answered with error, which comes
// before any later message. (A read with a deadline would close the
// connection.)
func (d *daemon) quiet(wait time.Duration) {
	d.t.Helper()
	time.Sleep(wait)
	id := d.send("probe", map[string]any{})
	if m := d.recv(); m["type"] != "error" || m["reply_to"] != id {
		d.t.Fatalf("expected nothing, got %v", m)
	}
}

// get fetches a link path with a credential and checks the response
// against C10.
func (f *linkFixture) get(cred, path string, h http.Header) (*http.Response, []byte) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.http.URL+path, nil)
	for k, v := range h {
		req.Header[k] = v
	}
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	op := "/v1/link/bundles/{digest}"
	if strings.HasPrefix(path, "/v1/link/artifacts/") {
		op = "/v1/link/artifacts/{ref}"
	}
	if err := f.c.checkResponse(op, "get", resp.StatusCode, resp.Header, raw); err != nil {
		f.t.Fatalf("GET %s: %d %s: %v", path, resp.StatusCode, raw, err)
	}
	return resp, raw
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestDeliveryOfferFetchAndActivate(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	content := bytes.Repeat([]byte("model "), 1000)
	ref := f.putArtifact(content)
	yaml := siteYAML("shop") + "---\nkind: EngineConfig\nname: m\nengine: ml\nspec: {model: \"" + ref + "\"}\n"
	// Enrolled with no labels; hello brings env=prod, so the set selects
	// it from hello on.
	f.putSet("prod", yaml, "env=prod", id)
	d := f.link(id, cred)
	want := f.instance(id).Desired
	if want.State != delivery.StateReady {
		t.Fatalf("desired %+v", want)
	}
	o := d.offer(want.Digest)
	b := o["body"].(map[string]any)
	if b["size_bytes"] != float64(want.SizeBytes) || len(b["config_sets"].([]any)) != 1 {
		t.Fatalf("offer %v", o)
	}
	// The bundle: exact bytes, digest checks, Bundle schema.
	resp, raw := f.get(cred, "/v1/link/bundles/"+want.Digest, nil)
	if resp.StatusCode != 200 || digestOf(raw) != want.Digest || resp.Header.Get("Content-Length") != strconv.Itoa(len(raw)) {
		t.Fatalf("bundle: %d %s", resp.StatusCode, raw)
	}
	if err := f.c.checkMessage("Bundle", raw); err != nil {
		t.Fatal(err)
	}
	// The artifact: whole, then resumed, then a range past the end.
	resp, raw = f.get(cred, "/v1/link/artifacts/"+ref, nil)
	if resp.StatusCode != 200 || digestOf(raw) != ref || resp.ContentLength != int64(len(content)) {
		t.Fatalf("artifact: %d %d", resp.StatusCode, len(raw))
	}
	resp, raw = f.get(cred, "/v1/link/artifacts/"+ref, http.Header{"Range": {"bytes=100-"}})
	if resp.StatusCode != 206 || !bytes.Equal(raw, content[100:]) ||
		resp.Header.Get("Content-Range") != "bytes 100-5999/6000" {
		t.Fatalf("range: %d %q", resp.StatusCode, resp.Header.Get("Content-Range"))
	}
	resp, raw = f.get(cred, "/v1/link/artifacts/"+ref, http.Header{"Range": {"bytes=6000-"}})
	if resp.StatusCode != 416 || f.c.checkProblem("range-not-satisfiable", 416, raw) != nil {
		t.Fatalf("416: %d %s", resp.StatusCode, raw)
	}
	// Other Range forms are ignored: the whole artifact.
	if resp, raw = f.get(cred, "/v1/link/artifacts/"+ref, http.Header{"Range": {"bytes=0-9"}}); resp.StatusCode != 200 || len(raw) != 6000 {
		t.Fatalf("bytes=0-9: %d %d", resp.StatusCode, len(raw))
	}
	d.result(o, "activated", 4, map[string]any{"replaced": []any{map[string]any{"kind": "Site", "name": "default"}}})
	eventually(t, "delivered recorded", func() bool {
		del := f.instance(id).Delivery
		return del.Delivered != nil && del.Delivered.Digest == want.Digest && del.Offer == nil
	})
	in := f.instance(id)
	if *in.Delivery.Revision != 4 || in.Delivery.LastResult.Outcome != "activated" || len(in.Delivery.Delivered.ConfigSets) != 1 {
		t.Fatalf("after activated: %+v", in.Delivery)
	}
	d.quiet(150 * time.Millisecond) // nothing more to offer
	// The delivered bundle is no longer fetchable (C10 rule 2: offers
	// only); a new link that reports it gets no offer.
	if resp, _ := f.get(cred, "/v1/link/bundles/"+want.Digest, nil); resp.StatusCode != 404 {
		t.Fatalf("delivered bundle: %d", resp.StatusCode)
	}
	if resp, _ := f.get(cred, "/v1/link/artifacts/"+ref, nil); resp.StatusCode != 404 {
		t.Fatalf("delivered bundle's artifact: %d", resp.StatusCode)
	}
	d.conn.Close(1000, "")
	d = f.connect(id, cred)
	hb := d.helloBody()
	hb["delivery"] = map[string]any{"digest": want.Digest, "config_sets": []any{map[string]any{"name": "prod", "version": 1}}}
	d.send("hello", hb)
	if m := d.recv(); m["type"] != "hello_ack" {
		t.Fatal(m)
	}
	d.quiet(150 * time.Millisecond)
}

func TestDeliveryChangeSupersedeAndReoffers(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	f.putSet("prod", siteYAML("a"), "env=prod", id)
	d := f.link(id, cred)
	a := d.offer(f.instance(id).Desired.Digest)
	aDigest := a["body"].(map[string]any)["digest"].(string)
	// A change while linked is offered within a tick, superseding A; A's
	// bundle stays fetchable until the new offer replaced it.
	bDigest := f.putSet("prod", siteYAML("b"), "", id).Digest
	b := d.offer(bDigest)
	if resp, _ := f.get(cred, "/v1/link/bundles/"+aDigest, nil); resp.StatusCode != 404 {
		t.Fatalf("superseded offer's bundle: %d", resp.StatusCode)
	}
	if resp, _ := f.get(cred, "/v1/link/bundles/"+bDigest, nil); resp.StatusCode != 200 {
		t.Fatalf("new offer's bundle: %d", resp.StatusCode)
	}
	d.result(a, "superseded", 3, nil) // answers A: ignored
	d.quiet(150 * time.Millisecond)
	if o := f.instance(id).Delivery.Offer; o == nil || o.Digest != bDigest {
		t.Fatalf("outstanding after A's answer: %+v", o)
	}
	// Rejected: not offered again at revision 3 ...
	d.result(b, "rejected", 3, map[string]any{"errors": []any{map[string]any{"path": "/resources/1", "kind": "Site",
		"name": "b", "message": "policy \x1b[31mp is absent"}}, "errors_omitted": 2})
	d.quiet(200 * time.Millisecond)
	lr := f.instance(id).Delivery.LastResult
	if lr == nil || lr.Outcome != "rejected" || lr.ErrorsOmitted != 2 || !strings.Contains(string(lr.Errors), "/resources/1") {
		t.Fatalf("last result %+v", lr)
	}
	// ... nor after a status at the same revision; a status at another
	// revision makes it eligible again.
	d.send("status", statusBody(3))
	d.quiet(150 * time.Millisecond)
	d.send("status", statusBody(4))
	b = d.offer(bDigest)
	d.result(b, "rejected", 4, nil)
	d.quiet(150 * time.Millisecond)
	// Operator action: redeliver.
	f.redeliver(id)
	b = d.offer(bDigest)
	// Failed: backoff of a minute, persisted.
	d.result(b, "failed", 4, map[string]any{"errors": []any{map[string]any{"path": "", "message": "disk full"}}})
	d.quiet(200 * time.Millisecond)
	fl := f.instance(id).Delivery.Failed
	// One minute with up to 20 % jitter either way: 48 s to 72 s.
	if fl == nil || fl.Count != 1 || time.Until(fl.RetryAt) < 45*time.Second || time.Until(fl.RetryAt) > 73*time.Second {
		t.Fatalf("failed %+v", fl)
	}
	// An unknown outcome reads as failed.
	f.redeliver(id)
	b = d.offer(bDigest)
	// (A value of a later release: not valid for this schema, so sent raw.)
	raw, _ := json.Marshal(map[string]any{"type": "config_result", "id": ulid.New(time.Now()), "reply_to": b["id"],
		"body": map[string]any{"outcome": "melted", "revision": 4}})
	d.sendRaw(raw)
	eventually(t, "second failure", func() bool {
		fl := f.instance(id).Delivery.Failed
		return fl != nil && fl.Count == 1 && f.instance(id).Delivery.LastResult.Outcome == "failed"
	})
	// An error answering the offer ends it as failed too.
	f.redeliver(id)
	b = d.offer(bDigest)
	d.answer(b["id"].(string), "error", map[string]any{"code": "internal", "message": "boom"})
	eventually(t, "error counted", func() bool {
		lr := f.instance(id).Delivery.LastResult
		return lr.Outcome == "failed" && strings.Contains(string(lr.Errors), "boom")
	})
	// Unchanged counts as delivered.
	f.redeliver(id)
	b = d.offer(bDigest)
	d.result(b, "unchanged", 4, nil)
	eventually(t, "unchanged delivered", func() bool {
		del := f.instance(id).Delivery.Delivered
		return del != nil && del.Digest == bDigest
	})
	d.quiet(150 * time.Millisecond)
	// Back to A, which the daemon does not hold: offered.
	f.putSet("prod", siteYAML("a"), "", id)
	d.offer(aDigest)
}

// An instance whose desired state is not ready, or a daemon without the
// config capability, gets no offer.
func TestDeliveryNoOffer(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	f.putSet("one", siteYAML("shop"), "env=prod", id)
	f.putSet("two", siteYAML("shop"), "env=prod", id)
	d := f.link(id, cred)
	if s := f.instance(id).Desired.State; s != delivery.StateOverlap {
		t.Fatalf("state %s", s)
	}
	d.quiet(150 * time.Millisecond)
	d.conn.Close(1000, "")
	if err := f.st.DeleteConfigSet(context.Background(), store.ConfigSetDelete{Name: "two", Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	d = f.connect(id, cred)
	hb := d.helloBody()
	hb["capabilities"] = []string{"events"}
	d.send("hello", hb)
	if m := d.recv(); m["type"] != "hello_ack" {
		t.Fatal(m)
	}
	d.quiet(150 * time.Millisecond)
}

func TestDeliveryScope(t *testing.T) {
	f := newLinkFixture(t, link.Options{Recheck: 50 * time.Millisecond})
	id, cred := f.enrol("web-01")
	other, otherCred := f.enrol("web-02")
	ref := f.putArtifact([]byte("in the bundle"))
	unref := f.putArtifact([]byte("in no bundle"))
	f.putSet("prod", siteYAML("s")+"---\nkind: EngineConfig\nname: m\nengine: ml\nspec: {model: \""+ref+"\"}\n", "--all", id)
	d := f.link(id, cred)
	digest := f.instance(id).Desired.Digest
	d.offer(digest)
	// web-02 links without config: nothing offered to it, nothing in scope.
	o := f.connect(other, otherCred)
	hb := o.helloBody()
	hb["capabilities"] = []string{}
	o.send("hello", hb)
	o.recv()
	if f.instance(other).Desired.Digest != digest {
		t.Fatal("both should desire the same bundle")
	}
	notFound := func(cred, path string) {
		t.Helper()
		resp, raw := f.get(cred, path, nil)
		if resp.StatusCode != 404 || f.c.checkProblem("not-found", 404, raw) != nil {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, raw)
		}
	}
	notFound(otherCred, "/v1/link/bundles/"+digest)
	notFound(otherCred, "/v1/link/artifacts/"+ref)
	notFound(cred, "/v1/link/bundles/sha256:"+strings.Repeat("0", 64))
	notFound(cred, "/v1/link/bundles/not-a-digest")
	notFound(cred, "/v1/link/artifacts/"+unref)
	notFound(cred, "/v1/link/artifacts/sha256:"+strings.Repeat("0", 64))
	notFound(cred, "/v1/link/artifacts/not-a-digest")
	if resp, _ := f.get(cred, "/v1/link/artifacts/"+ref, nil); resp.StatusCode != 200 {
		t.Fatalf("in scope: %d", resp.StatusCode)
	}
	// The refusals of the link, in its order.
	if resp, raw := f.get("", "/v1/link/bundles/"+digest, nil); resp.StatusCode != 401 || f.c.checkProblem("unauthorized", 401, raw) != nil {
		t.Fatalf("no credential: %d %s", resp.StatusCode, raw)
	}
	for _, c := range []struct {
		method string
		h      http.Header
		status int
		typ    string
	}{
		{http.MethodPost, nil, 405, "method-not-allowed"},
		{http.MethodGet, http.Header{"Origin": {"https://evil.example"}}, 403, "forbidden-origin"},
	} {
		req, _ := http.NewRequest(c.method, f.http.URL+"/v1/link/artifacts/"+ref, nil)
		for k, v := range c.h {
			req.Header[k] = v
		}
		req.Header.Set("Authorization", "Bearer "+cred)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != c.status || !strings.Contains(string(raw), c.typ) {
			t.Fatalf("%s: %d %s", c.typ, resp.StatusCode, raw)
		}
	}
	// The offered artifact cannot be deleted while the offer may fetch it.
	if err := f.st.DeleteArtifact(context.Background(), unref, func() (store.Tomb, error) { return f.arts.Tombstone(unref) }); err != nil {
		t.Fatal(err)
	}
	if err := f.st.DeleteArtifact(context.Background(), ref, func() (store.Tomb, error) { return f.arts.Tombstone(ref) }); err == nil {
		t.Fatal("an offered artifact was deleted")
	}
}
