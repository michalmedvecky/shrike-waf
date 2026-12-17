package contracttest

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLive runs the contract suite against the server at SHRIKE_API_URL.
// It creates resources named ct-<random>-*, deletes them again, and changes
// nothing else: rollback and reload run with dry_run=true, labels are dry
// runs, uploaded artifacts are deleted. Run it with `scripts/check contract
// URL`.
func TestLive(t *testing.T) {
	base := os.Getenv("SHRIKE_API_URL")
	if base == "" {
		t.Skip("SHRIKE_API_URL is not set: no server to test (the self-tests run without one)")
	}
	c := newClient(t, loadSpec(t), base, os.Getenv("SHRIKE_API_TOKEN"))
	c.requireEvents = os.Getenv("SHRIKE_CONTRACT_REQUIRE_EVENTS") == "1"
	preflight(t, c)
	f := &fixtures{c: c}
	t.Cleanup(func() { f.cleanup(t) })
	filtered := false
	var notRun []string
	for _, s := range liveSteps(f) {
		if s.needs && f.state == fixturesFailed {
			// One failure is enough: the steps that work on the run's
			// resources would only report 404s and 409s about them.
			notRun = append(notRun, s.ops...)
			t.Run(s.name, func(t *testing.T) {
				t.Skip("skipped: creating the run's resources failed (see \"create resources\")")
			})
			continue
		}
		ran := false
		t.Run(s.name, func(t *testing.T) {
			ran = true
			if s.needs && f.state == fixturesNone {
				// A filtered run that skipped "create resources".
				c.allowed = nil
				f.create(t, c)
				if f.state != fixturesCreated {
					t.Fatal("creating the run's resources failed")
				}
			}
			c.allowed = nil
			if !s.anyOp {
				c.allowed = map[string]bool{}
				for _, op := range s.ops {
					c.allowed[op] = true
				}
			}
			s.run(t, c)
		})
		c.allowed = nil
		if !ran {
			filtered = true
		}
	}
	if filtered {
		t.Log("a -run filter left steps out: operation coverage is not checked")
		return
	}
	var uncovered []string
	for _, op := range c.spec.OperationIDs() {
		if c.succeeded[op] {
			continue
		}
		if reason, ok := c.skipped[op]; ok {
			t.Logf("not exercised on this server: %s (%s)", op, reason)
			continue
		}
		uncovered = append(uncovered, op)
	}
	if len(uncovered) == 0 {
		return
	}
	if len(notRun) > 0 {
		// The failure is reported once, by "create resources".
		t.Logf("not covered because steps were skipped: %s", strings.Join(uncovered, ", "))
		return
	}
	t.Errorf("operations that never returned a 2xx: %s", strings.Join(uncovered, ", "))
}

// preflight checks the token once, before anything else, so that a missing
// or wrong token is one clear error instead of a 401 for every check.
func preflight(t *testing.T, c *client) {
	r := c.do(t, call{op: "getStatus"})
	switch {
	case r.status == 200 && c.token == "":
		c.authNone = true
	case r.status == 200:
		// A server with auth: none ignores the token; without this, the
		// authentication steps would expect 401s it never sends.
		if c.do(t, call{op: "getStatus", auth: "none"}).status == 200 {
			c.authNone = true
			t.Log("the server answers without a token: it runs with auth: none, authentication steps are skipped")
		}
	case (r.status == 401 || r.status == 429) && c.token == "":
		t.Fatalf("the server requires a token (%d): set SHRIKE_API_TOKEN, or SHRIKE_API_TOKEN_FILE with scripts/check contract", r.status)
	case r.status == 401 || r.status == 429:
		t.Fatalf("the server rejects the token (%d): check SHRIKE_API_TOKEN or SHRIKE_API_TOKEN_FILE", r.status)
	default:
		t.Fatalf("GET /v1/status answered %d, want 200: is %s the admin API? body: %s", r.status, c.base, clip(r.body))
	}
}

// fixtures are the resources a live run creates, built from what the
// server already has so that they validate on any configuration.
type fixtures struct {
	c     *client
	state fixturesState
	// engine and spec are copied from an existing EngineConfig.
	engine string
	spec   any
	// created lists (kind path prefix op, name) for cleanup, in order.
	created  []createdRes
	artifact string
	// eventID is an event the server already has, if any.
	eventID string
}

type createdRes struct{ deleteOp, name string }

type fixturesState int

const (
	fixturesNone fixturesState = iota
	fixturesFailed
	fixturesCreated
)

func (f *fixtures) engineConfig() map[string]any {
	return engineConfigBody(f.c.name("cfg"), f.engine, f.spec)
}
func (f *fixtures) policy(mode string) map[string]any {
	return policyBody(f.c.name("pol"), f.c.name("cfg"), mode)
}
func (f *fixtures) site() map[string]any {
	return siteBody(f.c.name("site"), f.c.name("pol"))
}
func (f *fixtures) exception() map[string]any {
	return exceptionBody(f.c.name("exc"), f.c.name("site"), f.c.name("cfg"))
}

// Request bodies; the self-test validates them against the contract.
func engineConfigBody(name, engine string, spec any) map[string]any {
	return map[string]any{"kind": "EngineConfig", "name": name, "engine": engine, "spec": spec}
}
func policyBody(name, config, mode string) map[string]any {
	return map[string]any{"kind": "Policy", "name": name,
		"engines": []any{map[string]any{"config": config, "mode": mode}}}
}
func siteBody(name, policy string) map[string]any {
	return map[string]any{"kind": "Site", "name": name, "policy": policy}
}
func exceptionBody(name, site, config string) map[string]any {
	return map[string]any{"kind": "Exception", "name": name, "site": site,
		"configs": []any{config},
		"match":   map[string]any{"path": map[string]any{"kind": "prefix", "value": "/contract-test/"}},
		"action":  "skip_engine", "reason": "contract test"}
}

// fieldException is exceptionBody with a field condition and action.
// skip_engine with a field is invalid (issue #57).
func fieldException(action string) map[string]any {
	b := exceptionBody("ct-x-exc", "ct-x-site", "ct-x-cfg")
	b["match"].(map[string]any)["field"] = map[string]any{"kind": "query", "name": "ct_debug"}
	b["action"] = action
	return b
}

// Values for path parameters where any well-formed value will do.
var placeholder = map[string]string{
	"name": "ct-placeholder", "config": "ct-placeholder", "kind": "ct_placeholder",
	"revision": "999999999", "ref": "builtin:ct-placeholder", "id": "01JDZ3K7Q4R8S6T2V9W5X1Y0AB",
}

func placeholders(op *Operation) map[string]string {
	m := map[string]string{}
	for name, v := range placeholder {
		if strings.Contains(op.Path, "{"+name+"}") {
			m[name] = v
		}
	}
	return m
}

func (f *fixtures) cleanup(t *testing.T) {
	c := f.c
	c.allowed = nil
	for i := len(f.created) - 1; i >= 0; i-- {
		r := f.created[i]
		c.do(t, call{op: r.deleteOp, path: map[string]string{"name": r.name}})
	}
	if f.artifact != "" {
		c.do(t, call{op: "deleteArtifact", path: map[string]string{"ref": f.artifact}})
	}
}

func (f *fixtures) track(deleteOp, name string) {
	for _, r := range f.created {
		if r == (createdRes{deleteOp, name}) {
			return
		}
	}
	f.created = append(f.created, createdRes{deleteOp, name})
}

func (f *fixtures) untrack(name string) {
	out := f.created[:0]
	for _, r := range f.created {
		if r.name != name {
			out = append(out, r)
		}
	}
	f.created = out
}

func pause() { time.Sleep(120 * time.Millisecond) } // stay under the 10/s failed-auth bucket

func liveSteps(f *fixtures) []step {
	return []step{
		{name: "health and metrics", ops: []string{"getHealth", "getMetrics"}, run: func(t *testing.T, c *client) {
			// No token while api.metrics_public is true (the default); 401 is
			// documented for the other setting.
			r := c.do(t, call{op: "getHealth", auth: "none"})
			expect(t, r, 200, 503, 401)
			if r.status == 401 {
				r = c.do(t, call{op: "getHealth"})
			}
			expect(t, r, 200, 503)
			if r.status == 200 && strings.TrimSpace(string(r.body)) != "ok" {
				t.Errorf("healthz body %q, want ok", r.body)
			}
			r = c.do(t, call{op: "getMetrics", auth: "none"})
			if r.status == 401 {
				r = c.do(t, call{op: "getMetrics"})
			}
			expect(t, r, 200)
		}},
		{name: "authentication on every operation", anyOp: true, run: func(t *testing.T, c *client) {
			if c.authNone {
				t.Skip("the server answered without a token: it runs with auth: none")
			}
			for _, id := range c.spec.OperationIDs() {
				op := c.spec.Ops[id]
				if !op.Secured {
					continue
				}
				k := call{op: id, path: placeholders(op), auth: "none"}
				if id == "getEventSummary" {
					k.query = url.Values{"group_by": {"reason"}}
				}
				pause()
				r := c.do(t, k)
				expectProblem(t, r, 401, "unauthorized")
				if r.header.Get("WWW-Authenticate") == "" {
					t.Errorf("%s: 401 without WWW-Authenticate", id)
				}
				k.auth = "wrong-" + c.run
				pause()
				expectProblem(t, c.do(t, k), 401, "unauthorized")
			}
		}},
		{name: "failed authentication is rate limited", ops: []string{"getStatus"}, run: func(t *testing.T, c *client) {
			if c.authNone {
				t.Skip("the server answered without a token: it runs with auth: none")
			}
			limited := false
			for i := 0; i < 40 && !limited; i++ {
				r := c.do(t, call{op: "getStatus", auth: "wrong-" + c.run})
				if r.status == 429 {
					limited = true
					expectProblem(t, r, 429, "rate-limited")
					if r.header.Get("Retry-After") != "1" {
						t.Errorf("Retry-After %q, want 1", r.header.Get("Retry-After"))
					}
				}
			}
			if !limited {
				t.Error("40 failed attempts in a burst were never answered with 429")
			}
			time.Sleep(1100 * time.Millisecond) // refill the bucket
			// A valid token is never limited.
			expect(t, c.do(t, call{op: "getStatus"}), 200)
		}},
		{name: "request forgery defence", ops: []string{"getStatus"}, run: func(t *testing.T, c *client) {
			expectProblem(t, c.do(t, call{op: "getStatus", header: http.Header{"Origin": {"https://evil.example"}}}),
				403, "forbidden-origin")
			ip := net.ParseIP(strings.Trim(c.base.Hostname(), "[]"))
			if ip != nil && ip.IsLoopback() && c.base.Port() != "" {
				expectProblem(t, c.do(t, call{op: "getStatus", host: "evil.example:" + c.base.Port()}),
					403, "forbidden-origin")
				expect(t, c.do(t, call{op: "getStatus", host: "localhost:" + c.base.Port()}), 200)
			}
		}},
		{name: "status and engines", ops: []string{"getStatus", "listEngines", "getEngineSchema"}, run: func(t *testing.T, c *client) {
			expect(t, c.do(t, call{op: "getStatus"}), 200)
			r := c.do(t, call{op: "listEngines"})
			expect(t, r, 200)
			var engines struct {
				Items []struct{ Kind string } `json:"items"`
			}
			r.decode(t, &engines)
			if len(engines.Items) == 0 {
				t.Fatal("no engine kinds registered")
			}
			for _, e := range engines.Items {
				r := c.do(t, call{op: "getEngineSchema", path: map[string]string{"kind": e.Kind}})
				expect(t, r, 200)
			}
			expectProblem(t, c.do(t, call{op: "getEngineSchema", path: map[string]string{"kind": "ct_none_" + c.run}}),
				404, "not-found")
			expectProblem(t, c.do(t, call{op: "getEngineSchema", path: map[string]string{"kind": "Not-A-Kind"}}),
				400, "bad-request")
		}},
		{name: "lists and pagination", ops: []string{"listSites", "listPolicies", "listEngineConfigs",
			"listExceptions", "listRevisions", "listArtifacts", "listEvents"}, run: func(t *testing.T, c *client) {
			for _, op := range []string{"listSites", "listPolicies", "listEngineConfigs", "listExceptions",
				"listRevisions", "listArtifacts", "listEvents"} {
				// Follow a few pages of one item each: next_cursor is null only
				// at the end, and a page may be short.
				cursor := ""
				for page := 0; page < 3; page++ {
					q := url.Values{"limit": {"1"}}
					if cursor != "" {
						q.Set("cursor", cursor)
					}
					r := c.do(t, call{op: op, query: q})
					expect(t, r, 200)
					var p struct {
						Items      []json.RawMessage `json:"items"`
						NextCursor *string           `json:"next_cursor"`
					}
					r.decode(t, &p)
					if len(p.Items) > 1 {
						t.Errorf("%s: %d items with limit=1", op, len(p.Items))
					}
					if p.NextCursor == nil {
						break
					}
					cursor = *p.NextCursor
				}
				expectProblem(t, c.do(t, call{op: op, query: url.Values{"limit": {"1001"}}}), 400, "bad-request")
				expectProblem(t, c.do(t, call{op: op, query: url.Values{"limit": {"0"}}}), 400, "bad-request")
			}
		}},
		{name: "create resources", ops: []string{"listEngineConfigs", "getEngineConfig", "putEngineConfig",
			"putPolicy", "putSite", "putException"}, run: func(t *testing.T, c *client) { f.create(t, c) }},
		{name: "read, replace and concurrency", needs: true, ops: []string{"getSite", "putSite", "getPolicy", "getException",
			"patchPolicyEngineMode"}, run: func(t *testing.T, c *client) {
			site := map[string]string{"name": c.name("site")}
			r := c.do(t, call{op: "getSite", path: site})
			expect(t, r, 200)
			etag := r.header.Get("ETag")
			// The same content again changes nothing: no revision, same ETag.
			r = c.do(t, call{op: "putSite", path: site, json: f.site()})
			expect(t, r, 200)
			var w writeResult
			r.decode(t, &w)
			if len(w.Changes) != 0 {
				t.Errorf("a no-op PUT reported changes %+v", w.Changes)
			}
			if r.header.Get("ETag") != etag {
				t.Errorf("no-op PUT ETag %q, GET said %q", r.header.Get("ETag"), etag)
			}
			// A stale If-Match is refused.
			expectProblem(t, c.do(t, call{op: "putSite", path: site, json: f.site(),
				header: header(map[string]string{"If-Match": `"ct-stale"`})}), 412, "precondition-failed")
			r = c.do(t, call{op: "putSite", path: site, json: f.site(),
				header: header(map[string]string{"If-Match": etag})})
			expect(t, r, 200)

			pol := map[string]string{"name": c.name("pol")}
			r = c.do(t, call{op: "getPolicy", path: pol})
			expect(t, r, 200)
			entry := map[string]string{"name": c.name("pol"), "config": c.name("cfg")}
			expectProblem(t, c.do(t, call{op: "patchPolicyEngineMode", path: entry, json: map[string]any{"mode": "block"},
				header: header(map[string]string{"If-Match": `"ct-stale"`})}), 412, "precondition-failed")
			r = c.do(t, call{op: "patchPolicyEngineMode", path: entry, json: map[string]any{"mode": "block"},
				header: header(map[string]string{"If-Match": r.header.Get("ETag")})})
			expect(t, r, 200)
			patched := r.header.Get("ETag")
			r = c.do(t, call{op: "getPolicy", path: pol})
			if r.header.Get("ETag") != patched {
				t.Errorf("GET ETag %q after PATCH, PATCH said %q", r.header.Get("ETag"), patched)
			}
			expect(t, c.do(t, call{op: "getException", path: map[string]string{"name": c.name("exc")}}), 200)
		}},
		{name: "errors of writes", needs: true, ops: []string{"putPolicy", "getPolicy"}, anyOp: true, run: func(t *testing.T, c *client) {
			// A dry run changes nothing.
			dry := c.name("dry")
			r := c.do(t, call{op: "putPolicy", path: map[string]string{"name": dry}, query: url.Values{"dry_run": {"true"}},
				json: policyBody(dry, c.name("cfg"), "detect")})
			expect(t, r, 200, 201)
			var w writeResult
			r.decode(t, &w)
			if !w.DryRun {
				t.Error("dry_run=true: write result has dry_run false")
			}
			expectProblem(t, c.do(t, call{op: "getPolicy", path: map[string]string{"name": dry}}), 404, "not-found")

			pol := map[string]string{"name": c.name("pol")}
			// Unknown keys in a request body are a 422 naming the key.
			body := f.policy("detect")
			body["ct_unknown_key"] = true
			r = c.do(t, call{op: "putPolicy", path: pol, json: body})
			expectProblem(t, r, 422, "validation-failed")
			if !bytes.Contains(r.body, []byte("ct_unknown_key")) {
				t.Errorf("the 422 does not name the unknown key: %s", clip(r.body))
			}
			entry := map[string]string{"name": c.name("pol"), "config": c.name("cfg")}
			r = c.do(t, call{op: "patchPolicyEngineMode", path: entry, json: map[string]any{"mode": "block", "ct_unknown_key": 1}})
			expectProblem(t, r, 422, "validation-failed")
			// skip_engine with a field condition is a 422 at /match/field (issue #57).
			exc := f.exception()
			exc["match"].(map[string]any)["field"] = map[string]any{"kind": "query", "name": "ct_debug"}
			r = c.do(t, call{op: "putException", path: map[string]string{"name": c.name("exc")}, json: exc})
			expectProblem(t, r, 422, "validation-failed")
			if !bytes.Contains(r.body, []byte(`"/match/field"`)) {
				t.Errorf("the 422 does not name /match/field: %s", clip(r.body))
			}
			// A reference to nothing is a validation failure.
			r = c.do(t, call{op: "putPolicy", path: pol, json: policyBody(c.name("pol"), c.name("missing"), "detect")})
			expectProblem(t, r, 422, "validation-failed")
			// Malformed JSON, wrong media type, oversized body, bad name.
			expectProblem(t, c.do(t, call{op: "putPolicy", path: pol, body: []byte("{"), ctype: "application/json"}),
				400, "bad-request")
			expectProblem(t, c.do(t, call{op: "putPolicy", path: pol, body: []byte("kind: Policy"), ctype: "application/yaml"}),
				415, "unsupported-media-type")
			big := append([]byte(`{"kind":"Policy","name":"x","engines":[],"pad":"`), bytes.Repeat([]byte("a"), 1<<20)...)
			big = append(big, `"}`...)
			expectProblem(t, c.do(t, call{op: "putPolicy", path: pol, body: big, ctype: "application/json"}),
				413, "payload-too-large")
			expectProblem(t, c.do(t, call{op: "getPolicy", path: map[string]string{"name": "Not_A_Name"}}),
				400, "bad-request")
			// Deleting something in use names the referrer.
			r = c.do(t, call{op: "deletePolicy", path: pol})
			expectProblem(t, r, 409, "in-use")
			if !bytes.Contains(r.body, []byte(c.name("site"))) {
				t.Errorf("the 409 does not name the referring site: %s", clip(r.body))
			}
			r = c.do(t, call{op: "deleteEngineConfig", path: map[string]string{"name": c.name("cfg")}})
			expectProblem(t, r, 409, "in-use")
		}},
		{name: "apply", needs: true, ops: []string{"applyResources"}, run: func(t *testing.T, c *client) {
			site := f.site()
			r := c.do(t, call{op: "applyResources", query: url.Values{"dry_run": {"true"}},
				json: map[string]any{"resources": []any{site, f.policy("detect")}}})
			expect(t, r, 200)
			var w writeResult
			r.decode(t, &w)
			if !w.DryRun {
				t.Error("dry_run=true: write result has dry_run false")
			}
			r = c.do(t, call{op: "applyResources", json: map[string]any{"resources": []any{site, f.policy("detect")}}})
			expect(t, r, 200)
			r.decode(t, &w)
			if len(w.Changes) != 1 || w.Changes[0].Name != c.name("pol") || w.Changes[0].Operation != "updated" {
				t.Errorf("apply changed %+v, want the policy updated (block back to detect)", w.Changes)
			}
			expectProblem(t, c.do(t, call{op: "applyResources", json: map[string]any{"resources": []any{}}}),
				422, "validation-failed")
		}},
		{name: "revisions, rollback and reload", ops: []string{"listRevisions", "getRevision", "rollbackRevision",
			"reloadResources"}, anyOp: true, run: func(t *testing.T, c *client) {
			r := c.do(t, call{op: "getStatus"})
			var st struct {
				Revision int64 `json:"revision"`
			}
			r.decode(t, &st)
			r = c.do(t, call{op: "listRevisions", query: url.Values{"limit": {"2"}}})
			expect(t, r, 200)
			cur := strconv.FormatInt(st.Revision, 10)
			expect(t, c.do(t, call{op: "getRevision", path: map[string]string{"revision": cur}}), 200)
			expectProblem(t, c.do(t, call{op: "getRevision", path: map[string]string{"revision": "999999999"}}),
				404, "not-found")
			expectProblem(t, c.do(t, call{op: "getRevision", path: map[string]string{"revision": "0"}}),
				400, "bad-request")
			if st.Revision > 1 {
				prev := strconv.FormatInt(st.Revision-1, 10)
				r = c.do(t, call{op: "rollbackRevision", path: map[string]string{"revision": prev},
					query: url.Values{"dry_run": {"true"}}})
				expect(t, r, 200)
				var w writeResult
				r.decode(t, &w)
				if !w.DryRun {
					t.Error("rollback dry_run=true: write result has dry_run false")
				}
			}
			r = c.do(t, call{op: "reloadResources", query: url.Values{"dry_run": {"true"}}})
			expect(t, r, 200)
		}},
		{name: "artifacts", ops: []string{"uploadArtifact", "getArtifact", "listArtifacts", "deleteArtifact"},
			run: func(t *testing.T, c *client) {
				blob := make([]byte, 64)
				if _, err := rand.Read(blob); err != nil {
					t.Fatal(err)
				}
				r := c.do(t, call{op: "uploadArtifact", body: blob, ctype: "application/octet-stream"})
				expect(t, r, 201)
				var a struct {
					Ref       string `json:"ref"`
					SizeBytes int    `json:"size_bytes"`
				}
				r.decode(t, &a)
				if a.Ref == "" {
					t.Fatal("upload returned no ref")
				}
				f.artifact = a.Ref
				if a.SizeBytes != len(blob) {
					t.Errorf("size_bytes %d, uploaded %d", a.SizeBytes, len(blob))
				}
				expect(t, c.do(t, call{op: "uploadArtifact", body: blob, ctype: "application/octet-stream"}), 200)
				expectProblem(t, c.do(t, call{op: "uploadArtifact", body: blob, ctype: "text/plain"}),
					415, "unsupported-media-type")
				ref := map[string]string{"ref": a.Ref}
				expect(t, c.do(t, call{op: "getArtifact", path: ref}), 200)
				expect(t, c.do(t, call{op: "listArtifacts"}), 200)
				expect(t, c.do(t, call{op: "deleteArtifact", path: ref}), 204)
				f.artifact = ""
				expectProblem(t, c.do(t, call{op: "getArtifact", path: ref}), 404, "not-found")
				expectProblem(t, c.do(t, call{op: "deleteArtifact", path: ref}), 404, "not-found")
				expectProblem(t, c.do(t, call{op: "getArtifact", path: map[string]string{"ref": "sha256:XYZ"}}),
					400, "bad-request")
			}},
		{name: "events", ops: []string{"listEvents", "getEventSummary", "getEvent", "labelEvent"},
			run: func(t *testing.T, c *client) {
				r := c.do(t, call{op: "listEvents", query: url.Values{"limit": {"1"}, "action": {"allow"}}})
				expect(t, r, 200)
				r = c.do(t, call{op: "listEvents", query: url.Values{"limit": {"1"}}})
				var events struct {
					Items []struct {
						ID string `json:"id"`
					} `json:"items"`
				}
				r.decode(t, &events)
				for _, g := range []string{"reason", "path", "client", "site", "field", "path,field"} {
					r := c.do(t, call{op: "getEventSummary", query: url.Values{"group_by": {g}, "since": {"24h"}}})
					expect(t, r, 200)
					checkClientCounts(t, g, r)
				}
				// The would-block preflight of shrikectl (issue #176).
				expect(t, c.do(t, call{op: "listEvents", query: url.Values{"limit": {"1"},
					"flag": {"would_block"}, "config": {c.name("cfg")}}}), 200)
				r = c.do(t, call{op: "getEventSummary", query: url.Values{"group_by": {"path,field"},
					"flag": {"would_block"}, "config": {c.name("cfg")}, "since": {"7d"}}})
				expect(t, r, 200)
				checkClientCounts(t, "path,field", r)
				for _, q := range []url.Values{
					{"group_by": {"ct_bogus"}},
					{"group_by": {"field,path"}},
					{"group_by": {"reason"}, "flag": {"ct_bogus"}},
					{"group_by": {"reason"}, "config": {"CT_Not_A_Name"}},
				} {
					expectProblem(t, c.do(t, call{op: "getEventSummary", query: q}), 400, "bad-request")
				}
				expectProblem(t, c.do(t, call{op: "listEvents", query: url.Values{"flag": {"ct_bogus"}}}),
					400, "bad-request")
				missing := map[string]string{"id": "7ZZZZZZZZZZZZZZZZZZZZZZZZZ"}
				expectProblem(t, c.do(t, call{op: "getEvent", path: missing}), 404, "not-found")
				expectProblem(t, c.do(t, call{op: "getEvent", path: map[string]string{"id": "01jdz3k7q4r8s6t2v9w5x1y0ab"}}),
					400, "bad-request")
				expectProblem(t, c.do(t, call{op: "labelEvent", path: missing, json: map[string]any{"label": "legit"}}),
					404, "not-found")
				if len(events.Items) == 0 && c.requireEvents {
					t.Fatal("SHRIKE_CONTRACT_REQUIRE_EVENTS=1 but the server has no events")
				}
				if len(events.Items) == 0 {
					c.skipped["getEvent"] = "the server has no events yet"
					c.skipped["labelEvent"] = "the server has no events yet"
					t.Skip("no events: getEvent and labelEvent only checked for errors")
				}
				id := map[string]string{"id": events.Items[0].ID}
				r = c.do(t, call{op: "getEvent", path: id})
				expect(t, r, 200)
				r = c.do(t, call{op: "labelEvent", path: id, query: url.Values{"dry_run": {"true"}},
					json: map[string]any{"label": "legit", "create_exception": true}})
				expect(t, r, 200)
				expectProblem(t, c.do(t, call{op: "labelEvent", path: id, json: map[string]any{"label": "ct_bogus"}}),
					422, "validation-failed")
			}},
		{name: "delete resources", needs: true, ops: []string{"deleteException", "deleteSite", "deletePolicy", "deleteEngineConfig"},
			anyOp: true, run: func(t *testing.T, c *client) {
				for _, res := range []struct{ del, get, name string }{
					{"deleteException", "getException", c.name("exc")},
					{"deleteSite", "getSite", c.name("site")},
					{"deletePolicy", "getPolicy", c.name("pol")},
					{"deleteEngineConfig", "getEngineConfig", c.name("cfg")},
				} {
					p := map[string]string{"name": res.name}
					expectProblem(t, c.do(t, call{op: res.del, path: p,
						header: header(map[string]string{"If-Match": `"ct-stale"`})}), 412, "precondition-failed")
					r := c.do(t, call{op: res.del, path: p})
					expect(t, r, 200)
					var w writeResult
					r.decode(t, &w)
					if len(w.Changes) != 1 || w.Changes[0].Operation != "deleted" {
						t.Errorf("%s: changes %+v, want one deleted", res.del, w.Changes)
					}
					f.untrack(res.name)
					expectProblem(t, c.do(t, call{op: res.get, path: p}), 404, "not-found")
					expectProblem(t, c.do(t, call{op: res.del, path: p}), 404, "not-found")
				}
			}},
	}
}

type writeResult struct {
	Revision int64 `json:"revision"`
	DryRun   bool  `json:"dry_run"`
	Changes  []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Operation string `json:"operation"`
	} `json:"changes"`
}

func header(m map[string]string) http.Header {
	h := http.Header{}
	for k, v := range m {
		h.Set(k, v)
	}
	return h
}

// create makes the run's resources: an EngineConfig copied from one the
// server has, a Policy, a Site and an Exception.
func (f *fixtures) create(t *testing.T, c *client) {
	f.state = fixturesFailed // until the end is reached without errors

	// Copy an existing config, so that the new one validates whatever
	// engines this server has.
	r := c.do(t, call{op: "listEngineConfigs"})
	expect(t, r, 200)
	var cfgs struct {
		Items []struct {
			Engine string `json:"engine"`
			Spec   any    `json:"spec"`
		} `json:"items"`
	}
	r.decode(t, &cfgs)
	if len(cfgs.Items) == 0 {
		t.Fatal("the server has no EngineConfig to copy (a fresh install has ml-default)")
	}
	f.engine, f.spec = cfgs.Items[0].Engine, cfgs.Items[0].Spec
	if f.spec == nil {
		f.spec = map[string]any{}
	}

	create := map[string]string{"If-None-Match": "*"}
	for _, res := range []struct {
		put, del, name string
		body           map[string]any
	}{
		{"putEngineConfig", "deleteEngineConfig", c.name("cfg"), f.engineConfig()},
		{"putPolicy", "deletePolicy", c.name("pol"), f.policy("detect")},
		{"putSite", "deleteSite", c.name("site"), f.site()},
		{"putException", "deleteException", c.name("exc"), f.exception()},
	} {
		r := c.do(t, call{op: res.put, path: map[string]string{"name": res.name}, json: res.body,
			header: header(create)})
		expect(t, r, 201)
		if r.status == 201 {
			f.track(res.del, res.name)
		}
		var w writeResult
		r.decode(t, &w)
		if w.DryRun || len(w.Changes) != 1 || w.Changes[0].Operation != "created" || w.Changes[0].Name != res.name {
			t.Errorf("%s: write result %+v, want one created change for %s", res.put, w, res.name)
		}
		// Create-only again: the resource exists now.
		expectProblem(t, c.do(t, call{op: res.put, path: map[string]string{"name": res.name},
			json: res.body, header: header(create)}), 412, "precondition-failed")
	}
	r = c.do(t, call{op: "getEngineConfig", path: map[string]string{"name": c.name("cfg")}})
	expect(t, r, 200)
	if !t.Failed() {
		f.state = fixturesCreated
	}
}

// checkClientCounts checks what the schema cannot: a summary group counts
// at most as many distinct clients as events, and only group_by=client
// carries addresses.
func checkClientCounts(t *testing.T, groupBy string, r *result) {
	t.Helper()
	var s struct {
		GroupBy string `json:"group_by"`
		Groups  []struct {
			Count   int  `json:"count"`
			Clients *int `json:"clients"`
		} `json:"groups"`
	}
	r.decode(t, &s)
	if s.GroupBy != groupBy {
		t.Errorf("summary group_by %q, asked for %q", s.GroupBy, groupBy)
	}
	for i, g := range s.Groups {
		if g.Clients == nil || *g.Clients > g.Count {
			t.Errorf("group_by=%s group %d: clients %v with count %d", groupBy, i, g.Clients, g.Count)
		}
	}
}
