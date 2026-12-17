package contracttest

// Self-tests: the suite checked against the contract, without a server.
// CI runs them on every change (scripts/check go).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Every schema the suite validates against compiles.
func TestSelfSchemasCompile(t *testing.T) {
	s := loadSpec(t)
	n := 0
	for _, id := range s.OperationIDs() {
		op := s.Ops[id]
		ptrs := []string{}
		for _, p := range op.Request {
			ptrs = append(ptrs, p)
		}
		for _, r := range op.Responses {
			for _, p := range r.Content {
				ptrs = append(ptrs, p)
			}
			for _, h := range r.Headers {
				ptrs = append(ptrs, h.Schema)
			}
		}
		for _, p := range ptrs {
			if p == "" {
				continue
			}
			if _, err := s.Schema(p); err != nil {
				t.Errorf("%s: %s: %v", id, p, err)
			}
			n++
		}
	}
	if n < 100 {
		t.Errorf("only %d schemas found: the contract index is broken", n)
	}
}

// The live steps together exercise the success path of every operation of
// the contract, and name no operation it lacks. A new endpoint fails here
// until the suite covers it.
func TestSelfCoverage(t *testing.T) {
	s := loadSpec(t)
	covered := coverage(liveSteps(&fixtures{c: &client{run: "self"}}))
	want := s.OperationIDs()
	for _, op := range want {
		if !slices.Contains(covered, op) {
			t.Errorf("operation %s is not exercised by any live step", op)
		}
	}
	for _, op := range covered {
		if _, ok := s.Ops[op]; !ok {
			t.Errorf("a live step names %s, which the contract does not have", op)
		}
	}
}

// Every documented response example passes the response checker, with its
// documented headers filled from their examples. This checks the checker
// against the contract, and the contract's examples against its schemas.
func TestSelfExamplesPassTheChecker(t *testing.T) {
	s := loadSpec(t)
	n := 0
	for _, id := range s.OperationIDs() {
		op := s.Ops[id]
		for code, resp := range op.Responses {
			status, err := strconv.Atoi(code)
			if err != nil {
				continue
			}
			for media, ptr := range resp.Content {
				for name, ex := range s.examples(strings.TrimSuffix(ptr, "/schema")) {
					h := http.Header{"Content-Type": {media}}
					for hn, hd := range resp.Headers {
						if v := s.lookup(strings.TrimSuffix(hd.Schema, "/schema") + "/example"); v != nil {
							h.Set(hn, fmt.Sprint(v))
						}
					}
					body := ex
					if strings.HasSuffix(media, "json") {
						body, _ = json.Marshal(ex)
					} else if str, ok := ex.(string); ok {
						body = []byte(str)
					}
					for _, e := range s.CheckResponse(op, status, h, toBytes(body)) {
						t.Errorf("%s %s %s example %s: %s", id, code, media, name, e)
					}
					n++
				}
			}
		}
	}
	if n < 40 {
		t.Errorf("only %d response examples found", n)
	}
}

func toBytes(v any) []byte {
	if b, ok := v.([]byte); ok {
		return b
	}
	return []byte(fmt.Sprint(v))
}

// examples returns the example and examples of the media type object at
// ptr, by name.
func (s *Spec) examples(ptr string) map[string]any {
	out := map[string]any{}
	m, _ := s.lookup(ptr).(map[string]any)
	if ex, ok := m["example"]; ok {
		out["example"] = ex
	}
	exs, _ := m["examples"].(map[string]any)
	for name, e := range exs {
		if em, ok := e.(map[string]any); ok {
			if v, ok := em["value"]; ok {
				out[name] = v
			}
		}
	}
	return out
}

// Every schema-level example and every request example validates.
func TestSelfSchemaAndRequestExamples(t *testing.T) {
	s := loadSpec(t)
	schemas, _ := s.doc["components"].(map[string]any)["schemas"].(map[string]any)
	n := 0
	for name, v := range schemas {
		m, _ := v.(map[string]any)
		exs, _ := m["examples"].([]any)
		if ex, ok := m["example"]; ok {
			exs = append(exs, ex)
		}
		for i, ex := range exs {
			if err := s.ValidateValue("/components/schemas/"+name, ex); err != nil {
				t.Errorf("schema %s example %d: %v", name, i, err)
			}
			n++
		}
	}
	for _, id := range s.OperationIDs() {
		for media, ptr := range s.Ops[id].Request {
			if ptr == "" {
				continue
			}
			for name, ex := range s.examples(strings.TrimSuffix(ptr, "/schema")) {
				if err := s.ValidateValue(ptr, ex); err != nil {
					t.Errorf("%s request %s example %s: %v", id, media, name, err)
				}
				n++
			}
		}
	}
	if n < 15 {
		t.Errorf("only %d examples found", n)
	}
}

// The bodies the live suite sends as valid are valid, and the ones it
// sends as invalid are invalid where the schema can tell.
func TestSelfRequestBodies(t *testing.T) {
	s := loadSpec(t)
	body := func(op string) string { return s.Ops[op].Request["application/json"] }
	valid := []struct {
		op   string
		body any
	}{
		{"putEngineConfig", engineConfigBody("ct-x-cfg", "noop", map[string]any{})},
		{"putPolicy", policyBody("ct-x-pol", "ct-x-cfg", "detect")},
		{"putSite", siteBody("ct-x-site", "ct-x-pol")},
		{"putException", exceptionBody("ct-x-exc", "ct-x-site", "ct-x-cfg")},
		{"putException", fieldException("exclude_field")},
		{"patchPolicyEngineMode", map[string]any{"mode": "block"}},
		{"applyResources", map[string]any{"resources": []any{siteBody("ct-x-site", "ct-x-pol"),
			policyBody("ct-x-pol", "ct-x-cfg", "detect")}}},
		{"labelEvent", map[string]any{"label": "legit", "create_exception": true}},
	}
	for _, v := range valid {
		if err := s.ValidateValue(body(v.op), roundTrip(t, v.body)); err != nil {
			t.Errorf("%s: the suite's body is invalid: %v", v.op, err)
		}
	}
	invalid := []struct {
		op   string
		body any
	}{
		{"patchPolicyEngineMode", map[string]any{"mode": "block", "ct_unknown_key": 1}},
		{"applyResources", map[string]any{"resources": []any{}}},
		{"labelEvent", map[string]any{"label": "ct_bogus"}},
		{"putException", fieldException("skip_engine")},
	}
	for _, v := range invalid {
		if err := s.ValidateValue(body(v.op), roundTrip(t, v.body)); err == nil {
			t.Errorf("%s: %v passes the schema, the suite expects 422", v.op, v.body)
		}
	}
	// The names the suite generates are valid names.
	c := &client{run: "0123abcd"}
	for _, n := range []string{c.name("cfg"), c.name("site"), c.name("dry"), c.name("missing"), placeholder["name"]} {
		if err := s.ValidateValue("/components/schemas/Name", n); err != nil {
			t.Errorf("generated name %q: %v", n, err)
		}
	}
	for param, ptr := range map[string]string{"kind": "EngineKind", "ref": "ArtifactRef", "id": "Ulid"} {
		if err := s.ValidateValue("/components/schemas/"+ptr, placeholder[param]); err != nil {
			t.Errorf("placeholder %s %q: %v", param, placeholder[param], err)
		}
	}
}

func roundTrip(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	if err := d.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The checker rejects responses that break the contract, so a passing live
// run means something.
func TestSelfCheckerRejects(t *testing.T) {
	s := loadSpec(t)
	jsonH := http.Header{"Content-Type": {"application/json"}}
	problemH := http.Header{"Content-Type": {"application/problem+json"}}
	etag := http.Header{"Content-Type": {"application/json"}, "Etag": {`"x"`}}
	site := `{"kind":"Site","name":"default","origin":"api","policy":"default","fail_mode":"open","deadline_ms":20}`
	notFound := `{"type":"urn:shrike:problem:not-found","title":"The resource does not exist","status":404,"detail":"x"}`
	cases := []struct {
		name   string
		op     string
		status int
		h      http.Header
		body   string
		ok     bool
	}{
		{"a valid site", "getSite", 200, etag, site, true},
		{"ETag missing", "getSite", 200, jsonH, site, false},
		{"required field missing", "getSite", 200, etag, `{"kind":"Site","name":"default"}`, false},
		{"wrong type", "getSite", 200, etag, `{"kind":"Site","name":"default","policy":7}`, false},
		{"undocumented status", "getSite", 418, jsonH, `{}`, false},
		{"JSON where problem+json is documented", "getSite", 404, jsonH, notFound, false},
		{"a valid problem", "getSite", 404, problemH, notFound, true},
		{"problem status differs", "getSite", 404, problemH, strings.Replace(notFound, "404", "400", 1), false},
		{"problem type of another status", "getSite", 404, problemH,
			`{"type":"urn:shrike:problem:bad-request","title":"The request is malformed","status":404,"detail":"x"}`, false},
		{"unknown problem type", "getSite", 404, problemH,
			`{"type":"urn:shrike:problem:teapot","title":"x","status":404,"detail":"x"}`, false},
		{"wrong title", "getSite", 404, problemH, strings.Replace(notFound, "does not exist", "is gone", 1), false},
		{"405 from any path", "getSite", 405, problemH,
			`{"type":"urn:shrike:problem:method-not-allowed","title":"The method is not allowed here","status":405,"detail":"x"}`, true},
		{"body on 204", "deleteArtifact", 204, http.Header{}, `x`, false},
		{"a path,field group", "getEventSummary", 200, jsonH, summary(`{"path":"/a","field":{"kind":"query","name":"q"},"count":2,"clients":1}`), true},
		{"a field group without a finding", "getEventSummary", 200, jsonH, summary(`{"field":null,"count":2,"clients":1}`), true},
		{"a summary group without clients", "getEventSummary", 200, jsonH, summary(`{"key":"a","count":2}`), false},
		{"a summary group with key and field", "getEventSummary", 200, jsonH, summary(`{"key":"a","field":null,"count":2,"clients":1}`), false},
		{"a summary group with neither key nor field", "getEventSummary", 200, jsonH, summary(`{"path":"/a","count":2,"clients":1}`), false},
		{"a summary group with path and path_base64", "getEventSummary", 200, jsonH,
			summary(`{"path":"/a","path_base64":"L2E=","field":null,"count":2,"clients":1}`), false},
		{"Retry-After not an integer", "getStatus", 429,
			http.Header{"Content-Type": {"application/problem+json"}, "Retry-After": {"soon"}},
			`{"type":"urn:shrike:problem:rate-limited","title":"Too many failed authentication attempts","status":429,"detail":"x"}`, false},
	}
	for _, k := range cases {
		errs := s.CheckResponse(s.Ops[k.op], k.status, k.h, []byte(k.body))
		if k.ok && len(errs) > 0 {
			t.Errorf("%s: rejected: %v", k.name, errs)
		}
		if !k.ok && len(errs) == 0 {
			t.Errorf("%s: accepted", k.name)
		}
	}
}

// summary is an EventSummaryReport with one group.
func summary(group string) string {
	return `{"group_by":"path,field","since":"2026-12-02T09:20:00.000Z","until":"2026-12-03T09:20:00.000Z",` +
		`"total":2,"groups":[` + group + `],"other_count":0}`
}

// Path parameters are percent-encoded exactly once, also under a base path.
func TestSelfPathEncoding(t *testing.T) {
	s := loadSpec(t)
	for _, k := range []struct{ base, want string }{
		{"http://127.0.0.1:7480", "http://127.0.0.1:7480/v1/sites/a%20b%25?dry_run=true"},
		{"https://cp.example/v1/instances/i%2F1/api/", "https://cp.example/v1/instances/i%2F1/api/v1/sites/a%20b%25?dry_run=true"},
	} {
		base, err := url.Parse(k.base)
		if err != nil {
			t.Fatal(err)
		}
		u, err := buildURL(base, s.Ops["putSite"], map[string]string{"name": "a b%"}, url.Values{"dry_run": {"true"}})
		if err != nil {
			t.Fatal(err)
		}
		if u.String() != k.want {
			t.Errorf("base %s: %s, want %s", k.base, u.String(), k.want)
		}
	}
	if _, err := buildURL(&url.URL{Scheme: "http", Host: "h"}, s.Ops["putSite"], nil, nil); err == nil {
		t.Error("an unfilled path parameter was accepted")
	}
}

// The problem table the checker uses is the one in the Problem schema's
// description, in both directions.
func TestSelfProblemTable(t *testing.T) {
	s := loadSpec(t)
	desc, _ := s.lookup(problemSchema + "/description").(string)
	row := regexp.MustCompile("(?m)^\\| `" + regexp.QuoteMeta(problemPrefix) + "([a-z0-9-]+)` \\| (\\d{3}) \\| (.+?) \\|$")
	rows := row.FindAllStringSubmatch(desc, -1)
	if len(rows) == 0 {
		t.Fatal("no problem table in the Problem schema's description")
	}
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r[1]] = true
		known, ok := problemTypes[r[1]]
		switch {
		case !ok:
			t.Errorf("the contract lists problem type %s, the checker does not", r[1])
		case strconv.Itoa(known.status) != r[2] || known.title != r[3]:
			t.Errorf("problem type %s: contract says %s %q, the checker %d %q", r[1], r[2], r[3], known.status, known.title)
		}
	}
	for typ := range problemTypes {
		if !seen[typ] {
			t.Errorf("the checker knows problem type %s, the contract does not list it", typ)
		}
	}
}

// An operation whose security list is empty or holds the empty requirement
// `{}` may be called without a token: the authentication step does not
// expect 401 from it. Every other operation needs one.
func TestSelfOptionalAuth(t *testing.T) {
	for _, k := range []struct {
		name     string
		security string
		want     bool
	}{
		{"no requirement", `[]`, false},
		{"optional", `[{}, {"bearer": []}]`, false},
		{"optional, empty last", `[{"bearer": []}, {}]`, false},
		{"bearer only", `[{"bearer": []}]`, true},
	} {
		var v any
		if err := json.Unmarshal([]byte(k.security), &v); err != nil {
			t.Fatal(err)
		}
		if got := requiresAuth(v); got != k.want {
			t.Errorf("%s: requiresAuth(%s) = %v, want %v", k.name, k.security, got, k.want)
		}
	}
	// In the contract: health and metrics are optionally public, the rest
	// needs the token (top-level security).
	s := loadSpec(t)
	for _, id := range s.OperationIDs() {
		public := id == "getHealth" || id == "getMetrics"
		if s.Ops[id].Secured == public {
			t.Errorf("%s: Secured = %v", id, s.Ops[id].Secured)
		}
	}
}
