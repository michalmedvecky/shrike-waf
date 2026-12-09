package contracttest

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Configuration of a live run, from the environment so that the token never
// appears in a process list:
//
//	SHRIKE_API_URL         base URL of the server under test (live run only)
//	SHRIKE_API_TOKEN       bearer token; empty for a server with auth: none
//	SHRIKE_CONTRACT_SPEC   the contract (default: this repository's copy)
func specPath() string {
	if p := os.Getenv("SHRIKE_CONTRACT_SPEC"); p != "" {
		return p
	}
	return "../../dev-docs/contracts/admin-api/openapi.yaml"
}

var (
	specOnce sync.Once
	specVal  *Spec
	specErr  error
)

func loadSpec(t *testing.T) *Spec {
	t.Helper()
	specOnce.Do(func() { specVal, specErr = Load(specPath()) })
	if specErr != nil {
		t.Fatalf("load the contract: %v", specErr)
	}
	return specVal
}

// step is one group of live checks. ops lists the operations whose success
// path the step exercises: the self-test checks that together they cover
// the contract, and the harness fails a step that calls an operation it did
// not declare (unless anyOp), so the list stays true.
//
// needs marks steps that work on the resources "create resources" makes:
// they are skipped when that step failed.
type step struct {
	name  string
	ops   []string
	anyOp bool
	needs bool
	run   func(t *testing.T, c *client)
}

// client sends requests the way the contract describes them and checks
// every response against it.
type client struct {
	spec    *Spec
	base    *url.URL
	token   string
	http    *http.Client
	allowed map[string]bool // ops of the running step; nil means any
	// succeeded records the operations that returned a 2xx.
	succeeded map[string]bool
	// skipped records operations whose success path could not be exercised
	// on this server (for example: no events yet), with the reason.
	skipped map[string]string
	// run is a random suffix that keeps names of this run apart.
	run string
	// authNone is set when the server answered the preflight without a
	// token (auth: none).
	authNone bool
	// requireEvents turns "no events on the server" into a failure
	// (SHRIKE_CONTRACT_REQUIRE_EVENTS=1).
	requireEvents bool
}

func newClient(t *testing.T, spec *Spec, base, token string) *client {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		t.Fatalf("SHRIKE_API_URL %q is not an absolute URL", base)
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return &client{
		spec: spec, base: u, token: token,
		http:      &http.Client{Timeout: 30 * time.Second},
		succeeded: map[string]bool{}, skipped: map[string]string{},
		run: hex.EncodeToString(b),
	}
}

// name returns a resource name unique to this run.
func (c *client) name(suffix string) string { return "ct-" + c.run + "-" + suffix }

// call describes one request.
type call struct {
	op    string
	path  map[string]string
	query url.Values
	// header holds extra request headers.
	header http.Header
	// body is sent with ctype; a non-nil json value is encoded instead.
	json  any
	body  []byte
	ctype string
	// auth: "" sends the client's token, "none" no Authorization header,
	// anything else is sent as the token.
	auth string
	// host overrides the Host header.
	host string
}

type result struct {
	status int
	header http.Header
	body   []byte
}

// decode decodes the body into v, failing the test on error.
func (r *result) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode the %d response: %v", r.status, err)
	}
}

// do sends k and checks the response against the contract. Contract
// violations are test errors; transport failures are fatal.
func (c *client) do(t *testing.T, k call) *result {
	t.Helper()
	op, ok := c.spec.Ops[k.op]
	if !ok {
		t.Fatalf("operation %s is not in the contract", k.op)
	}
	if c.allowed != nil && !c.allowed[k.op] {
		t.Fatalf("the step calls %s but does not declare it", k.op)
	}
	u, err := buildURL(c.base, op, k.path, k.query)
	if err != nil {
		t.Fatalf("%s: %v", k.op, err)
	}
	body, ctype := k.body, k.ctype
	if k.json != nil {
		if body, err = json.Marshal(k.json); err != nil {
			t.Fatal(err)
		}
		if ctype == "" {
			ctype = "application/json"
		}
	}
	req, err := http.NewRequest(op.Method, u.String(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, vs := range k.header {
		for _, v := range vs {
			req.Header.Add(name, v)
		}
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	switch {
	case k.auth == "none":
	case k.auth != "":
		req.Header.Set("Authorization", "Bearer "+k.auth)
	case c.token != "":
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if k.host != "" {
		req.Host = k.host
	}
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", op.Method, u.Path, err)
	}
	defer resp.Body.Close()
	rbody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read the body: %v", op.Method, u.Path, err)
	}
	for _, e := range c.spec.CheckResponse(op, resp.StatusCode, resp.Header, rbody) {
		t.Errorf("%s %s -> %d: %s\nbody: %s", op.Method, u.RequestURI(), resp.StatusCode, e, clip(rbody))
	}
	if resp.StatusCode/100 == 2 {
		c.succeeded[k.op] = true
	}
	return &result{status: resp.StatusCode, header: resp.Header, body: rbody}
}

// buildURL fills the path template of op with params, each percent-encoded
// exactly once, and adds the query.
func buildURL(base *url.URL, op *Operation, params map[string]string, query url.Values) (*url.URL, error) {
	raw, decoded := op.Path, op.Path
	for name, v := range params {
		raw = strings.ReplaceAll(raw, "{"+name+"}", url.PathEscape(v))
		decoded = strings.ReplaceAll(decoded, "{"+name+"}", v)
	}
	if strings.Contains(raw, "{") { // values are escaped, so a brace is the template
		return nil, fmt.Errorf("unfilled path parameter in %s", raw)
	}
	u := *base
	prefix := strings.TrimRight(base.Path, "/")
	// Path holds the decoded form, RawPath the encoding to send: without
	// RawPath, URL.String would encode the escaped values a second time.
	u.Path = prefix + decoded
	u.RawPath = strings.TrimRight(base.EscapedPath(), "/") + raw
	u.RawQuery = query.Encode()
	return &u, nil
}

func clip(b []byte) string {
	if len(b) > 600 {
		return string(b[:600]) + "..."
	}
	return string(b)
}

// expect fails the test unless r has one of the statuses.
func expect(t *testing.T, r *result, statuses ...int) {
	t.Helper()
	for _, s := range statuses {
		if r.status == s {
			return
		}
	}
	t.Errorf("status %d, want %v; body: %s", r.status, statuses, clip(r.body))
}

// expectProblem fails the test unless r is a problem of the given type.
func expectProblem(t *testing.T, r *result, status int, typ string) {
	t.Helper()
	expect(t, r, status)
	var p struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(r.body, &p)
	if p.Type != problemPrefix+typ {
		t.Errorf("problem type %q, want %s", p.Type, problemPrefix+typ)
	}
}

// coverage returns the operations the steps declare, sorted.
func coverage(steps []step) []string {
	seen := map[string]bool{}
	for _, s := range steps {
		for _, op := range s.ops {
			seen[op] = true
		}
	}
	out := make([]string, 0, len(seen))
	for op := range seen {
		out = append(out, op)
	}
	sort.Strings(out)
	return out
}
