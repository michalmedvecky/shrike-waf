// Package contracttest checks an implementation of the Shrike admin API
// against its contract (C3, dev-docs/contracts/admin-api/openapi.yaml).
//
// The live suite (TestLive) runs against any server: the daemon now, the
// control plane gateway later. The self-tests check the suite against the
// contract without a server. See README.md.
package contracttest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

// docURL is the name the contract is registered under in the schema
// compiler; every schema location is a JSON pointer into it.
const docURL = "file:///openapi.json"

// Spec is the loaded contract.
type Spec struct {
	doc      map[string]any
	compiler *jsonschema.Compiler
	schemas  map[string]*jsonschema.Schema
	// Ops holds every operation, by operationId.
	Ops map[string]*Operation
}

// Operation is one operation of the contract.
type Operation struct {
	ID     string
	Method string
	// Path is the path template, such as /v1/sites/{name}.
	Path string
	// Secured is false for operations that may be called without a token:
	// `security: []`, or a list holding the empty requirement `{}` (optional
	// authentication, such as /healthz while api.metrics_public is true).
	// The top-level `security` applies to every other operation.
	Secured bool
	// Request maps a request media type to its schema location.
	Request map[string]string
	// Responses maps a status code (or "default") to the response.
	Responses map[string]*Response
}

// Response is one documented response of an operation.
type Response struct {
	// Content maps a media type to its schema location ("" for no schema).
	Content map[string]string
	// Headers maps a header name to its definition.
	Headers map[string]Header
}

// Header is a documented response header.
type Header struct {
	Required bool
	// Schema is the location of the header's schema ("" for none).
	Schema string
}

// Load reads and indexes the contract at path.
func Load(path string) (*Spec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var y any
	if err := yaml.Unmarshal(raw, &y); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// Through JSON, so that numbers are json.Number as the validator wants
	// and every mapping is map[string]any.
	j, err := json.Marshal(y)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(j))
	if err != nil {
		return nil, err
	}
	doc, ok := inst.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: not a mapping", path)
	}
	c := jsonschema.NewCompiler()
	// OpenAPI 3.1 schemas are JSON Schema 2020-12 (jsonSchemaDialect).
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	c.AssertContent()
	if err := c.AddResource(docURL, doc); err != nil {
		return nil, err
	}
	s := &Spec{doc: doc, compiler: c, schemas: map[string]*jsonschema.Schema{}, Ops: map[string]*Operation{}}
	if err := s.index(); err != nil {
		return nil, err
	}
	return s, nil
}

func ptrEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// deref follows a local $ref and returns the target and its pointer.
func (s *Spec) deref(v any, ptr string) (map[string]any, string, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("%s: not a mapping", ptr)
	}
	ref, ok := m["$ref"].(string)
	if !ok {
		return m, ptr, nil
	}
	target := strings.TrimPrefix(ref, "#")
	var cur any = s.doc
	for _, tok := range strings.Split(strings.TrimPrefix(target, "/"), "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		cm, ok := cur.(map[string]any)
		if !ok {
			return nil, "", fmt.Errorf("%s: %s does not resolve", ptr, ref)
		}
		cur = cm[tok]
	}
	return s.deref(cur, target)
}

func (s *Spec) index() error {
	paths, _ := s.doc["paths"].(map[string]any)
	for path, item := range paths {
		methods, _ := item.(map[string]any)
		for method, v := range methods {
			if method == "parameters" {
				continue
			}
			opPtr := "/paths/" + ptrEscape(path) + "/" + method
			op, _ := v.(map[string]any)
			id, _ := op["operationId"].(string)
			if id == "" {
				return fmt.Errorf("%s: no operationId", opPtr)
			}
			o := &Operation{ID: id, Method: strings.ToUpper(method), Path: path, Secured: true,
				Request: map[string]string{}, Responses: map[string]*Response{}}
			if sec, ok := op["security"]; ok {
				o.Secured = requiresAuth(sec)
			}
			if rb, ok := op["requestBody"]; ok {
				rbm, rbPtr, err := s.deref(rb, opPtr+"/requestBody")
				if err != nil {
					return err
				}
				content, _ := rbm["content"].(map[string]any)
				for media, mt := range content {
					o.Request[media] = schemaPtr(mt, rbPtr+"/content/"+ptrEscape(media))
				}
			}
			responses, _ := op["responses"].(map[string]any)
			for code, r := range responses {
				rm, rPtr, err := s.deref(r, opPtr+"/responses/"+code)
				if err != nil {
					return err
				}
				resp := &Response{Content: map[string]string{}, Headers: map[string]Header{}}
				content, _ := rm["content"].(map[string]any)
				for media, mt := range content {
					resp.Content[media] = schemaPtr(mt, rPtr+"/content/"+ptrEscape(media))
				}
				headers, _ := rm["headers"].(map[string]any)
				for name, h := range headers {
					hm, hPtr, err := s.deref(h, rPtr+"/headers/"+ptrEscape(name))
					if err != nil {
						return err
					}
					req, _ := hm["required"].(bool)
					resp.Headers[name] = Header{Required: req, Schema: schemaPtr(hm, hPtr)}
				}
				o.Responses[code] = resp
			}
			if _, dup := s.Ops[id]; dup {
				return fmt.Errorf("operationId %s is used twice", id)
			}
			s.Ops[id] = o
		}
	}
	return nil
}

// requiresAuth reports whether an operation-level `security` list makes a
// token mandatory: it does unless the list is empty or one of its
// alternatives is the empty requirement `{}`, which OpenAPI defines as "no
// authentication needed".
func requiresAuth(security any) bool {
	list, _ := security.([]any)
	if len(list) == 0 {
		return false
	}
	for _, req := range list {
		if m, ok := req.(map[string]any); ok && len(m) == 0 {
			return false
		}
	}
	return true
}

// schemaPtr is the location of the `schema` of a media type or header
// object at ptr, or "" when it has none.
func schemaPtr(v any, ptr string) string {
	m, _ := v.(map[string]any)
	if _, ok := m["schema"]; !ok {
		return ""
	}
	return ptr + "/schema"
}

// OperationIDs returns every operationId, sorted.
func (s *Spec) OperationIDs() []string {
	ids := make([]string, 0, len(s.Ops))
	for id := range s.Ops {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Schema compiles (once) the schema at a JSON pointer into the contract.
func (s *Spec) Schema(ptr string) (*jsonschema.Schema, error) {
	if sch, ok := s.schemas[ptr]; ok {
		return sch, nil
	}
	sch, err := s.compiler.Compile(docURL + "#" + ptr)
	if err != nil {
		return nil, err
	}
	s.schemas[ptr] = sch
	return sch, nil
}

// Validate checks a JSON document against the schema at ptr.
func (s *Spec) Validate(ptr string, body []byte) error {
	sch, err := s.Schema(ptr)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	return sch.Validate(inst)
}

// ValidateValue checks an already decoded value (as UnmarshalJSON
// returns it) against the schema at ptr.
func (s *Spec) ValidateValue(ptr string, v any) error {
	sch, err := s.Schema(ptr)
	if err != nil {
		return err
	}
	return sch.Validate(v)
}

// Problem types of the contract with their status and title (the table of
// `Problem` and README.md).
var problemTypes = map[string]struct {
	status int
	title  string
}{
	"bad-request":            {400, "The request is malformed"},
	"unauthorized":           {401, "Authentication is required"},
	"forbidden-origin":       {403, "Cross-origin requests are refused"},
	"not-found":              {404, "The resource does not exist"},
	"method-not-allowed":     {405, "The method is not allowed here"},
	"read-only":              {409, "The resource is read-only through the API"},
	"in-use":                 {409, "The resource is in use"},
	"precondition-failed":    {412, "The resource has changed"},
	"payload-too-large":      {413, "The request body is too large"},
	"unsupported-media-type": {415, "The content type is not supported"},
	"validation-failed":      {422, "The configuration is invalid"},
	"query-too-broad":        {422, "The query reads too much of the event store"},
	"rate-limited":           {429, "Too many failed authentication attempts"},
	"internal-error":         {500, "Internal error"},
	"unavailable":            {503, "The daemon cannot serve verdicts"},
}

const problemPrefix = "urn:shrike:problem:"

// problemSchema is the location of the Problem schema, used for responses
// any path may return (405).
const problemSchema = "/components/schemas/Problem"

// CheckResponse returns every way a response to op breaks the contract.
func (s *Spec) CheckResponse(op *Operation, status int, h http.Header, body []byte) []string {
	var errs []string
	code := strconv.Itoa(status)
	resp, ok := op.Responses[code]
	if !ok {
		resp, ok = op.Responses["default"]
	}
	if !ok {
		if status != http.StatusMethodNotAllowed {
			return []string{fmt.Sprintf("status %d is not documented for %s", status, op.ID)}
		}
		// 405 may come from any path (README, "Errors").
		resp = &Response{Content: map[string]string{"application/problem+json": problemSchema}}
	}
	for name, hd := range resp.Headers {
		v := h.Get(name)
		if v == "" {
			if hd.Required {
				errs = append(errs, fmt.Sprintf("required header %s is missing", name))
			}
			continue
		}
		if hd.Schema != "" {
			if err := s.validateHeader(hd.Schema, v); err != nil {
				errs = append(errs, fmt.Sprintf("header %s: %v", name, err))
			}
		}
	}
	if len(resp.Content) == 0 {
		if len(body) != 0 {
			errs = append(errs, fmt.Sprintf("status %d has no documented body, got %d bytes", status, len(body)))
		}
		return errs
	}
	media, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return append(errs, fmt.Sprintf("Content-Type %q: %v", h.Get("Content-Type"), err))
	}
	ptr, ok := resp.Content[media]
	if !ok {
		documented := make([]string, 0, len(resp.Content))
		for m := range resp.Content {
			documented = append(documented, m)
		}
		sort.Strings(documented)
		return append(errs, fmt.Sprintf("Content-Type %s is not documented for status %d (documented: %s)",
			media, status, strings.Join(documented, ", ")))
	}
	if !strings.HasSuffix(media, "json") {
		return errs
	}
	if ptr != "" {
		if err := s.Validate(ptr, body); err != nil {
			errs = append(errs, fmt.Sprintf("body does not match the schema: %v", err))
		}
	}
	if media == "application/problem+json" {
		errs = append(errs, checkProblem(status, body)...)
	}
	return errs
}

// checkProblem checks what the Problem schema cannot: the status member
// equals the HTTP status, and type and title are the contract's pair.
func checkProblem(status int, body []byte) []string {
	var p struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Status int    `json:"status"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return []string{fmt.Sprintf("problem: %v", err)}
	}
	var errs []string
	if p.Status != status {
		errs = append(errs, fmt.Sprintf("problem status %d differs from the HTTP status %d", p.Status, status))
	}
	known, ok := problemTypes[strings.TrimPrefix(p.Type, problemPrefix)]
	switch {
	case !ok:
		errs = append(errs, fmt.Sprintf("problem type %q is not in the contract", p.Type))
	case known.status != status:
		errs = append(errs, fmt.Sprintf("problem type %s belongs to status %d, not %d", p.Type, known.status, status))
	case known.title != p.Title:
		errs = append(errs, fmt.Sprintf("problem title %q, the contract says %q", p.Title, known.title))
	}
	return errs
}

// validateHeader checks a header value against a scalar schema: as a JSON
// number or boolean when the value parses as one and the schema is not a
// string schema, else as a string.
func (s *Spec) validateHeader(ptr, v string) error {
	var inst any = v
	if sch, ok := s.lookup(ptr).(map[string]any); ok && sch["type"] != "string" {
		if _, err := strconv.ParseFloat(v, 64); err == nil {
			inst = json.Number(v)
		}
	}
	return s.ValidateValue(ptr, inst)
}

// lookup returns the value at a JSON pointer into the contract.
func (s *Spec) lookup(ptr string) any {
	var cur any = s.doc
	for _, tok := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[tok]
	}
	return cur
}
