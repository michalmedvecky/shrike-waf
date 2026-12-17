package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

// The C10 openapi refers to C3 by relative path, so both are registered
// under the same layout as in the repository.
const (
	c10URL    = "file:///contracts/control-plane-link/openapi.yaml"
	c3URL     = "file:///contracts/admin-api/openapi.yaml"
	contracts = "../../../dev-docs/contracts/"
)

type contract struct {
	doc      map[string]any
	compiler *jsonschema.Compiler
}

func loadDoc(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var y any
	if err := yaml.Unmarshal(raw, &y); err != nil {
		t.Fatal(err)
	}
	j, _ := json.Marshal(y) // json.Number and map[string]any, as the validator wants
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(j))
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

func loadContract(t *testing.T) *contract {
	t.Helper()
	c := &contract{doc: loadDoc(t, contracts+"control-plane-link/openapi.yaml"), compiler: jsonschema.NewCompiler()}
	c.compiler.DefaultDraft(jsonschema.Draft2020)
	c.compiler.AssertFormat()
	for url, doc := range map[string]map[string]any{c10URL: c.doc, c3URL: loadDoc(t, contracts+"admin-api/openapi.yaml")} {
		if err := c.compiler.AddResource(url, doc); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// at follows a pointer into the C10 document, through local $refs; it
// returns the value and its pointer after the last $ref.
func (c *contract) at(ptr string) (map[string]any, string) {
	var cur any = c.doc
	for _, tok := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		cur = cur.(map[string]any)[tok]
	}
	m, _ := cur.(map[string]any)
	if ref, ok := m["$ref"].(string); ok && strings.HasPrefix(ref, "#") {
		return c.at(ref[1:])
	}
	return m, ptr
}

// checkEnrol returns every way a response of POST /v1/enrol breaks C10:
// undocumented status, media type, headers, body schema, and for problems
// the type and title of the response's example.
func (c *contract) checkEnrol(status int, h http.Header, body []byte) error {
	resp, rptr := c.at("/paths/~1v1~1enrol/post/responses/" + strconv.Itoa(status))
	if resp == nil {
		return fmt.Errorf("status %d is not documented", status)
	}
	media, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	content, _ := resp["content"].(map[string]any)
	mt, ok := content[media].(map[string]any)
	if !ok {
		return fmt.Errorf("Content-Type %q is not documented for %d", media, status)
	}
	sch, err := c.compiler.Compile(c10URL + "#" + rptr + "/content/" + strings.ReplaceAll(media, "/", "~1") + "/schema")
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return err
	}
	if err := sch.Validate(inst); err != nil {
		return err
	}
	headers, _ := resp["headers"].(map[string]any)
	for name := range headers {
		if n, err := strconv.Atoi(h.Get(name)); err != nil || n < 1 {
			return fmt.Errorf("header %s: %q", name, h.Get(name))
		}
	}
	if ex, ok := mt["example"].(map[string]any); ok {
		got := inst.(map[string]any)
		if got["type"] != ex["type"] || got["title"] != ex["title"] || got["status"] != ex["status"] {
			return fmt.Errorf("problem %v/%v/%v, contract %v/%v/%v",
				got["type"], got["title"], got["status"], ex["type"], ex["title"], ex["status"])
		}
	}
	return nil
}

func TestContractCheckerRejects(t *testing.T) {
	c := loadContract(t)
	h := http.Header{"Content-Type": {"application/json"}}
	for _, body := range []string{`{}`, `{"instance_id":"not-a-ulid"}`} {
		if c.checkEnrol(201, h, []byte(body)) == nil {
			t.Errorf("201 %s passed", body)
		}
	}
	if c.checkEnrol(500, h, []byte(`{}`)) == nil {
		t.Error("an undocumented status passed")
	}
	p := http.Header{"Content-Type": {"application/problem+json"}}
	wrongTitle := `{"type":"urn:shrike:problem:bad-request","title":"Bad","status":400,"detail":"x"}`
	if c.checkEnrol(400, p, []byte(wrongTitle)) == nil {
		t.Error("a wrong title passed")
	}
	badReason := `{"type":"urn:shrike:problem:enrolment-rejected","title":"The enrolment token was rejected","status":401,"detail":"x","reason":"nope"}`
	if c.checkEnrol(401, p, []byte(badReason)) == nil {
		t.Error("an unknown reason passed")
	}
}
