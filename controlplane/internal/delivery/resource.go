package delivery

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

// Limits (C10 "Limits", dev-docs/control-plane.md "Config sets and
// bundles").
const (
	// MaxBundle is the largest bundle an instance accepts (C10).
	MaxBundle = 4 << 20
	// MaxSetResources bounds the canonical JSON of one config set's
	// resources: a set larger than a bundle could never be delivered.
	MaxSetResources = MaxBundle
	// MaxSetFile bounds the file `configset put` reads. YAML is wordier
	// than canonical JSON, so twice the set limit.
	MaxSetFile = 2 * MaxSetResources
	// MaxArtifact is the largest artifact (C10, the C3 upload limit).
	MaxArtifact = 256 << 20
)

// Resource is one C3 resource in canonical JSON (see Canonical), without
// `origin`.
type Resource struct {
	Kind, Name string
	JSON       json.RawMessage
}

// adminAPI is a byte-for-byte copy of dev-docs/contracts/admin-api/
// openapi.yaml (C3): go:embed cannot reach outside the module. A test
// fails when the two differ; scripts/generate-clients refreshes it.
//
//go:embed admin-api.openapi.yaml
var adminAPI []byte

const c3URL = "file:///admin-api/openapi.yaml"

// kinds are the C3 resource kinds (ResourceKind).
var kinds = []string{"EngineConfig", "Exception", "Policy", "Site"}

var schemas = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	var y any
	if err := yaml.Unmarshal(adminAPI, &y); err != nil {
		return nil, err
	}
	j, err := json.Marshal(y)
	if err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(j))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020) // OpenAPI 3.1
	c.AssertFormat()
	if err := c.AddResource(c3URL, doc); err != nil {
		return nil, err
	}
	out := map[string]*jsonschema.Schema{}
	for _, k := range kinds {
		s, err := c.Compile(c3URL + "#/components/schemas/" + k)
		if err != nil {
			return nil, err
		}
		out[k] = s
	}
	return out, nil
})

// ParseResources reads the file of `configset put`: a YAML stream (JSON
// is YAML) in the format of the daemon's resources_dir, each document one
// C3 resource as it would be PUT to the local admin API, or a list of
// them. Empty documents are skipped, so an empty file is an empty set.
// Every resource is checked against its C3 schema (selected by `kind`);
// `origin` is dropped (C3: a sent value is ignored; C10: a bundle
// resource carries none); a kind and name may appear once. The result is
// sorted by kind, then name.
func ParseResources(data []byte) ([]Resource, error) {
	if len(data) > MaxSetFile {
		return nil, fmt.Errorf("the file is over %d MiB", MaxSetFile>>20)
	}
	sch, err := schemas()
	if err != nil {
		return nil, fmt.Errorf("the built-in C3 schema: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var raws []any
	for doc := 1; ; doc++ {
		var v any
		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("document %d: %w", doc, err)
		}
		switch t := v.(type) {
		case nil:
		case []any:
			raws = append(raws, t...)
		default:
			raws = append(raws, t)
		}
	}
	var out []Resource
	seen := map[string]bool{}
	size := 2 // the brackets of the array
	for i, raw := range raws {
		where := fmt.Sprintf("resource %d", i+1)
		r, err := resource(raw, sch)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		key := r.Kind + "/" + r.Name
		if seen[key] {
			return nil, fmt.Errorf("%s: %s %q is defined twice in this config set", where, r.Kind, r.Name)
		}
		seen[key] = true
		size += len(r.JSON) + 1
		out = append(out, r)
	}
	if size > MaxSetResources {
		return nil, fmt.Errorf("the resources are %d bytes as JSON, over the %d MiB bundle limit (C10), so they could never be delivered",
			size, MaxSetResources>>20)
	}
	SortResources(out)
	return out, nil
}

// SortResources sorts by kind, then name (byte order): the bundle order.
func SortResources(rs []Resource) {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].Kind != rs[j].Kind {
			return rs[i].Kind < rs[j].Kind
		}
		return rs[i].Name < rs[j].Name
	})
}

func resource(raw any, sch map[string]*jsonschema.Schema) (Resource, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return Resource{}, errors.New("not a mapping (a resource has kind, name, ...)")
	}
	delete(obj, "origin")
	// Through JSON, so that numbers are json.Number and every mapping is
	// map[string]any, as the validator and Canonical want.
	j, err := json.Marshal(obj)
	if err != nil {
		return Resource{}, fmt.Errorf("not representable as JSON: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(j))
	if err != nil {
		return Resource{}, err
	}
	kind, _ := obj["kind"].(string)
	s, ok := sch[kind]
	if !ok {
		return Resource{}, fmt.Errorf("kind %s: must be one of %s", quoteAny(obj["kind"]), strings.Join(kinds, ", "))
	}
	name, _ := obj["name"].(string)
	if err := s.Validate(inst); err != nil {
		var ve *jsonschema.ValidationError
		if errors.As(err, &ve) {
			return Resource{}, fmt.Errorf("%s %s: %s", kind, quoteAny(obj["name"]), schemaErrors(ve))
		}
		return Resource{}, err
	}
	c, err := Canonical(inst)
	if err != nil {
		return Resource{}, err
	}
	return Resource{Kind: kind, Name: name, JSON: c}, nil
}

func quoteAny(v any) string {
	if v == nil {
		return "(missing)"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

var printer = message.NewPrinter(language.English)

// schemaErrors lists the leaf errors of a validation as "/path: message".
func schemaErrors(ve *jsonschema.ValidationError) string {
	var msgs []string
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			msgs = append(msgs, "/"+strings.Join(e.InstanceLocation, "/")+": "+e.ErrorKind.LocalizedString(printer))
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	sort.Strings(msgs)
	return strings.Join(msgs, "; ")
}

// Canonical encodes v (decoded with json.Number for numbers) as compact
// JSON: object keys sorted by bytes, no insignificant white space, no
// HTML escaping, numbers as written. The same value always gives the
// same bytes.
func Canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// digestRef is a stored-artifact reference (C3 ArtifactRef, sha256 form).
var digestRef = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ValidDigest reports whether s is a `sha256:` reference.
func ValidDigest(s string) bool { return digestRef.MatchString(s) }

// ArtifactRefs returns, sorted and once each, the `sha256:` artifacts the
// resources reference: every string in an EngineConfig's `spec`, at any
// depth, that is a whole `sha256:<64 hex>` reference. C3 says only that
// an engine's config references artifacts (rule 8), and engine schemas
// are the daemon's, so any such string counts: a false match only makes
// the control plane require and deliver one artifact more. `builtin:`
// references are packaged with the daemon and never listed.
func ArtifactRefs(rs []Resource) ([]string, error) {
	set := map[string]bool{}
	for _, r := range rs {
		if r.Kind != "EngineConfig" {
			continue
		}
		var v struct {
			Spec any `json:"spec"`
		}
		if err := json.Unmarshal(r.JSON, &v); err != nil {
			return nil, fmt.Errorf("EngineConfig %q: %w", r.Name, err)
		}
		collectRefs(v.Spec, set)
	}
	out := make([]string, 0, len(set))
	for ref := range set {
		out = append(out, ref)
	}
	sort.Strings(out)
	return out, nil
}

func collectRefs(v any, set map[string]bool) {
	switch t := v.(type) {
	case string:
		if digestRef.MatchString(t) {
			set[t] = true
		}
	case []any:
		for _, e := range t {
			collectRefs(e, set)
		}
	case map[string]any:
		for _, e := range t {
			collectRefs(e, set)
		}
	}
}

// ResourcesJSON encodes resources as one canonical JSON array (how the
// store keeps a set).
func ResourcesJSON(rs []Resource) []byte {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, r := range rs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(r.JSON)
	}
	b.WriteByte(']')
	return b.Bytes()
}

// ResourcesFromJSON reads what ResourcesJSON wrote.
func ResourcesFromJSON(data []byte) ([]Resource, error) {
	var raws []json.RawMessage
	if err := json.Unmarshal(data, &raws); err != nil {
		return nil, err
	}
	out := make([]Resource, len(raws))
	for i, raw := range raws {
		var kn struct{ Kind, Name string }
		if err := json.Unmarshal(raw, &kn); err != nil {
			return nil, err
		}
		out[i] = Resource{Kind: kn.Kind, Name: kn.Name, JSON: raw}
	}
	return out, nil
}
