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
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"go.yaml.in/yaml/v3"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

// c3Schemas are the C3 resource schemas and the schemas they reference,
// extracted from dev-docs/contracts/admin-api/openapi.yaml (go:embed
// cannot reach outside the module). A test and scripts/check go fail
// when the file is stale.
//
//go:generate go run ../c3schema/c3gen ../../../dev-docs/contracts/admin-api/openapi.yaml c3-resource-schemas.gen.json
//go:embed c3-resource-schemas.gen.json
var c3Schemas []byte

const c3URL = "file:///c3-resource-schemas.json"

// kinds are the C3 resource kinds (ResourceKind).
var kinds = []string{"EngineConfig", "Exception", "Policy", "Site"}

var schemas = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(c3Schemas))
	if err != nil {
		return nil, err
	}
	closeObjects(doc)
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

// closeObjects adds `additionalProperties: false` to every schema with
// `properties` and no `additionalProperties`: C3 says request bodies must
// not contain unknown keys, and the daemon rejects them in every nested
// object. Schemas without `properties` (EngineConfig `spec`, whose keys
// the engine checks) and the contract's partial subschemas, which say
// `additionalProperties: true`, stay open.
func closeObjects(v any) {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["properties"].(map[string]any); ok {
			if _, set := t["additionalProperties"]; !set {
				t["additionalProperties"] = false
			}
		}
		for _, e := range t {
			closeObjects(e)
		}
	case []any:
		for _, e := range t {
			closeObjects(e)
		}
	}
}

// File is one resources file: its name, for messages, and its bytes.
type File struct {
	Name string
	Data []byte
}

// maxErrors is how many errors Errors lists; the rest are counted.
const maxErrors = 20

// Errors are the problems of a set of resources files, each "file:line:
// message", in file order. At most 20 are listed; Omitted counts the rest.
type Errors struct {
	List    []string
	Omitted int
}

func (e *Errors) add(format string, a ...any) {
	if len(e.List) == maxErrors {
		e.Omitted++
		return
	}
	e.List = append(e.List, fmt.Sprintf(format, a...))
}

func (e *Errors) Error() string {
	s := strings.Join(e.List, "\n")
	if e.Omitted > 0 {
		s += fmt.Sprintf("\nand %d more", e.Omitted)
	}
	return s
}

// ParseResources is ParseFiles of one file named "resources".
func ParseResources(data []byte) ([]Resource, error) {
	return ParseFiles([]File{{Name: "resources", Data: data}})
}

// ParseFiles reads the resources of a config set in the daemon's
// resources_dir format: each file a YAML stream (JSON is YAML) whose
// documents are each one C3 resource as it would be PUT to the local
// admin API. Empty documents are skipped, so no resources is an empty
// set. Every resource is checked against its C3 schema (selected by
// `kind`), unknown keys refused at any depth outside EngineConfig `spec`;
// `origin` is dropped (C3: a sent value is ignored; C10: a bundle
// resource carries none); a kind and name may appear once among all
// files. Numbers keep the text they were written with (see scalar). The
// result is sorted by kind, then name. A failure is an *Errors listing
// every problem found, or a plain error for the size limits.
func ParseFiles(files []File) ([]Resource, error) {
	total := 0
	for _, f := range files {
		total += len(f.Data)
	}
	if total > MaxSetFile {
		return nil, fmt.Errorf("the resources files are over %d MiB together", MaxSetFile>>20)
	}
	sch, err := schemas()
	if err != nil {
		return nil, fmt.Errorf("the built-in C3 schema: %w", err)
	}
	errs := &Errors{}
	var out []Resource
	where := map[string]string{} // kind \x00 name -> file:line
	size := 2                    // the brackets of the array
	for _, f := range files {
		dec := yaml.NewDecoder(bytes.NewReader(f.Data))
		for {
			var doc yaml.Node
			err := dec.Decode(&doc)
			if errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				errs.add("%s: %s", f.Name, strings.TrimPrefix(err.Error(), "yaml: "))
				break // the decoder cannot go on after a syntax error
			}
			if len(doc.Content) == 0 {
				continue
			}
			root := doc.Content[0]
			if root.Kind == yaml.ScalarNode && root.ShortTag() == "!!null" {
				continue
			}
			at := fmt.Sprintf("%s:%d", f.Name, root.Line)
			r, ok := resource(root, at, sch, errs)
			if !ok {
				continue
			}
			key := r.Kind + "\x00" + r.Name
			if first, dup := where[key]; dup {
				errs.add("%s: %s %q is also defined at %s: a kind and name appear once in a config set", at, r.Kind, r.Name, first)
				continue
			}
			where[key] = at
			size += len(r.JSON) + 1
			out = append(out, r)
		}
	}
	if len(errs.List) > 0 {
		return nil, errs
	}
	if size > MaxSetResources {
		return nil, fmt.Errorf("the resources are %d bytes as JSON, over the %d MiB bundle limit (C10), so they could never be delivered",
			size, MaxSetResources>>20)
	}
	SortResources(out)
	return out, nil
}

// resource checks one document. Problems go to errs, prefixed with the
// line of the node they concern.
func resource(root *yaml.Node, at string, sch map[string]*jsonschema.Schema, errs *Errors) (Resource, bool) {
	file := at[:strings.LastIndexByte(at, ':')]
	switch root.Kind {
	case yaml.SequenceNode:
		errs.add("%s: a list: write one resource per document, documents separated by ---", at)
		return Resource{}, false
	case yaml.MappingNode:
	default:
		errs.add("%s: not a mapping (a resource has kind, name, ...)", at)
		return Resource{}, false
	}
	c := converter{file: file, errs: errs}
	v := c.value(root)
	if c.failed {
		return Resource{}, false
	}
	obj := v.(map[string]any)
	delete(obj, "origin")
	k, _ := obj["kind"].(string)
	s, ok := sch[k]
	if !ok {
		errs.add("%s: kind %s: must be one of %s", at, quoteAny(obj["kind"]), strings.Join(kinds, ", "))
		return Resource{}, false
	}
	name, _ := obj["name"].(string)
	label := k + " " + quoteAny(obj["name"])
	if err := s.Validate(obj); err != nil {
		var ve *jsonschema.ValidationError
		if !errors.As(err, &ve) {
			errs.add("%s: %s: %v", at, label, err)
			return Resource{}, false
		}
		type leaf struct {
			line int
			msg  string
		}
		var leaves []leaf
		var walk func(e *jsonschema.ValidationError)
		walk = func(e *jsonschema.ValidationError) {
			if len(e.Causes) == 0 {
				path := e.InstanceLocation
				if ap, ok := e.ErrorKind.(*kind.AdditionalProperties); ok && len(ap.Properties) > 0 {
					path = append(append([]string(nil), path...), ap.Properties[0])
				}
				leaves = append(leaves, leaf{lineOf(root, path),
					"/" + strings.Join(e.InstanceLocation, "/") + ": " + e.ErrorKind.LocalizedString(printer)})
			}
			for _, c := range e.Causes {
				walk(c)
			}
		}
		walk(ve)
		sort.Slice(leaves, func(i, j int) bool {
			if leaves[i].line != leaves[j].line {
				return leaves[i].line < leaves[j].line
			}
			return leaves[i].msg < leaves[j].msg
		})
		for _, l := range leaves {
			errs.add("%s:%d: %s: %s", file, l.line, label, l.msg)
		}
		return Resource{}, false
	}
	j, err := Canonical(obj)
	if err != nil {
		errs.add("%s: %s: %v", at, label, err)
		return Resource{}, false
	}
	return Resource{Kind: k, Name: name, JSON: j}, true
}

// lineOf is the line of the node at a JSON pointer's segments, or of the
// deepest node on the way that exists.
func lineOf(n *yaml.Node, path []string) int {
	line := n.Line
	for _, seg := range path {
		for n.Kind == yaml.AliasNode {
			n = n.Alias
		}
		var next *yaml.Node
		switch n.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				if n.Content[i].Value == seg {
					next, line = n.Content[i+1], n.Content[i].Line
				}
			}
		case yaml.SequenceNode:
			if i, err := strconv.Atoi(seg); err == nil && i >= 0 && i < len(n.Content) {
				next = n.Content[i]
				line = next.Line
			}
		}
		if next == nil {
			return line
		}
		n = next
	}
	return line
}

// maxValues bounds the values of one resource after aliases are
// expanded, so that nested aliases cannot make a small file huge.
const maxValues = 1 << 20

// jsonNumber is the JSON number grammar (RFC 8259).
var jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// converter turns a YAML node into the values the validator and
// Canonical take: map[string]any, []any, string, bool, nil and
// json.Number.
type converter struct {
	file   string
	errs   *Errors
	values int
	failed bool
}

func (c *converter) fail(n *yaml.Node, format string, a ...any) any {
	c.failed = true
	c.errs.add("%s:%d: %s", c.file, n.Line, fmt.Sprintf(format, a...))
	return nil
}

func (c *converter) value(n *yaml.Node) any {
	if c.values++; c.values > maxValues {
		if c.values == maxValues+1 {
			return c.fail(n, "over %d values (aliases expanded)", maxValues)
		}
		return nil
	}
	switch n.Kind {
	case yaml.AliasNode:
		return c.value(n.Alias)
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			switch {
			case k.ShortTag() == "!!merge":
				c.fail(k, "merge keys (<<) are not supported: write the keys out")
				continue
			case k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str":
				c.fail(k, "a key must be a string: %s is not one (quote it, as in \"1\": ...)", nodeText(k))
				continue
			}
			if _, dup := m[k.Value]; dup {
				c.fail(k, "key %q given twice", k.Value)
				continue
			}
			m[k.Value] = c.value(n.Content[i+1])
		}
		return m
	case yaml.SequenceNode:
		l := make([]any, len(n.Content))
		for i, e := range n.Content {
			l[i] = c.value(e)
		}
		return l
	}
	return c.scalar(n)
}

// scalar converts a YAML scalar. Numbers pass through as written when
// their text is a JSON number; other integer spellings YAML accepts
// (0x1F, 0o17, 1_000, +1) become their decimal value; other floats
// (.inf, .nan, .5, 1.) are refused, since JSON has no form for the first
// two and the rest have a plain spelling.
func (c *converter) scalar(n *yaml.Node) any {
	switch n.ShortTag() {
	case "!!str", "!!timestamp": // timestamps are strings in C3
		return n.Value
	case "!!null":
		return nil
	case "!!bool":
		var b bool
		if err := n.Decode(&b); err != nil {
			return c.fail(n, "%v", err)
		}
		return b
	case "!!int":
		if jsonNumber.MatchString(n.Value) {
			return json.Number(n.Value)
		}
		var v any
		if err := n.Decode(&v); err == nil {
			switch i := v.(type) {
			case int:
				return json.Number(strconv.Itoa(i))
			case int64:
				return json.Number(strconv.FormatInt(i, 10))
			case uint64:
				return json.Number(strconv.FormatUint(i, 10))
			}
		}
		return c.fail(n, "integer %s is not representable: write it in decimal", nodeText(n))
	case "!!float":
		if jsonNumber.MatchString(n.Value) {
			return json.Number(n.Value)
		}
		return c.fail(n, "number %s has no JSON form: write it as a decimal number such as 0.5 or 1e3", nodeText(n))
	}
	return c.fail(n, "YAML tag %s is not supported", n.ShortTag())
}

// nodeText is a short quoted form of a node for messages.
func nodeText(n *yaml.Node) string {
	if n.Kind != yaml.ScalarNode {
		return "a " + map[yaml.Kind]string{yaml.MappingNode: "mapping", yaml.SequenceNode: "list", yaml.AliasNode: "alias"}[n.Kind]
	}
	v := n.Value
	if len(v) > 40 {
		v = v[:40] + "..."
	}
	return strconv.Quote(v)
}

func quoteAny(v any) string {
	if v == nil {
		return "(missing)"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

var printer = message.NewPrinter(language.English)

// nameRE is C3 Name, an RFC 1123 label.
var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidName reports whether s is a C3 Name (an RFC 1123 label), as config
// set names are.
func ValidName(s string) bool { return nameRE.MatchString(s) }
