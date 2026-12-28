// Package c3schema extracts the C3 resource schemas that shrike-cp checks
// config set resources against (dev-docs/control-plane.md, "Config sets
// and bundles"). The extract is generated into
// internal/delivery/c3-resource-schemas.gen.json by c3gen (go generate
// ./internal/delivery); a test and scripts/check go fail when it is stale.
package c3schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Roots are the C3 resource kinds (ResourceKind): the schemas extracted,
// with every schema they reference.
var Roots = []string{"EngineConfig", "Exception", "Policy", "Site"}

const prefix = "#/components/schemas/"

// Extract reads the C3 OpenAPI document and returns the Roots schemas and
// their $ref closure as {"$comment", "components": {"schemas": ...}}, so
// that the references keep their paths. Indented JSON with sorted keys and
// a trailing newline: the same contract always gives the same bytes.
func Extract(openapiYAML []byte) ([]byte, error) {
	var doc struct {
		Components struct {
			Schemas map[string]any `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(openapiYAML, &doc); err != nil {
		return nil, err
	}
	all := doc.Components.Schemas
	out := map[string]any{}
	todo := append([]string(nil), Roots...)
	for len(todo) > 0 {
		name := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if _, done := out[name]; done {
			continue
		}
		s, ok := all[name]
		if !ok {
			return nil, fmt.Errorf("schema %s is referenced but not defined", name)
		}
		out[name] = s
		var refs []string
		collect(s, &refs)
		for _, r := range refs {
			n, ok := strings.CutPrefix(r, prefix)
			if !ok {
				return nil, fmt.Errorf("schema %s: $ref %s is not a component schema", name, r)
			}
			todo = append(todo, n)
		}
	}
	names := make([]string, 0, len(out))
	for n := range out {
		names = append(names, n)
	}
	sort.Strings(names)
	v := map[string]any{
		"$comment": "Generated from dev-docs/contracts/admin-api/openapi.yaml by internal/c3schema/c3gen " +
			"(go generate ./internal/delivery): the schemas " + strings.Join(names, ", ") + ". Do not edit.",
		"components": map[string]any{"schemas": out},
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func collect(v any, refs *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if s, ok := e.(string); ok && k == "$ref" {
				*refs = append(*refs, s)
				continue
			}
			collect(e, refs)
		}
	case []any:
		for _, e := range t {
			collect(e, refs)
		}
	}
}
