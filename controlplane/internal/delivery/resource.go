package delivery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
)

// Limits (C10 "Limits", dev-docs/control-plane.md "Config sets and
// bundles").
const (
	// MaxBundle is the largest bundle an instance accepts (C10).
	MaxBundle = 4 << 20
	// MaxSetResources bounds the canonical JSON of one config set's
	// resources: a set larger than a bundle could never be delivered.
	MaxSetResources = MaxBundle
	// MaxSetFile bounds the files `configset put` reads, together. YAML
	// is wordier than canonical JSON, so twice the set limit.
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

// SortResources sorts by kind, then name (byte order): the bundle order.
func SortResources(rs []Resource) {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].Kind != rs[j].Kind {
			return rs[i].Kind < rs[j].Kind
		}
		return rs[i].Name < rs[j].Name
	})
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
