package delivery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/c3schema"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

const contracts = "../../../dev-docs/contracts/"

func TestEmbeddedC3IsTheContract(t *testing.T) {
	spec, err := os.ReadFile(contracts + "admin-api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want, err := c3schema.Extract(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c3Schemas, want) {
		t.Fatal("internal/delivery/c3-resource-schemas.gen.json is stale: run go generate ./internal/delivery")
	}
}

func TestSelector(t *testing.T) {
	for _, tc := range []struct {
		in, err string
	}{
		{"", ""},
		{"env=prod", ""},
		{"env=prod,tier=web", ""},
		{"env=", ""},
		{"env=a=b", ""}, // the value is everything after the first =
		{"env", "not key=value"},
		{"Env=x", "snake_case"},
		{"1env=x", "snake_case"},
		{"env=a,env=b", "given twice"},
		{"env=\x01", "control"},
		{"env=" + strings.Repeat("v", 257), "over 256"},
		{"env=prod,", "not key=value"},
		{" env=prod , tier=web ", ""},
		{"env = prod", "begins or ends with white space"},
		{"env=prod ,tier=web\t", ""},
		{"env=pr od", ""},
	} {
		_, err := ParseSelector(tc.in)
		if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%q: %v, want %q", tc.in, err, tc.err)
		}
	}
	if sp, _ := ParseSelector(" env=prod , tier=web "); sp.String() != "env=prod,tier=web" {
		t.Errorf("trimmed: %s", sp)
	}
	prod, _ := ParseSelector("env=prod,tier=web")
	empty, _ := ParseSelector("")
	a, _ := ParseSelector("env=a=b")
	all := Selector{All: true}
	for _, tc := range []struct {
		s      Selector
		labels map[string]string
		want   bool
	}{
		{prod, map[string]string{"env": "prod", "tier": "web", "dc": "x"}, true},
		{prod, map[string]string{"env": "prod"}, false},
		{prod, map[string]string{"env": "prod", "tier": "db"}, false},
		{prod, nil, false},
		{empty, map[string]string{"env": "prod"}, false}, // empty selects nothing
		{empty, nil, false},
		{all, nil, true},
		{all, map[string]string{"x": "y"}, true},
		{a, map[string]string{"env": "a=b"}, true},
	} {
		if got := tc.s.Matches(tc.labels); got != tc.want {
			t.Errorf("%s matches %v: %v", tc.s, tc.labels, got)
		}
	}
	if prod.String() != "env=prod,tier=web" || empty.String() != "(none)" || all.String() != "--all" {
		t.Errorf("String: %s %s %s", prod, empty, all)
	}
	if !empty.Empty() || prod.Empty() || all.Empty() || !prod.Equal(prod) || prod.Equal(empty) || all.Equal(empty) {
		t.Error("Empty/Equal")
	}
}

var sampleSet = `# a comment
kind: Policy
name: shop
origin: file
engines:
  - {config: ml-strict, mode: block}
---
kind: Site
name: shop
policy: shop
deadline_ms: 30
---
{"kind": "EngineConfig", "name": "ml-strict", "engine": "ml",
 "spec": {"model": "sha256:` + refA + `", "nested": [{"x": "builtin:general"}], "threshold": 0.9, "big": 1e3,
          "huge": 123456789012345678901234567890, "Unknown-Keys": "the engine checks spec"}}
---
kind: Exception
name: health
site: shop
configs: [ml-strict]
match: {path: {kind: prefix, value: /health/}}
action: skip_engine
reason: "sha256:` + refB + `"
`

var (
	refA = strings.Repeat("a", 64)
	refB = strings.Repeat("b", 64)
)

func TestParseResources(t *testing.T) {
	rs, err := ParseResources([]byte(sampleSet))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rs {
		got = append(got, r.Kind+"/"+r.Name)
	}
	if strings.Join(got, " ") != "EngineConfig/ml-strict Exception/health Policy/shop Site/shop" {
		t.Fatalf("order: %v", got)
	}
	if strings.Contains(string(ResourcesJSON(rs)), "origin") {
		t.Error("origin kept")
	}
	// A resource pasted from a GET of a delivered resource: origin and
	// control_plane are dropped, so it is the same resource as without them.
	pasted, err := ParseResources([]byte("kind: Site\nname: shop\npolicy: shop\ndeadline_ms: 30\norigin: control_plane\n" +
		"control_plane: {url: 'https://cp.example', config_set: web}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if string(pasted[0].JSON) != string(rs[3].JSON) {
		t.Errorf("pasted GET output: %s", pasted[0].JSON)
	}
	if string(rs[3].JSON) != `{"deadline_ms":30,"kind":"Site","name":"shop","policy":"shop"}` {
		t.Errorf("canonical: %s", rs[3].JSON)
	}
	// Numbers as written.
	if !strings.Contains(string(rs[0].JSON), `"big":1e3,`) || !strings.Contains(string(rs[0].JSON), `"threshold":0.9`) ||
		!strings.Contains(string(rs[0].JSON), `"huge":123456789012345678901234567890,`) {
		t.Errorf("numbers: %s", rs[0].JSON)
	}
	refs, err := ArtifactRefs(rs)
	if err != nil || len(refs) != 1 || refs[0] != "sha256:"+refA {
		t.Errorf("refs (only EngineConfig spec, no builtin): %v %v", refs, err)
	}
	back, err := ResourcesFromJSON(ResourcesJSON(rs))
	if err != nil || len(back) != 4 || back[2].Kind != "Policy" || back[2].Name != "shop" || !bytes.Equal(back[2].JSON, rs[2].JSON) {
		t.Errorf("round trip: %v %v", back, err)
	}
	// The same resources in JSON, another order and key order: same bytes.
	j := `{"name":"shop","kind":"Site","policy":"shop","deadline_ms":30}
---
{"kind":"Exception","name":"health","site":"shop","configs":["ml-strict"],"match":{"path":{"value":"/health/","kind":"prefix"}},"action":"skip_engine","reason":"sha256:` + refB + `"}`
	j2 := `{"kind":"Policy","name":"shop","engines":[{"mode":"block","config":"ml-strict"}]}
---
{"kind":"EngineConfig","name":"ml-strict","engine":"ml","spec":{"threshold":0.9,"big":1e3,"nested":[{"x":"builtin:general"}],"model":"sha256:` + refA + `","huge":123456789012345678901234567890,"Unknown-Keys":"the engine checks spec"}}`
	rs2, err := ParseFiles([]File{{"a.json", []byte(j)}, {"b.json", []byte(j2)}})
	if err != nil || !bytes.Equal(ResourcesJSON(rs), ResourcesJSON(rs2)) {
		t.Errorf("JSON input: %v\n%s\n%s", err, ResourcesJSON(rs), ResourcesJSON(rs2))
	}
	for _, empty := range []string{"", "---\n", "# nothing\n", "null\n"} {
		if rs, err := ParseResources([]byte(empty)); err != nil || len(rs) != 0 {
			t.Errorf("%q: %v %v", empty, rs, err)
		}
	}
}

func TestParseResourcesRefuses(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"kind: Site\nname: a\npolicy: p\n---\nkind: Site\nname: a\npolicy: q\n", `resources:5: Site "a" is also defined at resources:1`},
		{"kind: Site\nname: a\npolicy: p\n---\nkind: Policy\nname: a\nengines: []\n", ""}, // same name, other kind
		{"kind: Site\nname: A\npolicy: p\n", `resources:2: Site "A": /name:`},
		{"kind: Site\nname: a\n", `resources:1: Site "a": /: missing property 'policy'`},
		{"kind: Site\nname: a\npolicy: p\ndeadline_ms: 0\n", "resources:4: Site \"a\": /deadline_ms: minimum"},
		{"kind: Widget\nname: a\n", `resources:1: kind "Widget": must be one of`},
		{"name: a\n", "kind (missing): must be one of"},
		{"just text\n", "resources:1: not a mapping"},
		{"- {kind: Site, name: a, policy: p}\n", "resources:1: a list: write one resource per document"},
		{"kind: Site\nkind: Site\n", `resources:2: key "kind" given twice`},
		{"kind: Exception\nname: e\nsite: s\nconfigs: [c]\nmatch: {field: {kind: header, name: x}}\naction: skip_engine\n", "Exception \"e\""},
		{"{1: 2}\n", `resources:1: a key must be a string: "1" is not one`},
		{"kind: Site\nname: a\npolicy: p\nx: {1: 2}\n", `resources:4: a key must be a string`},
		// Unknown keys, at the top and nested (C3: request bodies must not
		// contain them), with the line of the key.
		{"kind: Site\nname: a\npolcy: p\n", `resources:3: Site "a": /: additional properties 'polcy' not allowed`},
		{"kind: Policy\nname: p\nengines:\n  - config: c\n    mode: block\n    mdoe: x\n", `resources:6: Policy "p": /engines/0: additional properties 'mdoe' not allowed`},
		// Numbers and booleans the daemon would read otherwise, or not at all.
		{"kind: Policy\nname: p\nengines: []\nbody: {max_bytes: 0777}\n", `resources:4: integer "0777": write it in decimal`},
		{"kind: Policy\nname: p\nengines: []\nbody: {max_bytes: 0x1F}\n", `integer "0x1F": write it in decimal`},
		{"kind: Policy\nname: p\nengines: []\nbody: {max_bytes: 1_000}\n", `integer "1_000": write it in decimal`},
		{"kind: Policy\nname: p\nengines: []\nbody: {max_bytes: +1}\n", `integer "+1": write it in decimal`},
		{"kind: Policy\nname: p\nengines: []\nbody: {max_bytes: 1000}\n", ""},
		{"kind: Policy\nname: p\nengines: []\nblock: {status: 403.0}\n", `resources:4: number "403.0": write an integer`},
		{"kind: Policy\nname: p\nengines: []\nblock: {status: 4.03e2}\n", `number "4.03e2": write an integer`},
		{"kind: EngineConfig\nname: e\nengine: ml\nspec: {t: 403.0, l: [1e3]}\n", ""},
		{"kind: EngineConfig\nname: e\nengine: ml\nspec: {t: 0x10}\n", `integer "0x10": write it in decimal`},
		{"kind: EngineConfig\nname: e\nengine: ml\nx: {t: 1.5}\nspec: {}\n", `number "1.5": write an integer`},
		{"kind: Policy\nname: p\nengines: []\nbody: {inspect: True}\n", `resources:4: boolean "True": write true or false`},
		{"kind: Policy\nname: p\nengines: []\nbody: {inspect: true}\n", ""},
		{"kind: Site\nname: a\npolicy: p\ndeadline_ms: .inf\n", `resources:4: number ".inf": write an integer`},
		{"kind: EngineConfig\nname: e\nengine: ml\nspec: {t: .inf}\n", `resources:4: number ".inf" has no JSON form`},
		{"kind: Site\nname: a\npolicy: p\ndeadline_ms: !!binary aGk=\n", "YAML tag !!binary is not supported"},
		{"base: &b {kind: Site}\n<<: *b\n", "merge keys"},
		{"kind: Site\nname: a\npolicy: p\n---\nkind: [\n", "resources: line"},
	} {
		_, err := ParseResources([]byte(tc.in))
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want %q", tc.in, err, tc.want)
		}
	}
	// Every error is listed, across files, at most 20 and a count.
	var b0 strings.Builder
	for i := 0; i < 25; i++ {
		b0.WriteString("kind: Site\nname: s" + itoa(i) + "\n---\n")
	}
	_, err := ParseFiles([]File{{"a.yaml", []byte("kind: Site\nname: x\npolicy: p\nextra: 1\n")}, {"b.yaml", []byte(b0.String())}})
	var errs *Errors
	if !errors.As(err, &errs) || len(errs.List) != 20 || errs.Omitted != 6 || !strings.HasPrefix(errs.List[0], "a.yaml:4: Site \"x\"") ||
		!strings.HasPrefix(errs.List[1], "b.yaml:1: Site \"s0\"") || !strings.HasSuffix(err.Error(), "\nand 6 more") {
		t.Errorf("error list: %v", err)
	}
	// Aliases expand, within a bound.
	bomb := "a: &a [x, x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n" +
		"d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\ne: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\nf: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]\n" +
		"g: [*f, *f, *f, *f, *f, *f, *f, *f, *f, *f]\n"
	if _, err := ParseResources([]byte(bomb)); err == nil || !strings.Contains(err.Error(), "aliases expanded") {
		t.Errorf("alias bomb: %v", err)
	}
	if _, err := ParseResources(make([]byte, MaxSetFile+1)); err == nil || !strings.Contains(err.Error(), "over 8 MiB together") {
		t.Errorf("file limit: %v", err)
	}
	// Canonical resources over the bundle limit could never be delivered.
	big := "kind: Exception\nname: e%d\nsite: s\nconfigs: [c]\nmatch: {method: GET}\naction: skip_engine\nreason: " +
		strings.Repeat("r", 1000) + "\n---\n"
	var b strings.Builder
	for i := 0; i < MaxSetResources/1000+10; i++ {
		b.WriteString(strings.ReplaceAll(big, "%d", itoa(i)))
	}
	if _, err := ParseResources([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "over the 4 MiB bundle limit") {
		t.Errorf("set limit: %v", err)
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

// set parses YAML resources into a Set.
func set(t testing.TB, name string, version int64, sel string, yamlText string) Set {
	t.Helper()
	rs, err := ParseResources([]byte(yamlText))
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseSelector(sel)
	if err != nil {
		t.Fatal(err)
	}
	return Set{Name: name, Version: version, Selector: s, Resources: rs}
}

// bundleSchema compiles C10 Bundle with C3 for its $refs, as the server
// tests validate link messages.
func bundleSchema(t testing.TB) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	for url, path := range map[string]string{
		"file:///contracts/control-plane-link/openapi.yaml": contracts + "control-plane-link/openapi.yaml",
		"file:///contracts/admin-api/openapi.yaml":          contracts + "admin-api/openapi.yaml",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var y any
		if err := yaml.Unmarshal(raw, &y); err != nil {
			t.Fatal(err)
		}
		j, _ := json.Marshal(y)
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(j))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(url, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile("file:///contracts/control-plane-link/openapi.yaml#/components/schemas/Bundle")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validBundle(t *testing.T, sch *jsonschema.Schema, body []byte) {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("not a C10 Bundle: %v\n%s", err, body)
	}
}

func TestBuild(t *testing.T) {
	sch := bundleSchema(t)
	base := set(t, "base", 3, "env=prod", sampleSet)
	extra := set(t, "extra", 1, "tier=web", "kind: Site\nname: blog\npolicy: shop\n")
	sizes := map[string]int64{"sha256:" + refA: 80 << 20}

	none, err := Build(nil, sizes)
	if err != nil || none.State != StateNone || len(none.ConfigSets) != 0 || none.Body != nil {
		t.Fatalf("none: %+v %v", none, err)
	}

	labels := map[string]string{"env": "prod", "tier": "web"}
	r, err := Build(Selected(labels, []Set{extra, base}), sizes)
	if err != nil || r.State != StateReady {
		t.Fatalf("%+v %v", r, err)
	}
	validBundle(t, sch, r.Body)
	sum := sha256.Sum256(r.Body)
	if r.Digest != "sha256:"+hex.EncodeToString(sum[:]) || r.Size != len(r.Body) {
		t.Errorf("digest %s size %d", r.Digest, r.Size)
	}
	if len(r.ConfigSets) != 2 || r.ConfigSets[0] != (SetVersion{"base", 3}) || r.ConfigSets[1] != (SetVersion{"extra", 1}) {
		t.Errorf("config sets: %v", r.ConfigSets)
	}
	var b struct {
		Format        string `json:"format"`
		FormatVersion int    `json:"format_version"`
		Resources     []struct {
			ConfigSet string `json:"config_set"`
			Resource  struct{ Kind, Name string }
		}
		Artifacts []struct {
			Ref       string `json:"ref"`
			SizeBytes int64  `json:"size_bytes"`
		}
	}
	if err := json.Unmarshal(r.Body, &b); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, x := range b.Resources {
		order = append(order, x.ConfigSet+":"+x.Resource.Kind+"/"+x.Resource.Name)
	}
	if strings.Join(order, " ") != "base:EngineConfig/ml-strict base:Exception/health base:Policy/shop extra:Site/blog base:Site/shop" {
		t.Errorf("order: %v", order)
	}
	if len(b.Artifacts) != 1 || b.Artifacts[0].Ref != "sha256:"+refA || b.Artifacts[0].SizeBytes != 80<<20 ||
		len(r.Artifacts) != 1 {
		t.Errorf("artifacts: %+v %v", b.Artifacts, r.Artifacts)
	}
	if !bytes.HasPrefix(r.Body, []byte(`{"format":"shrike-bundle","format_version":1,"resources":[{"config_set":"base","resource":{"engine":"ml",`)) ||
		bytes.HasSuffix(r.Body, []byte("\n")) {
		t.Errorf("bytes: %s", r.Body)
	}

	// An instance selected by base alone gets another bundle.
	r2, _ := Build(Selected(map[string]string{"env": "prod"}, []Set{extra, base}), sizes)
	if r2.State != StateReady || r2.Digest == r.Digest || len(r2.ConfigSets) != 1 {
		t.Errorf("base alone: %+v", r2)
	}
	// An empty set selecting an instance gives an empty bundle (it removes
	// delivered resources, C10).
	e, _ := Build([]Set{set(t, "empty", 1, "env=prod", "")}, nil)
	if e.State != StateReady || string(e.Body) != `{"format":"shrike-bundle","format_version":1,"resources":[],"artifacts":[]}` {
		t.Errorf("empty: %+v %s", e, e.Body)
	}
	validBundle(t, sch, e.Body)

	// A referenced artifact without a size is a store bug, not a bundle.
	if _, err := Build([]Set{base}, nil); err == nil {
		t.Error("missing artifact size accepted")
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	sets := []Set{
		set(t, "a", 1, "env=prod", "kind: Site\nname: a\npolicy: p\n"),
		set(t, "b", 2, "env=prod", "kind: Policy\nname: p\nengines: []\n---\nkind: Site\nname: b\npolicy: p\n"),
		set(t, "c", 7, "env=prod", "kind: EngineConfig\nname: m\nengine: ml\nspec: {model: \"sha256:"+refA+"\", z: 1, a: 2}\n"),
	}
	sizes := map[string]int64{"sha256:" + refA: 5}
	first, err := Build(sets, sizes)
	if err != nil {
		t.Fatal(err)
	}
	// A fixed digest: a change to the encoding shows here (a new digest
	// for every instance means a fleet-wide re-offer).
	const want = "sha256:0df2c858f3c1c8e7a4d6286fb6e3c3f6fa090acb306541f56405e1032a6daab1"
	if first.Digest != want {
		t.Errorf("digest %s, want %s (body %s)", first.Digest, want, first.Body)
	}
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 50; i++ {
		shuffled := append([]Set(nil), sets...)
		rnd.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		for k := range shuffled {
			rs := append([]Resource(nil), shuffled[k].Resources...)
			rnd.Shuffle(len(rs), func(i, j int) { rs[i], rs[j] = rs[j], rs[i] })
			shuffled[k].Resources = rs
		}
		r, err := Build(shuffled, sizes)
		if err != nil || r.Digest != first.Digest || !bytes.Equal(r.Body, first.Body) {
			t.Fatalf("run %d: %s, want %s", i, r.Digest, first.Digest)
		}
	}
}

func TestBuildOverlap(t *testing.T) {
	sets := []Set{
		set(t, "b", 1, "env=prod", "kind: Site\nname: default\npolicy: p\n---\nkind: Policy\nname: p\nengines: []\n"),
		set(t, "a", 1, "env=prod", "kind: Site\nname: default\npolicy: p\n"), // identical content still overlaps
		set(t, "c", 1, "env=prod", "kind: Policy\nname: p\nengines: []\n---\nkind: Site\nname: other\npolicy: p\n"),
	}
	r, err := Build(sets, nil)
	if err != nil || r.State != StateOverlap || r.Body != nil || r.Digest != "" {
		t.Fatalf("%+v %v", r, err)
	}
	if len(r.Overlaps) != 2 ||
		r.Overlaps[0].Kind != "Policy" || r.Overlaps[0].Name != "p" || strings.Join(r.Overlaps[0].ConfigSets, ",") != "b,c" ||
		r.Overlaps[1].Kind != "Site" || r.Overlaps[1].Name != "default" || strings.Join(r.Overlaps[1].ConfigSets, ",") != "a,b" {
		t.Errorf("overlaps: %+v", r.Overlaps)
	}
	if len(r.ConfigSets) != 3 {
		t.Errorf("config sets: %v", r.ConfigSets)
	}
}

func TestBuildTooLarge(t *testing.T) {
	// Two sets, each under the limit, together over it.
	var sets []Set
	for _, name := range []string{"a", "b"} {
		var b strings.Builder
		for i := 0; i < 2200; i++ {
			b.WriteString("kind: Exception\nname: " + name + itoa(i) + "\nsite: s\nconfigs: [c]\nmatch: {method: GET}\naction: skip_engine\nreason: " +
				strings.Repeat("r", 900) + "\n---\n")
		}
		sets = append(sets, set(t, name, 1, "env=prod", b.String()))
	}
	r, err := Build(sets[:1], nil)
	if err != nil || r.State != StateReady || r.Size > MaxBundle {
		t.Fatalf("one set: %v %d %v", r.State, r.Size, err)
	}
	r, err = Build(sets, nil)
	if err != nil || r.State != StateTooLarge || r.Size <= MaxBundle || r.Body != nil || r.Digest != "" {
		t.Fatalf("two sets: %v %d %v", r.State, r.Size, err)
	}
}

func TestArtifacts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "artifacts")
	a, err := OpenArtifacts(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode: %v %v", fi.Mode(), err)
	}
	// A temporary file left by a dead put, old enough, goes at the next put.
	stale := filepath.Join(dir, ".upload-dead.tmp")
	os.WriteFile(stale, []byte("x"), 0o600)
	old := time.Now().Add(-2 * staleUpload)
	os.Chtimes(stale, old, old)
	fresh := filepath.Join(dir, ".upload-running.tmp")
	os.WriteFile(fresh, []byte("x"), 0o600)

	s, err := a.Stage(strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Ref != "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" || s.SizeBytes != 5 {
		t.Fatalf("%+v", s)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("stale upload kept")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("a running upload was removed")
	}
	// Not in place before Commit: the final name appears only by rename.
	if _, err := os.Stat(mustPath(t, a, s.Ref)); err == nil {
		t.Fatal("in place before commit")
	}
	if fi, err := os.Stat(s.tmp); err != nil || filepath.Dir(s.tmp) != dir || fi.Mode().Perm() != 0o600 {
		t.Fatalf("temporary file: %v %v", fi, err)
	}
	if err := s.Commit(); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(mustPath(t, a, s.Ref)); err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != 5 {
		t.Fatalf("committed: %v %v", fi, err)
	}
	if _, err := os.Stat(s.tmp); err == nil {
		t.Error("temporary file left")
	}
	s.Discard() // after Commit: nothing
	if _, err := os.Stat(mustPath(t, a, s.Ref)); err != nil {
		t.Fatal("Discard after Commit removed the artifact")
	}
	// The same bytes again: same ref, replaced in place.
	s2, err := a.Stage(strings.NewReader("hello"))
	if err != nil || s2.Ref != s.Ref || s2.Commit() != nil {
		t.Fatalf("again: %v", err)
	}
	if _, err := a.Stage(strings.NewReader("")); err != ErrEmptyArtifact {
		t.Errorf("empty: %v", err)
	}
	defer func(v int64) { maxArtifact = v }(maxArtifact)
	maxArtifact = 1 << 20
	if _, err := a.Stage(bytes.NewReader(make([]byte, 1<<20+1))); err == nil || !strings.Contains(err.Error(), "over 1 MiB") {
		t.Errorf("over the limit: %v", err)
	}
	if s3, err := a.Stage(bytes.NewReader(make([]byte, 1<<20))); err != nil {
		t.Errorf("at the limit: %v", err)
	} else {
		s3.Discard()
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".upload-*.tmp")); len(m) != 1 { // the fresh one
		t.Errorf("temporary files left: %v", m)
	}
	// Tombstone: moved aside, then put back or unlinked.
	file := mustPath(t, a, s.Ref)
	tomb, err := a.Tombstone(s.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("tombstoned file still in place")
	}
	if err := tomb.Restore(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("restore")
	}
	if tomb, err = a.Tombstone(s.Ref); err != nil || tomb.Unlink() != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".tombstone-*")); len(m) != 0 {
		t.Errorf("left after unlink: %v", m)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("file back after unlink")
	}
	if tomb, err = a.Tombstone(s.Ref); err != nil || tomb.Restore() != nil || tomb.Unlink() != nil {
		t.Errorf("tombstone of a missing file: %v", err)
	}
	if _, err := a.Path("sha256:../../etc/passwd"); err == nil {
		t.Error("Path took an invalid ref")
	}
	if _, err := a.Tombstone("../x"); err == nil {
		t.Error("Tombstone took an invalid ref")
	}
	var none *Tomb
	if none.Restore() != nil || none.Unlink() != nil {
		t.Error("a nil Tomb is not a no-op")
	}
}

func mustPath(t *testing.T, a *Artifacts, ref string) string {
	t.Helper()
	p, err := a.Path(ref)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestArtifactsDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "artifacts")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenArtifacts(dir); err == nil || !strings.Contains(err.Error(), "mode 0755") ||
		!strings.Contains(err.Error(), "run chmod 0700 "+dir) {
		t.Fatalf("open mode 0755: %v", err)
	}
	os.Chmod(dir, 0o700)
	// Stale tombstones from a process that died: put back when the file
	// is missing, removed when it is there; fresh ones are left alone.
	hexA, hexB, hexC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	old := time.Now().Add(-2 * staleTombstone).UnixNano()
	write := func(name string) { os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600) }
	write(".tombstone-" + itoa(int(old)) + "-" + hexA)
	write(".tombstone-" + itoa(int(old)) + "-" + hexB)
	write(hexB)
	write(".tombstone-" + itoa(int(time.Now().UnixNano())) + "-" + hexC)
	if _, err := OpenArtifacts(dir); err != nil {
		t.Fatal(err)
	}
	var names []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 3 || names[0][:11] != ".tombstone-" || !strings.HasSuffix(names[0], hexC) || names[1] != hexA || names[2] != hexB {
		t.Fatalf("after recovery: %v", names)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, hexB)); string(b) != hexB {
		t.Error("an existing file was overwritten by its tombstone")
	}
}

func TestCloseObjectsLeavesConditionsOpen(t *testing.T) {
	sub := func() map[string]any { return map[string]any{"properties": map[string]any{"a": true}} }
	doc := map[string]any{"properties": map[string]any{"x": sub()}, "not": sub(), "if": sub(), "then": sub(), "else": sub()}
	closeObjects(doc)
	if doc["additionalProperties"] != false || doc["properties"].(map[string]any)["x"].(map[string]any)["additionalProperties"] != false {
		t.Errorf("objects not closed: %v", doc)
	}
	for _, k := range []string{"not", "if", "then", "else"} {
		if _, set := doc[k].(map[string]any)["additionalProperties"]; set {
			t.Errorf("%s closed", k)
		}
	}
}
