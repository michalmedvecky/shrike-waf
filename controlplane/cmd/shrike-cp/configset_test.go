package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

func TestConfigSetsAndArtifacts(t *testing.T) {
	dir := t.TempDir()
	cfg := dir + "/shrike-cp.yaml"
	if err := os.WriteFile(cfg, []byte("database_file: "+dir+"/db/cp.db\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append(args, "--config", cfg), &out)
		return out.String(), err
	}
	jsonOf := func(out string, err error) map[string]any {
		t.Helper()
		var v map[string]any
		if err != nil || json.Unmarshal([]byte(out), &v) != nil {
			t.Fatalf("%q %v", out, err)
		}
		return v
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Instances to select.
	st, err := store.Open(dir + "/db/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	for i, in := range []struct {
		name   string
		labels map[string]string
	}{{"web-01", map[string]string{"env": "prod", "tier": "web"}}, {"web-02", map[string]string{"env": "prod", "tier": "web\x1b[2J"}},
		{"dev-01", map[string]string{"env": "dev"}}} {
		h := []byte{byte(i)}
		st.CreateToken(ctx, store.NewToken{Hash: h, UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
		if _, err := st.Enrol(ctx, store.Enrolment{TokenHash: h, SecretHash: h, Name: in.name, Labels: in.labels,
			Source: "192.0.2.9", Now: now}); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()

	model := write("model.bin", "model bytes")
	v := jsonOf(cmd("artifact", "put", model, "--output", "json"))
	ref, _ := v["ref"].(string)
	if !strings.HasPrefix(ref, "sha256:") || v["size_bytes"] != 11.0 || v["created"] != true {
		t.Fatalf("artifact put: %v", v)
	}
	if out, err := cmd("artifact", "put", model); err != nil || out != ref+" (already held)\n" {
		t.Fatalf("artifact put again: %q %v", out, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "db", "artifacts", strings.TrimPrefix(ref, "sha256:"))); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("artifact file: %v %v", fi, err)
	}

	set := write("prod.yaml", `kind: EngineConfig
name: ml-strict
engine: ml
spec: {model: "`+ref+`"}
---
kind: Policy
name: shop
engines: [{config: ml-strict, mode: block}]
---
kind: Site
name: shop
policy: shop
`)
	out, err := cmd("configset", "put", "prod", "-f", set, "--selector", "env=prod")
	if err != nil || !strings.Contains(out, "config set prod stored: version 1, 3 resource(s), selector env=prod, selects 2 instance(s)") {
		t.Fatalf("put: %q %v", out, err)
	}
	v = jsonOf(cmd("configset", "put", "prod", "-f", set, "--output", "json"))
	if v["changed"] != false || v["version"] != 1.0 || len(v["resources"].([]any)) != 3 || len(v["instances"].([]any)) != 2 ||
		v["selector"].(map[string]any)["labels"].(map[string]any)["env"] != "prod" || v["artifacts"].([]any)[0] != ref {
		t.Fatalf("put again (json): %v", v)
	}
	if out, err := cmd("configset", "put", "empty", "-f", write("empty.yaml", "")); err != nil ||
		!strings.Contains(out, "selects 0 instance(s)") || !strings.Contains(out, "it selects no instance: give --selector") {
		t.Fatalf("empty set: %q %v", out, err)
	}
	// A clash for web-01 only: web-02's tier label is not exactly "web".
	if _, err := cmd("configset", "put", "web", "-f", write("web.yaml", "kind: Site\nname: shop\npolicy: shop\n"),
		"--selector", "tier=web"); err != nil {
		t.Fatal(err)
	}
	out, err = cmd("instance", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DESIRED", "LABELS", "env=prod,tier=web", "env=prod,tier=web?[2J", "conflict",
		"web-01 (", `gets no new bundle: Site "shop" is in config sets prod, web. It keeps its current delivery`} {
		if !strings.Contains(out, want) {
			t.Errorf("instance list lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("instance list printed an escape character from labels")
	}
	var list []map[string]any
	out, err = cmd("instance", "list", "--output", "json")
	if err != nil || json.Unmarshal([]byte(out), &list) != nil {
		t.Fatalf("%q %v", out, err)
	}
	byName := map[string]map[string]any{}
	for _, in := range list {
		byName[in["name"].(string)] = in
	}
	w1, w2, d1 := byName["web-01"]["desired"].(map[string]any), byName["web-02"]["desired"].(map[string]any), byName["dev-01"]["desired"].(map[string]any)
	if w1["state"] != "conflict" || w1["digest"] != nil || len(w1["conflicts"].([]any)) != 1 ||
		w2["state"] != "ready" || !strings.HasPrefix(w2["digest"].(string), "sha256:") || w2["size_bytes"].(float64) < 100 ||
		d1["state"] != "none" || len(d1["config_sets"].([]any)) != 0 || byName["web-01"]["labels"].(map[string]any)["tier"] != "web" {
		t.Errorf("instance list json: %s", out)
	}
	if !strings.Contains(out, w2["digest"].(string)) {
		t.Error("digest")
	}
	out, err = cmd("configset", "show", "prod")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"config set prod, version 1", "selector: env=prod", "resources (3):", "  EngineConfig ml-strict",
		"artifacts (1):", ref, "instances (2):", "conflict", w2["digest"].(string)[:19], `Site "shop" is in config sets prod, web`} {
		if !strings.Contains(out, want) {
			t.Errorf("configset show lacks %q:\n%s", want, out)
		}
	}
	out, err = cmd("configset", "list")
	if err != nil || !strings.Contains(out, "NAME") || !strings.Contains(out, "empty  1        0          0") ||
		!strings.Contains(out, "(none)") || !strings.Contains(out, "env=prod") {
		t.Fatalf("configset list: %q %v", out, err)
	}
	out, err = cmd("configset", "list", "--output", "json")
	var sets []map[string]any
	if err != nil || json.Unmarshal([]byte(out), &sets) != nil || len(sets) != 3 || sets[0]["name"] != "empty" || sets[1]["instance_count"] != 2.0 {
		t.Fatalf("configset list json: %q %v", out, err)
	}
	out, err = cmd("artifact", "list")
	if err != nil || !strings.Contains(out, ref) || !strings.Contains(out, "  prod") {
		t.Fatalf("artifact list: %q %v", out, err)
	}
	if _, err := cmd("artifact", "delete", ref); err == nil || !strings.Contains(err.Error(), "is used by config sets prod: remove it from them first") {
		t.Fatalf("delete in use: %v", err)
	}
	// Deleting web: web-01 gets prod alone. Deleting prod: web-01 and
	// web-02 are unassigned and keep what they have.
	if out, err := cmd("configset", "delete", "web"); err != nil || !strings.Contains(out, "1 instance(s) selected by other config sets") {
		t.Fatalf("delete web: %q %v", out, err)
	}
	if out, err := cmd("configset", "delete", "prod"); err != nil || !strings.Contains(out, "2 instance(s) no other config set selects keep") ||
		!strings.Contains(out, "put an empty config set") {
		t.Fatalf("delete prod: %q %v", out, err)
	}
	if _, err := cmd("configset", "show", "prod"); err == nil || !strings.Contains(err.Error(), "no config set prod") {
		t.Fatalf("show deleted: %v", err)
	}
	if out, err := cmd("artifact", "delete", ref); err != nil || out != "deleted artifact "+ref+"\n" {
		t.Fatalf("artifact delete: %q %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "db", "artifacts", strings.TrimPrefix(ref, "sha256:"))); err == nil {
		t.Fatal("artifact file kept")
	}
	if out, _ := cmd("artifact", "list", "--output", "json"); strings.TrimSpace(out) != "[]" {
		t.Fatalf("artifact list after delete: %q", out)
	}

	// Refusals.
	for _, tc := range []struct {
		args  []string
		want  string
		usage bool
	}{
		{[]string{"configset", "put", "prod"}, "configset put: -f: the resources file is required", true},
		{[]string{"configset", "put", "Prod", "-f", set}, `configset put: "Prod" is not a name`, true},
		{[]string{"configset", "put", "prod", "-f", set, "--all", "--selector", "a=b"}, "configset put: --all and --selector: give one", true},
		{[]string{"configset", "put", "prod", "-f", set, "--selector", "a"}, `configset put: --selector: "a" is not key=value`, true},
		{[]string{"configset", "put"}, "configset put: missing the config set NAME", true},
		{[]string{"configset", "put", "prod", "-f", set}, "artifacts not held by the control plane: " + ref + ": upload them first", false},
		{[]string{"configset", "put", "prod", "-f", write("bad.yaml", "kind: Site\nname: x\n")}, "resource 1: Site \"x\": /: missing property 'policy': nothing changed", false},
		{[]string{"configset", "put", "prod", "-f", dir + "/missing.yaml"}, "no such file", false},
		{[]string{"configset", "show"}, "configset show: missing the config set NAME", true},
		{[]string{"configset", "delete", "nope"}, "no config set nope", false},
		{[]string{"configset", "apply"}, `configset: unknown subcommand "apply"`, true},
		{[]string{"artifact", "delete", "builtin:general"}, "builtin artifacts are packaged with shriked", false},
		{[]string{"artifact", "delete", "sha256:abc"}, `artifact delete: "sha256:abc" is not an artifact ref`, true},
		{[]string{"artifact", "delete", "sha256:" + strings.Repeat("0", 64)}, "no artifact sha256:", false},
		{[]string{"artifact", "put", write("zero.bin", "")}, "the file is empty", false},
		{[]string{"artifact", "put"}, "artifact put: missing the FILE", true},
	} {
		_, err := cmd(tc.args...)
		var ue *usageError
		if err == nil || !strings.Contains(err.Error(), tc.want) || errors.As(err, &ue) != tc.usage {
			t.Errorf("%v: %v, want %q (usage error %v)", tc.args, err, tc.want, tc.usage)
		}
	}
	// --all selects every instance, dev-01 included.
	if out, err := cmd("configset", "put", "all", "-f", write("all.yaml", "kind: Site\nname: x\npolicy: p\n"), "--all"); err != nil ||
		!strings.Contains(out, "selector --all, selects 3 instance(s)") {
		t.Fatalf("--all: %q %v", out, err)
	}
}
