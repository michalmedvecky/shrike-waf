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
	var stderr bytes.Buffer
	errOut = &stderr
	t.Cleanup(func() { errOut = os.Stderr })
	cmd := func(args ...string) (string, error) {
		var out bytes.Buffer
		stderr.Reset()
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
		os.MkdirAll(filepath.Dir(p), 0o700)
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
	ids := map[string]string{}
	for i, in := range []struct {
		name   string
		labels map[string]string
	}{{"web-01", map[string]string{"env": "prod", "tier": "web"}}, {"web-02", map[string]string{"env": "prod", "tier": "web\x1b[2J"}},
		{"dev-01", map[string]string{"env": "dev"}}} {
		h := []byte{byte(i)}
		st.CreateToken(ctx, store.NewToken{Hash: h, UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
		e, err := st.Enrol(ctx, store.Enrolment{TokenHash: h, SecretHash: h, Name: in.name, Labels: in.labels, Source: "192.0.2.9", Now: now})
		if err != nil {
			t.Fatal(err)
		}
		ids[in.name] = e.InstanceID
	}
	st.Close()

	// artifact put prints only the ref on stdout, for ref=$(...).
	model := write("model.bin", "model bytes")
	v := jsonOf(cmd("artifact", "put", model, "--output", "json"))
	ref, _ := v["ref"].(string)
	if !strings.HasPrefix(ref, "sha256:") || v["size_bytes"] != 11.0 || v["created"] != true || v["name"] != "model.bin" {
		t.Fatalf("artifact put: %v", v)
	}
	if out, err := cmd("artifact", "put", model); err != nil || out != ref+"\n" || stderr.String() != ref+": already held\n" {
		t.Fatalf("artifact put again: %q %q %v", out, stderr.String(), err)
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
	out, err := cmd("configset", "put", "prod", "-f", set, "--selector", " env=prod ")
	if err != nil || !strings.Contains(out, "config set prod stored: version 1, 3 resource(s), selector env=prod, selects 2 instance(s)") {
		t.Fatalf("put: %q %v", out, err)
	}
	v = jsonOf(cmd("configset", "put", "prod", "-f", set, "--output", "json"))
	if v["changed"] != false || v["version"] != 1.0 || len(v["resources"].([]any)) != 3 || len(v["instances"].([]any)) != 2 ||
		v["selector"].(map[string]any)["labels"].(map[string]any)["env"] != "prod" ||
		v["artifacts"].([]any)[0].(map[string]any)["ref"] != ref || v["artifacts"].([]any)[0].(map[string]any)["name"] != "model.bin" ||
		len(v["etag"].(string)) != 32 {
		t.Fatalf("put again (json): %v", v)
	}
	// A new set needs --selector or --all; '' is explicit.
	empty := write("empty.yaml", "")
	if _, err := cmd("configset", "put", "empty", "-f", empty); err == nil || !strings.Contains(err.Error(), "config set empty is new: give --selector") {
		t.Fatalf("new set without selector: %v", err)
	}
	if out, err := cmd("configset", "put", "empty", "-f", empty, "--selector", ""); err != nil ||
		!strings.Contains(out, "selects 0 instance(s)") || !strings.Contains(stderr.String(), "warning: config set empty selects no instance") {
		t.Fatalf("empty set: %q %q %v", out, stderr.String(), err)
	}
	// A put that would put web-01 in an overlap is refused (web-02's tier
	// label is not exactly "web").
	web := write("web.yaml", "kind: Site\nname: shop\npolicy: shop\n")
	_, err = cmd("configset", "put", "web", "-f", web, "--selector", "tier=web")
	if err == nil || !strings.Contains(err.Error(), "configset put web: refused, nothing changed: 1 instance(s) would get no new bundle") ||
		!strings.Contains(err.Error(), "web-01 ("+ids["web-01"]+`): Site "shop" is in config sets prod, web`) {
		t.Fatalf("overlapping put: %v", err)
	}
	if _, err := cmd("configset", "show", "web"); err == nil {
		t.Fatal("a refused put created the set")
	}
	// A selector that matches no instance warns, listing labels in use.
	if _, err := cmd("configset", "put", "web", "-f", web, "--selector", "tier=cache"); err != nil ||
		!strings.Contains(stderr.String(), "warning: selector tier=cache matches no instance. Labels in use: env=prod (2), env=dev (1), tier=web (1), tier=web?[2J (1)") {
		t.Fatalf("no match: %q %v", stderr.String(), err)
	}
	// New labels from a hello cannot be refused: web-01 is in an overlap.
	st, _ = store.Open(dir + "/db/cp.db")
	if _, err := st.LinkOpened(ctx, store.LinkOpen{InstanceID: ids["web-01"], LinkID: "1", SecretHash: []byte{0},
		Labels: map[string]string{"env": "prod", "tier": "cache"}, At: now}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	out, err = cmd("instance", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DESIRED", "LABELS", "env=prod,tier=cache", "env=prod,tier=web?[2J", "overlap",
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
	if w1["state"] != "overlap" || w1["digest"] != nil || len(w1["overlaps"].([]any)) != 1 ||
		w2["state"] != "ready" || !strings.HasPrefix(w2["digest"].(string), "sha256:") || w2["size_bytes"].(float64) < 100 ||
		d1["state"] != "none" || len(d1["config_sets"].([]any)) != 0 || byName["web-01"]["labels"].(map[string]any)["tier"] != "cache" {
		t.Errorf("instance list json: %s", out)
	}
	out, err = cmd("configset", "show", "prod")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"config set prod, version 1", "selector: env=prod", "resources (3):", "  EngineConfig ml-strict",
		"artifacts (1):", ref + "  model.bin  11 bytes", "instances (2):", "overlap", w2["digest"].(string)[:19], `Site "shop" is in config sets prod, web`} {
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
	if err != nil || !strings.Contains(out, ref+"  model.bin") || !strings.Contains(out, "  prod") {
		t.Fatalf("artifact list: %q %v", out, err)
	}
	if _, err := cmd("artifact", "delete", ref); err == nil || !strings.Contains(err.Error(), "is used by config sets prod: remove it from them first") {
		t.Fatalf("delete in use: %v", err)
	}
	// Deleting web: web-01 gets prod alone.
	if out, err := cmd("configset", "delete", "web"); err != nil || !strings.Contains(out, "1 instance(s) selected by other config sets") {
		t.Fatalf("delete web: %q %v", out, err)
	}
	// Deleting prod would leave web-01 and web-02 unassigned, keeping its
	// resources: refused, naming the empty set; --keep-delivered deletes.
	_, err = cmd("configset", "delete", "prod")
	if err == nil || !strings.Contains(err.Error(), "refused, nothing changed: 2 instance(s) would be selected by no config set") ||
		!strings.Contains(err.Error(), "shrike-cp configset put prod -f /dev/null") || !strings.Contains(err.Error(), "--keep-delivered") {
		t.Fatalf("delete prod: %v", err)
	}
	if out, err := cmd("configset", "put", "prod", "-f", "/dev/null"); err != nil || !strings.Contains(out, "version 2, 0 resource(s), selector env=prod, selects 2") {
		t.Fatalf("emptied: %q %v", out, err)
	}
	if out, err := cmd("configset", "delete", "prod", "--keep-delivered"); err != nil || !strings.Contains(out, "2 instance(s) no other config set selects keep") {
		t.Fatalf("delete prod --keep-delivered: %q %v", out, err)
	}
	if _, err := cmd("configset", "show", "prod"); err == nil || !strings.Contains(err.Error(), "no config set prod") {
		t.Fatalf("show deleted: %v", err)
	}
	if out, err := cmd("artifact", "delete", ref); err != nil || out != "deleted artifact "+ref+"\n" {
		t.Fatalf("artifact delete: %q %v", out, err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "db", "artifacts", "*")); len(m) != 0 {
		t.Fatalf("artifact files left: %v", m)
	}
	if out, _ := cmd("artifact", "list", "--output", "json"); strings.TrimSpace(out) != "[]" {
		t.Fatalf("artifact list after delete: %q", out)
	}

	// A directory: *.yaml and *.yml in name order, as resources_dir.
	write("sets/b.yml", "kind: Site\nname: b\npolicy: p\n")
	write("sets/a.yaml", "kind: Site\nname: a\npolicy: p\n")
	write("sets/c.txt", "not read")
	if out, err := cmd("configset", "put", "dir", "-f", filepath.Join(dir, "sets"), "--all"); err != nil || !strings.Contains(out, "2 resource(s)") {
		t.Fatalf("directory: %q %v", out, err)
	}
	write("sets/c.yaml", "kind: Site\nname: a\npolicy: q\n")
	if _, err := cmd("configset", "put", "dir", "-f", filepath.Join(dir, "sets")); err == nil ||
		!strings.Contains(err.Error(), filepath.Join(dir, "sets", "c.yaml")+`:1: Site "a" is also defined at `+filepath.Join(dir, "sets", "a.yaml")+":1") {
		t.Fatalf("defined twice across files: %v", err)
	}

	// Refusals.
	for _, tc := range []struct {
		args  []string
		want  string
		usage bool
	}{
		{[]string{"configset", "put", "prod"}, "configset put: -f: the resources file or directory is required", true},
		{[]string{"configset", "put", "Prod", "-f", set}, `configset put: "Prod" is not a name`, true},
		{[]string{"configset", "put", "prod", "-f", set, "--all", "--selector", "a=b"}, "configset put: --all and --selector: give one", true},
		{[]string{"configset", "put", "prod", "-f", set, "--selector", "a"}, `configset put: --selector: "a" is not key=value`, true},
		{[]string{"configset", "put", "prod", "-f", set, "--selector", "a= b"}, `configset put: --selector: value " b" of a begins or ends with white space`, true},
		{[]string{"configset", "put"}, "configset put: missing the config set NAME", true},
		{[]string{"configset", "put", "prod", "-f", set, "--all"}, "artifacts not held by the control plane: " + ref + ": upload them first", false},
		{[]string{"configset", "put", "prod", "-f", write("bad.yaml", "kind: Site\nname: x\n"), "--all"},
			"configset put prod: 1 problem(s), nothing changed:\n  " + dir + `/bad.yaml:1: Site "x": /: missing property 'policy'`, false},
		{[]string{"configset", "put", "prod", "-f", write("typo.yaml", "kind: Site\nname: x\npolicy: p\nfail_mod: open\n"), "--all"},
			dir + `/typo.yaml:4: Site "x": /: additional properties 'fail_mod' not allowed`, false},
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
	// - reads stdin: resources for configset put, bytes for artifact put
	// (which then needs --name).
	stdin = strings.NewReader("kind: Site\nname: piped\npolicy: p\n")
	t.Cleanup(func() { stdin = os.Stdin })
	if out, err := cmd("configset", "put", "piped", "-f", "-", "--selector", "env=dev"); err != nil ||
		!strings.Contains(out, "config set piped stored: version 1, 1 resource(s)") {
		t.Fatalf("configset put -f -: %q %v", out, err)
	}
	stdin = strings.NewReader("kind: Site\nname: piped\npolicy: p\nextra: 1\n")
	if _, err := cmd("configset", "put", "piped", "-f", "-"); err == nil || !strings.Contains(err.Error(), "stdin:4: Site") {
		t.Errorf("configset put -f - with a problem: %v", err)
	}
	stdin = strings.NewReader("piped bytes")
	if _, err := cmd("artifact", "put", "-"); err == nil || !strings.Contains(err.Error(), "--name: required") {
		t.Errorf("artifact put - without --name: %v", err)
	}
	if _, err := cmd("artifact", "put", "-", "--name", "a/b"); err == nil || !strings.Contains(err.Error(), "not a file name") {
		t.Errorf("artifact put --name a/b: %v", err)
	}
	if v := jsonOf(cmd("artifact", "put", "-", "--name", "piped.bin", "--output", "json")); v["name"] != "piped.bin" || v["size_bytes"] != 11.0 {
		t.Errorf("artifact put -: %v", v)
	}
	if os.Geteuid() != 0 { // root reads any file
		secret := write("secret.yaml", "kind: Site\nname: x\npolicy: p\n")
		os.Chmod(secret, 0)
		if _, err := cmd("configset", "put", "piped", "-f", secret); err == nil ||
			!strings.Contains(err.Error(), "sudo -u shrike-cp shrike-cp configset put piped -f - < "+secret) {
			t.Errorf("unreadable -f: %v", err)
		}
		if _, err := cmd("artifact", "put", secret); err == nil ||
			!strings.Contains(err.Error(), "sudo -u shrike-cp shrike-cp artifact put - --name secret.yaml < "+secret) {
			t.Errorf("unreadable artifact: %v", err)
		}
	}
	if _, err := cmd("configset", "delete", "piped", "--keep-delivered"); err != nil {
		t.Fatal(err)
	}

	// --all selects every instance, dev-01 included.
	if out, err := cmd("configset", "put", "all", "-f", write("all.yaml", "kind: Site\nname: x\npolicy: p\n"), "--all"); err != nil ||
		!strings.Contains(out, "selector --all, selects 3 instance(s)") {
		t.Fatalf("--all: %q %v", out, err)
	}

	// Every command that opens the database, reads included (they create
	// -wal and -shm), refuses another user than the database's owner.
	geteuid = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	for _, args := range [][]string{{"configset", "put", "all", "-f", empty}, {"configset", "delete", "all"}, {"artifact", "put", model},
		{"artifact", "delete", ref}, {"token", "revoke", "x"}, {"instance", "clear-conflict", "x"}, {"instance", "redeliver", "x"}, {"delivery", "pause"}, {"delivery", "resume"},
		{"configset", "list"}, {"configset", "show", "all"}, {"artifact", "list"}, {"token", "list"}, {"instance", "list"},
		{"instance", "show", "x"}} {
		if _, err := cmd(args...); err == nil || !strings.Contains(err.Error(), "cp.db belongs to ") ||
			!strings.Contains(err.Error(), "Run as the service user, e.g. sudo -u ") {
			t.Errorf("%v as another user: %v", args, err)
		}
	}
}
