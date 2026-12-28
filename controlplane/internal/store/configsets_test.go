package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
)

var refA = "sha256:" + strings.Repeat("a", 64)

func resources(t testing.TB, y string) []delivery.Resource {
	t.Helper()
	rs, err := delivery.ParseResources([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func selector(t testing.TB, s string) *delivery.Selector {
	t.Helper()
	sel, err := delivery.ParseSelector(s)
	if err != nil {
		t.Fatal(err)
	}
	return &sel
}

// enrolLabelled enrols an instance with labels and returns its id.
func enrolLabelled(t testing.TB, s *SQLite, name string, labels map[string]string) string {
	t.Helper()
	ctx, now := context.Background(), time.Now()
	tok := []byte("tok-" + name)
	if _, err := s.CreateToken(ctx, NewToken{Hash: tok, UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	e, err := s.Enrol(ctx, Enrolment{TokenHash: tok, SecretHash: []byte("sec-" + name), Name: name, Labels: labels,
		Version: "1", Commit: "c", Source: "192.0.2.1", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return e.InstanceID
}

func desired(t testing.TB, s *SQLite) map[string]Desired {
	t.Helper()
	list, err := s.Instances(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Desired{}
	for _, in := range list {
		out[in.Name] = in.Desired
	}
	return out
}

func bundleCount(t testing.TB, s *SQLite) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM bundles").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const siteShop = "kind: Policy\nname: shop\nengines: []\n---\nkind: Site\nname: shop\npolicy: shop\n"

func TestConfigSetVersions(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	put := func(sel *delivery.Selector, y string) (ConfigSet, bool) {
		t.Helper()
		c, changed, err := s.PutConfigSet(ctx, ConfigSetPut{Name: "prod", Selector: sel, Resources: resources(t, y), Now: now})
		if err != nil {
			t.Fatal(err)
		}
		return c, changed
	}
	c, changed := put(nil, siteShop)
	if !changed || c.Version != 1 || !c.Selector.Empty() || len(c.Resources) != 2 || c.Resources[0].Kind != "Policy" {
		t.Fatalf("create without selector: %+v %v", c, changed)
	}
	if c, changed = put(nil, siteShop); changed || c.Version != 1 {
		t.Fatalf("identical put bumped: %+v", c)
	}
	if c, changed = put(selector(t, "env=prod"), siteShop); !changed || c.Version != 2 || c.Selector.String() != "env=prod" {
		t.Fatalf("selector change: %+v", c)
	}
	// No selector on an existing set keeps it.
	if c, changed = put(nil, siteShop+"---\nkind: Site\nname: blog\npolicy: shop\n"); !changed || c.Version != 3 ||
		c.Selector.String() != "env=prod" {
		t.Fatalf("content change: %+v", c)
	}
	if c, changed = put(selector(t, "env=prod"), siteShop+"---\nkind: Site\nname: blog\npolicy: shop\n"); changed || c.Version != 3 {
		t.Fatalf("identical with the same explicit selector: %+v", c)
	}
	if c, changed = put(&delivery.Selector{All: true}, siteShop); !changed || c.Version != 4 || !c.Selector.All {
		t.Fatalf("--all: %+v", c)
	}
	// An explicit empty selector selects nothing.
	if c, changed = put(selector(t, ""), siteShop); !changed || c.Version != 5 || !c.Selector.Empty() {
		t.Fatalf("explicit empty: %+v", c)
	}
	if err := s.DeleteConfigSet(ctx, "prod", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfigSet(ctx, "prod"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted set read: %v", err)
	}
	if err := s.DeleteConfigSet(ctx, "prod", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if list, _ := s.ConfigSets(ctx); len(list) != 0 {
		t.Fatalf("list after delete: %v", list)
	}
	// Created again: versions continue, the old selector does not return.
	if c, changed = put(nil, siteShop); !changed || c.Version != 6 || !c.Selector.Empty() {
		t.Fatalf("re-created: %+v", c)
	}
}

func TestArtifactsAndReferences(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	ec := "kind: EngineConfig\nname: m\nengine: ml\nspec: {model: \"" + refA + "\"}\n"
	_, _, err = s.PutConfigSet(ctx, ConfigSetPut{Name: "a", Resources: resources(t, ec), Now: now})
	var missing *MissingArtifactsError
	if !errors.As(err, &missing) || len(missing.Refs) != 1 || missing.Refs[0] != refA {
		t.Fatalf("missing artifact: %v", err)
	}
	if _, err := s.ConfigSet(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatal("a refused put stored the set")
	}
	commits := 0
	commit := func() error { commits++; return nil }
	if created, err := s.PutArtifact(ctx, Artifact{Ref: refA, SizeBytes: 10, CreatedAt: now}, commit); err != nil || !created {
		t.Fatal(err)
	}
	if created, err := s.PutArtifact(ctx, Artifact{Ref: refA, SizeBytes: 10, CreatedAt: now}, commit); err != nil || created || commits != 2 {
		t.Fatalf("second put: %v %v %d", created, err, commits)
	}
	// A failing commit leaves no row.
	refB := "sha256:" + strings.Repeat("b", 64)
	if _, err := s.PutArtifact(ctx, Artifact{Ref: refB, SizeBytes: 1, CreatedAt: now}, func() error { return errors.New("disk") }); err == nil {
		t.Fatal("failed commit accepted")
	}
	for _, name := range []string{"a", "b"} {
		c, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: name, Resources: resources(t, ec), Now: now})
		if err != nil || len(c.Artifacts) != 1 || c.Artifacts[0] != refA {
			t.Fatalf("%s: %+v %v", name, c, err)
		}
	}
	list, err := s.Artifacts(ctx)
	if err != nil || len(list) != 1 || list[0].SizeBytes != 10 || strings.Join(list[0].ConfigSets, ",") != "a,b" {
		t.Fatalf("artifacts: %+v %v", list, err)
	}
	removed := false
	remove := func() error { removed = true; return nil }
	var inUse *ArtifactInUseError
	if err := s.DeleteArtifact(ctx, refA, remove); !errors.As(err, &inUse) || strings.Join(inUse.ConfigSets, ",") != "a,b" || removed {
		t.Fatalf("delete in use: %v %v", err, removed)
	}
	// Dropped from a by a new version, from b by deleting it.
	if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: "a", Resources: resources(t, siteShop), Now: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteArtifact(ctx, refA, remove); !errors.As(err, &inUse) || strings.Join(inUse.ConfigSets, ",") != "b" {
		t.Fatalf("delete used by b: %v", err)
	}
	if err := s.DeleteConfigSet(ctx, "b", now); err != nil {
		t.Fatal(err)
	}
	// A failing remove keeps the row.
	if err := s.DeleteArtifact(ctx, refA, func() error { return errors.New("io") }); err == nil {
		t.Fatal("failed remove accepted")
	}
	if list, _ := s.Artifacts(ctx); len(list) != 1 {
		t.Fatal("row gone after a failed remove")
	}
	if err := s.DeleteArtifact(ctx, refA, remove); err != nil || !removed {
		t.Fatalf("delete: %v %v", err, removed)
	}
	if err := s.DeleteArtifact(ctx, refA, remove); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete again: %v", err)
	}
	// The database refuses it too (foreign key), whatever the caller.
	if _, err := s.PutArtifact(ctx, Artifact{Ref: refA, SizeBytes: 10, CreatedAt: now}, commit); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: "c", Resources: resources(t, ec), Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DELETE FROM artifacts WHERE ref = ?", refA); err == nil {
		t.Fatal("the schema let a referenced artifact go")
	}
}

func TestDesiredBundles(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	web := enrolLabelled(t, s, "web-01", map[string]string{"env": "prod", "tier": "web"})
	enrolLabelled(t, s, "db-01", map[string]string{"env": "prod", "tier": "db"})
	enrolLabelled(t, s, "dev-01", map[string]string{"env": "dev"})
	if d := desired(t, s); d["web-01"].State != delivery.StateNone || len(d["web-01"].ConfigSets) != 0 {
		t.Fatalf("no sets: %+v", d)
	}
	put := func(name, sel, y string) {
		t.Helper()
		if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: name, Selector: selector(t, sel), Resources: resources(t, y), Now: now}); err != nil {
			t.Fatal(err)
		}
	}
	put("prod", "env=prod", siteShop)
	d := desired(t, s)
	if d["web-01"].State != delivery.StateReady || d["db-01"].Digest != d["web-01"].Digest || d["dev-01"].State != delivery.StateNone ||
		d["web-01"].SizeBytes == 0 || len(d["web-01"].ConfigSets) != 1 || d["web-01"].ConfigSets[0] != (delivery.SetVersion{Name: "prod", Version: 1}) {
		t.Fatalf("prod: %+v", d)
	}
	if n := bundleCount(t, s); n != 1 {
		t.Fatalf("identical bundles stored once: %d", n)
	}
	des, body, err := s.DesiredBundle(ctx, web)
	if err != nil || des.Digest != d["web-01"].Digest || len(body) != int(des.SizeBytes) || des.Artifacts == nil {
		t.Fatalf("DesiredBundle: %+v %d %v", des, len(body), err)
	}
	if _, _, err := s.DesiredBundle(ctx, "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}

	// web-only set: web-01 gets a merged bundle; a clash is a conflict.
	put("web", "tier=web", "kind: Site\nname: blog\npolicy: shop\n")
	d = desired(t, s)
	if d["web-01"].State != delivery.StateReady || d["web-01"].Digest == d["db-01"].Digest || len(d["web-01"].ConfigSets) != 2 {
		t.Fatalf("merged: %+v", d)
	}
	if n := bundleCount(t, s); n != 2 {
		t.Fatalf("bundles: %d", n)
	}
	put("web", "tier=web", "kind: Site\nname: shop\npolicy: shop\n")
	d = desired(t, s)
	if d["web-01"].State != delivery.StateConflict || d["web-01"].Digest != "" || len(d["web-01"].Conflicts) != 1 ||
		d["web-01"].Conflicts[0].Name != "shop" || strings.Join(d["web-01"].Conflicts[0].ConfigSets, ",") != "prod,web" ||
		d["db-01"].State != delivery.StateReady {
		t.Fatalf("conflict: %+v", d)
	}
	if des, body, _ := s.DesiredBundle(ctx, web); des.State != delivery.StateConflict || body != nil {
		t.Fatalf("conflict bundle: %+v", des)
	}
	if n := bundleCount(t, s); n != 1 {
		t.Fatalf("undesired bundle kept: %d", n)
	}

	// Labels from hello replace the enrolment's and move the instance.
	if err := s.LinkOpened(ctx, LinkOpen{InstanceID: web, LinkID: "1", SecretHash: []byte("sec-web-01"), Version: "1",
		Labels: map[string]string{"env": "dev"}, At: now}); err != nil {
		t.Fatal(err)
	}
	d = desired(t, s)
	if d["web-01"].State != delivery.StateNone {
		t.Fatalf("after hello labels: %+v", d["web-01"])
	}
	list, _ := s.Instances(ctx)
	for _, in := range list {
		if in.ID == web && (len(in.Labels) != 1 || in.Labels["env"] != "dev") {
			t.Fatalf("labels: %v", in.Labels)
		}
	}
	// Nil labels (over the limit in hello) keep the stored ones.
	if err := s.LinkOpened(ctx, LinkOpen{InstanceID: web, LinkID: "2", SecretHash: []byte("sec-web-01"), At: now}); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.Instances(ctx); list[0].Labels["env"] != "dev" {
		t.Fatalf("nil labels changed them: %v", list[0].Labels)
	}
	// A refused hello changes no labels.
	if err := s.LinkOpened(ctx, LinkOpen{InstanceID: web, LinkID: "0", SecretHash: []byte("sec-web-01"),
		Labels: map[string]string{"env": "prod", "tier": "web"}, At: now}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("older link: %v", err)
	}
	if d := desired(t, s); d["web-01"].State != delivery.StateNone {
		t.Fatal("a refused hello changed the desired bundle")
	}

	// --all reaches dev-01 and web-01 too; delete leaves the rest.
	put("everyone", "", "kind: Site\nname: all\npolicy: shop\n")
	if d := desired(t, s); d["dev-01"].State != delivery.StateNone {
		t.Fatal("an empty selector selected something")
	}
	if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: "everyone", Selector: &delivery.Selector{All: true},
		Resources: resources(t, "kind: Site\nname: all\npolicy: shop\n"), Now: now}); err != nil {
		t.Fatal(err)
	}
	d = desired(t, s)
	if d["dev-01"].State != delivery.StateReady || d["web-01"].State != delivery.StateReady || d["db-01"].State != delivery.StateReady ||
		len(d["db-01"].ConfigSets) != 2 {
		t.Fatalf("--all: %+v", d)
	}
	if err := s.DeleteConfigSet(ctx, "everyone", now); err != nil {
		t.Fatal(err)
	}
	d = desired(t, s)
	if d["dev-01"].State != delivery.StateNone || d["db-01"].State != delivery.StateReady || len(d["db-01"].ConfigSets) != 1 {
		t.Fatalf("after delete: %+v", d)
	}

	// A new instance gets its desired bundle at enrolment.
	enrolLabelled(t, s, "db-02", map[string]string{"env": "prod", "tier": "db"})
	if d := desired(t, s); d["db-02"].Digest != d["db-01"].Digest || d["db-02"].State != delivery.StateReady {
		t.Fatalf("enrolled: %+v", d["db-02"])
	}
}

func TestDesiredTooLarge(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	enrolLabelled(t, s, "web-01", map[string]string{"env": "prod"})
	for _, name := range []string{"a", "b"} {
		var b strings.Builder
		for i := 0; i < 2200; i++ {
			fmt.Fprintf(&b, "kind: Exception\nname: %s%d\nsite: s\nconfigs: [c]\nmatch: {method: GET}\naction: skip_engine\nreason: %s\n---\n",
				name, i, strings.Repeat("r", 900))
		}
		if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: name, Selector: selector(t, "env=prod"),
			Resources: resources(t, b.String()), Now: now}); err != nil {
			t.Fatal(err)
		}
	}
	d := desired(t, s)["web-01"]
	if d.State != delivery.StateTooLarge || d.Digest != "" || d.SizeBytes <= delivery.MaxBundle || len(d.ConfigSets) != 2 {
		t.Fatalf("%+v", d)
	}
	if n := bundleCount(t, s); n != 0 {
		t.Fatalf("a too large bundle was stored: %d", n)
	}
}

func TestMigration3KeepsInstances(t *testing.T) {
	path := t.TempDir() + "/cp.db"
	// A version 2 database with an instance, as the previous release left it.
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"0001_enrolment.sql", "0002_link.sql"} {
		body, _ := migrations.ReadFile("migrations/" + f)
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`PRAGMA user_version = 2;
		INSERT INTO instances (id, name, labels, version, build_commit, secret_sha256, created_at, enrolled_at)
		VALUES ('01JF8Z3W5V9Q4H2N6M7K8P0R1S', 'web-01', '{"env":"prod"}', '1', 'c', x'00', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v := userVersion(t, s); v != 3 {
		t.Fatalf("user_version %d", v)
	}
	d := desired(t, s)
	if d["web-01"].State != delivery.StateNone {
		t.Fatalf("migrated instance: %+v", d)
	}
	ctx := context.Background()
	if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: "prod", Selector: selector(t, "env=prod"),
		Resources: resources(t, siteShop), Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if d := desired(t, s); d["web-01"].State != delivery.StateReady {
		t.Fatalf("after a put: %+v", d)
	}
}

// BenchmarkRecomputeAll measures a config set put at the hub's cap of
// 4096 instances in 8 label groups, with 8 sets of 50 resources.
func BenchmarkRecomputeAll(b *testing.B) {
	s, err := Open(b.TempDir() + "/cp.db")
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	tx, _ := s.db.Begin()
	for i := 0; i < 4096; i++ {
		if _, err := tx.Exec(`INSERT INTO instances (id, name, labels, version, build_commit, secret_sha256, created_at, enrolled_at)
			VALUES (?, ?, ?, '1', 'c', x'00', 1, 1)`, fmt.Sprintf("I%05d", i), fmt.Sprintf("web-%d", i),
			fmt.Sprintf(`{"env":"prod","group":"g%d"}`, i%8)); err != nil {
			b.Fatal(err)
		}
	}
	tx.Commit()
	for g := 0; g < 8; g++ {
		var y strings.Builder
		for i := 0; i < 50; i++ {
			fmt.Fprintf(&y, "kind: Site\nname: s%d-%d\npolicy: shop\n---\n", g, i)
		}
		if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: fmt.Sprintf("set-%d", g), Selector: selector(b, fmt.Sprintf("group=g%d", g)),
			Resources: resources(b, y.String()), Now: now}); err != nil {
			b.Fatal(err)
		}
	}
	rs := resources(b, siteShop)
	sel := selector(b, "env=prod")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Alternate the content so that every put changes the set.
		r := rs
		if i%2 == 1 {
			r = rs[:1]
		}
		if _, _, err := s.PutConfigSet(ctx, ConfigSetPut{Name: "prod", Selector: sel, Resources: r, Now: now}); err != nil {
			b.Fatal(err)
		}
	}
}
