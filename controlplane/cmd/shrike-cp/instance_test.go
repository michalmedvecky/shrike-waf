package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

func TestInstanceDelivery(t *testing.T) {
	dir := t.TempDir()
	cfg := dir + "/shrike-cp.yaml"
	if err := os.WriteFile(cfg, []byte("database_file: "+dir+"/cp.db\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append(args, "--config", cfg), &out)
		return out.String(), err
	}
	st, err := store.Open(dir + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	st.CreateToken(ctx, store.NewToken{Hash: []byte("t"), UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	e, err := st.Enrol(ctx, store.Enrolment{TokenHash: []byte("t"), SecretHash: []byte("s"), Name: "web-01",
		Labels: map[string]string{"env": "prod"}, Source: "192.0.2.9", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	id := e.InstanceID
	rs, _ := delivery.ParseResources([]byte("kind: Site\nname: shop\npolicy: shop\n"))
	sel := delivery.Selector{All: true}
	if _, _, err := st.PutConfigSet(ctx, store.ConfigSetPut{Name: "prod", Selector: &sel, Resources: rs, Now: now}); err != nil {
		t.Fatal(err)
	}
	list, _ := st.Instances(ctx)
	digest := list[0].Desired.Digest
	old := "sha256:" + strings.Repeat("c", 64)
	if _, err := st.LinkOpened(ctx, store.LinkOpen{InstanceID: id, LinkID: "1", SecretHash: []byte("s"), At: now,
		Revision:  func() *int64 { n := int64(9); return &n }(),
		Delivered: &store.Delivered{Digest: old, ConfigSets: []delivery.SetVersion{{Name: "prod", Version: 1}}}}); err != nil {
		t.Fatal(err)
	}
	var errs []map[string]any
	for i := 0; i < 12; i++ {
		errs = append(errs, map[string]any{"path": "/resources/0", "kind": "Site", "name": "shop", "message": "policy \x1b[31mshop is absent"})
	}
	ej, _ := json.Marshal(errs)
	rev := int64(9)
	if err := st.RecordResult(ctx, store.OfferResult{InstanceID: id, OfferID: "o", Digest: digest, Outcome: "rejected",
		Revision: &rev, Errors: ej, ErrorsOmitted: 1, At: now}); err != nil {
		t.Fatal(err)
	}
	st.Close()

	out, err := cmd("instance", "list")
	if err != nil || !strings.Contains(out, "DELIVERED") || !strings.Contains(out, short(old)) || !strings.Contains(out, "rejected 0s ago") {
		t.Fatalf("list: %s %v", out, err)
	}
	out, err = cmd("instance", "show", id)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"web-01 (" + id + "): active, online", "desired:   " + short(digest) + " (prod v1)",
		"delivered: " + short(old) + " (prod v1), revision 9", "last result: rejected for " + short(digest),
		"/resources/0 (Site shop): policy ?[31mshop is absent", "... and 3 more", "rejected at revision 9",
		"shrike-cp instance redeliver " + id} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("show printed an escape character")
	}
	out, err = cmd("instance", "show", id, "--output", "json")
	var v map[string]any
	if err != nil || json.Unmarshal([]byte(out), &v) != nil {
		t.Fatalf("%s %v", out, err)
	}
	del := v["delivery"].(map[string]any)
	if del["delivered"].(map[string]any)["digest"] != old || del["revision"] != 9.0 ||
		len(del["last_result"].(map[string]any)["errors"].([]any)) != 12 || del["rejected"].(map[string]any)["digest"] != digest {
		t.Fatalf("show json: %s", out)
	}
	if out, err := cmd("instance", "redeliver", id); err != nil || !strings.Contains(out, "offered again within 10 s") {
		t.Fatalf("redeliver: %s %v", out, err)
	}
	if out, err := cmd("instance", "redeliver", id); err != nil || !strings.Contains(out, "nothing held back") {
		t.Fatalf("redeliver again: %s %v", out, err)
	}
	if out, _ := cmd("instance", "show", id); strings.Contains(out, "rejected at revision") {
		t.Fatalf("still held back after redeliver:\n%s", out)
	}
	if _, err := cmd("instance", "show", "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); err == nil || !strings.Contains(err.Error(), "no instance") {
		t.Fatalf("show unknown: %v", err)
	}
	if _, err := cmd("instance", "redeliver", "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); err == nil {
		t.Fatal("redeliver unknown")
	}
}
