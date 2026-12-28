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
		Revision: func() *int64 { n := int64(9); return &n }(), Capabilities: []string{"config"},
		Delivered: &store.Delivered{Digest: old, ConfigSets: []delivery.SetVersion{{Name: "prod", Version: 1}}}}); err != nil {
		t.Fatal(err)
	}
	// A second instance, staging, never linked: offline.
	st.CreateToken(ctx, store.NewToken{Hash: []byte("t2"), UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if _, err := st.Enrol(ctx, store.Enrolment{TokenHash: []byte("t2"), SecretHash: []byte("s2"), Name: "web-02",
		Labels: map[string]string{"env": "staging"}, Source: "192.0.2.10", Now: now}); err != nil {
		t.Fatal(err)
	}
	var errs []map[string]any
	for i := 0; i < 12; i++ {
		errs = append(errs, map[string]any{"path": "/resources/0", "kind": "Site", "name": "shop", "message": "policy \x1b[31mshop is absent"})
	}
	ej, _ := json.Marshal(errs)
	rev := int64(9)
	if r, err := st.RecordOffers(ctx, []store.Offer{{InstanceID: id, LinkID: "1", OfferID: "o", Digest: digest, At: now}}); err != nil || !r[0] {
		t.Fatalf("offer: %v %v", r, err)
	}
	if ok, err := st.RecordResult(ctx, store.OfferResult{InstanceID: id, LinkID: "1", OfferID: "o", Outcome: "rejected",
		Revision: &rev, RevisionKnown: true, Errors: ej, ErrorsOmitted: 1, At: now}); err != nil || !ok {
		t.Fatalf("result: %v %v", ok, err)
	}
	st.Close()

	out, err := cmd("instance", "list")
	if err != nil || !strings.Contains(out, "SYNC") || !strings.Contains(out, short(old)) || !strings.Contains(out, "rejected 0s ago") ||
		!strings.Contains(out, "held_rejected") || !strings.Contains(out, "\nsync: 1 held_rejected, 1 offline\n") ||
		!strings.Contains(out, "desired: 2 "+short(digest)+"\n") {
		t.Fatalf("list: %s %v", out, err)
	}
	if out, err := cmd("instance", "list", "--sync", "offline"); err != nil || strings.Contains(out, "web-01") || !strings.Contains(out, "web-02") {
		t.Fatalf("list --sync offline: %s %v", out, err)
	}
	if out, err := cmd("instance", "list", "--selector", "env=prod", "--output", "json"); err != nil ||
		strings.Contains(out, "web-02") || !strings.Contains(out, `"sync": "held_rejected"`) {
		t.Fatalf("list --selector: %s %v", out, err)
	}
	if _, err := cmd("instance", "list", "--sync", "nope"); err == nil || !strings.Contains(err.Error(), "in_sync, pending") {
		t.Fatalf("list --sync nope: %v", err)
	}
	out, err = cmd("instance", "show", id)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sync:      held_rejected: it rejected " + short(digest) + " at revision 9",
		"web-01 (" + id + "): active, online", "capabilities: config", "desired:   " + short(digest) + " (prod v1)",
		"delivered: " + short(old) + " (prod v1), revision 9", "last result: rejected for " + short(digest),
		"/resources/0 (Site shop): policy ?[31mshop is absent", "... and 3 more",
		"shrike-cp instance redeliver " + id} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	if !strings.HasPrefix(out, "sync:") {
		t.Errorf("show does not start with the verdict:\n%s", out)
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
	if del["delivered"].(map[string]any)["digest"] != old || del["revision"] != 9.0 || del["sync"] != "held_rejected" ||
		len(del["last_result"].(map[string]any)["errors"].([]any)) != 12 || del["rejected"].(map[string]any)["digest"] != digest {
		t.Fatalf("show json: %s", out)
	}
	// Pause: shown by show and list; a due offer is paused, not pending.
	if out, err := cmd("delivery", "pause"); err != nil || !strings.Contains(out, "delivery paused") {
		t.Fatalf("pause: %s %v", out, err)
	}
	if out, err := cmd("delivery", "pause"); err != nil || !strings.Contains(out, "already paused") {
		t.Fatalf("pause again: %s %v", out, err)
	}
	if out, err := cmd("instance", "redeliver", id); err != nil || !strings.Contains(out, "offered again at the next tick") ||
		!strings.Contains(out, "delivery is paused") {
		t.Fatalf("redeliver: %s %v", out, err)
	}
	if out, _ := cmd("instance", "show", id); !strings.HasPrefix(out, "sync:      paused:") || !strings.Contains(out, "delivery is paused since") {
		t.Fatalf("show while paused:\n%s", out)
	}
	if out, _ := cmd("instance", "list"); !strings.Contains(out, "delivery paused since") || !strings.Contains(out, "1 paused") {
		t.Fatalf("list while paused:\n%s", out)
	}
	if out, err := cmd("delivery", "resume"); err != nil || !strings.Contains(out, "delivery resumed") {
		t.Fatalf("resume: %s %v", out, err)
	}
	if out, _ := cmd("instance", "show", id); !strings.HasPrefix(out, "sync:      pending: "+short(digest)+" is offered at the next tick") {
		t.Fatalf("show after redeliver:\n%s", out)
	}
	// Redeliver by selector and --all.
	if out, err := cmd("instance", "redeliver", "--selector", "env=staging"); err != nil || !strings.Contains(out, "1 instance(s)") {
		t.Fatalf("redeliver --selector: %s %v", out, err)
	}
	if out, err := cmd("instance", "redeliver", "--selector", "env=none"); err != nil || !strings.Contains(out, "no active instance matches") {
		t.Fatalf("redeliver --selector none: %s %v", out, err)
	}
	if out, err := cmd("instance", "redeliver", "--all"); err != nil || !strings.Contains(out, "2 instance(s)") {
		t.Fatalf("redeliver --all: %s %v", out, err)
	}
	for _, bad := range [][]string{{"instance", "redeliver"}, {"instance", "redeliver", id, "--all"},
		{"instance", "redeliver", "--all", "--selector", "a=b"}} {
		if _, err := cmd(bad...); err == nil || !strings.Contains(err.Error(), "give one of") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := cmd("instance", "show", "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); err == nil || !strings.Contains(err.Error(), "no instance") {
		t.Fatalf("show unknown: %v", err)
	}
	if _, err := cmd("instance", "redeliver", "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); err == nil || !strings.Contains(err.Error(), "no instance") {
		t.Fatalf("redeliver unknown: %v", err)
	}
}
