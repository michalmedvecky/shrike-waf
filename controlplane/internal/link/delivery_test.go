package link

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

func TestWantOffer(t *testing.T) {
	now := time.Now()
	r := func(n int64) *int64 { return &n }
	ready := store.Desired{State: delivery.StateReady, Digest: "X"}
	st := func(d store.Desired, del store.Delivery) store.DeliveryState {
		return store.DeliveryState{Desired: d, Delivery: del}
	}
	for name, c := range map[string]struct {
		st        store.DeliveryState
		out       *offer
		delivered string
		revision  *int64
		want      bool
	}{
		"differs":                       {st(ready, store.Delivery{}), nil, "D", r(3), true},
		"held already":                  {st(ready, store.Delivery{}), nil, "X", r(3), false},
		"none":                          {st(store.Desired{State: delivery.StateNone}, store.Delivery{}), nil, "", nil, false},
		"overlap":                       {st(store.Desired{State: delivery.StateOverlap}, store.Delivery{}), nil, "", nil, false},
		"too large":                     {st(store.Desired{State: delivery.StateTooLarge}, store.Delivery{}), nil, "", nil, false},
		"outstanding same":              {st(ready, store.Delivery{}), &offer{digest: "X"}, "D", r(3), false},
		"outstanding other: supersede":  {st(ready, store.Delivery{}), &offer{digest: "Y"}, "D", r(3), true},
		"back to delivered: supersede":  {st(ready, store.Delivery{}), &offer{digest: "Y"}, "X", r(3), true},
		"rejected at this revision":     {st(ready, store.Delivery{Rejected: &store.Rejection{Digest: "X", Revision: r(3)}}), nil, "D", r(3), false},
		"rejected at another revision":  {st(ready, store.Delivery{Rejected: &store.Rejection{Digest: "X", Revision: r(2)}}), nil, "D", r(3), true},
		"rejected at none, still none":  {st(ready, store.Delivery{Rejected: &store.Rejection{Digest: "X"}}), nil, "", nil, false},
		"rejected at none, now one":     {st(ready, store.Delivery{Rejected: &store.Rejection{Digest: "X"}}), nil, "", r(1), true},
		"rejected another digest":       {st(ready, store.Delivery{Rejected: &store.Rejection{Digest: "Y", Revision: r(3)}}), nil, "D", r(3), true},
		"failed, backoff running":       {st(ready, store.Delivery{Failed: &store.Failure{Digest: "X", RetryAt: now.Add(time.Second)}}), nil, "D", r(3), false},
		"failed, backoff over":          {st(ready, store.Delivery{Failed: &store.Failure{Digest: "X", RetryAt: now}}), nil, "D", r(3), true},
		"failed another digest":         {st(ready, store.Delivery{Failed: &store.Failure{Digest: "Y", RetryAt: now.Add(time.Hour)}}), nil, "D", r(3), true},
		"outstanding, desired rejected": {st(ready, store.Delivery{Rejected: &store.Rejection{Digest: "X", Revision: r(3)}}), &offer{digest: "Y"}, "D", r(3), false},
	} {
		if got := wantOffer(c.st, c.out, c.delivered, c.revision, now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestParseResult(t *testing.T) {
	r, err := parseResult(json.RawMessage(`{"outcome":"activated","revision":10,"replaced":[{"kind":"Site","name":"default"}],"x":1}`))
	if err != nil || r.outcome != "activated" || *r.revision != 10 || len(r.replaced) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err = parseResult(json.RawMessage(`{"outcome":"exploded","revision":null}`)); err != nil || r.outcome != "failed" || r.revision != nil {
		t.Fatalf("unknown outcome: %+v %v", r, err)
	}
	var errs []string
	for i := 0; i < 105; i++ {
		errs = append(errs, `{"path":"/resources/0","message":"bad\u001b[2J`+strings.Repeat("x", 600)+`","kind":"Site"}`)
	}
	r, err = parseResult(json.RawMessage(`{"outcome":"rejected","revision":9,"errors_omitted":7,"errors":[` + strings.Join(errs, ",") + `]}`))
	if err != nil || len(r.errors) != 100 || r.omitted != 12 || len(r.errors[0].Message) > maxPeerString ||
		strings.Contains(r.errors[0].Message, "\x1b") || *r.errors[0].Kind != "Site" {
		t.Fatalf("capped: %d %d %v", len(r.errors), r.omitted, err)
	}
	for _, bad := range []string{`{}`, `{"outcome":"activated"}`, `{"outcome":1,"revision":1}`, `{"outcome":"activated","revision":"9"}`,
		`{"outcome":"activated","revision":1.5}`, `{"outcome":"rejected","revision":1,"errors":{}}`} {
		if _, err := parseResult(json.RawMessage(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestHelloDelivery(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	rev, del, err := helloDelivery(helloBody{Revision: json.RawMessage(`3`),
		Delivery: json.RawMessage(`{"digest":"` + d + `","config_sets":[{"name":"prod","version":2}]}`)})
	if err != nil || *rev != 3 || del.Digest != d || del.ConfigSets[0].Version != 2 {
		t.Fatalf("%v %+v %v", rev, del, err)
	}
	if rev, del, err = helloDelivery(helloBody{Revision: json.RawMessage(`null`), Delivery: json.RawMessage(`null`)}); err != nil || rev != nil || del != nil {
		t.Fatalf("nulls: %v %v %v", rev, del, err)
	}
	for _, bad := range []string{`{"digest":"sha256:x","config_sets":[]}`, `{"digest":"` + d + `"}`, `[]`, `"x"`} {
		if _, _, err := helloDelivery(helloBody{Revision: json.RawMessage(`1`), Delivery: json.RawMessage(bad)}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
