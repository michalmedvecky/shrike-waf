package link

import (
	"encoding/json"
	"strings"
	"testing"
)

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
	// Malformed or missing: read as null, with an error to log; the
	// other field still counts.
	for _, bad := range []string{`{"digest":"sha256:x","config_sets":[]}`, `{"digest":"` + d + `"}`, `[]`, `"x"`, ``} {
		rev, del, err := helloDelivery(helloBody{Revision: json.RawMessage(`1`), Delivery: json.RawMessage(bad)})
		if err == nil || del != nil || rev == nil || *rev != 1 {
			t.Errorf("%q: %v %v %v", bad, rev, del, err)
		}
	}
	rev, del, err = helloDelivery(helloBody{Revision: json.RawMessage(`"x"`),
		Delivery: json.RawMessage(`{"digest":"` + d + `","config_sets":[]}`)})
	if err == nil || rev != nil || del == nil {
		t.Errorf("bad revision: %v %v %v", rev, del, err)
	}
	// At most 100 config sets are kept.
	sets := strings.Repeat(`{"name":"s","version":1},`, 150)
	_, del, _ = helloDelivery(helloBody{Revision: json.RawMessage(`1`),
		Delivery: json.RawMessage(`{"digest":"` + d + `","config_sets":[` + strings.TrimSuffix(sets, ",") + `]}`)})
	if len(del.ConfigSets) != maxItems {
		t.Errorf("config sets kept: %d", len(del.ConfigSets))
	}
}

func TestParseResultCapsReplaced(t *testing.T) {
	items := strings.TrimSuffix(strings.Repeat(`{"kind":"Site","name":"a"},`, 150), ",")
	r, err := parseResult(json.RawMessage(`{"outcome":"activated","revision":1,"replaced":[` + items + `]}`))
	if err != nil || len(r.replaced) != maxItems {
		t.Fatalf("%d %v", len(r.replaced), err)
	}
}
