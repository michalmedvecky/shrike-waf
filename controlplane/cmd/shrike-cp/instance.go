package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// instanceJSON is one instance in --output json of instance list and
// instance show.
func instanceJSON(in store.Instance, now time.Time) map[string]any {
	v := map[string]any{"id": in.ID, "name": in.Name, "labels": in.Labels, "version": in.Version,
		"commit": in.Commit, "created_at": stamp(in.CreatedAt), "enrolled_at": stamp(in.EnrolledAt),
		"revoked_at": stampOrNil(in.RevokedAt), "last_source": in.LastSource,
		"online": in.Online(now), "link_source": nil, "last_contact_at": stampOrNil(in.LastContactAt),
		"last_status_at": stampOrNil(in.LastStatusAt), "clock_offset_ms": nil, "conflict": nil,
		"desired": desiredJSON(in.Desired), "delivery": deliveryJSON(in.Delivery)}
	if in.Online(now) {
		v["link_source"] = in.LinkSource
	}
	if in.ClockOffset != nil {
		v["clock_offset_ms"] = in.ClockOffset.Milliseconds()
	}
	if in.Conflict != nil {
		v["conflict"] = map[string]any{"at": stamp(in.Conflict.At), "sources": in.Conflict.Sources[:],
			"names": in.Conflict.Names[:]}
	}
	return v
}

// deliveryJSON is the delivery object of instanceJSON.
func deliveryJSON(d store.Delivery) map[string]any {
	v := map[string]any{"delivered": nil, "revision": d.Revision, "offer": nil, "last_result": nil,
		"rejected": nil, "failed": nil}
	if d.Delivered != nil {
		v["delivered"] = map[string]any{"digest": d.Delivered.Digest, "config_sets": d.Delivered.ConfigSets}
	}
	if d.Offer != nil {
		v["offer"] = map[string]any{"digest": d.Offer.Digest, "offered_at": stamp(d.Offer.At)}
	}
	if r := d.LastResult; r != nil {
		v["last_result"] = map[string]any{"outcome": r.Outcome, "digest": r.Digest, "revision": r.Revision,
			"errors": rawOr(r.Errors), "errors_omitted": r.ErrorsOmitted, "replaced": rawOr(r.Replaced), "at": stamp(r.At)}
	}
	if r := d.Rejected; r != nil {
		v["rejected"] = map[string]any{"digest": r.Digest, "revision": r.Revision}
	}
	if f := d.Failed; f != nil {
		v["failed"] = map[string]any{"digest": f.Digest, "count": f.Count, "retry_at": stamp(f.RetryAt)}
	}
	return v
}

func rawOr(b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage("[]")
	}
	return b
}

// short is a digest cut to sha256: and 12 hex digits, or "-".
func short(digest string) string {
	if len(digest) < len("sha256:")+12 {
		return dash(digest)
	}
	return digest[:len("sha256:")+12]
}

// deliveredText is the DELIVERED column.
func deliveredText(d store.Delivery) string {
	if d.Delivered == nil {
		return "-"
	}
	return short(d.Delivered.Digest)
}

// resultText is the RESULT column: the last outcome and its age, or the
// outstanding offer.
func resultText(d store.Delivery, now time.Time) string {
	switch {
	case d.Offer != nil:
		return "offered " + ago(d.Offer.At, now)
	case d.LastResult != nil:
		return d.LastResult.Outcome + " " + ago(d.LastResult.At, now)
	}
	return "-"
}

func setsText(sets []delivery.SetVersion) string {
	if len(sets) == 0 {
		return "no config sets"
	}
	parts := make([]string, len(sets))
	for i, s := range sets {
		parts[i] = peertext.Clip(s.Name, 64) + " v" + strconv.FormatInt(s.Version, 10)
	}
	return strings.Join(parts, ", ")
}

func revText(r *int64) string {
	if r == nil {
		return "none"
	}
	return strconv.FormatInt(*r, 10)
}

// maxShownErrors: instance show lists this many result errors; JSON has
// all that were kept (at most 100).
const maxShownErrors = 10

func instanceShow(args []string, out io.Writer) error {
	c, st, rest, err := open("instance show", true, args, "the instance ID")
	if err != nil {
		return err
	}
	defer st.Close()
	instances, err := st.Instances(context.Background())
	if err != nil {
		return err
	}
	var in *store.Instance
	for i := range instances {
		if instances[i].ID == rest[0] {
			in = &instances[i]
		}
	}
	if in == nil {
		return fmt.Errorf("no instance %s (see shrike-cp instance list)", rest[0])
	}
	now := time.Now()
	if c.json() {
		return printJSON(out, instanceJSON(*in, now))
	}
	state, link := "active", "offline"
	switch {
	case in.RevokedAt != nil:
		state = "revoked"
	case in.Conflict != nil:
		state = "conflict"
	}
	if in.Online(now) {
		link = "online"
	}
	contact := ""
	if in.LastContactAt != nil {
		contact = ", last contact " + ago(*in.LastContactAt, now)
	}
	fmt.Fprintf(out, "%s (%s): %s, %s%s, version %s\n", peertext.Clip(in.Name, 64), in.ID, state, link, contact, dash(in.Version))
	fmt.Fprintf(out, "labels:    %s\n", labelsText(in.Labels))
	d, del := in.Desired, in.Delivery
	desired := desiredText(d)
	if d.State == delivery.StateReady {
		desired += " (" + setsText(d.ConfigSets) + ")"
	} else if d.State == delivery.StateNone {
		desired = "none: no config set selects it"
	}
	fmt.Fprintf(out, "desired:   %s\n", desired)
	if del.Delivered != nil {
		fmt.Fprintf(out, "delivered: %s (%s), revision %s\n", short(del.Delivered.Digest), setsText(del.Delivered.ConfigSets), revText(del.Revision))
	} else {
		fmt.Fprintf(out, "delivered: none reported, revision %s\n", revText(del.Revision))
	}
	if del.Offer != nil {
		fmt.Fprintf(out, "offered:   %s at %s, no result yet\n", short(del.Offer.Digest), stamp(del.Offer.At))
	}
	if r := del.LastResult; r != nil {
		fmt.Fprintf(out, "last result: %s for %s at %s, revision %s\n", r.Outcome, short(r.Digest), stamp(r.At), revText(r.Revision))
		var errs []struct{ Path, Kind, Name, Message string }
		_ = json.Unmarshal(r.Errors, &errs)
		for i, e := range errs {
			if i == maxShownErrors {
				break
			}
			where := e.Path
			if e.Kind != "" {
				where = strings.TrimSpace(where + " (" + e.Kind + " " + e.Name + ")")
			}
			if where != "" {
				where += ": "
			}
			fmt.Fprintf(out, "  %s%s\n", peertext.Clip(where, 200), peertext.Clip(e.Message, 512))
		}
		if more := max(len(errs)-maxShownErrors, 0) + r.ErrorsOmitted; more > 0 {
			fmt.Fprintf(out, "  ... and %d more (--output json lists up to 100)\n", more)
		}
	}
	if r := del.Rejected; r != nil && r.Digest == d.Digest {
		fmt.Fprintf(out, "\n%s was rejected at revision %s: it is offered again once the instance's revision changes, "+
			"or after shrike-cp instance redeliver %s.\n", short(r.Digest), revText(r.Revision), in.ID)
	}
	if f := del.Failed; f != nil && f.Digest == d.Digest && now.Before(f.RetryAt) {
		fmt.Fprintf(out, "\n%s failed %d time(s) in a row: offered again at %s, or now with shrike-cp instance redeliver %s.\n",
			short(f.Digest), f.Count, stamp(f.RetryAt), in.ID)
	}
	printDeliveryNotes(out, []store.Instance{*in})
	if cf := in.Conflict; cf != nil {
		fmt.Fprintf(out, "\nin conflict since %s: two hosts use its credential: %s (%s) and %s (%s); see shrike-cp instance list.\n",
			stamp(cf.At), dash(cf.Names[0]), dash(cf.Sources[0]), dash(cf.Names[1]), dash(cf.Sources[1]))
	}
	return nil
}

// instanceRedeliver forgets a rejection and a failure backoff (C10 rule
// 6: operator action). The serving process notices at its next re-check.
func instanceRedeliver(args []string, out io.Writer) error {
	_, st, rest, err := open("instance redeliver", false, args, "the instance ID")
	if err != nil {
		return err
	}
	defer st.Close()
	held, err := st.Redeliver(context.Background(), rest[0])
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no instance %s (see shrike-cp instance list)", rest[0])
	} else if err != nil {
		return err
	}
	if !held {
		fmt.Fprintf(out, "nothing held back the delivery of instance %s\n", rest[0])
		return nil
	}
	fmt.Fprintf(out, "instance %s: its desired bundle is offered again within 10 s while it is linked\n", rest[0])
	return nil
}
