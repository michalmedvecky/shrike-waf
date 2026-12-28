package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// instanceJSON is one instance in --output json of instance list and
// instance show.
func instanceJSON(in store.Instance, paused *time.Time, now time.Time) map[string]any {
	v := map[string]any{"id": in.ID, "name": in.Name, "labels": in.Labels, "version": in.Version,
		"commit": in.Commit, "created_at": stamp(in.CreatedAt), "enrolled_at": stamp(in.EnrolledAt),
		"revoked_at": stampOrNil(in.RevokedAt), "last_source": in.LastSource,
		"online": in.Online(now), "link_source": nil, "last_contact_at": stampOrNil(in.LastContactAt),
		"last_status_at": stampOrNil(in.LastStatusAt), "clock_offset_ms": nil, "conflict": nil,
		"capabilities": in.Capabilities, "desired": desiredJSON(in.Desired),
		"delivery": deliveryJSON(in.Delivery, syncOf(in, paused, now))}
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
func deliveryJSON(d store.Delivery, sync store.Sync) map[string]any {
	v := map[string]any{"sync": sync, "delivered": nil, "revision": d.Revision, "offer": nil, "last_result": nil,
		"rejected": nil, "failed": nil, "redeliver_at": stampOrNil(d.RedeliverAt)}
	if d.Delivered != nil {
		v["delivered"] = map[string]any{"digest": d.Delivered.Digest, "config_sets": d.Delivered.ConfigSets}
	}
	if d.Offer != nil {
		v["offer"] = map[string]any{"digest": d.Offer.Digest, "offered_at": stamp(d.Offer.At),
			"deadline": stamp(d.Offer.Deadline)}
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

// syncOf is the instance's sync verdict as the CLI sees it: linked when
// online, the capabilities of its latest hello.
func syncOf(in store.Instance, paused *time.Time, now time.Time) store.Sync {
	v, _ := store.SyncOf(store.SyncInput{Desired: in.Desired, Delivery: in.Delivery,
		Linked: in.RevokedAt == nil && in.Online(now), Config: slices.Contains(in.Capabilities, "config"),
		Paused: paused != nil, Now: now})
	return v
}

// syncText is the reason for a verdict and the next action, for
// instance show.
func syncText(in store.Instance, v store.Sync, paused *time.Time, now time.Time) string {
	d, del := in.Desired, in.Delivery
	redeliver := "shrike-cp instance redeliver " + in.ID
	switch v {
	case store.SyncInSync:
		return fmt.Sprintf("it reported the desired bundle %s; nothing to do", short(d.Digest))
	case store.SyncPending:
		if o := del.Offer; o != nil && o.Digest == d.Digest && del.RedeliverAt == nil {
			return fmt.Sprintf("%s offered %s, waiting for its result; it fails if none comes by %s",
				short(o.Digest), ago(o.At, now), stamp(o.Deadline))
		}
		return fmt.Sprintf("%s is offered at the next tick (within 10 s; later while %d offers are outstanding fleet-wide)",
			short(d.Digest), maxOutstanding)
	case store.SyncHeldRejected:
		return fmt.Sprintf("it rejected %s at revision %s (see last result): offered again once its revision changes, "+
			"or fix the config set, or now with %s", short(d.Digest), revText(del.Revision), redeliver)
	case store.SyncHeldFailed:
		return fmt.Sprintf("%s failed %d time(s) in a row (see last result): offered again at %s, or now with %s",
			short(d.Digest), del.Failed.Count, stamp(del.Failed.RetryAt), redeliver)
	case store.SyncPaused:
		return fmt.Sprintf("%s is due, but delivery is paused since %s: shrike-cp delivery resume", short(d.Digest), stamp(*paused))
	case store.SyncOffline:
		return fmt.Sprintf("not linked: %s is offered when it links (check shriked on the host)", short(d.Digest))
	case store.SyncUnsupported:
		return fmt.Sprintf("its shriked (version %s) does not announce config delivery: upgrade shriked", dash(in.Version))
	case store.SyncOverlap, store.SyncTooLarge:
		return "no bundle can be made (see below); it keeps its current configuration"
	}
	return "no config set selects it; it keeps its current configuration"
}

// maxOutstanding is the link's fleet-wide cap on outstanding offers,
// as instance show explains it (internal/link).
const maxOutstanding = 64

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
	ctx := context.Background()
	inst, err := st.Instance(ctx, rest[0])
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no instance %s (see shrike-cp instance list)", rest[0])
	} else if err != nil {
		return err
	}
	paused, err := st.DeliveryPaused(ctx)
	if err != nil {
		return err
	}
	in := &inst
	now := time.Now()
	if c.json() {
		return printJSON(out, instanceJSON(*in, paused, now))
	}
	v := syncOf(*in, paused, now)
	fmt.Fprintf(out, "sync:      %s: %s\n", v, syncText(*in, v, paused, now))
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
	if in.Capabilities != nil {
		fmt.Fprintf(out, "capabilities: %s\n", dash(strings.Join(in.Capabilities, ", ")))
	}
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
		fmt.Fprintf(out, "offered:   %s at %s, no result yet (fails at %s)\n", short(del.Offer.Digest), stamp(del.Offer.At),
			stamp(del.Offer.Deadline))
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
	if paused != nil {
		fmt.Fprintf(out, "\ndelivery is paused since %s: no new offers to any instance; resume with shrike-cp delivery resume.\n",
			stamp(*paused))
	}
	printDeliveryNotes(out, []store.Instance{*in})
	if cf := in.Conflict; cf != nil {
		fmt.Fprintf(out, "\nin conflict since %s: two hosts use its credential: %s (%s) and %s (%s); see shrike-cp instance list.\n",
			stamp(cf.At), dash(cf.Names[0]), dash(cf.Sources[0]), dash(cf.Names[1]), dash(cf.Sources[1]))
	}
	return nil
}

// instanceRedeliver asks for the desired bundle to be offered once more
// (C10 rule 6: operator action), to one instance, every instance, or
// those a selector matches. The serving process offers at its next tick.
func instanceRedeliver(args []string, out io.Writer) error {
	c := newCmd("instance redeliver", false)
	all := c.fs.Bool("all", false, "every active instance")
	var sel *delivery.Selector
	c.value("selector", "key=value,...", func(v string) error {
		s, err := delivery.ParseSelector(v)
		if err == nil && s.Empty() {
			err = errors.New("give at least one key=value")
		}
		sel = &s
		return err
	})
	rest, err := c.parse(args, "[the instance ID]")
	if err != nil {
		return err
	}
	given := len(rest)
	if *all {
		given++
	}
	if sel != nil {
		given++
	}
	if given != 1 {
		return usageErr(c.name, "give one of: an instance ID, --all, --selector key=value,...")
	}
	st, err := c.openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	ids := rest
	if len(rest) == 0 {
		instances, err := st.Instances(ctx)
		if err != nil {
			return err
		}
		for _, in := range instances {
			if in.RevokedAt == nil && (*all || sel.Matches(in.Labels)) {
				ids = append(ids, in.ID)
			}
		}
	}
	err = st.Redeliver(ctx, ids, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no instance %s (see shrike-cp instance list)", rest[0])
	} else if err != nil {
		return err
	}
	switch {
	case len(rest) == 1:
		fmt.Fprintf(out, "instance %s: its desired bundle is offered again at the next tick (within 10 s) while it is linked\n", rest[0])
	case len(ids) == 0:
		fmt.Fprintln(out, "no active instance matches")
	default:
		fmt.Fprintf(out, "%d instance(s): their desired bundles are offered again from the next tick (within 10 s; "+
			"%d outstanding offers at a time) while they are linked\n", len(ids), maxOutstanding)
	}
	if p, err := st.DeliveryPaused(ctx); err == nil && p != nil {
		fmt.Fprintf(out, "delivery is paused since %s: nothing is offered until shrike-cp delivery resume\n", stamp(*p))
	}
	return nil
}

// deliveryPause stores the pause (or its end); the serving process reads
// it at every tick.
func deliveryPause(args []string, out io.Writer, pause bool) error {
	name := "delivery resume"
	if pause {
		name = "delivery pause"
	}
	_, st, _, err := open(name, false, args)
	if err != nil {
		return err
	}
	defer st.Close()
	changed, err := st.SetDeliveryPaused(context.Background(), pause, time.Now())
	switch {
	case err != nil:
		return err
	case pause && changed:
		fmt.Fprintln(out, "delivery paused: no new offers from the next tick (within 10 s); outstanding offers finish. "+
			"Resume with shrike-cp delivery resume")
	case pause:
		fmt.Fprintln(out, "delivery was already paused")
	case changed:
		fmt.Fprintln(out, "delivery resumed: due offers go out from the next tick (within 10 s)")
	default:
		fmt.Fprintln(out, "delivery was not paused")
	}
	return nil
}
