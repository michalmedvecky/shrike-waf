package store

import (
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
)

// Sync is an instance's sync verdict: one word for where its delivery
// stands, computed in one place (SyncOf) for the offer decision, instance
// list and instance show (dev-docs/control-plane.md, "Sync verdict").
type Sync string

// Sync verdicts, in the order SyncOf checks them.
const (
	// SyncNone: no config set selects it; it keeps what it has.
	SyncNone Sync = "none"
	// SyncOverlap, SyncTooLarge: its config sets cannot make a bundle;
	// it keeps what it has until they are fixed.
	SyncOverlap  Sync = "not_possible_overlap"
	SyncTooLarge Sync = "not_possible_too_large"
	// SyncInSync: it reported the desired bundle and nothing is
	// outstanding.
	SyncInSync Sync = "in_sync"
	// SyncOffline: not linked; offered when it links.
	SyncOffline Sync = "offline"
	// SyncUnsupported: linked, but its daemon did not announce config.
	SyncUnsupported Sync = "unsupported"
	// SyncHeldRejected: it rejected the desired bundle at its current
	// revision (C10 rule 6).
	SyncHeldRejected Sync = "held_rejected"
	// SyncHeldFailed: the desired bundle failed; offered again at the
	// end of the backoff.
	SyncHeldFailed Sync = "held_failed"
	// SyncPaused: an offer is due, but delivery is paused.
	SyncPaused Sync = "paused"
	// SyncPending: the desired bundle is offered and its result is
	// awaited, or it is offered at the next tick (possibly a later one,
	// over the fleet-wide cap of outstanding offers).
	SyncPending Sync = "pending"
)

// Syncs lists every verdict, in the order instance list counts them.
var Syncs = []Sync{SyncInSync, SyncPending, SyncHeldRejected, SyncHeldFailed, SyncPaused, SyncOffline,
	SyncUnsupported, SyncOverlap, SyncTooLarge, SyncNone}

// SyncInput is what a verdict depends on.
type SyncInput struct {
	Desired  Desired
	Delivery Delivery
	Linked   bool // the instance has an open link
	Config   bool // its daemon announced the config capability
	Paused   bool // delivery is paused
	Now      time.Time
}

// SyncOf is the instance's verdict, and whether the next tick offers it
// the desired bundle (only ever with SyncPending). A pending redeliver
// overrides in_sync, an outstanding offer of the same digest and the
// holds, but not pause.
func SyncOf(in SyncInput) (Sync, bool) {
	d, del := in.Desired, in.Delivery
	switch d.State {
	case delivery.StateOverlap:
		return SyncOverlap, false
	case delivery.StateTooLarge:
		return SyncTooLarge, false
	case delivery.StateReady:
	default:
		return SyncNone, false
	}
	redeliver := del.RedeliverAt != nil
	if !redeliver && del.Offer == nil && del.Delivered != nil && del.Delivered.Digest == d.Digest {
		return SyncInSync, false
	}
	switch {
	case !in.Linked:
		return SyncOffline, false
	case !in.Config:
		return SyncUnsupported, false
	case !redeliver && del.Offer != nil && del.Offer.Digest == d.Digest:
		return SyncPending, false
	}
	if r := del.Rejected; !redeliver && r != nil && r.Digest == d.Digest && sameRevision(r.Revision, del.Revision) {
		return SyncHeldRejected, false
	}
	if f := del.Failed; !redeliver && f != nil && f.Digest == d.Digest && in.Now.Before(f.RetryAt) {
		return SyncHeldFailed, false
	}
	if in.Paused {
		return SyncPaused, false
	}
	return SyncPending, true
}

func sameRevision(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
