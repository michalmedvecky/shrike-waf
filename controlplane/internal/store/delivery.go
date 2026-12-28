package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
)

// DeliveryStore is the state of delivery over the link (C10
// "Configuration delivery", dev-docs/control-plane.md "Delivery over the
// link"): what each instance reported holding, the outstanding offer,
// the last config_result and what holds back the next offer. The store
// is the authority for all of it; the link (internal/link) keeps only
// the outstanding offer's id in memory, to filter answers cheaply.
type DeliveryStore interface {
	// DeliveryStates reads, in one query, the desired bundle and the
	// delivery state of each instance id. Unknown ids are absent.
	DeliveryStates(ctx context.Context, instanceIDs []string) (map[string]DeliveryState, error)
	// RecordOffers records offers about to be sent, in one transaction,
	// and reports which were recorded. An offer is not recorded when the
	// link is no longer the instance's open link, the bundle is no longer
	// stored, or the instance's outstanding offer is no longer PrevOfferID
	// (a result or another offer came in since the state was read). Each
	// replaces the outstanding offer and clears a pending redeliver.
	RecordOffers(ctx context.Context, offers []Offer) ([]bool, error)
	// RecordResult records the result of the instance's outstanding
	// offer when it is r.OfferID over r.LinkID, and reports whether it
	// was; otherwise it changes nothing (a late answer of a superseded or
	// abandoned offer).
	RecordResult(ctx context.Context, r OfferResult) (bool, error)
	// Redeliver asks for the desired bundle of each instance to be
	// offered once more at the next tick, superseding an outstanding
	// offer, and forgets a rejection and a failure backoff. ErrNotFound,
	// changing nothing, when an id is unknown.
	Redeliver(ctx context.Context, instanceIDs []string, at time.Time) error
	// DeliveryPaused is when delivery was paused, or nil.
	DeliveryPaused(ctx context.Context) (*time.Time, error)
	// SetDeliveryPaused pauses (at now) or resumes delivery and reports
	// whether that changed anything.
	SetDeliveryPaused(ctx context.Context, paused bool, now time.Time) (bool, error)
	// BundleInScope reports whether digest is the bundle of the
	// instance's outstanding offer (C10 rule 2), without reading it.
	BundleInScope(ctx context.Context, instanceID, digest string) (bool, error)
	// ScopedBundle is the body of the instance's outstanding offer when
	// it is digest (C10 rule 2), or ErrNotFound.
	ScopedBundle(ctx context.Context, instanceID, digest string) ([]byte, error)
	// ScopedArtifact is an artifact the bundle of the instance's
	// outstanding offer references, or ErrNotFound.
	ScopedArtifact(ctx context.Context, instanceID, ref string) (Artifact, error)
}

// Outcomes of a config_result (C10 rule 4). A receiver reads an unknown
// outcome as failed.
const (
	OutcomeActivated  = "activated"
	OutcomeUnchanged  = "unchanged"
	OutcomeRejected   = "rejected"
	OutcomeFailed     = "failed"
	OutcomeSuperseded = "superseded"
)

// Re-offer after failed (C10 "Limits": 1 min to 1 h backoff).
const (
	RetryFirst = time.Minute
	RetryMax   = time.Hour
)

// RetryAfter is the wait before offering a digest again after its
// count-th failure in a row: 1 min, doubling, at most 1 h. RecordResult
// varies it by up to 20 % either way (retryJitter).
func RetryAfter(count int) time.Duration {
	d := RetryFirst
	for i := 1; i < count && d < RetryMax; i++ {
		d *= 2
	}
	return min(d, RetryMax)
}

// retryJitter varies a wait by up to 20 % either way: a fleet-wide
// failure (a control plane that served a broken artifact, a full disk
// everywhere) then does not come back as one wave of offers and fetches
// at each step of the backoff.
func retryJitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64()))
}

// Offer deadline (dev-docs/control-plane.md, "Offer timeout"): an offer
// without a result after OfferWait plus the time to fetch its bundle and
// every artifact it lists at OfferRate ends as failed.
const (
	OfferWait = 15 * time.Minute
	OfferRate = 1 << 20 // bytes per second
)

// Delivery is what the control plane knows of an instance's delivery.
type Delivery struct {
	Delivered   *Delivered // nil: none reported
	Revision    *int64     // nil: none active, or not known yet
	Offer       *OfferRef  // the outstanding offer
	LastResult  *LastResult
	Rejected    *Rejection // holds back re-offering its digest (C10 rule 6)
	Failed      *Failure   // holds back re-offering its digest until RetryAt
	RedeliverAt *time.Time // instance redeliver asked for an offer
}

// Delivered is the bundle an instance reported active (C10 Delivery).
type Delivered struct {
	Digest     string
	ConfigSets []delivery.SetVersion
}

// OfferRef is an outstanding offer.
type OfferRef struct {
	ID       string // the envelope id
	LinkID   string
	Digest   string
	At       time.Time
	Deadline time.Time // it ends as failed when no result came by then
}

// LastResult is the last config_result that answered an offer.
type LastResult struct {
	Outcome       string
	Digest        string // offered
	Revision      *int64
	Errors        json.RawMessage // JSON array of C3 ValidationError
	ErrorsOmitted int
	Replaced      json.RawMessage // JSON array of C3 Referrer
	At            time.Time
}

// Rejection is a digest rejected at a revision.
type Rejection struct {
	Digest   string
	Revision *int64
}

// Failure is a digest that failed Count times in a row.
type Failure struct {
	Digest  string
	Count   int
	RetryAt time.Time
}

// DeliveryState is an instance's desired bundle and delivery state.
type DeliveryState struct {
	Desired  Desired
	Delivery Delivery
}

// Offer is a config_offer about to be sent over a link.
type Offer struct {
	InstanceID, LinkID string
	OfferID            string // the envelope id
	PrevOfferID        string // the outstanding offer it replaces, as read; "": none
	Digest             string
	ConfigSets         []delivery.SetVersion
	At                 time.Time
}

// OfferResult is a config_result for an offer, or the end the control
// plane gives an offer (its deadline, an error answering it). Errors and
// Replaced are at most 100 items, their strings already clipped
// (internal/link).
type OfferResult struct {
	InstanceID, LinkID string
	OfferID            string
	Outcome            string // one of the Outcome constants
	// Revision is the revision active afterwards; kept as the known
	// revision only when RevisionKnown (a malformed result, a timeout
	// and an error message carry none).
	Revision      *int64
	RevisionKnown bool
	Errors        json.RawMessage
	ErrorsOmitted int
	Replaced      json.RawMessage
	At            time.Time
}

// deliveryCols are the instance_delivery columns deliveryRow reads,
// from the table aliased e.
const deliveryCols = `e.delivered_digest, e.delivered_config_sets, e.revision,
	e.offer_id, e.offer_link_id, e.offer_digest, e.offered_at, e.offer_deadline,
	e.result_outcome, e.result_digest, e.result_revision, e.result_errors, e.result_errors_omitted,
	e.result_replaced, e.result_at, e.rejected_digest, e.rejected_revision, e.failed_digest, e.failed_count, e.retry_at,
	e.redeliver_at`

type deliveryRow struct {
	deliveredDigest, deliveredSets  sql.NullString
	revision                        sql.NullInt64
	offerID, offerLink, offerDigest sql.NullString
	offeredAt, deadline             sql.NullInt64
	outcome, resultDigest           sql.NullString
	resultRevision                  sql.NullInt64
	errors                          sql.NullString
	omitted                         sql.NullInt64
	replaced                        sql.NullString
	resultAt                        sql.NullInt64
	rejectedDigest                  sql.NullString
	rejectedRevision                sql.NullInt64
	failedDigest                    sql.NullString
	failedCount, retryAt            sql.NullInt64
	redeliverAt                     sql.NullInt64
}

func (r *deliveryRow) dest() []any {
	return []any{&r.deliveredDigest, &r.deliveredSets, &r.revision,
		&r.offerID, &r.offerLink, &r.offerDigest, &r.offeredAt, &r.deadline,
		&r.outcome, &r.resultDigest, &r.resultRevision, &r.errors, &r.omitted, &r.replaced, &r.resultAt,
		&r.rejectedDigest, &r.rejectedRevision, &r.failedDigest, &r.failedCount, &r.retryAt, &r.redeliverAt}
}

func nullInt(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	n := v.Int64
	return &n
}

func (r *deliveryRow) delivery() (Delivery, error) {
	var d Delivery
	d.Revision = nullInt(r.revision)
	if r.deliveredDigest.Valid {
		d.Delivered = &Delivered{Digest: r.deliveredDigest.String, ConfigSets: []delivery.SetVersion{}}
		if r.deliveredSets.Valid {
			if err := json.Unmarshal([]byte(r.deliveredSets.String), &d.Delivered.ConfigSets); err != nil {
				return d, fmt.Errorf("delivered config sets: %w", err)
			}
		}
	}
	if r.offerID.Valid {
		d.Offer = &OfferRef{ID: r.offerID.String, LinkID: r.offerLink.String, Digest: r.offerDigest.String,
			At: fromMS(r.offeredAt.Int64), Deadline: fromMS(r.deadline.Int64)}
	}
	if r.outcome.Valid {
		d.LastResult = &LastResult{Outcome: r.outcome.String, Digest: r.resultDigest.String,
			Revision: nullInt(r.resultRevision), Errors: json.RawMessage(r.errors.String),
			ErrorsOmitted: int(r.omitted.Int64), Replaced: json.RawMessage(r.replaced.String), At: fromMS(r.resultAt.Int64)}
	}
	if r.rejectedDigest.Valid {
		d.Rejected = &Rejection{Digest: r.rejectedDigest.String, Revision: nullInt(r.rejectedRevision)}
	}
	if r.failedDigest.Valid {
		d.Failed = &Failure{Digest: r.failedDigest.String, Count: int(r.failedCount.Int64), RetryAt: fromMS(r.retryAt.Int64)}
	}
	d.RedeliverAt = fromNullMS(r.redeliverAt)
	return d, nil
}

// DeliveryStates implements DeliveryStore.
func (s *SQLite) DeliveryStates(ctx context.Context, instanceIDs []string) (map[string]DeliveryState, error) {
	out := make(map[string]DeliveryState, len(instanceIDs))
	if len(instanceIDs) == 0 {
		return out, nil
	}
	ids, err := json.Marshal(instanceIDs)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT i.id, d.state, d.digest, d.size_bytes, d.config_sets, d.overlaps, `+
		deliveryCols+` FROM instances i LEFT JOIN instance_bundles d ON d.instance_id = i.id
		LEFT JOIN instance_delivery e ON e.instance_id = i.id
		WHERE i.id IN (SELECT value FROM json_each(?))`, string(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var state, digest, sets, overlaps sql.NullString
		var size sql.NullInt64
		var r deliveryRow
		if err := rows.Scan(append([]any{&id, &state, &digest, &size, &sets, &overlaps}, r.dest()...)...); err != nil {
			return nil, err
		}
		var st DeliveryState
		if st.Desired, err = scanDesired(state, digest, size, sets, overlaps); err != nil {
			return nil, fmt.Errorf("instance %s: desired bundle: %w", id, err)
		}
		if st.Delivery, err = r.delivery(); err != nil {
			return nil, fmt.Errorf("instance %s: %w", id, err)
		}
		out[id] = st
	}
	return out, rows.Err()
}

// ensureDelivery makes sure the instance has an instance_delivery row.
func ensureDelivery(ctx context.Context, tx *sql.Tx, instanceID string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO instance_delivery (instance_id) VALUES (?) ON CONFLICT DO NOTHING", instanceID)
	return err
}

// clearOffer is the SET clause that forgets an outstanding offer.
const clearOffer = `offer_id = NULL, offer_link_id = NULL, offer_digest = NULL, offer_config_sets = NULL,
	offered_at = NULL, offer_deadline = NULL`

// dropUnusedBundles deletes the bundles that no instance desires, has
// been offered or reported delivered. It scans every bundle, so it runs
// once per batch of writes: in RecordOffers, in a config set change, in
// each tick's LinkFlush, at start; not per result or hello (an unused
// bundle waits at most one tick).
func dropUnusedBundles(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM bundles
		WHERE digest NOT IN (SELECT digest FROM instance_bundles WHERE digest IS NOT NULL)
		AND digest NOT IN (SELECT offer_digest FROM instance_delivery WHERE offer_digest IS NOT NULL)
		AND digest NOT IN (SELECT delivered_digest FROM instance_delivery WHERE delivered_digest IS NOT NULL)`)
	return err
}

// RecordOffers implements DeliveryStore. The deadline is computed from
// the stored sizes: the bundle body and every artifact it lists.
func (s *SQLite) RecordOffers(ctx context.Context, offers []Offer) ([]bool, error) {
	recorded := make([]bool, len(offers))
	if len(offers) == 0 {
		return recorded, nil
	}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		size, err := tx.PrepareContext(ctx, `SELECT length(b.body) + COALESCE((SELECT SUM(a.size_bytes)
			FROM json_each(b.artifacts) j JOIN artifacts a ON a.ref = j.value), 0)
			FROM instances i, bundles b WHERE i.id = ? AND i.link_id = ? AND b.digest = ?`)
		if err != nil {
			return err
		}
		defer size.Close()
		put, err := tx.PrepareContext(ctx, `UPDATE instance_delivery SET offer_id = ?, offer_link_id = ?, offer_digest = ?,
			offer_config_sets = ?, offered_at = ?, offer_deadline = ?, redeliver_at = NULL
			WHERE instance_id = ? AND offer_id IS ?`)
		if err != nil {
			return err
		}
		defer put.Close()
		for i, o := range offers {
			var n int64
			err := size.QueryRowContext(ctx, o.InstanceID, o.LinkID, o.Digest).Scan(&n)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			} else if err != nil {
				return err
			}
			if err := ensureDelivery(ctx, tx, o.InstanceID); err != nil {
				return err
			}
			var prev any
			if o.PrevOfferID != "" {
				prev = o.PrevOfferID
			}
			sets, _ := json.Marshal(nonNilSets(o.ConfigSets))
			deadline := o.At.Add(OfferWait + time.Duration(n)*time.Second/OfferRate)
			res, err := put.ExecContext(ctx, o.OfferID, o.LinkID, o.Digest, string(sets), ms(o.At), ms(deadline),
				o.InstanceID, prev)
			if err != nil {
				return err
			}
			c, err := res.RowsAffected()
			if err != nil {
				return err
			}
			recorded[i] = c == 1
		}
		return dropUnusedBundles(ctx, tx) // the offers they replaced
	})
	if err != nil {
		return nil, err
	}
	return recorded, nil
}

// RecordResult implements DeliveryStore.
func (s *SQLite) RecordResult(ctx context.Context, r OfferResult) (bool, error) {
	errs, replaced := string(r.Errors), string(r.Replaced)
	if errs == "" {
		errs = "[]"
	}
	if replaced == "" {
		replaced = "[]"
	}
	var recorded bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var digest string
		var sets, prevFailed sql.NullString
		var prevCount sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT offer_digest, offer_config_sets, failed_digest, failed_count
			FROM instance_delivery WHERE instance_id = ? AND offer_id = ? AND offer_link_id = ?`,
			r.InstanceID, r.OfferID, r.LinkID).Scan(&digest, &sets, &prevFailed, &prevCount)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		recorded = true
		revision := "revision"
		if r.RevisionKnown {
			revision = "?"
		}
		args := []any{r.Outcome, digest, r.Revision, errs, r.ErrorsOmitted, replaced, ms(r.At)}
		if r.RevisionKnown {
			args = append([]any{r.Revision}, args...)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE instance_delivery SET revision = `+revision+`, result_outcome = ?,
			result_digest = ?, result_revision = ?, result_errors = ?, result_errors_omitted = ?, result_replaced = ?,
			result_at = ?, `+clearOffer+` WHERE instance_id = ?`, append(args, r.InstanceID)...); err != nil {
			return err
		}
		// failed and rejected replace each other for the digest; success
		// forgets both.
		const forgetRejected = `rejected_revision = CASE WHEN rejected_digest = ? THEN NULL ELSE rejected_revision END,
			rejected_digest = CASE WHEN rejected_digest = ? THEN NULL ELSE rejected_digest END`
		switch r.Outcome {
		case OutcomeActivated, OutcomeUnchanged:
			_, err = tx.ExecContext(ctx, `UPDATE instance_delivery SET delivered_digest = ?, delivered_config_sets = ?,
				`+forgetRejected+`, failed_digest = NULL, failed_count = NULL, retry_at = NULL WHERE instance_id = ?`,
				digest, sets.String, digest, digest, r.InstanceID)
		case OutcomeRejected:
			_, err = tx.ExecContext(ctx, `UPDATE instance_delivery SET rejected_digest = ?, rejected_revision = result_revision,
				failed_digest = NULL, failed_count = NULL, retry_at = NULL WHERE instance_id = ?`, digest, r.InstanceID)
		case OutcomeFailed:
			n := 1
			if prevFailed.Valid && prevFailed.String == digest {
				n = int(prevCount.Int64) + 1
			}
			_, err = tx.ExecContext(ctx, `UPDATE instance_delivery SET failed_digest = ?, failed_count = ?, retry_at = ?,
				`+forgetRejected+` WHERE instance_id = ?`,
				digest, n, ms(r.At.Add(retryJitter(RetryAfter(n)))), digest, digest, r.InstanceID)
		}
		return err
	})
	return recorded && err == nil, err
}

func nonNilSets(s []delivery.SetVersion) []delivery.SetVersion {
	if s == nil {
		return []delivery.SetVersion{}
	}
	return s
}

// Redeliver implements DeliveryStore.
func (s *SQLite) Redeliver(ctx context.Context, instanceIDs []string, at time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range instanceIDs {
			var one int
			err := tx.QueryRowContext(ctx, "SELECT 1 FROM instances WHERE id = ?", id).Scan(&one)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
			if err := ensureDelivery(ctx, tx, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE instance_delivery SET rejected_digest = NULL, rejected_revision = NULL,
				failed_digest = NULL, failed_count = NULL, retry_at = NULL, redeliver_at = ? WHERE instance_id = ?`,
				ms(at), id); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeliveryPaused implements DeliveryStore.
func (s *SQLite) DeliveryPaused(ctx context.Context) (*time.Time, error) {
	var at sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT paused_at FROM delivery_control WHERE id = 1").Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return fromNullMS(at), err
}

// SetDeliveryPaused implements DeliveryStore.
func (s *SQLite) SetDeliveryPaused(ctx context.Context, paused bool, now time.Time) (bool, error) {
	var changed bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var at any
		where := "paused_at IS NOT NULL"
		if paused {
			at, where = ms(now), "paused_at IS NULL"
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO delivery_control (id) VALUES (1) ON CONFLICT DO NOTHING"); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "UPDATE delivery_control SET paused_at = ? WHERE id = 1 AND "+where, at)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		changed = n == 1
		return err
	})
	return changed, err
}

// BundleInScope implements DeliveryStore.
func (s *SQLite) BundleInScope(ctx context.Context, instanceID, digest string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM instance_delivery WHERE instance_id = ? AND offer_digest = ?`,
		instanceID, digest).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ScopedBundle implements DeliveryStore. The delivered digest keeps a
// bundle stored but is never in scope: C10 rule 2 serves offers only.
func (s *SQLite) ScopedBundle(ctx context.Context, instanceID, digest string) ([]byte, error) {
	var body []byte
	err := s.db.QueryRowContext(ctx, `SELECT b.body FROM instance_delivery e JOIN bundles b ON b.digest = e.offer_digest
		WHERE e.instance_id = ? AND e.offer_digest = ?`, instanceID, digest).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return body, err
}

// ScopedArtifact implements DeliveryStore.
func (s *SQLite) ScopedArtifact(ctx context.Context, instanceID, ref string) (Artifact, error) {
	var a Artifact
	var created int64
	err := s.db.QueryRowContext(ctx, `SELECT a.ref, a.size_bytes, a.created_at FROM instance_delivery e
		JOIN bundles b ON b.digest = e.offer_digest
		JOIN json_each(b.artifacts) j JOIN artifacts a ON a.ref = j.value
		WHERE e.instance_id = ? AND j.value = ? LIMIT 1`, instanceID, ref).Scan(&a.Ref, &a.SizeBytes, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Artifact{}, ErrNotFound
	} else if err != nil {
		return Artifact{}, err
	}
	a.CreatedAt = fromMS(created)
	return a, nil
}

// heldBy lists the instances whose offered or delivered bundle lists the
// artifact ref.
func heldBy(ctx context.Context, tx *sql.Tx, ref string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT e.instance_id FROM instance_delivery e
		JOIN bundles b ON b.digest = e.offer_digest OR b.digest = e.delivered_digest
		JOIN json_each(b.artifacts) j WHERE j.value = ? ORDER BY e.instance_id`, ref)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
