package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
)

// DeliveryStore is the state of delivery over the link (C10
// "Configuration delivery", dev-docs/control-plane.md "Delivery over the
// link"): what each instance reported holding, the offer in flight, the
// last config_result and what holds back the next offer. The link
// (internal/link) decides; the store keeps what must survive a restart
// and what the CLI and the bundle cleanup must see.
type DeliveryStore interface {
	// DeliveryStates reads, in one query, the desired bundle and the
	// delivery state of each instance id. Unknown ids are absent.
	DeliveryStates(ctx context.Context, instanceIDs []string) (map[string]DeliveryState, error)
	// RecordOffer records an offer about to be sent. It fails with
	// ErrNotFound, changing nothing, when the bundle is no longer stored
	// (the desired bundle changed since it was read) or the link is no
	// longer the instance's open link. It replaces an outstanding offer.
	RecordOffer(ctx context.Context, o Offer) error
	// RecordResult records the config_result of the outstanding offer.
	RecordResult(ctx context.Context, r OfferResult) error
	// Redeliver forgets a rejection and a failure backoff, so that the
	// desired bundle is offered again. It reports whether either was
	// held; ErrNotFound for an unknown instance.
	Redeliver(ctx context.Context, instanceID string) (bool, error)
	// ScopedBundle is the body of a bundle in the instance's scope (C10
	// rule 2: its outstanding offer or its delivered bundle), or
	// ErrNotFound.
	ScopedBundle(ctx context.Context, instanceID, digest string) ([]byte, error)
	// ScopedArtifact is an artifact a bundle in the instance's scope
	// references, or ErrNotFound.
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
// count-th failure in a row: 1 min, doubling, at most 1 h.
func RetryAfter(count int) time.Duration {
	d := RetryFirst
	for i := 1; i < count && d < RetryMax; i++ {
		d *= 2
	}
	return min(d, RetryMax)
}

// Delivery is what the control plane knows of an instance's delivery.
type Delivery struct {
	Delivered  *Delivered // nil: none reported
	Revision   *int64     // nil: none active, or not known yet
	Offer      *OfferRef  // the outstanding offer
	LastResult *LastResult
	Rejected   *Rejection // holds back re-offering its digest (C10 rule 6)
	Failed     *Failure   // holds back re-offering its digest until RetryAt
}

// Delivered is the bundle an instance reported active (C10 Delivery).
type Delivered struct {
	Digest     string
	ConfigSets []delivery.SetVersion
}

// OfferRef is an outstanding offer.
type OfferRef struct {
	Digest string
	At     time.Time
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

// Offer is a config_offer sent over a link.
type Offer struct {
	InstanceID, LinkID string
	OfferID            string // the envelope id
	Digest             string
	At                 time.Time
}

// OfferResult is a config_result for an offer. Errors are at most 100
// items, their strings already clipped (internal/link).
type OfferResult struct {
	InstanceID    string
	OfferID       string
	Digest        string                // offered
	ConfigSets    []delivery.SetVersion // of the offer
	Outcome       string                // one of the Outcome constants
	Revision      *int64
	Errors        json.RawMessage
	ErrorsOmitted int
	Replaced      json.RawMessage
	At            time.Time
}

// deliveryCols are the instance_delivery columns scanDeliveryRow reads,
// from the table aliased e.
const deliveryCols = `e.delivered_digest, e.delivered_config_sets, e.revision, e.offer_digest, e.offered_at,
	e.result_outcome, e.result_digest, e.result_revision, e.result_errors, e.result_errors_omitted,
	e.result_replaced, e.result_at, e.rejected_digest, e.rejected_revision, e.failed_digest, e.failed_count, e.retry_at`

type deliveryRow struct {
	deliveredDigest, deliveredSets sql.NullString
	revision                       sql.NullInt64
	offerDigest                    sql.NullString
	offeredAt                      sql.NullInt64
	outcome, resultDigest          sql.NullString
	resultRevision                 sql.NullInt64
	errors                         sql.NullString
	omitted                        sql.NullInt64
	replaced                       sql.NullString
	resultAt                       sql.NullInt64
	rejectedDigest                 sql.NullString
	rejectedRevision               sql.NullInt64
	failedDigest                   sql.NullString
	failedCount, retryAt           sql.NullInt64
}

func (r *deliveryRow) dest() []any {
	return []any{&r.deliveredDigest, &r.deliveredSets, &r.revision, &r.offerDigest, &r.offeredAt,
		&r.outcome, &r.resultDigest, &r.resultRevision, &r.errors, &r.omitted, &r.replaced, &r.resultAt,
		&r.rejectedDigest, &r.rejectedRevision, &r.failedDigest, &r.failedCount, &r.retryAt}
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
	if r.offerDigest.Valid {
		d.Offer = &OfferRef{Digest: r.offerDigest.String, At: fromMS(r.offeredAt.Int64)}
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
const clearOffer = "offer_id = NULL, offer_link_id = NULL, offer_digest = NULL, offered_at = NULL"

// dropUnusedBundles deletes the bundles that no instance desires, has
// been offered or reported delivered.
func dropUnusedBundles(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM bundles
		WHERE digest NOT IN (SELECT digest FROM instance_bundles WHERE digest IS NOT NULL)
		AND digest NOT IN (SELECT offer_digest FROM instance_delivery WHERE offer_digest IS NOT NULL)
		AND digest NOT IN (SELECT delivered_digest FROM instance_delivery WHERE delivered_digest IS NOT NULL)`)
	return err
}

// RecordOffer implements DeliveryStore.
func (s *SQLite) RecordOffer(ctx context.Context, o Offer) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM instances i, bundles b WHERE i.id = ? AND i.link_id = ?
			AND b.digest = ?`, o.InstanceID, o.LinkID, o.Digest).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if err := ensureDelivery(ctx, tx, o.InstanceID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE instance_delivery SET offer_id = ?, offer_link_id = ?, offer_digest = ?,
			offered_at = ? WHERE instance_id = ?`, o.OfferID, o.LinkID, o.Digest, ms(o.At), o.InstanceID); err != nil {
			return err
		}
		return dropUnusedBundles(ctx, tx) // the offer it replaced
	})
}

// RecordResult implements DeliveryStore.
func (s *SQLite) RecordResult(ctx context.Context, r OfferResult) error {
	errs, replaced := string(r.Errors), string(r.Replaced)
	if errs == "" {
		errs = "[]"
	}
	if replaced == "" {
		replaced = "[]"
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := ensureDelivery(ctx, tx, r.InstanceID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE instance_delivery SET revision = ?, result_outcome = ?, result_digest = ?,
			result_revision = ?, result_errors = ?, result_errors_omitted = ?, result_replaced = ?, result_at = ?
			WHERE instance_id = ?`, r.Revision, r.Outcome, r.Digest, r.Revision, errs, r.ErrorsOmitted, replaced,
			ms(r.At), r.InstanceID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE instance_delivery SET "+clearOffer+
			" WHERE instance_id = ? AND offer_id = ?", r.InstanceID, r.OfferID); err != nil {
			return err
		}
		switch r.Outcome {
		case OutcomeActivated, OutcomeUnchanged:
			sets, _ := json.Marshal(nonNilSets(r.ConfigSets))
			_, err = tx.ExecContext(ctx, `UPDATE instance_delivery SET delivered_digest = ?, delivered_config_sets = ?,
				rejected_digest = CASE WHEN rejected_digest = ? THEN NULL ELSE rejected_digest END,
				rejected_revision = CASE WHEN rejected_digest = ? THEN NULL ELSE rejected_revision END,
				failed_digest = NULL, failed_count = NULL, retry_at = NULL WHERE instance_id = ?`,
				r.Digest, string(sets), r.Digest, r.Digest, r.InstanceID)
		case OutcomeRejected:
			_, err = tx.ExecContext(ctx, `UPDATE instance_delivery SET rejected_digest = ?, rejected_revision = ?,
				failed_digest = NULL, failed_count = NULL, retry_at = NULL WHERE instance_id = ?`,
				r.Digest, r.Revision, r.InstanceID)
		case OutcomeFailed:
			var prev sql.NullString
			var count sql.NullInt64
			if err := tx.QueryRowContext(ctx, "SELECT failed_digest, failed_count FROM instance_delivery WHERE instance_id = ?",
				r.InstanceID).Scan(&prev, &count); err != nil {
				return err
			}
			n := 1
			if prev.Valid && prev.String == r.Digest {
				n = int(count.Int64) + 1
			}
			_, err = tx.ExecContext(ctx, `UPDATE instance_delivery SET failed_digest = ?, failed_count = ?, retry_at = ?,
				rejected_revision = CASE WHEN rejected_digest = ? THEN NULL ELSE rejected_revision END,
				rejected_digest = CASE WHEN rejected_digest = ? THEN NULL ELSE rejected_digest END
				WHERE instance_id = ?`, r.Digest, n, ms(r.At.Add(RetryAfter(n))), r.Digest, r.Digest, r.InstanceID)
		}
		if err != nil {
			return err
		}
		return dropUnusedBundles(ctx, tx)
	})
}

func nonNilSets(s []delivery.SetVersion) []delivery.SetVersion {
	if s == nil {
		return []delivery.SetVersion{}
	}
	return s
}

// Redeliver implements DeliveryStore.
func (s *SQLite) Redeliver(ctx context.Context, instanceID string) (bool, error) {
	var held bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM instances WHERE id = ?", instanceID).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE instance_delivery SET rejected_digest = NULL, rejected_revision = NULL,
			failed_digest = NULL, failed_count = NULL, retry_at = NULL
			WHERE instance_id = ? AND (rejected_digest IS NOT NULL OR failed_digest IS NOT NULL)`, instanceID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		held = n > 0
		return err
	})
	return held, err
}

// ScopedBundle implements DeliveryStore.
func (s *SQLite) ScopedBundle(ctx context.Context, instanceID, digest string) ([]byte, error) {
	var body []byte
	err := s.db.QueryRowContext(ctx, `SELECT b.body FROM instance_delivery e JOIN bundles b ON b.digest = ?
		WHERE e.instance_id = ? AND (e.offer_digest = b.digest OR e.delivered_digest = b.digest)`,
		digest, instanceID).Scan(&body)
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
		JOIN bundles b ON b.digest = e.offer_digest OR b.digest = e.delivered_digest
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
