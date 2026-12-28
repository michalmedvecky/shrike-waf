package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
)

// maxHelloText bounds the version and commit stored from a hello (the
// C10 schema's maxLength, which a receiver does not enforce).
const maxHelloText = 64

// HelloRecomputeWait bounds the rewrite of the desired bundle in
// LinkOpened: 2 s of the link hub's 5 s per hello. A variable for tests.
var HelloRecomputeWait = 2 * time.Second

// LinkChecks implements LinkStore: one query, the ids passed as one JSON
// array.
func (s *SQLite) LinkChecks(ctx context.Context, instanceIDs []string) (map[string]LinkCheck, error) {
	out := make(map[string]LinkCheck, len(instanceIDs))
	if len(instanceIDs) == 0 {
		return out, nil
	}
	ids, err := json.Marshal(instanceIDs)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, secret_sha256, conflict_at IS NOT NULL FROM instances
		WHERE id IN (SELECT value FROM json_each(?))`, string(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var c LinkCheck
		if err := rows.Scan(&id, &c.SecretHash, &c.Conflict); err != nil {
			return nil, err
		}
		out[id] = c
	}
	return out, rows.Err()
}

// LinkOpened implements LinkStore. Link ids compare as strings; the hub
// makes them fixed-width so that this is their order. A nil SecretHash
// matches no instance, as a revoked instance's NULL hash matches nothing.
// Labels that differ from the stored ones replace them and rewrite the
// instance's desired bundle in the same transaction, under a savepoint:
// if the rewrite fails, the link and the labels are still recorded, the
// desired bundle stays as it was until the next config set put or delete
// (which rewrites every instance's), and the result carries the error.
// The rewrite has its own budget, HelloRecomputeWait, checked between
// its steps, so that a slow rewrite rolls back only itself and leaves
// the rest of the caller's deadline for the commit; a single statement
// that outlasts the caller's deadline still fails the whole hello.
func (s *SQLite) LinkOpened(ctx context.Context, o LinkOpen) (LinkOpenResult, error) {
	var out LinkOpenResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		out = LinkOpenResult{}
		res, err := tx.ExecContext(ctx, `UPDATE instances SET link_id = ?, link_source = ?, link_opened_at = ?, last_contact_at = ?,
			version = ?, build_commit = ? WHERE id = ? AND (link_id IS NULL OR link_id < ?)
			AND secret_sha256 = ? AND conflict_at IS NULL`,
			o.LinkID, o.Source, ms(o.At), ms(o.At), peertext.Clip(o.Version, maxHelloText),
			peertext.Clip(o.Commit, maxHelloText), o.InstanceID, o.LinkID, o.SecretHash)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		if err := s.helloDelivery(ctx, tx, o); err != nil {
			return err
		}
		if o.Labels == nil {
			return nil
		}
		labels, err := json.Marshal(o.Labels) // keys sorted, as Enrol writes them
		if err != nil {
			return err
		}
		res, err = tx.ExecContext(ctx, "UPDATE instances SET labels = ? WHERE id = ? AND labels <> ?",
			string(labels), o.InstanceID, string(labels))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, "SAVEPOINT recompute"); err != nil {
			return err
		}
		budget, cancel := context.WithTimeout(ctx, HelloRecomputeWait)
		defer cancel()
		changes, err := s.recompute(ctx, tx, []string{o.InstanceID}, budget)
		if err != nil {
			out.RecomputeErr = err
			_, err = tx.ExecContext(ctx, "ROLLBACK TO recompute")
			return err
		}
		if b := blocked(changes); len(b) > 0 {
			out.Blocked = &b[0]
		}
		_, err = tx.ExecContext(ctx, "RELEASE recompute")
		return err
	})
	return out, err
}

// helloDelivery records hello's capabilities, revision and delivery and
// forgets the outstanding offer of an earlier link. A bundle that this
// leaves unused is dropped at the next LinkFlush.
func (s *SQLite) helloDelivery(ctx context.Context, tx *sql.Tx, o LinkOpen) error {
	caps, _ := json.Marshal(nonNilStrings(o.Capabilities))
	if _, err := tx.ExecContext(ctx, "UPDATE instances SET link_capabilities = ? WHERE id = ?", string(caps), o.InstanceID); err != nil {
		return err
	}
	if err := ensureDelivery(ctx, tx, o.InstanceID); err != nil {
		return err
	}
	var digest, sets any
	if o.Delivered != nil {
		b, _ := json.Marshal(nonNilSets(o.Delivered.ConfigSets))
		digest, sets = o.Delivered.Digest, string(b)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE instance_delivery SET "+clearOffer+
		", delivered_digest = ?, delivered_config_sets = ?, revision = ? WHERE instance_id = ?",
		digest, sets, o.Revision, o.InstanceID); err != nil {
		return err
	}
	return nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// LinkFlush implements LinkStore. Statuses first, so that a link's last
// status is kept when the same flush records its end. It also drops the
// bundles no longer used (once per tick, see dropUnusedBundles).
func (s *SQLite) LinkFlush(ctx context.Context, f LinkFlush) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		run := func(query string, n int, args func(i int) []any) error {
			if n == 0 {
				return nil
			}
			stmt, err := tx.PrepareContext(ctx, query)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for i := 0; i < n; i++ {
				if _, err := stmt.ExecContext(ctx, args(i)...); err != nil {
					return err
				}
			}
			return nil
		}
		err := run(`UPDATE instances SET last_status = ?, last_status_at = ?, clock_offset_ms = ?
			WHERE id = ? AND link_id = ?`, len(f.Statuses), func(i int) []any {
			st := f.Statuses[i]
			return []any{string(st.Status), ms(st.At), st.ClockOffset.Milliseconds(), st.InstanceID, st.LinkID}
		})
		if err != nil {
			return err
		}
		var revs []LinkStatus
		for _, st := range f.Statuses {
			if st.HasRevision {
				revs = append(revs, st)
			}
		}
		// A result recorded after the status holds a newer revision; the
		// link's in-memory guard misses a result that lands between the
		// status's take and this write.
		err = run(`UPDATE instance_delivery SET revision = ? WHERE instance_id = ? AND COALESCE(result_at, 0) <= ?
			AND EXISTS (SELECT 1 FROM instances WHERE id = ? AND link_id = ?)`, len(revs), func(i int) []any {
			st := revs[i]
			return []any{st.Revision, st.InstanceID, ms(st.At), st.InstanceID, st.LinkID}
		})
		if err != nil {
			return err
		}
		err = run(`UPDATE instances SET last_contact_at = MAX(COALESCE(last_contact_at, 0), ?)
			WHERE id = ? AND link_id = ?`, len(f.Contacts), func(i int) []any {
			c := f.Contacts[i]
			return []any{ms(c.At), c.InstanceID, c.LinkID}
		})
		if err != nil {
			return err
		}
		err = run(`UPDATE instances SET link_id = NULL, link_opened_at = NULL,
			last_contact_at = MAX(COALESCE(last_contact_at, 0), ?) WHERE id = ? AND link_id = ?`,
			len(f.Closed), func(i int) []any {
				c := f.Closed[i]
				return []any{ms(c.At), c.InstanceID, c.LinkID}
			})
		if err != nil {
			return err
		}
		// A link break abandons its offer (C10 rule 5).
		err = run("UPDATE instance_delivery SET "+clearOffer+" WHERE instance_id = ? AND offer_link_id = ?",
			len(f.Closed), func(i int) []any { return []any{f.Closed[i].InstanceID, f.Closed[i].LinkID} })
		if err != nil {
			return err
		}
		return dropUnusedBundles(ctx, tx)
	})
}

// SetConflict implements LinkStore.
func (s *SQLite) SetConflict(ctx context.Context, instanceID string, c Conflict) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE instances SET conflict_at = ?, conflict_source_a = ?, conflict_source_b = ?,
			conflict_name_a = ?, conflict_name_b = ?, link_id = NULL, link_opened_at = NULL WHERE id = ?`,
			ms(c.At), c.Sources[0], c.Sources[1], c.Names[0], c.Names[1], instanceID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, "UPDATE instance_delivery SET "+clearOffer+" WHERE instance_id = ?", instanceID); err != nil {
			return err
		}
		return dropUnusedBundles(ctx, tx)
	})
}

// ResetLinks implements LinkStore.
func (s *SQLite) ResetLinks(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE instances SET link_id = NULL, link_opened_at = NULL WHERE link_id IS NOT NULL"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE instance_delivery SET "+clearOffer+" WHERE offer_id IS NOT NULL"); err != nil {
			return err
		}
		return dropUnusedBundles(ctx, tx)
	})
}

// ClearConflict implements Store.
func (s *SQLite) ClearConflict(ctx context.Context, instanceID string) (bool, error) {
	var was bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var conflict sql.NullInt64
		err := tx.QueryRowContext(ctx, "SELECT conflict_at FROM instances WHERE id = ?", instanceID).Scan(&conflict)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		was = conflict.Valid
		_, err = tx.ExecContext(ctx, `UPDATE instances SET conflict_at = NULL, conflict_source_a = NULL,
			conflict_source_b = NULL, conflict_name_a = NULL, conflict_name_b = NULL WHERE id = ?`, instanceID)
		return err
	})
	return was, err
}
