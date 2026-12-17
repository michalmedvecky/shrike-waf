package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// maxHelloText bounds the version and commit stored from a hello (the
// C10 schema's maxLength, which a receiver does not enforce).
const maxHelloText = 64

func cut(s string) string {
	if len(s) > maxHelloText {
		return s[:maxHelloText]
	}
	return s
}

// LinkCheck implements LinkStore: one read by primary key.
func (s *SQLite) LinkCheck(ctx context.Context, instanceID string) (LinkCheck, error) {
	var c LinkCheck
	var conflict sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT secret_sha256, conflict_at FROM instances WHERE id = ?",
		instanceID).Scan(&c.SecretHash, &conflict)
	if errors.Is(err, sql.ErrNoRows) {
		return LinkCheck{}, ErrNotFound
	}
	c.Conflict = conflict.Valid
	return c, err
}

// LinkOpened implements LinkStore.
func (s *SQLite) LinkOpened(ctx context.Context, o LinkOpen) error {
	return s.exec(ctx, `UPDATE instances SET link_id = ?, link_source = ?, link_opened_at = ?, last_contact_at = ?,
		version = ?, build_commit = ? WHERE id = ?`,
		o.LinkID, o.Source, ms(o.At), ms(o.At), cut(o.Version), cut(o.Commit), o.InstanceID)
}

// LinkStatus implements LinkStore. A status of a link that is no longer
// the open one is not stored.
func (s *SQLite) LinkStatus(ctx context.Context, st LinkStatus) error {
	_, err := s.db.ExecContext(ctx, `UPDATE instances SET last_status = ?, last_status_at = ?, clock_offset_ms = ?,
		last_contact_at = ? WHERE id = ? AND link_id = ?`,
		string(st.Status), ms(st.At), st.ClockOffset.Milliseconds(), ms(st.At), st.InstanceID, st.LinkID)
	return err
}

// LinkContact implements LinkStore.
func (s *SQLite) LinkContact(ctx context.Context, cs []LinkContact) error {
	if len(cs) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `UPDATE instances SET last_contact_at = MAX(COALESCE(last_contact_at, 0), ?)
			WHERE id = ? AND link_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, c := range cs {
			if _, err := stmt.ExecContext(ctx, ms(c.At), c.InstanceID, c.LinkID); err != nil {
				return err
			}
		}
		return nil
	})
}

// LinkClosed implements LinkStore.
func (s *SQLite) LinkClosed(ctx context.Context, c LinkContact) error {
	_, err := s.db.ExecContext(ctx, `UPDATE instances SET link_id = NULL, link_opened_at = NULL,
		last_contact_at = MAX(COALESCE(last_contact_at, 0), ?) WHERE id = ? AND link_id = ?`,
		ms(c.At), c.InstanceID, c.LinkID)
	return err
}

// SetConflict implements LinkStore.
func (s *SQLite) SetConflict(ctx context.Context, instanceID string, sources [2]string, at time.Time) error {
	return s.exec(ctx, `UPDATE instances SET conflict_at = ?, conflict_source_a = ?, conflict_source_b = ?,
		link_id = NULL, link_opened_at = NULL WHERE id = ?`, ms(at), sources[0], sources[1], instanceID)
}

// ResetLinks implements LinkStore.
func (s *SQLite) ResetLinks(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "UPDATE instances SET link_id = NULL, link_opened_at = NULL WHERE link_id IS NOT NULL")
	return err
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
			conflict_source_b = NULL WHERE id = ?`, instanceID)
		return err
	})
	return was, err
}

// InstanceStatus implements Store.
func (s *SQLite) InstanceStatus(ctx context.Context, instanceID string) ([]byte, time.Time, error) {
	var status sql.NullString
	var at sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT last_status, last_status_at FROM instances WHERE id = ?",
		instanceID).Scan(&status, &at)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !status.Valid) {
		return nil, time.Time{}, ErrNotFound
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	return []byte(status.String), fromMS(at.Int64), nil
}
