package store

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite" // the "sqlite" driver, pure Go

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

//go:embed migrations/*.sql
var migrations embed.FS

// SQLite is the SQLite implementation of Store.
type SQLite struct {
	db *sql.DB
	// commitHook, when set (tests), runs before each commit; an error
	// rolls the transaction back instead.
	commitHook func() error
}

var _ Store = (*SQLite)(nil)

// Open opens (creating it 0600 if needed) the database at path and applies
// every pending migration. A database file that group or others may read
// or write is refused, as is one written by a newer shrike-cp.
func Open(path string) (*SQLite, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("database_file: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("database_file: %w", err)
	}
	fi, err := f.Stat()
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("database_file: %w", err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("database_file: %s has mode %04o, so group or others can read or write it "+
			"(it holds credential hashes): run chmod 0600 %s", path, perm, path)
	}
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Set("_txlock", "immediate") // writers queue at BEGIN, not on upgrade
	// A URI filename, so the path is escaped: '?', '#' and '%' in it stay
	// part of the name.
	dsn := "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + q.Encode()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: writes are serialised in-process; other processes
	// (the CLI) wait on busy_timeout.
	db.SetMaxOpenConns(1)
	s := &SQLite{db: db}
	if err := s.walMode(context.Background()); err != nil {
		db.Close()
		return nil, fmt.Errorf("database %s: %w", path, err)
	}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, fmt.Errorf("database %s: %w", path, err)
	}
	return s, nil
}

// walMode switches the database to WAL (a lasting property of the file).
// Two processes opening a new database at once can make the switch fail
// with SQLITE_BUSY without waiting on busy_timeout (SQLite does not wait
// where waiting could deadlock), so it is retried for up to 5 s.
const sqliteBusy = 5 // SQLITE_BUSY, the primary result code

func (s *SQLite) walMode(ctx context.Context) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		var mode string
		err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&mode)
		if err == nil && mode != "wal" {
			err = fmt.Errorf("journal_mode is %s, not wal", mode)
		}
		var se *sqlite.Error
		if err == nil || !errors.As(err, &se) || se.Code()&0xff != sqliteBusy || time.Now().After(deadline) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Close closes the database.
func (s *SQLite) Close() error { return s.db.Close() }

// migrationFiles returns the embedded migrations in order. Each is named
// NNNN_<what>.sql; numbers start at 1 and leave no gap.
func migrationFiles() ([]string, error) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for i, n := range names {
		v, err := strconv.Atoi(strings.SplitN(n, "_", 2)[0])
		if err != nil || v != i+1 {
			return nil, fmt.Errorf("migration %s: expected number %04d", n, i+1)
		}
	}
	return names, nil
}

// migrate applies each migration above PRAGMA user_version in its own
// transaction, which also sets the new version. The version is read again
// inside each transaction (BEGIN IMMEDIATE holds the write lock), so two
// processes opening a new database at once apply each migration once.
func (s *SQLite) migrate(ctx context.Context) error {
	names, err := migrationFiles()
	if err != nil {
		return err
	}
	for {
		done := false
		err := s.tx(ctx, func(tx *sql.Tx) error {
			var current int
			if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
				return err
			}
			if current > len(names) {
				return fmt.Errorf("schema version %d is newer than this shrike-cp knows (%d): run the newer shrike-cp", current, len(names))
			}
			if current == len(names) {
				done = true
				return nil
			}
			body, err := migrations.ReadFile("migrations/" + names[current])
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return fmt.Errorf("migration %s: %w", names[current], err)
			}
			_, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", current+1))
			return err
		})
		if err != nil || done {
			return err
		}
	}
}

func (s *SQLite) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	if s.commitHook != nil {
		if err := s.commitHook(); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

func fromNullMS(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMS(v.Int64)
	return &t
}

// CreateToken implements Store.
func (s *SQLite) CreateToken(ctx context.Context, t NewToken) (Token, error) {
	id := ulid.New(t.CreatedAt)
	var inst any
	if t.InstanceID != "" {
		inst = t.InstanceID
	}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if t.InstanceID != "" {
			var one int
			err := tx.QueryRowContext(ctx, "SELECT 1 FROM instances WHERE id = ?", t.InstanceID).Scan(&one)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO enrolment_tokens
			(id, token_sha256, instance_id, uses_allowed, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?)`,
			id, t.Hash, inst, t.UsesAllowed, ms(t.CreatedAt), ms(t.ExpiresAt))
		return err
	})
	if err != nil {
		return Token{}, err
	}
	return Token{ID: id, InstanceID: t.InstanceID, UsesAllowed: t.UsesAllowed,
		CreatedAt: fromMS(ms(t.CreatedAt)), ExpiresAt: fromMS(ms(t.ExpiresAt))}, nil
}

// Tokens implements Store.
func (s *SQLite) Tokens(ctx context.Context) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.id, COALESCE(t.instance_id, ''), t.uses_allowed,
		(SELECT COUNT(*) FROM token_uses u WHERE u.token_id = t.id),
		t.created_at, t.expires_at, t.revoked_at
		FROM enrolment_tokens t ORDER BY t.created_at DESC, t.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		var created, expires int64
		var revoked sql.NullInt64
		if err := rows.Scan(&t.ID, &t.InstanceID, &t.UsesAllowed, &t.Uses, &created, &expires, &revoked); err != nil {
			return nil, err
		}
		t.CreatedAt, t.ExpiresAt, t.RevokedAt = fromMS(created), fromMS(expires), fromNullMS(revoked)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLite) exec(ctx context.Context, query string, args ...any) error {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeToken implements Store.
func (s *SQLite) RevokeToken(ctx context.Context, id string, now time.Time) error {
	return s.exec(ctx, "UPDATE enrolment_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", ms(now), id)
}

// RevokeInstance implements Store.
func (s *SQLite) RevokeInstance(ctx context.Context, id string, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE instances SET secret_sha256 = NULL, revoked_at = COALESCE(revoked_at, ?)
			WHERE id = ?`, ms(now), id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `UPDATE enrolment_tokens SET revoked_at = ?
			WHERE instance_id = ? AND revoked_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM token_uses u WHERE u.token_id = enrolment_tokens.id)`, ms(now), id)
		if err != nil {
			return err
		}
		// It cannot link: its offer and delivery no longer hold bundles
		// (and so artifacts). A re-enrolled instance reports its delivery
		// again in hello.
		if _, err := tx.ExecContext(ctx, "UPDATE instance_delivery SET "+clearOffer+
			", delivered_digest = NULL, delivered_config_sets = NULL WHERE instance_id = ?", id); err != nil {
			return err
		}
		return dropUnusedBundles(ctx, tx)
	})
}

// CredentialHash implements Store.
func (s *SQLite) CredentialHash(ctx context.Context, instanceID string) ([]byte, error) {
	var h []byte
	err := s.db.QueryRowContext(ctx,
		"SELECT secret_sha256 FROM instances WHERE id = ? AND secret_sha256 IS NOT NULL", instanceID).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return h, err
}

// Instances implements Store.
func (s *SQLite) Instances(ctx context.Context) ([]Instance, error) {
	return s.instances(ctx, "", nil)
}

// Instance implements Store.
func (s *SQLite) Instance(ctx context.Context, id string) (Instance, error) {
	list, err := s.instances(ctx, "WHERE i.id = ?", id)
	if err != nil {
		return Instance{}, err
	}
	if len(list) == 0 {
		return Instance{}, ErrNotFound
	}
	return list[0], nil
}

// instances reads the instances that where (a WHERE clause over i, or
// "") selects, oldest first.
func (s *SQLite) instances(ctx context.Context, where string, arg any) ([]Instance, error) {
	var args []any
	if arg != nil {
		args = append(args, arg)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT i.id, i.name, i.labels, i.version, i.build_commit,
		i.created_at, i.enrolled_at, i.revoked_at,
		COALESCE((SELECT u.source FROM token_uses u WHERE u.instance_id = i.id
			ORDER BY u.used_at DESC LIMIT 1), ''),
		i.link_opened_at, COALESCE(i.link_source, ''), i.last_contact_at, i.last_status_at, i.clock_offset_ms,
		i.conflict_at, COALESCE(i.conflict_source_a, ''), COALESCE(i.conflict_source_b, ''),
		COALESCE(i.conflict_name_a, ''), COALESCE(i.conflict_name_b, ''), i.link_capabilities,
		d.state, d.digest, d.size_bytes, d.config_sets, d.overlaps, `+deliveryCols+`
		FROM instances i LEFT JOIN instance_bundles d ON d.instance_id = i.id
		LEFT JOIN instance_delivery e ON e.instance_id = i.id `+where+` ORDER BY i.created_at, i.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Instance
	for rows.Next() {
		var in Instance
		var labels string
		var created, enrolled int64
		var revoked, opened, contact, status, offset, conflict sql.NullInt64
		var sources, names [2]string
		var dState, dDigest, dSets, dOverlaps sql.NullString
		var dSize sql.NullInt64
		var e deliveryRow
		var caps sql.NullString
		if err := rows.Scan(append([]any{&in.ID, &in.Name, &labels, &in.Version, &in.Commit,
			&created, &enrolled, &revoked, &in.LastSource,
			&opened, &in.LinkSource, &contact, &status, &offset, &conflict, &sources[0], &sources[1],
			&names[0], &names[1], &caps, &dState, &dDigest, &dSize, &dSets, &dOverlaps}, e.dest()...)...); err != nil {
			return nil, err
		}
		if in.Delivery, err = e.delivery(); err != nil {
			return nil, fmt.Errorf("instance %s: %w", in.ID, err)
		}
		if caps.Valid {
			if err := json.Unmarshal([]byte(caps.String), &in.Capabilities); err != nil {
				return nil, fmt.Errorf("instance %s: capabilities: %w", in.ID, err)
			}
		}
		d, err := scanDesired(dState, dDigest, dSize, dSets, dOverlaps)
		if err != nil {
			return nil, fmt.Errorf("instance %s: desired bundle: %w", in.ID, err)
		}
		in.Desired = d
		in.LinkOpenedAt, in.LastContactAt, in.LastStatusAt = fromNullMS(opened), fromNullMS(contact), fromNullMS(status)
		if offset.Valid {
			d := time.Duration(offset.Int64) * time.Millisecond
			in.ClockOffset = &d
		}
		if conflict.Valid {
			in.Conflict = &Conflict{At: fromMS(conflict.Int64), Sources: sources, Names: names}
		}
		if err := json.Unmarshal([]byte(labels), &in.Labels); err != nil {
			return nil, fmt.Errorf("instance %s: labels: %w", in.ID, err)
		}
		in.CreatedAt, in.EnrolledAt, in.RevokedAt = fromMS(created), fromMS(enrolled), fromNullMS(revoked)
		out = append(out, in)
	}
	return out, rows.Err()
}

// Enrol implements Store. Re-enrolment also clears a conflict (C10
// enrolment rule 12). In order: an unknown or revoked token is
// invalid; the same token and secret again answer the instance they
// enrolled (if its credential is still that secret); then expiry; then
// uses. A token for an existing instance replaces its credential.
func (s *SQLite) Enrol(ctx context.Context, e Enrolment) (Enrolled, error) {
	labels, err := json.Marshal(e.Labels)
	if err != nil {
		return Enrolled{}, err
	}
	// Shown by instance list: control characters replaced, as from hello.
	e.Version, e.Commit = peertext.Clip(e.Version, maxHelloText), peertext.Clip(e.Commit, maxHelloText)
	var out Enrolled
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var tokenID string
		var target sql.NullString
		var allowed int
		var expires int64
		var revoked sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT id, instance_id, uses_allowed, expires_at, revoked_at
			FROM enrolment_tokens WHERE token_sha256 = ?`, e.TokenHash).Scan(&tokenID, &target, &allowed, &expires, &revoked)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && revoked.Valid) {
			return &Rejected{Reason: ReasonInvalid}
		} else if err != nil {
			return err
		}
		var prior string
		var current []byte
		err = tx.QueryRowContext(ctx, `SELECT u.instance_id, i.secret_sha256 FROM token_uses u
			JOIN instances i ON i.id = u.instance_id
			WHERE u.token_id = ? AND u.secret_sha256 = ?`, tokenID, e.SecretHash).Scan(&prior, &current)
		switch {
		case err == nil && bytes.Equal(current, e.SecretHash):
			out = Enrolled{InstanceID: prior, Repeated: true}
			return nil
		case err == nil:
			return &Rejected{Reason: ReasonUsed} // revoked or re-enrolled since
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if ms(e.Now) >= expires {
			return &Rejected{Reason: ReasonExpired, ExpiresAt: fromMS(expires)}
		}
		var uses, sameName int
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(CASE WHEN i.name = ? THEN 1 END)
			FROM token_uses u JOIN instances i ON i.id = u.instance_id WHERE u.token_id = ?`,
			e.Name, tokenID).Scan(&uses, &sameName)
		if err != nil {
			return err
		}
		if uses >= allowed {
			if sameName > 0 {
				// Most likely the same host after its state directory
				// was reset; both reasons need a new token.
				return &Rejected{Reason: ReasonSecretMismatch}
			}
			return &Rejected{Reason: ReasonUsed}
		}
		if target.Valid {
			out = Enrolled{InstanceID: target.String, Reenrolled: true}
			_, err = tx.ExecContext(ctx, `UPDATE instances SET name = ?, labels = ?, version = ?,
				build_commit = ?, secret_sha256 = ?, enrolled_at = ?, revoked_at = NULL,
				conflict_at = NULL, conflict_source_a = NULL, conflict_source_b = NULL,
				conflict_name_a = NULL, conflict_name_b = NULL WHERE id = ?`,
				e.Name, string(labels), e.Version, e.Commit, e.SecretHash, ms(e.Now), target.String)
		} else {
			out = Enrolled{InstanceID: ulid.New(e.Now)}
			_, err = tx.ExecContext(ctx, `INSERT INTO instances (id, name, labels, version, build_commit,
				secret_sha256, created_at, enrolled_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				out.InstanceID, e.Name, string(labels), e.Version, e.Commit, e.SecretHash, ms(e.Now), ms(e.Now))
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO token_uses (token_id, instance_id, secret_sha256, used_at, source)
			VALUES (?, ?, ?, ?, ?)`, tokenID, out.InstanceID, e.SecretHash, ms(e.Now), e.Source)
		if err != nil {
			return err
		}
		// New labels, or a new instance: its desired bundle. A move to
		// overlap or too_large is not refused here: the caller logs it and
		// the instance list shows it.
		changes, err := s.recompute(ctx, tx, []string{out.InstanceID}, nil)
		if b := blocked(changes); len(b) > 0 {
			out.Blocked = &b[0]
		}
		return err
	})
	return out, err
}
