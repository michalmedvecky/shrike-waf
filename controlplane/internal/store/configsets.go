package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
)

// ConfigStore holds config sets, artifacts and the desired bundle of
// every instance (C10 "Configuration delivery"). The desired bundles are
// rewritten in the same transaction as every change that can alter them:
// a config set put or delete, an enrolment, a hello with other labels.
type ConfigStore interface {
	// PutConfigSet creates or replaces a config set. Its version counts
	// up by 1 when the resources or the selector change; a put with
	// identical ones changes nothing and reports changed false. A
	// referenced sha256 artifact the store does not hold fails with a
	// *MissingArtifactsError.
	PutConfigSet(ctx context.Context, p ConfigSetPut) (set ConfigSet, changed bool, err error)
	// ConfigSets lists the config sets by name.
	ConfigSets(ctx context.Context) ([]ConfigSet, error)
	// ConfigSet reads one config set, or ErrNotFound.
	ConfigSet(ctx context.Context, name string) (ConfigSet, error)
	// DeleteConfigSet deletes a config set, or fails with ErrNotFound.
	// Its version numbers stay reserved for its name.
	DeleteConfigSet(ctx context.Context, name string, now time.Time) error
	// PutArtifact records an artifact; commit, which puts its file in
	// place, runs inside the transaction, so that it is ordered with
	// DeleteArtifact. created is false when it was already held.
	PutArtifact(ctx context.Context, a Artifact, commit func() error) (created bool, err error)
	// Artifacts lists the artifacts by ref, each with the config sets
	// that reference it.
	Artifacts(ctx context.Context) ([]Artifact, error)
	// DeleteArtifact forgets an artifact and runs remove, which deletes
	// its file, inside the transaction. ErrNotFound if not held; an
	// *ArtifactInUseError while a config set references it.
	DeleteArtifact(ctx context.Context, ref string, remove func() error) error
	// DesiredBundle is an instance's desired delivery with, when its
	// state is ready, the bundle's bytes and artifacts. ErrNotFound for
	// an unknown instance.
	DesiredBundle(ctx context.Context, instanceID string) (Desired, []byte, error)
}

// ConfigSetPut is a config set to create or replace.
type ConfigSetPut struct {
	Name string
	// Selector nil keeps the selector of an existing set; a new set then
	// gets the empty selector, which selects nothing.
	Selector  *delivery.Selector
	Resources []delivery.Resource // checked and sorted (delivery.ParseResources)
	Now       time.Time
}

// ConfigSet is a stored config set.
type ConfigSet struct {
	Name      string
	Version   int64
	Selector  delivery.Selector
	Resources []delivery.Resource
	Artifacts []string // sha256 refs it references, sorted
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Artifact is a sha256 artifact the control plane holds.
type Artifact struct {
	Ref        string
	SizeBytes  int64
	CreatedAt  time.Time
	ConfigSets []string // referencing it, sorted (Artifacts only)
}

// Desired is an instance's desired delivery (delivery.State*).
type Desired struct {
	State      string
	Digest     string // ready
	SizeBytes  int64  // ready, too_large
	ConfigSets []delivery.SetVersion
	Conflicts  []delivery.Conflict
	Artifacts  []string // DesiredBundle only
}

// MissingArtifactsError: a config set references artifacts not held.
type MissingArtifactsError struct{ Refs []string }

func (e *MissingArtifactsError) Error() string {
	return "artifacts not held by the control plane: " + strings.Join(e.Refs, ", ")
}

// ArtifactInUseError: an artifact is referenced by config sets.
type ArtifactInUseError struct{ ConfigSets []string }

func (e *ArtifactInUseError) Error() string {
	return "used by config sets " + strings.Join(e.ConfigSets, ", ")
}

func selectorJSON(s delivery.Selector) (string, int) {
	labels := s.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	b, _ := json.Marshal(labels) // keys sorted
	all := 0
	if s.All {
		all = 1
	}
	return string(b), all
}

func scanSelector(labels string, all int) (delivery.Selector, error) {
	s := delivery.Selector{All: all == 1}
	if err := json.Unmarshal([]byte(labels), &s.Labels); err != nil {
		return s, err
	}
	if s.Labels == nil {
		s.Labels = map[string]string{}
	}
	return s, nil
}

// PutConfigSet implements ConfigStore.
func (s *SQLite) PutConfigSet(ctx context.Context, p ConfigSetPut) (ConfigSet, bool, error) {
	resources := delivery.ResourcesJSON(p.Resources)
	refs, err := delivery.ArtifactRefs(p.Resources)
	if err != nil {
		return ConfigSet{}, false, err
	}
	var changed bool
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var version, created int64
		var oldSel, oldRes string
		var oldAll int
		var deleted sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT version, select_all, selector, resources, created_at, deleted_at
			FROM config_sets WHERE name = ?`, p.Name).Scan(&version, &oldAll, &oldSel, &oldRes, &created, &deleted)
		exists := err == nil
		live := exists && !deleted.Valid
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		sel := delivery.Selector{Labels: map[string]string{}}
		if p.Selector != nil {
			sel = *p.Selector
		} else if live {
			if sel, err = scanSelector(oldSel, oldAll); err != nil {
				return err
			}
		}
		selJSON, all := selectorJSON(sel)
		var missing []string
		for _, ref := range refs {
			var one int
			err := tx.QueryRowContext(ctx, "SELECT 1 FROM artifacts WHERE ref = ?", ref).Scan(&one)
			if errors.Is(err, sql.ErrNoRows) {
				missing = append(missing, ref)
			} else if err != nil {
				return err
			}
		}
		if len(missing) > 0 {
			return &MissingArtifactsError{Refs: missing}
		}
		if live && oldRes == string(resources) && oldSel == selJSON && oldAll == all {
			return nil
		}
		changed = true
		if !live {
			created = ms(p.Now)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO config_sets (name, version, select_all, selector, resources, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (name) DO UPDATE SET version = excluded.version, select_all = excluded.select_all,
			selector = excluded.selector, resources = excluded.resources, created_at = excluded.created_at,
			updated_at = excluded.updated_at, deleted_at = NULL`,
			p.Name, version+1, all, selJSON, string(resources), created, ms(p.Now))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM config_set_artifacts WHERE config_set = ?", p.Name); err != nil {
			return err
		}
		for _, ref := range refs {
			if _, err := tx.ExecContext(ctx, "INSERT INTO config_set_artifacts (config_set, ref) VALUES (?, ?)", p.Name, ref); err != nil {
				return err
			}
		}
		return s.recompute(ctx, tx, nil)
	})
	if err != nil {
		return ConfigSet{}, false, err
	}
	set, err := s.ConfigSet(ctx, p.Name)
	return set, changed, err
}

// ConfigSets implements ConfigStore.
func (s *SQLite) ConfigSets(ctx context.Context) ([]ConfigSet, error) {
	return s.configSets(ctx, s.db, "")
}

// ConfigSet implements ConfigStore.
func (s *SQLite) ConfigSet(ctx context.Context, name string) (ConfigSet, error) {
	list, err := s.configSets(ctx, s.db, name)
	if err != nil {
		return ConfigSet{}, err
	}
	if len(list) == 0 {
		return ConfigSet{}, ErrNotFound
	}
	return list[0], nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// configSets reads the live sets, or the one named.
func (s *SQLite) configSets(ctx context.Context, q querier, name string) ([]ConfigSet, error) {
	query := `SELECT c.name, c.version, c.select_all, c.selector, c.resources, c.created_at, c.updated_at,
		COALESCE((SELECT json_group_array(ref) FROM (SELECT ref FROM config_set_artifacts a
			WHERE a.config_set = c.name ORDER BY ref)), '[]')
		FROM config_sets c WHERE c.deleted_at IS NULL`
	var args []any
	if name != "" {
		query += " AND c.name = ?"
		args = append(args, name)
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY c.name", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConfigSet
	for rows.Next() {
		var c ConfigSet
		var all int
		var sel, res, refs string
		var created, updated int64
		if err := rows.Scan(&c.Name, &c.Version, &all, &sel, &res, &created, &updated, &refs); err != nil {
			return nil, err
		}
		if c.Selector, err = scanSelector(sel, all); err != nil {
			return nil, fmt.Errorf("config set %s: selector: %w", c.Name, err)
		}
		if c.Resources, err = delivery.ResourcesFromJSON([]byte(res)); err != nil {
			return nil, fmt.Errorf("config set %s: resources: %w", c.Name, err)
		}
		if err := json.Unmarshal([]byte(refs), &c.Artifacts); err != nil {
			return nil, err
		}
		c.CreatedAt, c.UpdatedAt = fromMS(created), fromMS(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteConfigSet implements ConfigStore.
func (s *SQLite) DeleteConfigSet(ctx context.Context, name string, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE config_sets SET deleted_at = ?, updated_at = ?, resources = '[]',
			selector = '{}', select_all = 0 WHERE name = ? AND deleted_at IS NULL`, ms(now), ms(now), name)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM config_set_artifacts WHERE config_set = ?", name); err != nil {
			return err
		}
		return s.recompute(ctx, tx, nil)
	})
}

// PutArtifact implements ConfigStore.
func (s *SQLite) PutArtifact(ctx context.Context, a Artifact, commit func() error) (bool, error) {
	var created bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO artifacts (ref, size_bytes, created_at) VALUES (?, ?, ?)
			ON CONFLICT (ref) DO NOTHING`, a.Ref, a.SizeBytes, ms(a.CreatedAt))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		created = n == 1
		// Also when held: puts back a file that went missing.
		return commit()
	})
	return created, err
}

// Artifacts implements ConfigStore.
func (s *SQLite) Artifacts(ctx context.Context) ([]Artifact, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.ref, a.size_bytes, a.created_at,
		COALESCE((SELECT json_group_array(config_set) FROM (SELECT config_set FROM config_set_artifacts u
			WHERE u.ref = a.ref ORDER BY config_set)), '[]')
		FROM artifacts a ORDER BY a.ref`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Artifact
	for rows.Next() {
		var a Artifact
		var created int64
		var sets string
		if err := rows.Scan(&a.Ref, &a.SizeBytes, &created, &sets); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(sets), &a.ConfigSets); err != nil {
			return nil, err
		}
		a.CreatedAt = fromMS(created)
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteArtifact implements ConfigStore.
func (s *SQLite) DeleteArtifact(ctx context.Context, ref string, remove func() error) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM artifacts WHERE ref = ?", ref).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT config_set FROM config_set_artifacts WHERE ref = ? ORDER BY config_set", ref)
		if err != nil {
			return err
		}
		var sets []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			sets = append(sets, n)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(sets) > 0 {
			return &ArtifactInUseError{ConfigSets: sets}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM artifacts WHERE ref = ?", ref); err != nil {
			return err
		}
		return remove()
	})
}

// DesiredBundle implements ConfigStore.
func (s *SQLite) DesiredBundle(ctx context.Context, instanceID string) (Desired, []byte, error) {
	var exists int
	err := s.db.QueryRowContext(ctx, "SELECT 1 FROM instances WHERE id = ?", instanceID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return Desired{}, nil, ErrNotFound
	} else if err != nil {
		return Desired{}, nil, err
	}
	var d Desired
	var state, digest, sets, conflicts, artifacts sql.NullString
	var size sql.NullInt64
	var body []byte
	err = s.db.QueryRowContext(ctx, `SELECT d.state, d.digest, d.size_bytes, d.config_sets, d.conflicts, b.body, b.artifacts
		FROM instance_bundles d LEFT JOIN bundles b ON b.digest = d.digest WHERE d.instance_id = ?`, instanceID).
		Scan(&state, &digest, &size, &sets, &conflicts, &body, &artifacts)
	if errors.Is(err, sql.ErrNoRows) {
		return noneDesired(), nil, nil
	} else if err != nil {
		return Desired{}, nil, err
	}
	if d, err = scanDesired(state, digest, size, sets, conflicts); err != nil {
		return Desired{}, nil, err
	}
	if artifacts.Valid {
		if err := json.Unmarshal([]byte(artifacts.String), &d.Artifacts); err != nil {
			return Desired{}, nil, err
		}
	}
	return d, body, nil
}

func noneDesired() Desired {
	return Desired{State: delivery.StateNone, ConfigSets: []delivery.SetVersion{}}
}

// scanDesired reads the instance_bundles columns of a LEFT JOIN (all NULL:
// no row, state none).
func scanDesired(state, digest sql.NullString, size sql.NullInt64, sets, conflicts sql.NullString) (Desired, error) {
	if !state.Valid {
		return noneDesired(), nil
	}
	d := Desired{State: state.String, Digest: digest.String, SizeBytes: size.Int64}
	if err := json.Unmarshal([]byte(sets.String), &d.ConfigSets); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(conflicts.String), &d.Conflicts); err != nil {
		return d, err
	}
	if len(d.Conflicts) == 0 {
		d.Conflicts = nil
	}
	return d, nil
}

// recompute rewrites the desired bundle of the given instances (nil: of
// every instance) from the live config sets, then drops bundles no
// instance desires. Instances selected by the same sets share one build.
func (s *SQLite) recompute(ctx context.Context, tx *sql.Tx, only []string) error {
	sets, err := s.configSets(ctx, tx, "")
	if err != nil {
		return err
	}
	all := make([]delivery.Set, len(sets))
	for i, c := range sets {
		all[i] = delivery.Set{Name: c.Name, Version: c.Version, Selector: c.Selector, Resources: c.Resources}
	}
	sizes := map[string]int64{}
	rows, err := tx.QueryContext(ctx, "SELECT ref, size_bytes FROM artifacts")
	if err != nil {
		return err
	}
	for rows.Next() {
		var ref string
		var n int64
		if err := rows.Scan(&ref, &n); err != nil {
			rows.Close()
			return err
		}
		sizes[ref] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	query, args := "SELECT id, labels FROM instances", []any(nil)
	if only != nil {
		ids, _ := json.Marshal(only)
		query, args = query+" WHERE id IN (SELECT value FROM json_each(?))", []any{string(ids)}
	}
	rows, err = tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	type inst struct {
		id     string
		labels map[string]string
	}
	var instances []inst
	for rows.Next() {
		var in inst
		var labels string
		if err := rows.Scan(&in.id, &labels); err != nil {
			rows.Close()
			return err
		}
		if err := json.Unmarshal([]byte(labels), &in.labels); err != nil {
			rows.Close()
			return fmt.Errorf("instance %s: labels: %w", in.id, err)
		}
		instances = append(instances, in)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	putBundle, err := tx.PrepareContext(ctx, "INSERT INTO bundles (digest, body, artifacts) VALUES (?, ?, ?) ON CONFLICT (digest) DO NOTHING")
	if err != nil {
		return err
	}
	defer putBundle.Close()
	putDesired, err := tx.PrepareContext(ctx, `INSERT INTO instance_bundles (instance_id, state, digest, size_bytes, config_sets, conflicts)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (instance_id) DO UPDATE SET state = excluded.state, digest = excluded.digest,
		size_bytes = excluded.size_bytes, config_sets = excluded.config_sets, conflicts = excluded.conflicts`)
	if err != nil {
		return err
	}
	defer putDesired.Close()
	built := map[string]delivery.Result{} // by the names of the selecting sets
	stored := map[string]bool{}
	for _, in := range instances {
		selected := delivery.Selected(in.labels, all)
		names := make([]string, len(selected))
		for i, c := range selected {
			names[i] = c.Name
		}
		key := strings.Join(names, ",")
		res, ok := built[key]
		if !ok {
			if res, err = delivery.Build(selected, sizes); err != nil {
				return err
			}
			built[key] = res
		}
		var digest any
		if res.State == delivery.StateReady {
			digest = res.Digest
			if !stored[res.Digest] {
				refs, _ := json.Marshal(res.Artifacts)
				if _, err := putBundle.ExecContext(ctx, res.Digest, res.Body, string(refs)); err != nil {
					return err
				}
				stored[res.Digest] = true
			}
		}
		conflicts := res.Conflicts
		if conflicts == nil {
			conflicts = []delivery.Conflict{}
		}
		setsJSON, _ := json.Marshal(res.ConfigSets)
		conflictsJSON, _ := json.Marshal(conflicts)
		if _, err := putDesired.ExecContext(ctx, in.id, res.State, digest, res.Size, string(setsJSON), string(conflictsJSON)); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM bundles WHERE digest NOT IN
		(SELECT digest FROM instance_bundles WHERE digest IS NOT NULL)`)
	return err
}
