package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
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
// See dev-docs/decisions/0020-config-set-model.md.
type ConfigStore interface {
	// PutConfigSet creates or replaces a config set. Its version counts
	// up by 1 when the resources change (C10 ConfigSetVersion); a
	// selector change keeps the version and changes the ETag. A put that
	// changes nothing reports changed false. Every change appends a row
	// to the set's history. Refusals, which change nothing: an invalid
	// name (ErrInvalidName); a new set without a selector
	// (ErrSelectorRequired); a referenced sha256 artifact the store does
	// not hold (*MissingArtifactsError); an instance that would move
	// from ready or none to overlap or too_large (*BlockedError).
	PutConfigSet(ctx context.Context, p ConfigSetPut) (set ConfigSet, changed bool, err error)
	// ConfigSets lists the config sets by name.
	ConfigSets(ctx context.Context) ([]ConfigSet, error)
	// ConfigSet reads one config set, or ErrNotFound.
	ConfigSet(ctx context.Context, name string) (ConfigSet, error)
	// DeleteConfigSet deletes a config set, or fails with ErrNotFound.
	// Its version numbers stay reserved for its name. Unless
	// KeepDelivered, it is refused with *UnassignError when an instance
	// it selects would be selected by no set (and so keep the set's
	// resources, C10 "Unassigned"); and, as PutConfigSet, with
	// *BlockedError.
	DeleteConfigSet(ctx context.Context, d ConfigSetDelete) error
	// PutArtifact records an artifact; commit, which puts its file in
	// place, runs inside the transaction, so that it is ordered with
	// DeleteArtifact. created is false when it was already held (its
	// name stays the one of the first put).
	PutArtifact(ctx context.Context, a Artifact, commit func() error) (created bool, err error)
	// Artifacts lists the artifacts by ref, each with the config sets
	// that reference it.
	Artifacts(ctx context.Context) ([]Artifact, error)
	// DeleteArtifact forgets an artifact. tombstone, which moves its file
	// aside, runs inside the transaction; the file is unlinked after the
	// commit and put back when the transaction fails. ErrNotFound if not
	// held; an *ArtifactInUseError while a config set references it, or a
	// bundle offered to or delivered to an instance lists it.
	DeleteArtifact(ctx context.Context, ref string, tombstone func() (Tomb, error)) error
	// DesiredBundle is an instance's desired delivery with, when its
	// state is ready, the bundle's bytes and artifacts. ErrNotFound for
	// an unknown instance.
	DesiredBundle(ctx context.Context, instanceID string) (Desired, []byte, error)
}

// Tomb is an artifact file moved aside (delivery.Tomb).
type Tomb interface {
	Restore() error
	Unlink() error
}

// ConfigSetPut is a config set to create or replace.
type ConfigSetPut struct {
	Name string
	// Selector nil keeps the selector of an existing set (a convenience
	// of the CLI; the fleet API will replace a set in full). A new set
	// needs one.
	Selector  *delivery.Selector
	Resources []delivery.Resource // checked and sorted (delivery.ParseFiles)
	Now       time.Time
	Actor     string // who, for the history
}

// ConfigSetDelete is a config set to delete.
type ConfigSetDelete struct {
	Name          string
	KeepDelivered bool // delete even if instances become unassigned
	Now           time.Time
	Actor         string
}

// ConfigSet is a stored config set.
type ConfigSet struct {
	Name     string
	Version  int64 // counts resource changes (C10 ConfigSetVersion)
	Selector delivery.Selector
	// ETag changes with the version or the selector: for concurrency
	// control by the fleet API.
	ETag      string
	Resources []delivery.Resource
	Artifacts []Artifact // the sha256 artifacts it references, by ref
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Artifact is a sha256 artifact the control plane holds.
type Artifact struct {
	Ref        string
	Name       string // the file's base name at the first put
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
	Overlaps   []delivery.Overlap
	Artifacts  []string // DesiredBundle only
}

// ErrInvalidName: a config set name must be a C3 Name.
var ErrInvalidName = errors.New("not a name: lowercase letters, digits and -, at most 63 (RFC 1123 label)")

// ErrSelectorRequired: a new config set needs a selector.
var ErrSelectorRequired = errors.New("a new config set needs a selector")

// MissingArtifactsError: a config set references artifacts not held.
type MissingArtifactsError struct{ Refs []string }

func (e *MissingArtifactsError) Error() string {
	return "artifacts not held by the control plane: " + strings.Join(e.Refs, ", ")
}

// ArtifactInUseError: an artifact is referenced by config sets, or by
// the offered or delivered bundle of instances (which may still fetch it).
type ArtifactInUseError struct {
	ConfigSets []string
	Instances  []string
}

func (e *ArtifactInUseError) Error() string {
	if len(e.ConfigSets) > 0 {
		return "used by config sets " + strings.Join(e.ConfigSets, ", ")
	}
	return "in the offered or delivered bundle of instances " + strings.Join(e.Instances, ", ")
}

// InstanceDesired is an instance and its desired delivery.
type InstanceDesired struct {
	ID, Name string
	Desired  Desired
}

// BlockedError: the change would move instances from ready or none to
// overlap or too_large, so that they would get no new bundle. Nothing
// changed.
type BlockedError struct{ Instances []InstanceDesired }

func (e *BlockedError) Error() string {
	return fmt.Sprintf("%d instance(s) would get no new bundle (overlap or too large)", len(e.Instances))
}

// UnassignError: deleting the set would leave instances selected by no
// set. Nothing changed.
type UnassignError struct{ Instances []InstanceDesired }

func (e *UnassignError) Error() string {
	return fmt.Sprintf("%d instance(s) would be selected by no config set and keep its resources", len(e.Instances))
}

// selectorJSON is how config_sets stores a selector: the labels as a
// JSON object (keys sorted) and select_all.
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

// etag hashes the version and the selector.
func etag(version int64, selJSON string, all int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d\x00%d\x00%s", version, all, selJSON))
	return hex.EncodeToString(sum[:16])
}

// history appends a row to config_set_versions; sel and resources nil
// record a deletion.
func history(ctx context.Context, tx *sql.Tx, name string, version int64, sel *delivery.Selector, resources []byte, at time.Time, actor string) error {
	var selArg, resArg any
	if sel != nil {
		b, _ := json.Marshal(map[string]any{"all": sel.All, "labels": nonNilLabels(sel.Labels)})
		selArg, resArg = string(b), string(resources)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO config_set_versions (name, version, selector, resources, at, actor)
		VALUES (?, ?, ?, ?, ?, ?)`, name, version, selArg, resArg, ms(at), actor)
	return err
}

func nonNilLabels(l map[string]string) map[string]string {
	if l == nil {
		return map[string]string{}
	}
	return l
}

// PutConfigSet implements ConfigStore.
func (s *SQLite) PutConfigSet(ctx context.Context, p ConfigSetPut) (ConfigSet, bool, error) {
	if !delivery.ValidName(p.Name) {
		return ConfigSet{}, false, ErrInvalidName
	}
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
		var sel delivery.Selector
		switch {
		case p.Selector != nil:
			sel = *p.Selector
		case live:
			if sel, err = scanSelector(oldSel, oldAll); err != nil {
				return err
			}
		default:
			return ErrSelectorRequired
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
		sameResources := live && oldRes == string(resources)
		if sameResources && oldSel == selJSON && oldAll == all {
			return nil
		}
		changed = true
		if !live {
			created = ms(p.Now)
		}
		if !sameResources {
			version++
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO config_sets (name, version, select_all, selector, resources, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (name) DO UPDATE SET version = excluded.version, select_all = excluded.select_all,
			selector = excluded.selector, resources = excluded.resources, created_at = excluded.created_at,
			updated_at = excluded.updated_at, deleted_at = NULL`,
			p.Name, version, all, selJSON, string(resources), created, ms(p.Now))
		if err != nil {
			return err
		}
		if err := history(ctx, tx, p.Name, version, &sel, resources, p.Now, p.Actor); err != nil {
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
		changes, err := s.recompute(ctx, tx, nil, nil)
		if err != nil {
			return err
		}
		if b := blocked(changes); len(b) > 0 {
			return &BlockedError{Instances: b}
		}
		return nil
	})
	if err != nil {
		return ConfigSet{}, false, err
	}
	set, err := s.ConfigSet(ctx, p.Name)
	return set, changed, err
}

// blocked are the changes from ready or none to overlap or too_large.
func blocked(changes []change) []InstanceDesired {
	var out []InstanceDesired
	for _, c := range changes {
		if (c.old == delivery.StateReady || c.old == delivery.StateNone) &&
			(c.now.Desired.State == delivery.StateOverlap || c.now.Desired.State == delivery.StateTooLarge) {
			out = append(out, c.now)
		}
	}
	return out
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
		COALESCE((SELECT json_group_array(json_object('Ref', a.ref, 'Name', f.name, 'SizeBytes', f.size_bytes))
			FROM (SELECT ref FROM config_set_artifacts WHERE config_set = c.name ORDER BY ref) a
			JOIN artifacts f ON f.ref = a.ref), '[]')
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
		c.ETag = etag(c.Version, sel, all)
		c.CreatedAt, c.UpdatedAt = fromMS(created), fromMS(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteConfigSet implements ConfigStore.
func (s *SQLite) DeleteConfigSet(ctx context.Context, d ConfigSetDelete) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var version int64
		err := tx.QueryRowContext(ctx, "SELECT version FROM config_sets WHERE name = ? AND deleted_at IS NULL", d.Name).Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE config_sets SET deleted_at = ?, updated_at = ?, resources = '[]',
			selector = '{}', select_all = 0 WHERE name = ?`, ms(d.Now), ms(d.Now), d.Name); err != nil {
			return err
		}
		if err := history(ctx, tx, d.Name, version, nil, nil, d.Now, d.Actor); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM config_set_artifacts WHERE config_set = ?", d.Name); err != nil {
			return err
		}
		changes, err := s.recompute(ctx, tx, nil, nil)
		if err != nil {
			return err
		}
		if b := blocked(changes); len(b) > 0 {
			return &BlockedError{Instances: b}
		}
		if d.KeepDelivered {
			return nil
		}
		var unassigned []InstanceDesired
		for _, c := range changes {
			if c.now.Desired.State == delivery.StateNone && c.oldSets[d.Name] {
				unassigned = append(unassigned, c.now)
			}
		}
		if len(unassigned) > 0 {
			return &UnassignError{Instances: unassigned}
		}
		return nil
	})
}

// PutArtifact implements ConfigStore.
func (s *SQLite) PutArtifact(ctx context.Context, a Artifact, commit func() error) (bool, error) {
	var created bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO artifacts (ref, name, size_bytes, created_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (ref) DO NOTHING`, a.Ref, a.Name, a.SizeBytes, ms(a.CreatedAt))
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
	rows, err := s.db.QueryContext(ctx, `SELECT a.ref, a.name, a.size_bytes, a.created_at,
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
		if err := rows.Scan(&a.Ref, &a.Name, &a.SizeBytes, &created, &sets); err != nil {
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
func (s *SQLite) DeleteArtifact(ctx context.Context, ref string, tombstone func() (Tomb, error)) error {
	var tomb Tomb
	err := s.tx(ctx, func(tx *sql.Tx) error {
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
		held, err := heldBy(ctx, tx, ref)
		if err != nil {
			return err
		}
		if len(held) > 0 {
			return &ArtifactInUseError{Instances: held}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM artifacts WHERE ref = ?", ref); err != nil {
			return err
		}
		// Only a tombstone that succeeded is kept: a failed one may be a
		// typed nil in a non-nil interface.
		t, err := tombstone()
		if err != nil {
			return err
		}
		tomb = t
		return nil
	})
	if tomb == nil {
		return err
	}
	if err != nil {
		if rerr := tomb.Restore(); rerr != nil {
			return fmt.Errorf("%w; putting the artifact file back also failed: %v", err, rerr)
		}
		return err
	}
	if err := tomb.Unlink(); err != nil {
		return fmt.Errorf("artifact %s forgotten, but its file is left: %w", ref, err)
	}
	return nil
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
	var state, digest, sets, overlaps, artifacts sql.NullString
	var size sql.NullInt64
	var body []byte
	err = s.db.QueryRowContext(ctx, `SELECT d.state, d.digest, d.size_bytes, d.config_sets, d.overlaps, b.body, b.artifacts
		FROM instance_bundles d LEFT JOIN bundles b ON b.digest = d.digest WHERE d.instance_id = ?`, instanceID).
		Scan(&state, &digest, &size, &sets, &overlaps, &body, &artifacts)
	if errors.Is(err, sql.ErrNoRows) {
		return noneDesired(), nil, nil
	} else if err != nil {
		return Desired{}, nil, err
	}
	if d, err = scanDesired(state, digest, size, sets, overlaps); err != nil {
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
func scanDesired(state, digest sql.NullString, size sql.NullInt64, sets, overlaps sql.NullString) (Desired, error) {
	if !state.Valid {
		return noneDesired(), nil
	}
	d := Desired{State: state.String, Digest: digest.String, SizeBytes: size.Int64}
	if err := json.Unmarshal([]byte(sets.String), &d.ConfigSets); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(overlaps.String), &d.Overlaps); err != nil {
		return d, err
	}
	if len(d.Overlaps) == 0 {
		d.Overlaps = nil
	}
	return d, nil
}

// change is an instance whose desired delivery a recompute changed.
type change struct {
	old     string          // the state before
	oldSets map[string]bool // the sets that selected it before
	now     InstanceDesired
}

// setMeta is a live config set without its resources.
type setMeta struct {
	name     string
	version  int64
	selector delivery.Selector
}

// recompute rewrites the desired bundle of the given instances (nil: of
// every instance) from the live config sets, then drops bundles no
// instance desires, and returns the instances whose desired delivery
// changed. It reads the sets' selectors first and decodes the resources
// of only the sets that select one of the instances; instances selected
// by the same sets share one build.
//
// budget, if not nil, is a softer deadline checked between steps (before
// each read, build and write), never passed to a statement: SQLite rolls
// back the whole transaction when a write is interrupted, which would
// undo what the caller wrote before a savepoint. So a single slow
// statement is bounded only by ctx.
func (s *SQLite) recompute(ctx context.Context, tx *sql.Tx, only []string, budget context.Context) ([]change, error) {
	over := func() error {
		if budget == nil || budget.Err() == nil {
			return nil
		}
		return fmt.Errorf("rewriting the desired bundle: %w", budget.Err())
	}
	if err := over(); err != nil {
		return nil, err
	}
	var metas []setMeta
	err := eachRow(ctx, tx, "SELECT name, version, select_all, selector FROM config_sets WHERE deleted_at IS NULL ORDER BY name", nil,
		func(rows *sql.Rows) error {
			var m setMeta
			var all int
			var sel string
			if err := rows.Scan(&m.name, &m.version, &all, &sel); err != nil {
				return err
			}
			var err error
			if m.selector, err = scanSelector(sel, all); err != nil {
				return fmt.Errorf("config set %s: selector: %w", m.name, err)
			}
			metas = append(metas, m)
			return nil
		})
	if err != nil {
		return nil, err
	}
	type inst struct {
		id, name string
		labels   map[string]string
		old      Desired
		selected []string
	}
	query := `SELECT i.id, i.name, i.labels, d.state, d.digest, d.size_bytes, d.config_sets, d.overlaps
		FROM instances i LEFT JOIN instance_bundles d ON d.instance_id = i.id`
	var args []any
	if only != nil {
		ids, _ := json.Marshal(only)
		query, args = query+" WHERE i.id IN (SELECT value FROM json_each(?))", []any{string(ids)}
	}
	var instances []inst
	needed := map[string]bool{}
	if err := over(); err != nil {
		return nil, err
	}
	err = eachRow(ctx, tx, query, args, func(rows *sql.Rows) error {
		var in inst
		var labels string
		var state, digest, sets, overlaps sql.NullString
		var size sql.NullInt64
		if err := rows.Scan(&in.id, &in.name, &labels, &state, &digest, &size, &sets, &overlaps); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(labels), &in.labels); err != nil {
			return fmt.Errorf("instance %s: labels: %w", in.id, err)
		}
		var err error
		if in.old, err = scanDesired(state, digest, size, sets, overlaps); err != nil {
			return fmt.Errorf("instance %s: desired bundle: %w", in.id, err)
		}
		for _, m := range metas {
			if m.selector.Matches(in.labels) {
				in.selected = append(in.selected, m.name)
				needed[m.name] = true
			}
		}
		instances = append(instances, in)
		return nil
	})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(needed))
	for n := range needed {
		names = append(names, n)
	}
	namesJSON, _ := json.Marshal(names)
	sets := map[string]delivery.Set{}
	for _, m := range metas {
		if needed[m.name] {
			sets[m.name] = delivery.Set{Name: m.name, Version: m.version, Selector: m.selector}
		}
	}
	err = eachRow(ctx, tx, "SELECT name, resources FROM config_sets WHERE name IN (SELECT value FROM json_each(?))",
		[]any{string(namesJSON)}, func(rows *sql.Rows) error {
			var name, res string
			if err := rows.Scan(&name, &res); err != nil {
				return err
			}
			rs, err := delivery.ResourcesFromJSON([]byte(res))
			if err != nil {
				return fmt.Errorf("config set %s: resources: %w", name, err)
			}
			set := sets[name]
			set.Resources = rs
			sets[name] = set
			return nil
		})
	if err != nil {
		return nil, err
	}
	sizes := map[string]int64{}
	if err := over(); err != nil {
		return nil, err
	}
	err = eachRow(ctx, tx, `SELECT ref, size_bytes FROM artifacts WHERE ref IN (SELECT ref FROM config_set_artifacts
		WHERE config_set IN (SELECT value FROM json_each(?)))`, []any{string(namesJSON)}, func(rows *sql.Rows) error {
		var ref string
		var n int64
		if err := rows.Scan(&ref, &n); err != nil {
			return err
		}
		sizes[ref] = n
		return nil
	})
	if err != nil {
		return nil, err
	}
	putBundle, err := tx.PrepareContext(ctx, "INSERT INTO bundles (digest, body, artifacts) VALUES (?, ?, ?) ON CONFLICT (digest) DO NOTHING")
	if err != nil {
		return nil, err
	}
	defer putBundle.Close()
	putDesired, err := tx.PrepareContext(ctx, `INSERT INTO instance_bundles (instance_id, state, digest, size_bytes, config_sets, overlaps)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (instance_id) DO UPDATE SET state = excluded.state, digest = excluded.digest,
		size_bytes = excluded.size_bytes, config_sets = excluded.config_sets, overlaps = excluded.overlaps`)
	if err != nil {
		return nil, err
	}
	defer putDesired.Close()
	var changes []change
	built := map[string]delivery.Result{} // by the names of the selecting sets, joined with \x00
	stored := map[string]bool{}
	for _, in := range instances {
		if err := over(); err != nil {
			return nil, err
		}
		key := strings.Join(in.selected, "\x00")
		res, ok := built[key]
		if !ok {
			selected := make([]delivery.Set, len(in.selected))
			for i, n := range in.selected {
				selected[i] = sets[n]
			}
			if res, err = delivery.Build(selected, sizes); err != nil {
				return nil, err
			}
			built[key] = res
		}
		var digest any
		if res.State == delivery.StateReady {
			digest = res.Digest
			if !stored[res.Digest] {
				refs, _ := json.Marshal(res.Artifacts)
				if _, err := putBundle.ExecContext(ctx, res.Digest, res.Body, string(refs)); err != nil {
					return nil, err
				}
				stored[res.Digest] = true
			}
		}
		now := Desired{State: res.State, Digest: res.Digest, SizeBytes: int64(res.Size), ConfigSets: res.ConfigSets,
			Overlaps: res.Overlaps}
		overlaps := res.Overlaps
		if overlaps == nil {
			overlaps = []delivery.Overlap{}
		}
		setsJSON, _ := json.Marshal(res.ConfigSets)
		overlapsJSON, _ := json.Marshal(overlaps)
		if _, err := putDesired.ExecContext(ctx, in.id, res.State, digest, res.Size, string(setsJSON), string(overlapsJSON)); err != nil {
			return nil, err
		}
		if !sameDesired(in.old, now) {
			c := change{old: in.old.State, oldSets: map[string]bool{}, now: InstanceDesired{ID: in.id, Name: in.name, Desired: now}}
			for _, sv := range in.old.ConfigSets {
				c.oldSets[sv.Name] = true
			}
			changes = append(changes, c)
		}
	}
	if err := over(); err != nil {
		return nil, err
	}
	return changes, dropUnusedBundles(ctx, tx)
}

// sameDesired compares what recompute writes.
func sameDesired(a, b Desired) bool {
	if a.State != b.State || a.Digest != b.Digest || a.SizeBytes != b.SizeBytes {
		return false
	}
	ja, _ := json.Marshal([]any{a.ConfigSets, a.Overlaps})
	jb, _ := json.Marshal([]any{b.ConfigSets, b.Overlaps})
	return string(ja) == string(jb)
}

// eachRow runs query and fn for each row.
func eachRow(ctx context.Context, tx *sql.Tx, query string, args []any, fn func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}
