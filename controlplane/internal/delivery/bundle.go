package delivery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// Set is a config set as bundle building needs it.
type Set struct {
	Name      string
	Version   int64
	Selector  Selector
	Resources []Resource // sorted by kind, then name
}

// SetVersion is C10 ConfigSetVersion.
type SetVersion struct {
	Name    string `json:"name"`
	Version int64  `json:"version"`
}

// Overlap is one kind and name that more than one config set selecting
// an instance defines (not to be confused with an instance's clone
// conflict, C10 enrolment rule 12).
type Overlap struct {
	Kind       string   `json:"kind"`
	Name       string   `json:"name"`
	ConfigSets []string `json:"config_sets"` // sorted
}

// States of an instance's desired delivery.
const (
	// StateNone: no config set selects the instance. Nothing is offered;
	// it keeps what it has (C10 "Unassigned").
	StateNone = "none"
	// StateReady: Digest and Body are the bundle to offer.
	StateReady = "ready"
	// StateOverlap: two config sets define the same kind and name. No
	// bundle; the instance keeps its current delivery.
	StateOverlap = "overlap"
	// StateTooLarge: the bundle is over MaxBundle. No bundle; the
	// instance keeps its current delivery.
	StateTooLarge = "too_large"
)

// Result is the desired delivery of one instance.
type Result struct {
	State      string
	ConfigSets []SetVersion // the sets selecting the instance, by name
	Digest     string       // StateReady
	Body       []byte       // StateReady: the bundle's exact bytes
	Size       int          // StateReady and StateTooLarge: len of the bundle
	Artifacts  []string     // StateReady: sha256 refs, sorted
	Overlaps   []Overlap    // StateOverlap: sorted by kind, then name
}

// bundle is C10 Bundle; the field order is the order in the bytes.
type bundle struct {
	Format        string           `json:"format"`
	FormatVersion int              `json:"format_version"`
	Resources     []bundleResource `json:"resources"`
	Artifacts     []bundleArtifact `json:"artifacts"`
}

type bundleResource struct {
	ConfigSet string          `json:"config_set"`
	Resource  json.RawMessage `json:"resource"`
}

type bundleArtifact struct {
	Ref       string `json:"ref"`
	SizeBytes int64  `json:"size_bytes"`
}

// Selected returns the sets whose selector selects labels, sorted by name.
func Selected(labels map[string]string, sets []Set) []Set {
	var out []Set
	for _, s := range sets {
		if s.Selector.Matches(labels) {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Build merges the given config sets, every one of which selects the
// instance, into its bundle. sizes holds the size of every artifact the
// sets reference; a missing one is an error (the store refuses sets that
// reference artifacts it does not hold).
//
// The bytes depend only on the content: resources sorted by kind, then
// name (unique once overlaps are excluded), each a canonical JSON object
// (Canonical) under its config set; artifacts sorted by ref; the
// envelope's keys in the order format, format_version, resources,
// artifacts; compact, no HTML escaping, no trailing newline. The digest
// is SHA-256 over exactly these bytes.
func Build(selected []Set, sizes map[string]int64) (Result, error) {
	sets := append([]Set(nil), selected...)
	sort.Slice(sets, func(i, j int) bool { return sets[i].Name < sets[j].Name })
	res := Result{State: StateNone, ConfigSets: []SetVersion{}}
	if len(sets) == 0 {
		return res, nil
	}
	type owned struct {
		set string
		r   Resource
	}
	byKey := map[string][]owned{}
	var keys []string
	for _, s := range sets {
		res.ConfigSets = append(res.ConfigSets, SetVersion{Name: s.Name, Version: s.Version})
		for _, r := range s.Resources {
			k := r.Kind + "\x00" + r.Name
			if len(byKey[k]) == 0 {
				keys = append(keys, k)
			}
			byKey[k] = append(byKey[k], owned{s.Name, r})
		}
	}
	all := make([]Resource, 0, len(keys))
	for _, k := range keys {
		all = append(all, byKey[k][0].r)
	}
	SortResources(all)
	b := bundle{Format: "shrike-bundle", FormatVersion: 1, Resources: []bundleResource{}, Artifacts: []bundleArtifact{}}
	for _, r := range all {
		owners := byKey[r.Kind+"\x00"+r.Name]
		if len(owners) > 1 {
			c := Overlap{Kind: r.Kind, Name: r.Name}
			for _, o := range owners {
				c.ConfigSets = append(c.ConfigSets, o.set)
			}
			sort.Strings(c.ConfigSets)
			res.Overlaps = append(res.Overlaps, c)
			continue
		}
		b.Resources = append(b.Resources, bundleResource{ConfigSet: owners[0].set, Resource: r.JSON})
	}
	if len(res.Overlaps) > 0 {
		res.State = StateOverlap
		return res, nil
	}
	refs, err := ArtifactRefs(all)
	if err != nil {
		return Result{}, err
	}
	for _, ref := range refs {
		n, ok := sizes[ref]
		if !ok {
			return Result{}, fmt.Errorf("artifact %s is referenced but not held", ref)
		}
		b.Artifacts = append(b.Artifacts, bundleArtifact{Ref: ref, SizeBytes: n})
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(b); err != nil {
		return Result{}, err
	}
	body := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	res.Size = len(body)
	if len(body) > MaxBundle {
		res.State = StateTooLarge
		return res, nil
	}
	sum := sha256.Sum256(body)
	res.State, res.Body, res.Digest, res.Artifacts = StateReady, body, "sha256:"+hex.EncodeToString(sum[:]), refs
	return res, nil
}
