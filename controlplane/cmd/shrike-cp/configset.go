package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// configsetPut creates or replaces a config set from a resources file.
func configsetPut(args []string, out io.Writer) error {
	c := newCmd("configset put", true)
	file := c.fs.String("f", "", "resources file (YAML or JSON)")
	var sel *delivery.Selector
	c.value("selector", "key=value,... (empty: selects nothing)", func(v string) error {
		s, err := delivery.ParseSelector(v)
		if err != nil {
			return err
		}
		sel = &s
		return nil
	})
	all := c.fs.Bool("all", false, "select every instance")
	rest, err := c.parse(args, "the config set NAME")
	if err != nil {
		return err
	}
	name := rest[0]
	switch {
	case !validName(name):
		return usageErr(c.name, "%q is not a name: lowercase letters, digits and -, at most 63 (RFC 1123 label)", name)
	case *file == "":
		return usageErr(c.name, "-f: the resources file is required")
	case *all && sel != nil:
		return usageErr(c.name, "--all and --selector: give one")
	case *all:
		sel = &delivery.Selector{All: true, Labels: map[string]string{}}
	}
	data, err := readLimited(*file, delivery.MaxSetFile)
	if err != nil {
		return err
	}
	resources, err := delivery.ParseResources(data)
	if err != nil {
		return fmt.Errorf("%s: %w: nothing changed", *file, err)
	}
	st, err := store.Open(c.cfg.DatabaseFile)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	set, changed, err := st.PutConfigSet(ctx, store.ConfigSetPut{Name: name, Selector: sel, Resources: resources, Now: time.Now()})
	var missing *store.MissingArtifactsError
	if errors.As(err, &missing) {
		return fmt.Errorf("%s: %s: upload them first with shrike-cp artifact put FILE: nothing changed", *file, missing.Error())
	} else if err != nil {
		return err
	}
	instances, err := st.Instances(ctx)
	if err != nil {
		return err
	}
	if c.json() {
		v := configsetJSON(set, instances, true)
		v["changed"] = changed
		return printJSON(out, v)
	}
	verb := "unchanged"
	if changed {
		verb = "stored"
	}
	selected := selectedBy(set, instances)
	fmt.Fprintf(out, "config set %s %s: version %d, %d resource(s), selector %s, selects %d instance(s)\n",
		set.Name, verb, set.Version, len(set.Resources), set.Selector, len(selected))
	if set.Selector.Empty() {
		fmt.Fprintf(out, "it selects no instance: give --selector key=value,... or --all\n")
	}
	printDeliveryNotes(out, selected)
	return nil
}

// nameRE is C3 Name, an RFC 1123 label.
var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validName(s string) bool { return nameRE.MatchString(s) }

// readLimited reads a file of at most max bytes.
func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: over %d MiB: nothing changed", path, max>>20)
	}
	return data, nil
}

// selectedBy is the instances a set's selector selects.
func selectedBy(set store.ConfigSet, instances []store.Instance) []store.Instance {
	var out []store.Instance
	for _, in := range instances {
		if set.Selector.Matches(in.Labels) {
			out = append(out, in)
		}
	}
	return out
}

func selectorJSON(s delivery.Selector) map[string]any {
	labels := s.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	return map[string]any{"all": s.All, "labels": labels}
}

// configsetJSON is the --output json shape of a config set; full adds the
// resources and the instances it selects.
func configsetJSON(set store.ConfigSet, instances []store.Instance, full bool) map[string]any {
	selected := selectedBy(set, instances)
	v := map[string]any{"name": set.Name, "version": set.Version, "selector": selectorJSON(set.Selector),
		"resource_count": len(set.Resources), "artifacts": nonNil(set.Artifacts), "instance_count": len(selected),
		"created_at": stamp(set.CreatedAt), "updated_at": stamp(set.UpdatedAt)}
	if full {
		resources := []json.RawMessage{}
		for _, r := range set.Resources {
			resources = append(resources, r.JSON)
		}
		list := []map[string]any{}
		for _, in := range selected {
			list = append(list, map[string]any{"id": in.ID, "name": in.Name, "desired": desiredJSON(in.Desired)})
		}
		v["resources"], v["instances"] = resources, list
	}
	return v
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func desiredJSON(d store.Desired) map[string]any {
	v := map[string]any{"state": d.State, "digest": nil, "size_bytes": nil, "config_sets": d.ConfigSets,
		"conflicts": []delivery.Conflict{}}
	if d.ConfigSets == nil {
		v["config_sets"] = []delivery.SetVersion{}
	}
	if d.State == delivery.StateReady {
		v["digest"] = d.Digest
	}
	if d.State == delivery.StateReady || d.State == delivery.StateTooLarge {
		v["size_bytes"] = d.SizeBytes
	}
	if d.Conflicts != nil {
		v["conflicts"] = d.Conflicts
	}
	return v
}

// desiredText is the DESIRED column: a short digest, conflict, too large
// or "-" (no config set selects the instance).
func desiredText(d store.Desired) string {
	switch d.State {
	case delivery.StateReady:
		return d.Digest[:len("sha256:")+12]
	case delivery.StateConflict:
		return "conflict"
	case delivery.StateTooLarge:
		return "too large"
	}
	return "-"
}

// printDeliveryNotes explains instances that get no new bundle.
func printDeliveryNotes(out io.Writer, instances []store.Instance) {
	for _, in := range instances {
		d := in.Desired
		switch d.State {
		case delivery.StateConflict:
			var parts []string
			for _, c := range d.Conflicts {
				parts = append(parts, fmt.Sprintf("%s %q is in config sets %s", c.Kind, c.Name, strings.Join(c.ConfigSets, ", ")))
			}
			fmt.Fprintf(out, "\n%s (%s) gets no new bundle: %s. It keeps its current delivery: remove the resource "+
				"from all but one config set, or change a selector.\n", in.Name, in.ID, strings.Join(parts, "; "))
		case delivery.StateTooLarge:
			fmt.Fprintf(out, "\n%s (%s) gets no new bundle: it would be %d bytes, over the %d MiB limit. It keeps its "+
				"current delivery: move large content into artifacts, or select fewer config sets.\n",
				in.Name, in.ID, d.SizeBytes, delivery.MaxBundle>>20)
		}
	}
}

func configsetList(args []string, out io.Writer) error {
	c, st, _, err := open("configset list", true, args)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	sets, err := st.ConfigSets(ctx)
	if err != nil {
		return err
	}
	instances, err := st.Instances(ctx)
	if err != nil {
		return err
	}
	if c.json() {
		list := []map[string]any{}
		for _, s := range sets {
			list = append(list, configsetJSON(s, instances, false))
		}
		return printJSON(out, list)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tVERSION\tRESOURCES\tINSTANCES\tUPDATED\tSELECTOR")
	for _, s := range sets {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t%s\n", s.Name, s.Version, len(s.Resources), len(selectedBy(s, instances)),
			stamp(s.UpdatedAt), s.Selector)
	}
	return tw.Flush()
}

func configsetShow(args []string, out io.Writer) error {
	c, st, rest, err := open("configset show", true, args, "the config set NAME")
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	set, err := st.ConfigSet(ctx, rest[0])
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no config set %s (see shrike-cp configset list)", rest[0])
	} else if err != nil {
		return err
	}
	instances, err := st.Instances(ctx)
	if err != nil {
		return err
	}
	if c.json() {
		return printJSON(out, configsetJSON(set, instances, true))
	}
	fmt.Fprintf(out, "config set %s, version %d, updated %s\nselector: %s\n", set.Name, set.Version, stamp(set.UpdatedAt), set.Selector)
	fmt.Fprintf(out, "resources (%d):\n", len(set.Resources))
	for _, r := range set.Resources {
		fmt.Fprintf(out, "  %s %s\n", r.Kind, r.Name)
	}
	if len(set.Artifacts) > 0 {
		fmt.Fprintf(out, "artifacts (%d):\n", len(set.Artifacts))
		for _, a := range set.Artifacts {
			fmt.Fprintf(out, "  %s\n", a)
		}
	}
	selected := selectedBy(set, instances)
	fmt.Fprintf(out, "instances (%d):\n", len(selected))
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	for _, in := range selected {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", in.ID, in.Name, desiredText(in.Desired))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	printDeliveryNotes(out, selected)
	return nil
}

func configsetDelete(args []string, out io.Writer) error {
	_, st, rest, err := open("configset delete", false, args, "the config set NAME")
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	set, err := st.ConfigSet(ctx, rest[0])
	if err == nil {
		err = st.DeleteConfigSet(ctx, rest[0], time.Now())
	}
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no config set %s (see shrike-cp configset list)", rest[0])
	} else if err != nil {
		return err
	}
	instances, err := st.Instances(ctx)
	if err != nil {
		return err
	}
	selected := selectedBy(set, instances)
	var still, alone int
	for _, in := range selected {
		if in.Desired.State == delivery.StateNone {
			alone++
		} else {
			still++
		}
	}
	fmt.Fprintf(out, "deleted config set %s\n", set.Name)
	if still > 0 {
		fmt.Fprintf(out, "%d instance(s) selected by other config sets get a bundle without its resources.\n", still)
	}
	if alone > 0 {
		fmt.Fprintf(out, "%d instance(s) no other config set selects keep the resources they have (unassigned, C10); "+
			"to remove delivered resources, put an empty config set for them instead of deleting.\n", alone)
	}
	printDeliveryNotes(out, selected)
	return nil
}

func artifactPut(args []string, out io.Writer) error {
	c, st, rest, err := open("artifact put", true, args, "the FILE")
	if err != nil {
		return err
	}
	defer st.Close()
	f, err := os.Open(rest[0])
	if err != nil {
		return err
	}
	defer f.Close()
	arts, err := delivery.OpenArtifacts(delivery.ArtifactsDir(c.cfg.DatabaseFile))
	if err != nil {
		return err
	}
	staged, err := arts.Stage(f)
	if err != nil {
		return fmt.Errorf("%s: %w", rest[0], err)
	}
	defer staged.Discard()
	now := time.Now()
	created, err := st.PutArtifact(context.Background(), store.Artifact{Ref: staged.Ref, SizeBytes: staged.SizeBytes, CreatedAt: now},
		staged.Commit)
	if err != nil {
		return err
	}
	if c.json() {
		return printJSON(out, map[string]any{"ref": staged.Ref, "size_bytes": staged.SizeBytes, "created": created})
	}
	note := ""
	if !created {
		note = " (already held)"
	}
	fmt.Fprintf(out, "%s%s\n", staged.Ref, note)
	return nil
}

func artifactList(args []string, out io.Writer) error {
	c, st, _, err := open("artifact list", true, args)
	if err != nil {
		return err
	}
	defer st.Close()
	list, err := st.Artifacts(context.Background())
	if err != nil {
		return err
	}
	if c.json() {
		v := []map[string]any{}
		for _, a := range list {
			v = append(v, map[string]any{"ref": a.Ref, "size_bytes": a.SizeBytes, "created_at": stamp(a.CreatedAt),
				"config_sets": nonNil(a.ConfigSets)})
		}
		return printJSON(out, v)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "REF\tSIZE\tCREATED\tCONFIG SETS")
	for _, a := range list {
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", a.Ref, a.SizeBytes, stamp(a.CreatedAt), dash(strings.Join(a.ConfigSets, ",")))
	}
	return tw.Flush()
}

func artifactDelete(args []string, out io.Writer) error {
	c := newCmd("artifact delete", false)
	rest, err := c.parse(args, "the artifact REF")
	if err != nil {
		return err
	}
	ref := rest[0]
	if strings.HasPrefix(ref, "builtin:") {
		return fmt.Errorf("%s: builtin artifacts are packaged with shriked and never stored on the control plane", ref)
	}
	if !delivery.ValidDigest(ref) {
		return usageErr(c.name, "%q is not an artifact ref: sha256:<64 lowercase hex digits>", ref)
	}
	st, err := store.Open(c.cfg.DatabaseFile)
	if err != nil {
		return err
	}
	defer st.Close()
	arts, err := delivery.OpenArtifacts(delivery.ArtifactsDir(c.cfg.DatabaseFile))
	if err != nil {
		return err
	}
	err = st.DeleteArtifact(context.Background(), ref, func() error { return arts.Remove(ref) })
	var inUse *store.ArtifactInUseError
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("no artifact %s (see shrike-cp artifact list)", ref)
	case errors.As(err, &inUse):
		return fmt.Errorf("artifact %s is %s: remove it from them first (shrike-cp configset put)", ref, inUse.Error())
	case err != nil:
		return err
	}
	fmt.Fprintf(out, "deleted artifact %s\n", ref)
	return nil
}

// labelsText is the LABELS column: key=value pairs sorted by key, made
// safe to print (labels are peer text) and cut to 64 bytes.
func labelsText(labels map[string]string) string {
	if len(labels) == 0 {
		return "-"
	}
	return peertext.Clip(delivery.FormatLabels(labels), 64)
}
