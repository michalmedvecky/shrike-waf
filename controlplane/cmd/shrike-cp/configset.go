package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/peertext"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// errOut is where warnings go (stderr); tests replace it.
var errOut io.Writer = os.Stderr

// stdin is what - reads (os.Stdin); tests replace it.
var stdin io.Reader = os.Stdin

// openInput opens a file the operator named. Permission denied gets the
// fix: the command runs as the service user, which may not read the
// operator's files, so the file is piped in.
func openInput(path, pipe string) (*os.File, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("%w: the user running this cannot read it. shrike-cp runs as the service user: "+
			"pipe the file instead, e.g. %s < %s", err, pipe, path)
	}
	return f, err
}

// configsetPut creates or replaces a config set from resources files.
func configsetPut(args []string, out io.Writer) error {
	c := newCmd("configset put", true)
	file := c.fs.String("f", "", "resources file, a directory of *.yaml and *.yml files, or - for stdin")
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
	case !delivery.ValidName(name):
		return usageErr(c.name, "%q is not a name: lowercase letters, digits and -, at most 63 (RFC 1123 label)", name)
	case *file == "":
		return usageErr(c.name, "-f: the resources file or directory is required")
	case *all && sel != nil:
		return usageErr(c.name, "--all and --selector: give one")
	case *all:
		sel = &delivery.Selector{All: true, Labels: map[string]string{}}
	}
	files, err := readResourceFiles(*file, name)
	if err != nil {
		return err
	}
	resources, err := delivery.ParseFiles(files)
	var errs *delivery.Errors
	if errors.As(err, &errs) {
		n := len(errs.List) + errs.Omitted
		return fmt.Errorf("%s %s: %d problem(s), nothing changed:\n  %s", c.name, name, n, strings.ReplaceAll(errs.Error(), "\n", "\n  "))
	} else if err != nil {
		return fmt.Errorf("%s: %w: nothing changed", *file, err)
	}
	st, err := c.openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	set, changed, err := st.PutConfigSet(ctx, store.ConfigSetPut{Name: name, Selector: sel, Resources: resources, Now: time.Now(),
		Actor: actor()})
	var missing *store.MissingArtifactsError
	var blocked *store.BlockedError
	switch {
	case errors.Is(err, store.ErrSelectorRequired):
		return usageErr(c.name, "config set %s is new: give --selector key=value,... or --all (--selector '' creates it selecting no instance)", name)
	case errors.As(err, &missing):
		return fmt.Errorf("%s: %s: upload them first with shrike-cp artifact put FILE: nothing changed", *file, missing.Error())
	case errors.As(err, &blocked):
		return blockedError(c.name+" "+name, blocked)
	case err != nil:
		return err
	}
	instances, err := st.Instances(ctx)
	if err != nil {
		return err
	}
	selected := selectedBy(set, instances)
	switch {
	case set.Selector.Empty():
		fmt.Fprintf(errOut, "warning: config set %s selects no instance: give --selector key=value,... or --all\n", set.Name)
	case len(selected) == 0:
		fmt.Fprintf(errOut, "warning: selector %s matches no instance. Labels in use: %s\n", set.Selector, labelsInUse(instances))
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
	fmt.Fprintf(out, "config set %s %s: version %d, %d resource(s), selector %s, selects %d instance(s)\n",
		set.Name, verb, set.Version, len(set.Resources), set.Selector, len(selected))
	printDeliveryNotes(out, selected)
	return nil
}

// blockedError explains a change refused because instances would get no
// new bundle (decision 0020).
func blockedError(what string, e *store.BlockedError) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: refused, nothing changed: %d instance(s) would get no new bundle:", what, len(e.Instances))
	for _, in := range e.Instances {
		fmt.Fprintf(&b, "\n  %s (%s): %s", in.Name, in.ID, whyNoBundle(in.Desired))
	}
	b.WriteString("\nRemove the resource from all but one config set or change a selector; " +
		"for a bundle over the limit, move large content into artifacts.")
	return errors.New(b.String())
}

// whyNoBundle says why a desired delivery in overlap or too_large has no
// bundle.
func whyNoBundle(d store.Desired) string {
	if d.State == delivery.StateTooLarge {
		return fmt.Sprintf("the bundle would be %d bytes, over the %d MiB limit", d.SizeBytes, delivery.MaxBundle>>20)
	}
	var parts []string
	for _, c := range d.Overlaps {
		parts = append(parts, fmt.Sprintf("%s %q is in config sets %s", c.Kind, c.Name, strings.Join(c.ConfigSets, ", ")))
	}
	return strings.Join(parts, "; ")
}

// labelsInUse lists the most common instance labels with their counts,
// for a selector that matches nothing.
func labelsInUse(instances []store.Instance) string {
	counts := map[string]int{}
	for _, in := range instances {
		for k, v := range in.Labels {
			counts[k+"="+v]++
		}
	}
	if len(counts) == 0 {
		return "none (instances get labels from instance.labels in shriked.yaml)"
	}
	pairs := make([]string, 0, len(counts))
	for p := range counts {
		pairs = append(pairs, p)
	}
	sort.Slice(pairs, func(i, j int) bool {
		if counts[pairs[i]] != counts[pairs[j]] {
			return counts[pairs[i]] > counts[pairs[j]]
		}
		return pairs[i] < pairs[j]
	})
	const top = 8
	var out []string
	for i, p := range pairs {
		if i == top {
			out = append(out, fmt.Sprintf("and %d more", len(pairs)-top))
			break
		}
		out = append(out, fmt.Sprintf("%s (%d)", peertext.Clip(p, 64), counts[p]))
	}
	return strings.Join(out, ", ")
}

// actor names the operator for the config set history: the user who ran
// sudo, else the user name, else the uid.
func actor() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return strconv.Itoa(os.Getuid())
}

// readResourceFiles reads -f: a file, stdin (-), or a directory as the
// daemon reads resources_dir (every *.yaml and *.yml file directly in it,
// in name order). At most delivery.MaxSetFile bytes together. set names
// the config set, for the hint on permission denied.
func readResourceFiles(path, set string) ([]delivery.File, error) {
	if path == "-" {
		data, err := readLimited(stdin, "stdin")
		if err != nil {
			return nil, err
		}
		return []delivery.File{{Name: "stdin", Data: data}}, nil
	}
	pipe := "sudo -u shrike-cp shrike-cp configset put " + set + " -f -"
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrPermission) {
		_, err = openInput(path, pipe)
	}
	if err != nil {
		return nil, err
	}
	paths := []string{path}
	if fi.IsDir() {
		entries, err := os.ReadDir(path) // sorted by name
		if err != nil {
			return nil, err
		}
		paths = nil
		for _, e := range entries {
			if ext := filepath.Ext(e.Name()); ext != ".yaml" && ext != ".yml" {
				continue
			}
			p := filepath.Join(path, e.Name())
			if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
				paths = append(paths, p)
			}
		}
		if len(paths) == 0 {
			fmt.Fprintf(errOut, "warning: %s has no *.yaml or *.yml file: the set has no resources\n", path)
		}
	}
	var files []delivery.File
	left := int64(delivery.MaxSetFile)
	for _, p := range paths {
		f, err := openInput(p, pipe)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, left+1))
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if int64(len(data)) > left {
			return nil, fmt.Errorf("%s: the resources files are over %d MiB together: nothing changed", p, delivery.MaxSetFile>>20)
		}
		left -= int64(len(data))
		files = append(files, delivery.File{Name: p, Data: data})
	}
	return files, nil
}

// readLimited reads r, at most delivery.MaxSetFile bytes.
func readLimited(r io.Reader, name string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, delivery.MaxSetFile+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(data) > delivery.MaxSetFile {
		return nil, fmt.Errorf("%s: the resources are over %d MiB: nothing changed", name, delivery.MaxSetFile>>20)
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
	artifacts := []map[string]any{}
	for _, a := range set.Artifacts {
		artifacts = append(artifacts, map[string]any{"ref": a.Ref, "name": a.Name, "size_bytes": a.SizeBytes})
	}
	v := map[string]any{"name": set.Name, "version": set.Version, "etag": set.ETag, "selector": selectorJSON(set.Selector),
		"resource_count": len(set.Resources), "artifacts": artifacts, "instance_count": len(selected),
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
		"overlaps": []delivery.Overlap{}}
	if d.ConfigSets == nil {
		v["config_sets"] = []delivery.SetVersion{}
	}
	if d.State == delivery.StateReady {
		v["digest"] = d.Digest
	}
	if d.State == delivery.StateReady || d.State == delivery.StateTooLarge {
		v["size_bytes"] = d.SizeBytes
	}
	if d.Overlaps != nil {
		v["overlaps"] = d.Overlaps
	}
	return v
}

// desiredText is the DESIRED column: a short digest, overlap, too large
// or "-" (no config set selects the instance).
func desiredText(d store.Desired) string {
	switch d.State {
	case delivery.StateReady:
		return d.Digest[:len("sha256:")+12]
	case delivery.StateOverlap:
		return "overlap"
	case delivery.StateTooLarge:
		return "too large"
	}
	return "-"
}

// printDeliveryNotes explains instances that get no new bundle (their
// new labels caused it: a put that would is refused).
func printDeliveryNotes(out io.Writer, instances []store.Instance) {
	for _, in := range instances {
		d := in.Desired
		switch d.State {
		case delivery.StateOverlap:
			fmt.Fprintf(out, "\n%s (%s) gets no new bundle: %s. It keeps its current delivery: remove the resource "+
				"from all but one config set, or change a selector.\n", in.Name, in.ID, whyNoBundle(d))
		case delivery.StateTooLarge:
			fmt.Fprintf(out, "\n%s (%s) gets no new bundle: %s. It keeps its current delivery: move large content "+
				"into artifacts, or select fewer config sets.\n", in.Name, in.ID, whyNoBundle(d))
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
			fmt.Fprintf(out, "  %s  %s  %d bytes\n", a.Ref, dash(peertext.Clip(a.Name, 64)), a.SizeBytes)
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
	c := newCmd("configset delete", false)
	keep := c.fs.Bool("keep-delivered", false, "delete even if instances it selects keep its resources")
	rest, err := c.parse(args, "the config set NAME")
	if err != nil {
		return err
	}
	name := rest[0]
	st, err := c.openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	set, err := st.ConfigSet(ctx, name)
	if err == nil {
		err = st.DeleteConfigSet(ctx, store.ConfigSetDelete{Name: name, KeepDelivered: *keep, Now: time.Now(), Actor: actor()})
	}
	var unassign *store.UnassignError
	var blocked *store.BlockedError
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("no config set %s (see shrike-cp configset list)", name)
	case errors.As(err, &unassign):
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s: refused, nothing changed: %d instance(s) would be selected by no config set "+
			"and so keep its resources (C10 \"Unassigned\"):", c.name, name, len(unassign.Instances))
		for _, in := range unassign.Instances {
			fmt.Fprintf(&b, "\n  %s (%s)", in.Name, in.ID)
		}
		fmt.Fprintf(&b, "\nTo remove its resources from them, empty the set instead: shrike-cp configset put %s -f /dev/null. "+
			"To delete it and leave the resources in place, add --keep-delivered.", name)
		return errors.New(b.String())
	case errors.As(err, &blocked):
		return blockedError(c.name+" "+name, blocked)
	case err != nil:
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
		fmt.Fprintf(out, "%d instance(s) no other config set selects keep the resources they have (--keep-delivered).\n", alone)
	}
	printDeliveryNotes(out, selected)
	return nil
}

func artifactPut(args []string, out io.Writer) error {
	c := newCmd("artifact put", true)
	nameFlag := c.fs.String("name", "", "the file name recorded (default: FILE's base name; required with -)")
	rest, err := c.parse(args, "the FILE (or - for stdin)")
	if err != nil {
		return err
	}
	path, name := rest[0], *nameFlag
	switch {
	case name == "" && path == "-":
		return usageErr(c.name, "--name: required when the file is read from stdin (-): the file name to record, e.g. --name model.bin")
	case name == "":
		name = filepath.Base(path)
	case strings.ContainsAny(name, "/\x00") || name == "." || name == "..":
		return usageErr(c.name, "--name: %q is not a file name (no /)", name)
	}
	var in io.Reader = stdin
	if path != "-" {
		f, err := openInput(path, "sudo -u shrike-cp shrike-cp artifact put - --name "+filepath.Base(path))
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	} else {
		path = "stdin"
	}
	st, err := c.openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	arts, err := delivery.OpenArtifacts(delivery.ArtifactsDir(c.cfg.DatabaseFile))
	if err != nil {
		return err
	}
	staged, err := arts.Stage(in)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer staged.Discard()
	created, err := st.PutArtifact(context.Background(), store.Artifact{Ref: staged.Ref, Name: name, SizeBytes: staged.SizeBytes,
		CreatedAt: time.Now()}, staged.Commit)
	if err != nil {
		return err
	}
	if c.json() {
		return printJSON(out, map[string]any{"ref": staged.Ref, "name": name, "size_bytes": staged.SizeBytes, "created": created})
	}
	if !created {
		fmt.Fprintf(errOut, "%s: already held\n", staged.Ref)
	}
	// Only the ref on stdout, so that ref=$(shrike-cp artifact put FILE) works.
	fmt.Fprintln(out, staged.Ref)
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
			v = append(v, map[string]any{"ref": a.Ref, "name": a.Name, "size_bytes": a.SizeBytes, "created_at": stamp(a.CreatedAt),
				"config_sets": nonNil(a.ConfigSets)})
		}
		return printJSON(out, v)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "REF\tNAME\tSIZE\tCREATED\tCONFIG SETS")
	for _, a := range list {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", a.Ref, dash(peertext.Clip(a.Name, 64)), a.SizeBytes, stamp(a.CreatedAt),
			dash(strings.Join(a.ConfigSets, ",")))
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
	st, err := c.openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	arts, err := delivery.OpenArtifacts(delivery.ArtifactsDir(c.cfg.DatabaseFile))
	if err != nil {
		return err
	}
	err = st.DeleteArtifact(context.Background(), ref, func() (store.Tomb, error) {
		// A plain nil on error: a nil *delivery.Tomb in the interface would
		// not compare equal to nil.
		t, err := arts.Tombstone(ref)
		if err != nil {
			return nil, err
		}
		return t, nil
	})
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
