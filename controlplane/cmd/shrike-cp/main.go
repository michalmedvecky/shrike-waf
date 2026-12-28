// Command shrike-cp is the Shrike control plane (spec 15.5). See
// controlplane/README.md and dev-docs/control-plane.md.
//
//	shrike-cp serve [--config PATH]
//	shrike-cp token create [--uses N] [--expires 24h] [--instance ID] [--output json]
//	shrike-cp token list [--output json]
//	shrike-cp token revoke ID
//	shrike-cp instance list [--sync VALUE] [--selector k=v,...] [--output json]
//	shrike-cp instance revoke ID
//	shrike-cp instance show ID [--output json]
//	shrike-cp instance redeliver ID|--all|--selector k=v,...
//	shrike-cp delivery pause|resume
//	shrike-cp instance clear-conflict ID
//	shrike-cp configset put NAME -f FILE|DIR|- [--selector k=v,...|--all] [--output json]
//	shrike-cp configset list [--output json]
//	shrike-cp configset show NAME [--output json]
//	shrike-cp configset delete NAME [--keep-delivered]
//	shrike-cp artifact put FILE|- [--name NAME] [--output json]
//	shrike-cp artifact list [--output json]
//	shrike-cp artifact delete REF
//
// Every command but serve works directly on the local database: only
// someone with a shell on the control plane host administers it.
// Every command must run as the database file's owner (checkOwner).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/config"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/creds"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/delivery"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/server"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

// usages is each command's usage line.
var usages = map[string]string{
	"serve":                   "shrike-cp serve [--config PATH]",
	"token create":            "shrike-cp token create [--uses N] [--expires 24h] [--instance ID] [--output json] [--config PATH]",
	"token list":              "shrike-cp token list [--output json] [--config PATH]",
	"token revoke":            "shrike-cp token revoke ID [--config PATH]",
	"instance list":           "shrike-cp instance list [--sync VALUE] [--selector key=value,...] [--output json] [--config PATH]",
	"instance revoke":         "shrike-cp instance revoke ID [--config PATH]",
	"instance show":           "shrike-cp instance show ID [--output json] [--config PATH]",
	"instance redeliver":      "shrike-cp instance redeliver ID|--all|--selector key=value,... [--config PATH]",
	"delivery pause":          "shrike-cp delivery pause [--config PATH]",
	"delivery resume":         "shrike-cp delivery resume [--config PATH]",
	"instance clear-conflict": "shrike-cp instance clear-conflict ID [--config PATH]",
	"configset put":           "shrike-cp configset put NAME -f FILE|DIR|- [--selector key=value,...|--all] [--output json] [--config PATH]",
	"configset list":          "shrike-cp configset list [--output json] [--config PATH]",
	"configset show":          "shrike-cp configset show NAME [--output json] [--config PATH]",
	"configset delete":        "shrike-cp configset delete NAME [--keep-delivered] [--config PATH]",
	"artifact put":            "shrike-cp artifact put FILE|- [--name NAME] [--output json] [--config PATH]",
	"artifact list":           "shrike-cp artifact list [--output json] [--config PATH]",
	"artifact delete":         "shrike-cp artifact delete REF [--config PATH]",
}

var order = []string{"serve", "token create", "token list", "token revoke", "instance list", "instance revoke",
	"instance show", "instance redeliver", "instance clear-conflict", "configset put", "configset list", "configset show", "configset delete",
	"artifact put", "artifact list", "artifact delete", "delivery pause", "delivery resume"}

// usageError is a wrong invocation: exit code 2, the problem and the
// usage of the command (every command when cmd is unknown).
type usageError struct{ cmd, msg string }

func (e *usageError) Error() string {
	if e.cmd == "" {
		return e.msg
	}
	return e.cmd + ": " + e.msg
}

// usage returns the usage lines of e's command, or of every command whose
// name starts with it.
func (e *usageError) usage() string {
	var b strings.Builder
	b.WriteString("usage:")
	for _, name := range order {
		if name == e.cmd || e.cmd == "" || strings.HasPrefix(name, e.cmd+" ") {
			b.WriteString("\n  " + usages[name])
		}
	}
	if _, ok := usages[e.cmd]; !ok {
		b.WriteString("\nevery command takes --config PATH (default " + config.DefaultPath + ")")
	}
	return b.String() + "\n"
}

func usageErr(cmd, format string, a ...any) error {
	return &usageError{cmd: cmd, msg: fmt.Sprintf(format, a...)}
}

const maxTokenLifetime = 7 * 24 * time.Hour // C10, "Limits"

func main() {
	err := run(os.Args[1:], os.Stdout)
	var ue *usageError
	switch {
	case errors.As(err, &ue):
		fmt.Fprintf(os.Stderr, "shrike-cp: %s\n%s", ue.Error(), ue.usage())
		os.Exit(2)
	case err != nil:
		fmt.Fprintln(os.Stderr, "shrike-cp: "+err.Error())
		os.Exit(1)
	}
}

// cmd is one invocation: its flags, and the config it reads.
type cmd struct {
	name       string
	fs         *flag.FlagSet
	configPath *string
	output     *string
	cfg        config.Config
	// badValue is set by a flag whose value is wrong, with the message.
	badValue error
}

func newCmd(name string, output bool) *cmd {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := &cmd{name: name, fs: fs, configPath: fs.String("config", config.DefaultPath, "config file")}
	if output {
		c.output = new(string)
		*c.output = "text"
		c.value("output", "text or json", func(v string) error {
			if v != "text" && v != "json" {
				return fmt.Errorf("%q must be text or json", v)
			}
			*c.output = v
			return nil
		})
	}
	return c
}

// value defines a flag whose parse errors are usage errors naming the flag.
func (c *cmd) value(name, help string, set func(string) error) {
	c.fs.Func(name, help, func(v string) error {
		if err := set(v); err != nil {
			c.badValue = usageErr(c.name, "--%s: %v", name, err)
			return err
		}
		return nil
	})
}

func (c *cmd) json() bool { return c.output != nil && *c.output == "json" }

// parse parses flags (also after positional arguments) and the config.
// A positional name in brackets ("[the instance ID]") is optional.
func (c *cmd) parse(args []string, positional ...string) ([]string, error) {
	required := 0
	for _, p := range positional {
		if !strings.HasPrefix(p, "[") {
			required++
		}
	}
	var rest []string
	for {
		if err := c.fs.Parse(args); err != nil {
			return nil, c.flagError(err)
		}
		args = c.fs.Args()
		if len(args) == 0 {
			break
		}
		rest, args = append(rest, args[0]), args[1:]
	}
	switch {
	case len(rest) < required:
		return nil, usageErr(c.name, "missing %s", positional[len(rest)])
	case len(rest) > len(positional):
		return nil, usageErr(c.name, "unexpected argument %q", rest[len(positional)])
	}
	explicit := false
	c.fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "config" })
	cfg, err := config.Load(*c.configPath, explicit)
	c.cfg = cfg
	return rest, err
}

// flagError turns an error of the flag package into a usage error.
func (c *cmd) flagError(err error) error {
	if c.badValue != nil {
		return c.badValue
	}
	msg := err.Error()
	if f, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		return usageErr(c.name, "--%s: unknown flag", strings.TrimPrefix(f, "-"))
	}
	if f, ok := strings.CutPrefix(msg, "flag needs an argument: -"); ok {
		return usageErr(c.name, "--%s: needs a value", strings.TrimPrefix(f, "-"))
	}
	return usageErr(c.name, "%s", msg)
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return usageErr("", "no command")
	}
	verb := strings.Join(args[:min(2, len(args))], " ")
	switch {
	case args[0] == "serve":
		return serve(args[1:])
	case verb == "token create":
		return tokenCreate(args[2:], out)
	case verb == "token list":
		return tokenList(args[2:], out)
	case verb == "token revoke":
		return revoke(args[2:], out, "token", func(s store.Store, id string) error { return s.RevokeToken(context.Background(), id, time.Now()) })
	case verb == "instance list":
		return instanceList(args[2:], out)
	case verb == "instance revoke":
		return revoke(args[2:], out, "instance", func(s store.Store, id string) error {
			return s.RevokeInstance(context.Background(), id, time.Now())
		})
	case verb == "instance show":
		return instanceShow(args[2:], out)
	case verb == "instance redeliver":
		return instanceRedeliver(args[2:], out)
	case verb == "delivery pause":
		return deliveryPause(args[2:], out, true)
	case verb == "delivery resume":
		return deliveryPause(args[2:], out, false)
	case verb == "instance clear-conflict":
		return clearConflict(args[2:], out)
	case verb == "configset put":
		return configsetPut(args[2:], out)
	case verb == "configset list":
		return configsetList(args[2:], out)
	case verb == "configset show":
		return configsetShow(args[2:], out)
	case verb == "configset delete":
		return configsetDelete(args[2:], out)
	case verb == "artifact put":
		return artifactPut(args[2:], out)
	case verb == "artifact list":
		return artifactList(args[2:], out)
	case verb == "artifact delete":
		return artifactDelete(args[2:], out)
	case args[0] == "token" || args[0] == "instance" || args[0] == "configset" || args[0] == "artifact":
		if len(args) == 1 {
			return usageErr(args[0], "missing subcommand")
		}
		return usageErr(args[0], "unknown subcommand %q", args[1])
	}
	return usageErr("", "unknown command %q", args[0])
}

func newLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			switch a.Key {
			case slog.TimeKey:
				return slog.String(a.Key, a.Value.Time().UTC().Format("2006-01-02T15:04:05.000Z"))
			case slog.LevelKey:
				return slog.String(a.Key, strings.ToLower(a.Value.String()))
			}
			return a
		},
	}))
}

func serve(args []string) error {
	c := newCmd("serve", false)
	if _, err := c.parse(args); err != nil {
		return err
	}
	// Certificate first: it is the first thing a new operator meets, and
	// external_url may come from it.
	if _, err := c.cfg.CheckTLS(); err != nil {
		return err
	}
	lock, err := lockDatabase(c.cfg.DatabaseFile)
	if err != nil {
		return err
	}
	defer lock.Close()
	st, err := store.Open(c.cfg.DatabaseFile)
	if err != nil {
		return err
	}
	defer st.Close()
	ln, err := net.Listen("tcp", c.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", c.cfg.Listen, err)
	}
	// No link survives a restart; a process that died left them marked.
	// Cleared once the port is ours (so a second serve that fails to bind
	// never clears the links of the first) and before any is accepted.
	if err := st.ResetLinks(context.Background()); err != nil {
		ln.Close()
		return fmt.Errorf("database %s: %w", c.cfg.DatabaseFile, err)
	}
	log := newLogger()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	arts, err := delivery.OpenArtifacts(delivery.ArtifactsDir(c.cfg.DatabaseFile))
	if err != nil {
		ln.Close()
		return err
	}
	log.Info("starting", "external_url", c.cfg.ExternalURL, "database_file", c.cfg.DatabaseFile)
	if err := server.New(st, arts, log).ServeTLS(ctx, ln, c.cfg.TLS.CertFile, c.cfg.TLS.KeyFile); err != nil {
		return fmt.Errorf("serve %s: %w", c.cfg.Listen, err)
	}
	log.Info("stopped")
	return nil
}

// open parses args and opens the store (openStore).
func open(name string, output bool, args []string, positional ...string) (*cmd, store.Store, []string, error) {
	c := newCmd(name, output)
	rest, err := c.parse(args, positional...)
	if err != nil {
		return nil, nil, nil, err
	}
	st, err := c.openStore()
	return c, st, rest, err
}

// openStore opens the store. Every command that opens it, reads
// included, must run as the owner of the database (checkOwner): opening
// a WAL database creates its -wal and -shm files.
func (c *cmd) openStore() (store.Store, error) {
	if err := checkOwner(c.cfg.DatabaseFile, c.name); err != nil {
		return nil, err
	}
	return store.Open(c.cfg.DatabaseFile)
}

func tokenCreate(args []string, out io.Writer) error {
	c := newCmd("token create", true)
	uses, expires := 1, 24*time.Hour
	c.value("uses", "instances the token may enrol", func(v string) error {
		n, err := strconv.Atoi(v)
		switch {
		case err != nil:
			return fmt.Errorf("%q is not a number", v)
		case n < 1:
			return fmt.Errorf("%d must be at least 1", n)
		}
		uses = n
		return nil
	})
	c.value("expires", "lifetime, at most 168h", func(v string) error {
		d, err := time.ParseDuration(v)
		switch {
		case err != nil:
			return fmt.Errorf("%q is not a duration such as 30m, 24h or 168h", v)
		case d <= 0 || d > maxTokenLifetime:
			return fmt.Errorf("%s must be above 0 and at most 168h (7 days)", v)
		}
		expires = d
		return nil
	})
	instance := c.fs.String("instance", "", "re-enrol this existing instance")
	if _, err := c.parse(args); err != nil {
		return err
	}
	if *instance != "" && uses != 1 {
		return usageErr(c.name, "--uses: a token for an existing instance (--instance) is single use")
	}
	// A snippet is never printed for a control plane that cannot serve it.
	if _, err := c.cfg.CheckTLS(); err != nil {
		return fmt.Errorf("no token created: %w", err)
	}
	st, err := c.openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	token := creds.NewToken()
	now := time.Now()
	t, err := st.CreateToken(context.Background(), store.NewToken{Hash: creds.Hash(token), InstanceID: *instance,
		UsesAllowed: uses, CreatedAt: now, ExpiresAt: now.Add(expires)})
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("--instance: no instance %s (see shrike-cp instance list)", *instance)
	} else if err != nil {
		return err
	}
	snip := snippet(token, c.cfg.ExternalURL)
	if c.json() {
		v := tokenJSON(t)
		v["token"], v["snippet"] = token, snip
		return printJSON(out, v)
	}
	fmt.Fprintf(out, "enrolment token %s (shown once; %d use(s), expires %s):\n\n%s\n\nrun on the instance:\n\n%s",
		t.ID, t.UsesAllowed, stamp(t.ExpiresAt), token, snip)
	return nil
}

// snippet is the enrolment snippet of C10 (enrolment rule 2), filled in.
// It runs as root on the instance: the token and url go in only as
// single-quoted printf arguments, never into a format, and both are
// limited to characters that are safe there (creds.NewToken is base64url,
// config.CheckOrigin allows letters, digits and ".:[]-").
func snippet(token, url string) string {
	return `sudo install -D -m 0644 /usr/share/shrike/systemd/control-plane-link.conf \
  /etc/systemd/system/shriked.service.d/control-plane-link.conf
printf '%s\n' '` + token + `' | sudo install -m 0600 -o shrike -g shrike /dev/stdin /etc/shrike/enrolment-token
sudo grep -q '^control_plane:' /etc/shrike/shriked.yaml || printf '\ncontrol_plane:\n  url: %s\n' '` + url + `' | sudo tee -a /etc/shrike/shriked.yaml >/dev/null
sudo systemctl daemon-reload && sudo systemctl restart shriked
sudo shrikectl status --wait 60s
`
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func tokenState(t store.Token, now time.Time) string {
	switch {
	case t.RevokedAt != nil:
		return "revoked"
	case t.Uses >= t.UsesAllowed:
		return "used"
	case !now.Before(t.ExpiresAt):
		return "expired"
	}
	return "active"
}

func tokenJSON(t store.Token) map[string]any {
	return map[string]any{"id": t.ID, "state": tokenState(t, time.Now()), "uses": t.Uses, "uses_allowed": t.UsesAllowed,
		"instance_id": t.InstanceID, "created_at": stamp(t.CreatedAt), "expires_at": stamp(t.ExpiresAt)}
}

func tokenList(args []string, out io.Writer) error {
	c, st, _, err := open("token list", true, args)
	if err != nil {
		return err
	}
	defer st.Close()
	tokens, err := st.Tokens(context.Background())
	if err != nil {
		return err
	}
	if c.json() {
		list := []map[string]any{}
		for _, t := range tokens {
			list = append(list, tokenJSON(t))
		}
		return printJSON(out, list)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tUSES\tEXPIRES\tINSTANCE")
	for _, t := range tokens {
		fmt.Fprintf(tw, "%s\t%s\t%d/%d\t%s\t%s\n", t.ID, tokenState(t, time.Now()), t.Uses, t.UsesAllowed,
			stamp(t.ExpiresAt), dash(t.InstanceID))
	}
	return tw.Flush()
}

func instanceList(args []string, out io.Writer) error {
	c := newCmd("instance list", true)
	var only *store.Sync
	c.value("sync", "only instances with this sync verdict", func(v string) error {
		if !slices.Contains(store.Syncs, store.Sync(v)) {
			names := make([]string, len(store.Syncs))
			for i, s := range store.Syncs {
				names[i] = string(s)
			}
			return fmt.Errorf("%q is not one of %s", v, strings.Join(names, ", "))
		}
		s := store.Sync(v)
		only = &s
		return nil
	})
	var sel *delivery.Selector
	c.value("selector", "only instances whose labels match key=value,...", func(v string) error {
		s, err := delivery.ParseSelector(v)
		if err == nil && s.Empty() {
			err = errors.New("give at least one key=value")
		}
		sel = &s
		return err
	})
	if _, err := c.parse(args); err != nil {
		return err
	}
	st, err := c.openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	all, err := st.Instances(ctx)
	if err != nil {
		return err
	}
	paused, err := st.DeliveryPaused(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	var instances []store.Instance
	syncs := map[string]store.Sync{}
	for _, in := range all {
		v := syncOf(in, paused, now)
		if (only == nil || v == *only) && (sel == nil || sel.Matches(in.Labels)) {
			instances = append(instances, in)
			syncs[in.ID] = v
		}
	}
	if c.json() {
		list := []map[string]any{}
		for _, in := range instances {
			list = append(list, instanceJSON(in, paused, now))
		}
		return printJSON(out, list)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATE\tLINK\tLAST CONTACT\tVERSION\tSOURCE\tDESIRED\tSYNC\tDELIVERED\tRESULT\tLABELS")
	var conflicts, clocks []store.Instance
	for _, in := range instances {
		state, linked, source := "active", "offline", in.LastSource
		switch {
		case in.RevokedAt != nil:
			state = "revoked"
		case in.Conflict != nil:
			state = "conflict"
			conflicts = append(conflicts, in)
		}
		if in.Online(now) {
			linked, source = "online", in.LinkSource
		}
		contact := "-"
		if in.LastContactAt != nil {
			contact = ago(*in.LastContactAt, now)
		}
		if in.RevokedAt == nil && in.ClockOffset != nil && in.ClockOffset.Abs() > maxClockOffset {
			clocks = append(clocks, in)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", in.ID, in.Name, state, linked, contact,
			dash(in.Version), dash(source), desiredText(in.Desired), syncs[in.ID], deliveredText(in.Delivery),
			resultText(in.Delivery, now), labelsText(in.Labels))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, in := range conflicts {
		c := in.Conflict
		fmt.Fprintf(out, "\n%s is in conflict since %s: two hosts use its credential: %s (%s) and %s (%s). "+
			"Enrol one host as a new instance (shrike-cp token create, then the snippet on that host), "+
			"run shrike-cp instance clear-conflict %s, then restart shriked on the other host "+
			"(sudo systemctl restart shriked), or it reconnects only within an hour.\n",
			in.ID, stamp(c.At), dash(c.Names[0]), dash(c.Sources[0]), dash(c.Names[1]), dash(c.Sources[1]), in.ID)
	}
	printDeliveryNotes(out, instances)
	printSyncSummary(out, instances, syncs, paused)
	for _, in := range clocks {
		dir, off := "ahead of", *in.ClockOffset
		if off < 0 {
			dir, off = "behind", -off
		}
		fmt.Fprintf(out, "\n%s (%s): its clock is %.1f s %s the control plane's (at its last status): "+
			"check time synchronisation (NTP) on both hosts.\n", in.Name, in.ID, off.Seconds(), dir)
	}
	return nil
}

// printSyncSummary is the footer of instance list: how many instances
// have each sync verdict and each desired bundle, and the pause.
func printSyncSummary(out io.Writer, instances []store.Instance, syncs map[string]store.Sync, paused *time.Time) {
	if len(instances) == 0 {
		return
	}
	bySync, byDesired := map[store.Sync]int{}, map[string]int{}
	for _, in := range instances {
		bySync[syncs[in.ID]]++
		byDesired[desiredText(in.Desired)]++
	}
	var parts []string
	for _, v := range store.Syncs {
		if n := bySync[v]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, v))
		}
	}
	fmt.Fprintf(out, "\nsync: %s\n", strings.Join(parts, ", "))
	parts = parts[:0]
	for _, d := range slices.Sorted(maps.Keys(byDesired)) {
		parts = append(parts, fmt.Sprintf("%d %s", byDesired[d], d))
	}
	fmt.Fprintf(out, "desired: %s\n", strings.Join(parts, ", "))
	if paused != nil {
		fmt.Fprintf(out, "delivery paused since %s: no new offers; resume with shrike-cp delivery resume\n", stamp(*paused))
	}
}

// maxClockOffset: instance list notes a larger clock offset. TLS and
// token expiry tolerate it, but event times and logs no longer line up.
const maxClockOffset = 5 * time.Second

// ago is how long before now t was, for people: "12s ago", "5m ago".
func ago(t, now time.Time) string {
	d := max(now.Sub(t), 0)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func stampOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return stamp(*t)
}

// clearConflict clears an instance's conflict (C10 enrolment rule 12). The
// serving process reads the conflict at each upgrade, so the next link of
// the instance is accepted.
func clearConflict(args []string, out io.Writer) error {
	_, st, rest, err := open("instance clear-conflict", false, args, "the instance ID")
	if err != nil {
		return err
	}
	defer st.Close()
	was, err := st.ClearConflict(context.Background(), rest[0])
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no instance %s (see shrike-cp instance list)", rest[0])
	} else if err != nil {
		return err
	}
	if !was {
		fmt.Fprintf(out, "instance %s is not in conflict\n", rest[0])
		return nil
	}
	fmt.Fprintf(out, "cleared the conflict of instance %s. Restart shriked on the host that keeps this instance "+
		"(sudo systemctl restart shriked): until then it retries only hourly.\n", rest[0])
	return nil
}

func revoke(args []string, out io.Writer, kind string, fn func(store.Store, string) error) error {
	_, st, rest, err := open(kind+" revoke", false, args, "the "+kind+" ID")
	if err != nil {
		return err
	}
	defer st.Close()
	if err := fn(st, rest[0]); errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no %s %s (see shrike-cp %s list)", kind, rest[0], kind)
	} else if err != nil {
		return err
	}
	fmt.Fprintf(out, "revoked %s %s\n", kind, rest[0])
	return nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func printJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
