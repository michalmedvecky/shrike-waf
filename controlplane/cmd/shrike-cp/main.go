// Command shrike-cp is the Shrike control plane (spec 15.5). See
// controlplane/README.md and dev-docs/control-plane.md.
//
//	shrike-cp serve [--config PATH]
//	shrike-cp token create [--uses N] [--expires 24h] [--name-hint NAME] [--instance ID] [--output json]
//	shrike-cp token list [--output json]
//	shrike-cp token revoke ID
//	shrike-cp instance list [--output json]
//	shrike-cp instance revoke ID
//
// Every command but serve works directly on the local database: only
// someone with a shell on the control plane host administers it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/config"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/creds"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/server"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
)

const usage = `usage:
  shrike-cp serve [--config PATH]
  shrike-cp token create [--uses N] [--expires 24h] [--name-hint NAME] [--instance ID] [--output json]
  shrike-cp token list [--output json]
  shrike-cp token revoke ID
  shrike-cp instance list [--output json]
  shrike-cp instance revoke ID
every command takes --config PATH (default ` + config.DefaultPath + `)
`

// errUsage makes the exit code 2.
var errUsage = errors.New("usage")

const maxTokenLifetime = 7 * 24 * time.Hour // C10, "Limits"

func main() {
	err := run(os.Args[1:], os.Stdout)
	switch {
	case errors.Is(err, errUsage):
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	case err != nil:
		fmt.Fprintln(os.Stderr, "shrike-cp: "+err.Error())
		os.Exit(1)
	}
}

// cmd is one invocation: its flags, and the config and store it opens.
type cmd struct {
	fs         *flag.FlagSet
	configPath *string
	output     *string
	cfg        config.Config
}

func newCmd(name string) *cmd {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return &cmd{fs: fs, configPath: fs.String("config", config.DefaultPath, "config file"),
		output: fs.String("output", "text", "text or json")}
}

// parse parses flags (also after positional arguments) and the config.
func (c *cmd) parse(args []string, positional int) ([]string, error) {
	var rest []string
	for {
		if err := c.fs.Parse(args); err != nil {
			return nil, fmt.Errorf("%w: %v", errUsage, err)
		}
		args = c.fs.Args()
		if len(args) == 0 {
			break
		}
		rest, args = append(rest, args[0]), args[1:]
	}
	if len(rest) != positional || (*c.output != "text" && *c.output != "json") {
		return nil, errUsage
	}
	explicit := false
	c.fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "config" })
	cfg, err := config.Load(*c.configPath, explicit)
	c.cfg = cfg
	return rest, err
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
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
	}
	return errUsage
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
	c := newCmd("serve")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	st, err := store.Open(c.cfg.DatabaseFile)
	if err != nil {
		return err
	}
	defer st.Close()
	log := newLogger()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("starting", "external_url", c.cfg.ExternalURL, "database_file", c.cfg.DatabaseFile)
	err = server.New(st, log).ServeTLS(ctx, c.cfg.Listen, c.cfg.TLS.CertFile, c.cfg.TLS.KeyFile)
	if err != nil {
		return fmt.Errorf("serve %s: %w (tls.cert_file %s, tls.key_file %s)", c.cfg.Listen, err, c.cfg.TLS.CertFile, c.cfg.TLS.KeyFile)
	}
	log.Info("stopped")
	return nil
}

// open parses args and opens the store.
func open(name string, args []string, positional int) (*cmd, store.Store, []string, error) {
	c := newCmd(name)
	rest, err := c.parse(args, positional)
	if err != nil {
		return nil, nil, nil, err
	}
	st, err := store.Open(c.cfg.DatabaseFile)
	return c, st, rest, err
}

var nameHint = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func tokenCreate(args []string, out io.Writer) error {
	c := newCmd("token create")
	uses := c.fs.Int("uses", 1, "instances the token may enrol")
	expires := c.fs.Duration("expires", 24*time.Hour, "lifetime, at most 168h")
	hint := c.fs.String("name-hint", "", "a note on the instance(s) it is for")
	instance := c.fs.String("instance", "", "re-enrol this existing instance")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	switch {
	case *uses < 1:
		return fmt.Errorf("--uses: %d must be at least 1", *uses)
	case *instance != "" && *uses != 1:
		return fmt.Errorf("--uses: a token for an existing instance is single use")
	case *expires <= 0 || *expires > maxTokenLifetime:
		return fmt.Errorf("--expires: %s must be above 0 and at most 168h (7 days)", *expires)
	case *hint != "" && !nameHint.MatchString(*hint):
		return fmt.Errorf("--name-hint: %q must be an RFC 1123 label", *hint)
	}
	st, err := store.Open(c.cfg.DatabaseFile)
	if err != nil {
		return err
	}
	defer st.Close()
	token := creds.NewToken()
	now := time.Now()
	t, err := st.CreateToken(context.Background(), store.NewToken{Hash: creds.Hash(token), InstanceID: *instance,
		UsesAllowed: *uses, NameHint: *hint, CreatedAt: now, ExpiresAt: now.Add(*expires)})
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("--instance: no instance %s (see shrike-cp instance list)", *instance)
	} else if err != nil {
		return err
	}
	snip := snippet(token, c.cfg.ExternalURL)
	if *c.output == "json" {
		v := tokenJSON(t)
		v["token"], v["snippet"] = token, snip
		return printJSON(out, v)
	}
	fmt.Fprintf(out, "enrolment token %s (shown once; %d use(s), expires %s):\n\n%s\n\nrun on the instance:\n\n%s",
		t.ID, t.UsesAllowed, stamp(t.ExpiresAt), token, snip)
	return nil
}

// snippet is the enrolment snippet of C10 (enrolment rule 2), filled in.
func snippet(token, url string) string {
	return `sudo install -D -m 0644 /usr/share/shrike/systemd/control-plane-link.conf \
  /etc/systemd/system/shriked.service.d/control-plane-link.conf
printf '%s\n' '` + token + `' | sudo install -m 0600 -o shrike -g shrike /dev/stdin /etc/shrike/enrolment-token
grep -q '^control_plane:' /etc/shrike/shriked.yaml || printf '\ncontrol_plane:\n  url: ` + url + `\n' | sudo tee -a /etc/shrike/shriked.yaml >/dev/null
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
		"instance_id": t.InstanceID, "name_hint": t.NameHint, "created_at": stamp(t.CreatedAt), "expires_at": stamp(t.ExpiresAt)}
}

func tokenList(args []string, out io.Writer) error {
	c, st, _, err := open("token list", args, 0)
	if err != nil {
		return err
	}
	defer st.Close()
	tokens, err := st.Tokens(context.Background())
	if err != nil {
		return err
	}
	if *c.output == "json" {
		list := []map[string]any{}
		for _, t := range tokens {
			list = append(list, tokenJSON(t))
		}
		return printJSON(out, list)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tUSES\tEXPIRES\tINSTANCE\tNAME HINT")
	for _, t := range tokens {
		fmt.Fprintf(tw, "%s\t%s\t%d/%d\t%s\t%s\t%s\n", t.ID, tokenState(t, time.Now()), t.Uses, t.UsesAllowed,
			stamp(t.ExpiresAt), dash(t.InstanceID), dash(t.NameHint))
	}
	return tw.Flush()
}

func instanceList(args []string, out io.Writer) error {
	c, st, _, err := open("instance list", args, 0)
	if err != nil {
		return err
	}
	defer st.Close()
	instances, err := st.Instances(context.Background())
	if err != nil {
		return err
	}
	if *c.output == "json" {
		list := []map[string]any{}
		for _, in := range instances {
			v := map[string]any{"id": in.ID, "name": in.Name, "labels": in.Labels, "version": in.Version,
				"commit": in.Commit, "created_at": stamp(in.CreatedAt), "enrolled_at": stamp(in.EnrolledAt),
				"revoked_at": nil, "last_source": in.LastSource}
			if in.RevokedAt != nil {
				v["revoked_at"] = stamp(*in.RevokedAt)
			}
			list = append(list, v)
		}
		return printJSON(out, list)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATE\tVERSION\tENROLLED\tSOURCE")
	for _, in := range instances {
		state := "active"
		if in.RevokedAt != nil {
			state = "revoked"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", in.ID, in.Name, state, dash(in.Version), stamp(in.EnrolledAt), dash(in.LastSource))
	}
	return tw.Flush()
}

func revoke(args []string, out io.Writer, kind string, fn func(store.Store, string) error) error {
	_, st, rest, err := open(kind+" revoke", args, 1)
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
