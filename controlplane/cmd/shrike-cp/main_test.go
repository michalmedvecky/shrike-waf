package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/store"
	"github.com/michalmedvecky/shrike-waf/controlplane/internal/testcert"
)

func TestCommands(t *testing.T) {
	dir := t.TempDir()
	cert, key := testcert.Write(t, dir, "cp.example")
	cfg := dir + "/shrike-cp.yaml"
	if err := os.WriteFile(cfg, []byte("database_file: "+dir+"/cp.db\ntls: {cert_file: "+cert+", key_file: "+key+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append(args, "--config", cfg), &out)
		return out.String(), err
	}
	out, err := cmd("token", "create", "--uses", "3", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var created map[string]any
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatal(err)
	}
	token, _ := created["token"].(string)
	if !strings.HasPrefix(token, "shrk_enrol_") || !strings.Contains(created["snippet"].(string), `printf '\ncontrol_plane:\n  url: %s\n' 'https://cp.example:8443'`) ||
		created["uses_allowed"] != 3.0 || created["state"] != "active" {
		t.Fatalf("token create: %s", out)
	}
	if out, err := cmd("token", "list"); err != nil || strings.Contains(out, token) || !strings.Contains(out, "0/3") {
		t.Fatalf("token list (must not show the token): %s %v", out, err)
	}
	if out, err := cmd("token", "revoke", created["id"].(string)); err != nil || !strings.Contains(out, "revoked") {
		t.Fatalf("token revoke: %s %v", out, err)
	}
	if out, _ := cmd("token", "list", "--output", "json"); !strings.Contains(out, `"state": "revoked"`) {
		t.Fatalf("token list after revoke: %s", out)
	}
	if _, err := cmd("instance", "revoke", "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); err == nil || !strings.Contains(err.Error(), "no instance") {
		t.Errorf("revoking an unknown instance: %v", err)
	}
	if _, err := cmd("token", "create", "--instance", "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); err == nil {
		t.Error("a token for an unknown instance was created")
	}
	if out, err := cmd("instance", "list", "--output", "json"); err != nil || strings.TrimSpace(out) != "[]" {
		t.Errorf("instance list: %q %v", out, err)
	}
	for _, tc := range []struct {
		args []string
		want string
		bare bool // without --config
	}{
		{[]string{"token", "create", "--expires", "169h"}, "token create: --expires: 169h must be above 0 and at most 168h", false},
		{[]string{"token", "create", "--expires", "30d"}, `token create: --expires: "30d" is not a duration`, false},
		{[]string{"token", "create", "--uses", "0"}, "token create: --uses: 0 must be at least 1", false},
		{[]string{"token", "create", "--uses", "abc"}, `token create: --uses: "abc" is not a number`, false},
		{[]string{"token", "create", "--uses"}, "token create: --uses: needs a value", true},
		{[]string{"token", "create", "--instance", "x", "--uses", "2"}, "token create: --uses: a token for an existing instance", false},
		{[]string{"token", "create", "--output", "yaml"}, `token create: --output: "yaml" must be text or json`, false},
		{[]string{"token", "create", "--name-hint", "web"}, "token create: --name-hint: unknown flag", false},
		{[]string{"token", "list", "--confg", "x"}, "token list: --confg: unknown flag", false},
		{[]string{"token", "list", "extra"}, `token list: unexpected argument "extra"`, false},
		{[]string{"token", "revoke"}, "token revoke: missing the token ID", false},
		{[]string{"instance", "revoke"}, "instance revoke: missing the instance ID", false},
		{[]string{"serve", "--output", "json"}, "serve: --output: unknown flag", false},
		{[]string{"token"}, "token: missing subcommand", true},
		{[]string{"token", "show"}, `token: unknown subcommand "show"`, false},
		{[]string{"nope"}, `unknown command "nope"`, false},
		{[]string{}, "no command", true},
	} {
		_, err := cmd(tc.args...)
		if tc.bare {
			err = run(tc.args, &bytes.Buffer{})
		}
		var ue *usageError
		if !errors.As(err, &ue) || ue.Error() != tc.want && !strings.HasPrefix(ue.Error(), tc.want) {
			t.Errorf("%v: %v, want a usage error %q", tc.args, err, tc.want)
			continue
		}
		u := ue.usage()
		if name := strings.Join(tc.args[:min(2, len(tc.args))], " "); usages[name] != "" &&
			u != "usage:\n  "+usages[name]+"\n" {
			t.Errorf("%v: usage %q", tc.args, u)
		}
	}
}

func TestTokenCreateNeedsTheCertificate(t *testing.T) {
	dir := t.TempDir()
	cfg := dir + "/shrike-cp.yaml"
	if err := os.WriteFile(cfg, []byte("database_file: "+dir+"/cp.db\ntls: {cert_file: "+dir+"/cert.pem, key_file: "+dir+"/key.pem}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run([]string{"token", "create", "--config", cfg}, &out)
	if err == nil || !strings.Contains(err.Error(), "no token created: tls.cert_file: "+dir+"/cert.pem: no such file") || out.Len() != 0 {
		t.Fatalf("%v, output %q", err, out.String())
	}
	if _, err := os.Stat(dir + "/cp.db"); err == nil {
		t.Error("the database was opened, so a token may have been stored")
	}
	// A certificate without a DNS name, and no external_url: same.
	testcert.Write(t, dir, "192.0.2.1")
	if err := run([]string{"token", "create", "--config", cfg}, &out); err == nil || !strings.Contains(err.Error(), "set external_url") {
		t.Fatalf("%v", err)
	}
}

func TestSnippetQuotesItsValues(t *testing.T) {
	s := snippet("shrk_enrol_abc", "https://cp.example:8443")
	for _, want := range []string{
		`printf '%s\n' 'shrk_enrol_abc' | sudo install`,
		`printf '\ncontrol_plane:\n  url: %s\n' 'https://cp.example:8443' | sudo tee`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("snippet lacks %q:\n%s", want, s)
		}
	}
}

func TestInstanceListAndClearConflict(t *testing.T) {
	dir := t.TempDir()
	cert, key := testcert.Write(t, dir, "cp.example")
	cfg := dir + "/shrike-cp.yaml"
	if err := os.WriteFile(cfg, []byte("database_file: "+dir+"/cp.db\ntls: {cert_file: "+cert+", key_file: "+key+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append(args, "--config", cfg), &out)
		return out.String(), err
	}
	st, err := store.Open(dir + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	var ids []string
	for i, name := range []string{"web-01", "web-02"} {
		h := []byte{byte(i)}
		if _, err := st.CreateToken(ctx, store.NewToken{Hash: h, UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		e, err := st.Enrol(ctx, store.Enrolment{TokenHash: h, SecretHash: h, Name: name, Labels: map[string]string{},
			Version: "0.5.0", Commit: "abc", Source: "192.0.2.9", Now: now})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, e.InstanceID)
	}
	if _, err := st.LinkOpened(ctx, store.LinkOpen{InstanceID: ids[0], LinkID: "L", SecretHash: []byte{0}, Source: "198.51.100.7", Version: "0.6.0",
		At: now.Add(-12 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if err := st.LinkFlush(ctx, store.LinkFlush{Statuses: []store.LinkStatus{{InstanceID: ids[0], LinkID: "L",
		Status: []byte(`{}`), ClockOffset: -7200 * time.Millisecond, At: now}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetConflict(ctx, ids[1], store.Conflict{At: now, Sources: [2]string{"192.0.2.1", "192.0.2.2"},
		Names: [2]string{"web-02", "web-02-copy"}}); err != nil {
		t.Fatal(err)
	}
	st.Close()

	out, err := cmd("instance", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"LINK", "web-01  active    online", "12s ago", "0.6.0", "198.51.100.7", "web-02  conflict  offline",
		"two hosts use its credential: web-02 (192.0.2.1) and web-02-copy (192.0.2.2)",
		"Enrol one host as a new instance", "shrike-cp instance clear-conflict " + ids[1],
		"restart shriked on the other host", "web-01 (" + ids[0] + "): its clock is 7.2 s behind"} {
		if !strings.Contains(out, want) {
			t.Errorf("instance list lacks %q:\n%s", want, out)
		}
	}
	out, err = cmd("instance", "list", "--output", "json")
	var list []map[string]any
	if err != nil || json.Unmarshal([]byte(out), &list) != nil || len(list) != 2 {
		t.Fatalf("json: %s %v", out, err)
	}
	byName := map[string]map[string]any{}
	for _, v := range list {
		byName[v["name"].(string)] = v
	}
	a, b := byName["web-01"], byName["web-02"]
	if a["online"] != true || a["last_contact_at"] == nil || a["conflict"] != nil ||
		b["online"] != false || b["conflict"].(map[string]any)["sources"].([]any)[1] != "192.0.2.2" ||
		b["conflict"].(map[string]any)["names"].([]any)[1] != "web-02-copy" || a["clock_offset_ms"] != float64(-7200) {
		t.Errorf("json: %s", out)
	}

	if out, err := cmd("instance", "clear-conflict", ids[1]); err != nil || !strings.Contains(out, "cleared the conflict") ||
		!strings.Contains(out, "Restart shriked") {
		t.Fatalf("clear-conflict: %q %v", out, err)
	}
	if out, err := cmd("instance", "clear-conflict", ids[1]); err != nil || !strings.Contains(out, "is not in conflict") {
		t.Fatalf("clear-conflict again: %q %v", out, err)
	}
	if _, err := cmd("instance", "clear-conflict", "01JF8Z3W5V9Q4H2N6M7K8P0R1S"); err == nil || !strings.Contains(err.Error(), "no instance") {
		t.Errorf("unknown: %v", err)
	}
	var ue *usageError
	if _, err := cmd("instance", "clear-conflict"); !errors.As(err, &ue) || ue.Error() != "instance clear-conflict: missing the instance ID" {
		t.Errorf("no id: %v", err)
	}
}

func TestServeRefusesASecondProcess(t *testing.T) {
	dir := t.TempDir()
	cert, key := testcert.Write(t, dir, "cp.example")
	cfg := dir + "/shrike-cp.yaml"
	if err := os.WriteFile(cfg, []byte("listen: 127.0.0.1:8443\ndatabase_file: "+dir+"/cp.db\ntls: {cert_file: "+cert+", key_file: "+key+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	held, err := lockDatabase(dir + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	err = run([]string{"serve", "--config", cfg}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "another shrike-cp serve is running") {
		t.Fatalf("serve with the lock held: %v", err)
	}
}

// On a fresh host the database's directory does not exist yet: serve
// creates it (0700) for the lock, then opens the database. Here it gets
// as far as listening, on a port already taken.
func TestServeCreatesTheDatabaseDirectory(t *testing.T) {
	dir := t.TempDir()
	cert, key := testcert.Write(t, dir, "cp.example")
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	db := dir + "/var/lib/shrike-cp/cp.db"
	cfg := dir + "/shrike-cp.yaml"
	if err := os.WriteFile(cfg, []byte("listen: "+taken.Addr().String()+"\ndatabase_file: "+db+
		"\ntls: {cert_file: "+cert+", key_file: "+key+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = run([]string{"serve", "--config", cfg}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "listen "+taken.Addr().String()) {
		t.Fatalf("serve: %v, want the listen error", err)
	}
	for _, p := range []string{db, db + ".lock"} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
	if fi, err := os.Stat(dir + "/var/lib/shrike-cp"); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("directory: %v %v", fi.Mode(), err)
	}
}

func TestAgo(t *testing.T) {
	now := time.Now()
	for d, want := range map[time.Duration]string{-time.Second: "0s ago", 12 * time.Second: "12s ago",
		5 * time.Minute: "5m ago", 3 * time.Hour: "3h ago", 72 * time.Hour: "3d ago"} {
		if got := ago(now.Add(-d), now); got != want {
			t.Errorf("%s: %s, want %s", d, got, want)
		}
	}
}
