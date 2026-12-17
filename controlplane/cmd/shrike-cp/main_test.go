package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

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
