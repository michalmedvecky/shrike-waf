package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestCommands(t *testing.T) {
	dir := t.TempDir()
	cfg := dir + "/shrike-cp.yaml"
	if err := os.WriteFile(cfg, []byte("database_file: "+dir+"/cp.db\nexternal_url: https://cp.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append(args, "--config", cfg), &out)
		return out.String(), err
	}
	out, err := cmd("token", "create", "--uses", "3", "--name-hint", "web", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var created map[string]any
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatal(err)
	}
	token, _ := created["token"].(string)
	if !strings.HasPrefix(token, "shrk_enrol_") || !strings.Contains(created["snippet"].(string), "url: https://cp.example") ||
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
	for _, bad := range [][]string{{"token", "create", "--expires", "169h"}, {"token", "create", "--uses", "0"},
		{"token", "create", "--instance", "x", "--uses", "2"}, {"token", "create", "--name-hint", "Web 1"}} {
		if _, err := cmd(bad...); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	for _, bad := range [][]string{{}, {"token"}, {"token", "revoke"}, {"nope"}, {"token", "list", "--output", "yaml"}} {
		if err := run(bad, &bytes.Buffer{}); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v, want a usage error", bad, err)
		}
	}
}
