package config

import (
	"os"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := t.TempDir() + "/shrike-cp.yaml"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaults(t *testing.T) {
	c, err := Load(t.TempDir()+"/absent.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8443" || c.DatabaseFile != "/var/lib/shrike-cp/shrike-cp.db" ||
		!strings.HasPrefix(c.ExternalURL, "https://") || !strings.HasSuffix(c.ExternalURL, ":8443") {
		t.Fatalf("%+v", c)
	}
	if _, err := Load(t.TempDir()+"/absent.yaml", true); err == nil {
		t.Error("a missing --config file was accepted")
	}
	if c, err := Load(write(t, ""), true); err != nil || c.Listen != ":8443" {
		t.Errorf("empty file: %+v %v", c, err)
	}
}

func TestLoad(t *testing.T) {
	c, err := Load(write(t, `
listen: "[::]:443"
tls:
  cert_file: /etc/cp/cert.pem
  key_file: /etc/cp/key.pem
database_file: /srv/cp.db
external_url: https://cp.example.com
`), true)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Listen: "[::]:443", TLS: TLS{"/etc/cp/cert.pem", "/etc/cp/key.pem"}, DatabaseFile: "/srv/cp.db", ExternalURL: "https://cp.example.com"}
	if c != want {
		t.Fatalf("%+v", c)
	}
	if c, _ := Load(write(t, `listen: ":443"`), true); strings.Contains(c.ExternalURL, ":443") {
		t.Errorf("the default external_url names port 443: %s", c.ExternalURL)
	}
}

func TestInvalid(t *testing.T) {
	for body, want := range map[string]string{
		"listn: :1":                      "line 1: listn: unknown key",
		"tls:\n  cert: /x":               "line 2: tls.cert: unknown key",
		"listen: [1]":                    "line 1",
		"- a":                            "must be a mapping",
		"listen: nowhere":                `listen: "nowhere" must be address:port`,
		"database_file: cp.db":           `database_file: "cp.db" must be an absolute path`,
		"external_url: http://cp":        "external_url",
		"external_url: https://cp/path":  "external_url",
		"external_url: https://u@cp":     "external_url",
		"external_url: https://cp:1/":    "external_url",
		"external_url: https://cp?x=1":   "external_url",
		"tls:\n  key_file: relative.pem": "tls.key_file",
	} {
		_, err := Load(write(t, body), true)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.HasPrefix(err.Error(), "invalid config ") {
			t.Errorf("%q: %v, want %q", body, err, want)
		}
	}
}
