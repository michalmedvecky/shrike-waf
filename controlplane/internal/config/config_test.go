package config

import (
	"os"
	"strings"
	"testing"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/testcert"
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
	if c.Listen != ":8443" || c.DatabaseFile != "/var/lib/shrike-cp/shrike-cp.db" || c.ExternalURL != "" {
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
}

// tlsConfig writes a config naming a certificate for names, with extra
// lines, and loads it.
func tlsConfig(t *testing.T, extra string, names ...string) Config {
	t.Helper()
	cert, key := testcert.Write(t, t.TempDir(), names...)
	c, err := Load(write(t, "tls: {cert_file: "+cert+", key_file: "+key+"}\n"+extra), true)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestExternalURLDefaultsToTheCertificate(t *testing.T) {
	for _, tc := range []struct {
		extra string
		names []string
		want  string
	}{
		{"", []string{"*.example.com", "CP.example.com", "other.example.com"}, "https://cp.example.com:8443"},
		{`listen: ":443"`, []string{"cp.example.com"}, "https://cp.example.com"},
		{"external_url: https://lb.example.com", []string{"cp.example.com"}, "https://lb.example.com"},
		{"external_url: https://192.0.2.1:9443", []string{"192.0.2.1"}, "https://192.0.2.1:9443"},
	} {
		c := tlsConfig(t, tc.extra, tc.names...)
		if _, err := c.CheckTLS(); err != nil || c.ExternalURL != tc.want {
			t.Errorf("%v %q: %q %v, want %q", tc.names, tc.extra, c.ExternalURL, err, tc.want)
		}
	}
	c := tlsConfig(t, "", "192.0.2.1")
	if _, err := c.CheckTLS(); err == nil || !strings.Contains(err.Error(), "set external_url") || c.ExternalURL != "" {
		t.Errorf("a certificate without a DNS name: %v", err)
	}
}

func TestCheckTLSSaysHowToFixIt(t *testing.T) {
	dir := t.TempDir()
	cert, key := testcert.Write(t, dir, "cp.example.com")
	other, _ := testcert.Write(t, t.TempDir(), "cp.example.com")
	for _, tc := range []struct {
		cert, key, want string
	}{
		{dir + "/none.pem", key, "tls.cert_file: " + dir + "/none.pem: no such file: put the control plane's certificate chain there"},
		{cert, dir + "/none.pem", "tls.key_file: " + dir + "/none.pem: no such file: put the private key"},
		{other, key, "both must be PEM"},
		{key, cert, "both must be PEM"},
	} {
		c := Defaults()
		c.TLS = TLS{tc.cert, tc.key}
		if _, err := c.CheckTLS(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %q", c.TLS, err, tc.want)
		}
	}
}

func TestCheckOrigin(t *testing.T) {
	for _, ok := range []string{"https://cp", "https://cp.example.com", "https://CP-1.example.com:8443",
		"https://192.0.2.1", "https://[2001:db8::1]:443", "https://xn--bcher-kva.example"} {
		if err := CheckOrigin(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://cp", "https://cp/", "https://cp/path", "https://u@cp", "https://cp?x=1",
		"https://cp#f", "https://", "https://:443", "https://cp:", "https://cp:0", "https://cp:65536", "https://cp:08443",
		"https://a';id;'", "https://a$(id)", "https://a%27b", "https://a%s", "https://[fe80::1%25eth0]:8443",
		"https://a b", "https://a\nb", "https://-a.example", "https://a-.example", "https://a..example",
		"https://cp.example.", "https://a_b.example", "https://[192.0.2.1]", "https://2001:db8::1",
		"https://cp:1:2", "https://" + strings.Repeat("a", 64) + ".example"} {
		if err := CheckOrigin(bad); err == nil || !strings.HasPrefix(err.Error(), "external_url: ") {
			t.Errorf("%q was accepted: %v", bad, err)
		}
	}
}

func TestInvalid(t *testing.T) {
	for body, want := range map[string]string{
		"listn: :1":                         "line 1: listn: unknown key",
		"tls:\n  cert: /x":                  "line 2: tls.cert: unknown key",
		"listen: [1]":                       "line 1",
		"- a":                               "must be a mapping",
		"listen: nowhere":                   `listen: "nowhere" must be address:port`,
		"database_file: cp.db":              `database_file: "cp.db" must be an absolute path`,
		"external_url: http://cp":           "external_url",
		"external_url: https://cp/path":     "external_url",
		"external_url: https://u@cp":        "external_url",
		"external_url: https://cp:1/":       "external_url",
		"external_url: https://cp?x=1":      "external_url",
		"external_url: \"https://a';id;'\"": "external_url",
		"tls:\n  key_file: relative.pem":    "tls.key_file",
	} {
		_, err := Load(write(t, body), true)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.HasPrefix(err.Error(), "invalid config ") {
			t.Errorf("%q: %v, want %q", body, err, want)
		}
	}
}
