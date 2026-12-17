// Package config reads shrike-cp.yaml. Unknown keys are errors, a missing
// file at the default path means every default, and every key has a
// default (dev-docs/conventions.md). The keys are documented in
// dev-docs/control-plane.md.
package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// DefaultPath is read when --config is not given.
const DefaultPath = "/etc/shrike-cp/shrike-cp.yaml"

// Config is the whole file.
type Config struct {
	Listen       string `yaml:"listen"`
	TLS          TLS    `yaml:"tls"`
	DatabaseFile string `yaml:"database_file"`
	// ExternalURL is the origin instances use (`control_plane.url` in
	// shriked.yaml), printed in the enrolment snippet.
	ExternalURL string `yaml:"external_url"`
}

// TLS names the server certificate chain and key, PEM.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// known lists every key, by dotted path; a mapping's own path ends in ".".
var known = map[string]bool{
	"listen": true, "tls.": true, "tls.cert_file": true, "tls.key_file": true,
	"database_file": true, "external_url": true,
}

// Defaults returns the configuration of an absent file.
func Defaults() Config {
	return Config{
		Listen:       ":8443",
		TLS:          TLS{CertFile: "/etc/shrike-cp/tls/cert.pem", KeyFile: "/etc/shrike-cp/tls/key.pem"},
		DatabaseFile: "/var/lib/shrike-cp/shrike-cp.db",
	}
}

// Load reads the file at path. explicit says the path came from --config,
// so it must exist.
func Load(path string, explicit bool) (Config, error) {
	c := Defaults()
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !explicit:
	case err != nil:
		return c, fmt.Errorf("cannot read config: %w", err)
	default:
		if err := parse(raw, &c); err != nil {
			return c, fmt.Errorf("invalid config %s%w", path, err)
		}
	}
	if err := c.complete(); err != nil {
		return c, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return c, nil
}

func parse(raw []byte, c *Config) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf(": %w", err)
	}
	if len(doc.Content) == 0 {
		return nil // an empty file means every default
	}
	if err := checkKeys(doc.Content[0], ""); err != nil {
		return err
	}
	if err := doc.Content[0].Decode(c); err != nil {
		return fmt.Errorf(": %w", err)
	}
	return nil
}

// checkKeys fails on the first key that is not in known, with its line.
func checkKeys(n *yaml.Node, prefix string) error {
	if n.Kind != yaml.MappingNode {
		if prefix == "" {
			return fmt.Errorf(" line %d: the file must be a mapping", n.Line)
		}
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		path := prefix + k.Value
		if !known[path] && !known[path+"."] {
			return fmt.Errorf(" line %d: %s: unknown key", k.Line, path)
		}
		if known[path+"."] {
			if err := checkKeys(v, path+"."); err != nil {
				return err
			}
		}
	}
	return nil
}

// complete checks values. external_url, when unset, is filled by
// CheckTLS, because its default comes from the certificate.
func (c *Config) complete() error {
	if _, err := c.port(); err != nil {
		return err
	}
	for key, p := range map[string]string{"tls.cert_file": c.TLS.CertFile, "tls.key_file": c.TLS.KeyFile, "database_file": c.DatabaseFile} {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("%s: %q must be an absolute path", key, p)
		}
	}
	if c.ExternalURL == "" {
		return nil
	}
	return CheckOrigin(c.ExternalURL)
}

func (c *Config) port() (string, error) {
	_, port, err := net.SplitHostPort(c.Listen)
	if err != nil || port == "" {
		return "", fmt.Errorf("listen: %q must be address:port, such as :8443", c.Listen)
	}
	return port, nil
}

// CheckTLS loads and checks tls.cert_file and tls.key_file, with messages
// that say how to fix them, and fills an unset external_url with
// https://<first DNS name of the certificate>[:port]: the only kind of
// name an instance's TLS check (C10, Transport rule 2) accepts. serve
// calls it before it starts and token create before it issues a token.
func (c *Config) CheckTLS() (tls.Certificate, error) {
	for _, f := range [...]struct{ key, path string }{{"tls.cert_file", c.TLS.CertFile}, {"tls.key_file", c.TLS.KeyFile}} {
		key, p := f.key, f.path
		if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
			if key == "tls.cert_file" {
				return tls.Certificate{}, fmt.Errorf("tls.cert_file: %s: no such file: put the control plane's certificate chain there "+
					"(a public CA such as Let's Encrypt, or your own CA and control_plane.ca_file on every instance)", p)
			}
			return tls.Certificate{}, fmt.Errorf("tls.key_file: %s: no such file: put the private key of tls.cert_file there", p)
		} else if err != nil {
			return tls.Certificate{}, fmt.Errorf("%s: %w", key, err)
		}
	}
	cert, err := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile)
	if err != nil {
		return cert, fmt.Errorf("tls.cert_file %s, tls.key_file %s: %w: both must be PEM, the certificate chain "+
			"(server certificate first) and its unencrypted private key", c.TLS.CertFile, c.TLS.KeyFile, err)
	}
	if cert.Leaf == nil {
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return cert, fmt.Errorf("tls.cert_file %s: %w", c.TLS.CertFile, err)
		}
	}
	if c.ExternalURL != "" {
		return cert, nil
	}
	port, _ := c.port()
	var host string
	for _, n := range cert.Leaf.DNSNames {
		if !strings.HasPrefix(n, "*.") {
			host = strings.ToLower(n)
			break
		}
	}
	if host == "" {
		return cert, fmt.Errorf("external_url: not set, and tls.cert_file %s names no DNS host (subjectAltName): "+
			"set external_url to https://<the name instances connect to>:%s", c.TLS.CertFile, port)
	}
	u := "https://" + host
	if port != "443" {
		u += ":" + port
	}
	if err := CheckOrigin(u); err != nil {
		return cert, fmt.Errorf("%w (from the first DNS name of tls.cert_file %s): set external_url", err, c.TLS.CertFile)
	}
	c.ExternalURL = u
	return cert, nil
}

// originChars are the only characters external_url may hold; the
// enrolment snippet, run as root on every enrolling host, depends on it.
var originChars = regexp.MustCompile(`^https://[A-Za-z0-9.:\[\]-]+$`)

var ldhLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// CheckOrigin applies the rule of C10 for `control_plane.url`, which
// external_url becomes: https, a host and an optional port, nothing else.
// The host is a DNS name of letters, digits and hyphens, or an IP literal
// (IPv6 in brackets, without a zone).
func CheckOrigin(s string) error {
	bad := fmt.Errorf("external_url: %q must be https://host or https://host:port, where host is a DNS name "+
		"(letters, digits, hyphens and dots) or an IP address ([...] for IPv6)", s)
	if !originChars.MatchString(s) {
		return bad
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.Fragment != "" || "https://"+u.Host != s {
		return bad
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 || p[0] == '0' {
			return bad
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return bad
	}
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return bad
		}
		return nil
	}
	if strings.Contains(host, ":") || len(host) > 253 {
		return bad
	}
	for _, label := range strings.Split(host, ".") {
		if !ldhLabel.MatchString(label) {
			return bad
		}
	}
	return nil
}
