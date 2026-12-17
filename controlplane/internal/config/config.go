// Package config reads shrike-cp.yaml. Unknown keys are errors, a missing
// file at the default path means every default, and every key has a
// default (dev-docs/conventions.md). The keys are documented in
// dev-docs/control-plane.md.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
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

// complete checks values and fills external_url from the host name.
func (c *Config) complete() error {
	_, port, err := net.SplitHostPort(c.Listen)
	if err != nil || port == "" {
		return fmt.Errorf("listen: %q must be address:port, such as :8443", c.Listen)
	}
	for key, p := range map[string]string{"tls.cert_file": c.TLS.CertFile, "tls.key_file": c.TLS.KeyFile, "database_file": c.DatabaseFile} {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("%s: %q must be an absolute path", key, p)
		}
	}
	if c.ExternalURL == "" {
		host, err := os.Hostname()
		if err != nil || host == "" {
			host = "localhost"
		}
		c.ExternalURL = "https://" + strings.ToLower(host)
		if port != "443" {
			c.ExternalURL += ":" + port
		}
		return nil
	}
	return CheckOrigin(c.ExternalURL)
}

// CheckOrigin applies the rule of C10 for `control_plane.url`, which
// external_url becomes: https, a host and an optional port, nothing else.
func CheckOrigin(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(s, "/") {
		return fmt.Errorf("external_url: %q must be https://host or https://host:port, with no path, query, fragment or user", s)
	}
	return nil
}
