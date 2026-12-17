package server

import (
	"crypto/tls"
	"log/slog"
	"os"
	"sync"
	"time"
)

// certCheckEvery bounds how often a handshake looks at the certificate
// files: two stat calls at most this often.
const certCheckEvery = 10 * time.Second

// certReloader serves the certificate through tls.Config.GetCertificate
// and loads it again when either file's modification time changes, so a
// renewed certificate (ACME, for example) needs no restart, which after
// the link would drop every instance's connection. A pair that fails to
// load is logged once and the previous certificate is kept.
type certReloader struct {
	certFile, keyFile string
	log               *slog.Logger
	now               func() time.Time

	mu      sync.Mutex
	cert    *tls.Certificate
	mtimes  [2]time.Time // of the pair last tried, loaded or not
	checked time.Time
}

func newCertReloader(certFile, keyFile string, log *slog.Logger) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile, log: log, now: time.Now}
	r.mtimes = r.stat()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	r.cert, r.checked = &cert, r.now()
	return r, nil
}

func (r *certReloader) stat() [2]time.Time {
	var m [2]time.Time
	for i, p := range []string{r.certFile, r.keyFile} {
		if fi, err := os.Stat(p); err == nil {
			m[i] = fi.ModTime()
		}
	}
	return m
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if now.Sub(r.checked) < certCheckEvery {
		return r.cert, nil
	}
	r.checked = now
	m := r.stat()
	if m == r.mtimes {
		return r.cert, nil
	}
	r.mtimes = m
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		// Often the two files are written one after the other: the next
		// change of either is tried again.
		r.log.Error("certificate not reloaded; serving the previous one", "cert_file", r.certFile,
			"key_file", r.keyFile, "err", err.Error())
		return r.cert, nil
	}
	r.cert = &cert
	notAfter := ""
	if cert.Leaf != nil {
		notAfter = cert.Leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	r.log.Info("certificate reloaded", "cert_file", r.certFile, "not_after", notAfter)
	return r.cert, nil
}
