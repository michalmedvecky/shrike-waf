package server

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/testcert"
)

func TestCertReloader(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := testcert.Write(t, dir, "cp.example.com")
	var logs bytes.Buffer
	r, err := newCertReloader(certFile, keyFile, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	r.now = func() time.Time { return clock }
	r.checked = clock
	serial := func() string {
		c, err := r.get(nil)
		if err != nil {
			t.Fatal(err)
		}
		return c.Leaf.SerialNumber.String()
	}
	first := serial()
	// Renewed: not seen until certCheckEvery has passed.
	testcert.Write(t, dir, "cp.example.com")
	bump := func(p string) {
		at := clock.Add(time.Minute)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	bump(certFile)
	bump(keyFile)
	if serial() != first {
		t.Fatal("the files were read again within certCheckEvery")
	}
	clock = clock.Add(certCheckEvery)
	second := serial()
	if second == first || !strings.Contains(logs.String(), "certificate reloaded") {
		t.Fatalf("not reloaded: %s", logs.String())
	}
	// A broken pair (the key of another certificate) keeps the current one.
	_, otherKey := testcert.Write(t, t.TempDir(), "cp.example.com")
	key, _ := os.ReadFile(otherKey)
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(certCheckEvery)
	if serial() != second || !strings.Contains(logs.String(), "not reloaded") {
		t.Fatalf("a broken pair replaced the certificate: %s", logs.String())
	}
}

func TestServeTLSRunsShutdownHooks(t *testing.T) {
	f := newFixture(t)
	certFile, keyFile := testcert.Write(t, t.TempDir(), "localhost")
	called := make(chan struct{})
	f.srv.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	f.srv.OnShutdown(func() { close(called) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { done <- f.srv.ServeTLS(ctx, ln, certFile, keyFile) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("the shutdown hook did not run")
	}
}
