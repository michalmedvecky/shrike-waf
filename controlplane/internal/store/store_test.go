package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"regexp"
	"testing"
	"time"
)

func TestMigrationsAreNumberedWithoutGaps(t *testing.T) {
	names, err := migrationFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 || names[0] != "0001_enrolment.sql" {
		t.Fatalf("migrations: %v", names)
	}
}

func userVersion(t *testing.T, s *SQLite) int {
	t.Helper()
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestOpenMigratesOnceAndKeepsData(t *testing.T) {
	path := t.TempDir() + "/cp.db"
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	names, _ := migrationFiles()
	if v := userVersion(t, s); v != len(names) {
		t.Fatalf("user_version %d, want %d", v, len(names))
	}
	now := time.Now()
	if _, err := s.CreateToken(context.Background(), NewToken{Hash: []byte("h"), UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("database file mode: %v %v", fi.Mode(), err)
	}
	s, err = Open(path) // nothing to apply; the data stays
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if tokens, err := s.Tokens(context.Background()); err != nil || len(tokens) != 1 {
		t.Fatalf("tokens after reopening: %v %v", tokens, err)
	}
}

func TestOpenRefusesANewerSchema(t *testing.T) {
	path := t.TempDir() + "/cp.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version = 999"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("a newer schema was accepted")
	}
}

func TestOpenRollsBackAFailedMigration(t *testing.T) {
	path := t.TempDir() + "/cp.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// A table the first migration creates already exists: it must fail as
	// a whole and leave the version at 0.
	if _, err := db.Exec("CREATE TABLE token_uses (x INTEGER)"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("the migration did not fail")
	}
	db, _ = sql.Open("sqlite", path)
	defer db.Close()
	var v, n int
	db.QueryRow("PRAGMA user_version").Scan(&v)
	db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name = 'instances'").Scan(&n)
	if v != 0 || n != 0 {
		t.Fatalf("after a failed migration: user_version %d, instances table %d", v, n)
	}
}

func TestNotFound(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	const id = "01JF8Z3W5V9Q4H2N6M7K8P0R1S"
	for name, err := range map[string]error{
		"token for an unknown instance": func() error {
			_, err := s.CreateToken(ctx, NewToken{Hash: []byte("h"), InstanceID: id, UsesAllowed: 1, CreatedAt: now, ExpiresAt: now})
			return err
		}(),
		"revoke an unknown token":    s.RevokeToken(ctx, id, now),
		"revoke an unknown instance": s.RevokeInstance(ctx, id, now),
		"credential of an unknown instance": func() error {
			_, err := s.CredentialHash(ctx, id)
			return err
		}(),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNewID(t *testing.T) {
	ulid := regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	at := time.UnixMilli(1734426930123)
	a, b := newID(at), newID(at)
	if !ulid.MatchString(a) || a == b {
		t.Fatalf("%s %s", a, b)
	}
	// The first ten characters are the time: 1734426930123 ms.
	if a[:10] != "01JF9YDAYB" {
		t.Errorf("time part %s", a[:10])
	}
}
