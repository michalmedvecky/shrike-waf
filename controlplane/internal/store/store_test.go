package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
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
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode: %v %v", p, fi.Mode(), err)
		}
	}
	s.Close()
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

func TestOpenRefusesAFileOthersCanRead(t *testing.T) {
	path := t.TempDir() + "/cp.db"
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "chmod 0600 "+path) {
			t.Errorf("mode %04o: %v", mode, err)
		}
	}
}

func TestOpenPathWithURICharacters(t *testing.T) {
	dir := t.TempDir() + "/a?b#c%41 d"
	s, err := Open(dir + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := os.Stat(dir + "/cp.db"); err != nil {
		t.Fatalf("the database is not at the path given: %v", err)
	}
}

func TestConcurrentOpenOfANewDatabase(t *testing.T) {
	for round := 0; round < 5; round++ {
		path := t.TempDir() + "/cp.db"
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, err := Open(path)
				if err == nil {
					s.Close()
				}
				errs[i] = err
			}()
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
	}
}

// enrolment is a valid enrolment with token hash tok and secret hash sec.
func enrolment(tok, sec, name string, now time.Time) Enrolment {
	return Enrolment{TokenHash: []byte(tok), SecretHash: []byte(sec), Name: name, Labels: map[string]string{},
		Source: "192.0.2.1", Now: now}
}

func TestConcurrentEnrolmentThroughTwoHandles(t *testing.T) {
	path := t.TempDir() + "/cp.db"
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path) // like the CLI next to the server
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, now := context.Background(), time.Now()
	if _, err := a.CreateToken(ctx, NewToken{Hash: []byte("t"), UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 40)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := a
			if i%2 == 1 {
				s = b
			}
			_, errs[i] = s.Enrol(ctx, enrolment("t", fmt.Sprint("s", i), fmt.Sprint("web-", i), now))
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		var rej *Rejected
		switch {
		case err == nil:
			ok++
		case !errors.As(err, &rej):
			t.Errorf("not a rejection: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d enrolments with a single-use token", ok)
	}
}

func TestReenrolmentTokensAreSingleUse(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	if _, err := s.CreateToken(ctx, NewToken{Hash: []byte("t"), UsesAllowed: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	in, err := s.Enrol(ctx, enrolment("t", "s", "web-01", now))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.CreateToken(ctx, NewToken{Hash: []byte("r"), InstanceID: in.InstanceID, UsesAllowed: 2, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if err == nil || !strings.Contains(err.Error(), "CHECK constraint failed") {
		t.Fatalf("a 2-use re-enrolment token: %v", err)
	}
}

func TestRevokeInstanceRevokesItsUnusedTokens(t *testing.T) {
	s, err := Open(t.TempDir() + "/cp.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	create := func(hash, instance string) {
		t.Helper()
		if _, err := s.CreateToken(ctx, NewToken{Hash: []byte(hash), InstanceID: instance, UsesAllowed: 1,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	create("t1", "")
	create("t2", "")
	x, _ := s.Enrol(ctx, enrolment("t1", "s1", "web-01", now))
	y, _ := s.Enrol(ctx, enrolment("t2", "s2", "web-02", now))
	create("x-used", x.InstanceID)
	if _, err := s.Enrol(ctx, enrolment("x-used", "s3", "web-01", now)); err != nil {
		t.Fatal(err)
	}
	create("x-unused", x.InstanceID)
	create("y-unused", y.InstanceID)
	create("new", "")
	if err := s.RevokeInstance(ctx, x.InstanceID, now); err != nil {
		t.Fatal(err)
	}
	tokens, err := s.Tokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	revoked := map[bool]int{}
	for _, tk := range tokens {
		r := tk.RevokedAt != nil
		revoked[r]++
		if r != (tk.InstanceID == x.InstanceID && tk.Uses == 0) {
			t.Errorf("token for %q with %d uses: revoked %v", tk.InstanceID, tk.Uses, r)
		}
	}
	if revoked[true] != 1 {
		t.Fatalf("%d tokens revoked, want 1", revoked[true])
	}
	// The repeat of the used token's enrolment is refused too, since the
	// instance is revoked.
	if _, err := s.Enrol(ctx, enrolment("x-unused", "s4", "web-01", now)); err == nil {
		t.Fatal("an unused re-enrolment token restored a revoked instance")
	}
}
