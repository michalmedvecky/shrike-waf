package delivery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Artifacts is the control plane's artifact directory: one file per
// `sha256:` artifact, named by its hex digest. The database holds which
// artifacts exist and who references them; the files hold the bytes.
// The directory is 0700 and every file 0600: the bytes may be private
// rule sets or models.
type Artifacts struct{ dir string }

// ArtifactsDir is the artifact directory beside the database file.
func ArtifactsDir(databaseFile string) string {
	return filepath.Join(filepath.Dir(databaseFile), "artifacts")
}

// OpenArtifacts creates the directory (0700) if needed. An existing
// directory that group or others may use is refused, naming the chmod,
// as the database file is. Tombstones a deletion left behind (see
// Tombstone) are put back or removed.
func OpenArtifacts(dir string) (*Artifacts, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("artifacts: %w", err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("artifacts: %w", err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("artifacts: %s has mode %04o, so group or others can reach artifacts that may be private: "+
			"run chmod 0700 %s", dir, perm, dir)
	}
	a := &Artifacts{dir: dir}
	a.recoverTombstones()
	return a, nil
}

// staleUpload: a temporary file this old was left by a put that died.
const staleUpload = time.Hour

// maxArtifact is MaxArtifact; a variable so that tests can lower it.
var maxArtifact int64 = MaxArtifact

// Staged is an artifact written to a temporary file, not yet in place.
type Staged struct {
	a         *Artifacts
	tmp       string
	Ref       string
	SizeBytes int64
}

// ErrEmptyArtifact: C10 Bundle allows no empty artifact (size_bytes >= 1).
var ErrEmptyArtifact = errors.New("the file is empty: an artifact has at least 1 byte")

// Stage copies r to a temporary file in the directory, hashing it, and
// fsyncs it. At most MaxArtifact bytes; an empty file is refused. Call
// Commit to put it in place or Discard to drop it.
func (a *Artifacts) Stage(r io.Reader) (*Staged, error) {
	a.removeStale()
	f, err := os.CreateTemp(a.dir, ".upload-*.tmp") // 0600
	if err != nil {
		return nil, fmt.Errorf("artifacts: %w", err)
	}
	s := &Staged{a: a, tmp: f.Name()}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, maxArtifact+1))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		s.Discard()
		return nil, fmt.Errorf("artifacts: %w", err)
	case n > maxArtifact:
		s.Discard()
		return nil, fmt.Errorf("the file is over %d MiB, the artifact limit (C10)", maxArtifact>>20)
	case n == 0:
		s.Discard()
		return nil, ErrEmptyArtifact
	}
	s.Ref, s.SizeBytes = "sha256:"+hex.EncodeToString(h.Sum(nil)), n
	return s, nil
}

// Commit renames the file into place and fsyncs the directory. Putting
// an artifact that is already there replaces it with the same bytes.
func (s *Staged) Commit() error {
	p, err := s.a.path(s.Ref)
	if err != nil {
		return err
	}
	if err := os.Rename(s.tmp, p); err != nil {
		return fmt.Errorf("artifacts: %w", err)
	}
	return syncDir(s.a.dir)
}

// Discard removes the temporary file, if it is still there.
func (s *Staged) Discard() { os.Remove(s.tmp) }

// path is the file of an artifact. The ref is checked again here, so
// that no caller can make it name a file outside the directory.
func (a *Artifacts) path(ref string) (string, error) {
	if !ValidDigest(ref) {
		return "", fmt.Errorf("artifacts: %q is not a sha256 artifact ref", ref)
	}
	return filepath.Join(a.dir, strings.TrimPrefix(ref, "sha256:")), nil
}

// Path is the file of a held artifact.
func (a *Artifacts) Path(ref string) (string, error) { return a.path(ref) }

// Tomb is an artifact file moved aside by Tombstone.
type Tomb struct {
	a         *Artifacts
	file, tmp string // tmp empty: there was no file
}

// tombstonePrefix names files moved aside: .tombstone-<unix nanoseconds>-<hex>.
const tombstonePrefix = ".tombstone-"

// Tombstone moves an artifact's file aside, inside the transaction that
// forgets the artifact: Unlink after the commit, Restore after a
// rollback. A missing file is not an error (both are then no-ops).
func (a *Artifacts) Tombstone(ref string) (*Tomb, error) {
	p, err := a.path(ref)
	if err != nil {
		return nil, err
	}
	t := &Tomb{a: a, file: p}
	tmp := filepath.Join(a.dir, fmt.Sprintf("%s%d-%s", tombstonePrefix, time.Now().UnixNano(), filepath.Base(p)))
	switch err := os.Rename(p, tmp); {
	case errors.Is(err, os.ErrNotExist):
		return t, nil
	case err != nil:
		return nil, fmt.Errorf("artifacts: %w", err)
	}
	t.tmp = tmp
	return t, syncDir(a.dir)
}

// Restore puts the file back. A nil Tomb does nothing.
func (t *Tomb) Restore() error {
	if t == nil || t.tmp == "" {
		return nil
	}
	if err := os.Rename(t.tmp, t.file); err != nil {
		return fmt.Errorf("artifacts: %w", err)
	}
	return syncDir(t.a.dir)
}

// Unlink removes the file. A nil Tomb does nothing.
func (t *Tomb) Unlink() error {
	if t == nil || t.tmp == "" {
		return nil
	}
	if err := os.Remove(t.tmp); err != nil {
		return fmt.Errorf("artifacts: %w", err)
	}
	return syncDir(t.a.dir)
}

// staleTombstone: a tombstone this old was left by a process that died
// between Tombstone and Restore or Unlink.
const staleTombstone = time.Minute

// recoverTombstones puts back stale tombstones whose artifact file is
// missing (the deletion may not have committed; an artifact file without
// a row is only disk space, a row without its file breaks delivery) and
// removes the others (best effort).
func (a *Artifacts) recoverTombstones() {
	matches, _ := filepath.Glob(filepath.Join(a.dir, tombstonePrefix+"*"))
	for _, m := range matches {
		stamp, hex, ok := strings.Cut(strings.TrimPrefix(filepath.Base(m), tombstonePrefix), "-")
		ns, err := strconv.ParseInt(stamp, 10, 64)
		if !ok || err != nil || !ValidDigest("sha256:"+hex) || time.Since(time.Unix(0, ns)) < staleTombstone {
			continue
		}
		if _, err := os.Lstat(filepath.Join(a.dir, hex)); err == nil || os.Rename(m, filepath.Join(a.dir, hex)) != nil {
			os.Remove(m)
		}
	}
}

// removeStale removes temporary files of puts that died (best effort).
func (a *Artifacts) removeStale() {
	matches, _ := filepath.Glob(filepath.Join(a.dir, ".upload-*.tmp"))
	for _, m := range matches {
		if fi, err := os.Stat(m); err == nil && time.Since(fi.ModTime()) > staleUpload {
			os.Remove(m)
		}
	}
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("artifacts: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("artifacts: %w", err)
	}
	return nil
}
