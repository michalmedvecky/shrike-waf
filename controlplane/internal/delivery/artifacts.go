package delivery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

// OpenArtifacts creates the directory (0700) if needed.
func OpenArtifacts(dir string) (*Artifacts, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("artifacts: %w", err)
	}
	return &Artifacts{dir: dir}, nil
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
	if err := os.Rename(s.tmp, s.a.path(s.Ref)); err != nil {
		return fmt.Errorf("artifacts: %w", err)
	}
	return syncDir(s.a.dir)
}

// Discard removes the temporary file, if it is still there.
func (s *Staged) Discard() { os.Remove(s.tmp) }

func (a *Artifacts) path(ref string) string {
	return filepath.Join(a.dir, strings.TrimPrefix(ref, "sha256:"))
}

// Path is the file of a held artifact.
func (a *Artifacts) Path(ref string) string { return a.path(ref) }

// Remove deletes an artifact's file; a missing file is not an error.
func (a *Artifacts) Remove(ref string) error {
	if err := os.Remove(a.path(ref)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("artifacts: %w", err)
	}
	return syncDir(a.dir)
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
