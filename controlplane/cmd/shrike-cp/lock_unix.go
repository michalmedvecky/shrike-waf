//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockDatabase takes an exclusive lock on <database>.lock for the life of
// the process: one serve per database ("More than one serving process per
// database" in dev-docs/control-plane.md). The kernel releases it when
// the process ends, however it ends. It creates the database's directory
// as store.Open does (0700), since the lock comes first on a fresh host.
func lockDatabase(database string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(database), 0o700); err != nil {
		return nil, fmt.Errorf("database_file: %w", err)
	}
	path := database + ".lock"
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("database_file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("database_file: another shrike-cp serve is running on %s (it holds %s): "+
				"stop it first; one serve process per database", database, path)
		}
		return nil, fmt.Errorf("database_file: locking %s: %w", path, err)
	}
	return f, nil
}
