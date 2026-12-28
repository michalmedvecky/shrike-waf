//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// geteuid is os.Geteuid; a variable so that tests can play another user.
var geteuid = os.Geteuid

// checkOwner refuses a command when the process does not run as the
// owner of the database file (or, before it exists, of its directory):
// files it would create (SQLite's -wal and -shm, which even a read
// creates, and artifacts) would belong to another user, and the service
// could no longer use them. Root is refused too, for the same reason.
func checkOwner(database, command string) error {
	fi, err := os.Stat(database)
	if errors.Is(err, os.ErrNotExist) {
		fi, err = os.Stat(filepath.Dir(database))
	}
	if err != nil {
		return nil // store.Open reports it, or creates both
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) == geteuid() {
		return nil
	}
	owner := strconv.Itoa(int(st.Uid))
	if u, err := user.LookupId(owner); err == nil {
		owner = u.Username
	}
	return fmt.Errorf("%s belongs to %s, not to the user running this: files created now (the database's -wal and -shm, artifacts) "+
		"would be unusable for the service. Run as the service user, e.g. sudo -u %s shrike-cp %s ...", fi.Name(), owner, owner, command)
}
