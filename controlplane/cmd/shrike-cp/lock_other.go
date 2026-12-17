//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

import (
	"errors"
	"os"
)

// lockDatabase needs flock: serve runs on Linux (and the BSDs, macOS).
func lockDatabase(string) (*os.File, error) {
	return nil, errors.New("serve needs flock(2): run it on Linux")
}
