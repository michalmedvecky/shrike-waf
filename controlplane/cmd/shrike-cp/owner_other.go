//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

// checkOwner has no file owner to compare with on this system.
func checkOwner(database, command string) error { return nil }
