//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris

package tui

// Platforms without Unix effective UIDs cannot create the Unix root PTY that
// the confirmation protects.
func effectiveUID() int { return -1 }
