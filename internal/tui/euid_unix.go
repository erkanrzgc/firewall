//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package tui

import "os"

func effectiveUID() int { return os.Geteuid() }
