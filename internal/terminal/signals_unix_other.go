//go:build (aix || darwin || dragonfly || freebsd || netbsd || openbsd || solaris) && !linux

package terminal

import "syscall"

func signalSession(leader int, signal syscall.Signal) {
	_ = syscall.Kill(-leader, signal)
}
