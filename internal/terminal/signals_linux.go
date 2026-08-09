//go:build linux

package terminal

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// signalSession signals the shell process group first, then any other process
// groups created by job-control shells inside the same controlling session.
// The latter is needed for background jobs and foreground programs such as
// vim, whose process group is deliberately different from the shell's.
func signalSession(leader int, signal syscall.Signal) {
	_ = syscall.Kill(-leader, signal)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == leader {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if err != nil {
			continue
		}
		// comm is parenthesized and may contain spaces or ')' characters; the
		// final ") " separates it from state, ppid, pgrp and session.
		end := strings.LastIndex(string(data), ") ")
		if end < 0 {
			continue
		}
		fields := strings.Fields(string(data[end+2:]))
		if len(fields) < 4 {
			continue
		}
		sessionID, err := strconv.Atoi(fields[3])
		if err == nil && sessionID == leader {
			_ = syscall.Kill(pid, signal)
		}
	}
}
