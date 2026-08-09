//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package terminal

import (
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func startTestSession(t *testing.T, args ...string) *Session {
	t.Helper()
	s := NewSession(Config{
		Shell: "/bin/sh", Args: args, Dir: t.TempDir(), Cols: 80, Rows: 12,
		KillAfter: 250 * time.Millisecond,
	})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func waitForScreen(t *testing.T, s *Session, want string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if screen := s.Screen(); screen != nil {
			plain := screen.Plain()
			if strings.Contains(plain, want) {
				return plain
			}
		}
		select {
		case <-s.Updates():
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatalf("timed out waiting for %q; screen=%q", want, s.Screen().Plain())
	return ""
}

func TestPTYPersistentShellCommands(t *testing.T) {
	s := startTestSession(t)
	commands := "cd /tmp\nprintf 'pipe-ok' | tr a-z A-Z\nprintf '\\nUTF8-ş-世界\\n'\npwd\n"
	if _, err := s.Write([]byte(commands)); err != nil {
		t.Fatal(err)
	}
	plain := waitForScreen(t, s, "PIPE-OK")
	if !strings.Contains(plain, "UTF8-ş-世界") || !strings.Contains(plain, "/tmp") {
		t.Fatalf("persistent shell semantics missing: %q", plain)
	}
}

func TestPTYExitCodeAndRestart(t *testing.T) {
	s := startTestSession(t)
	_, _ = s.Write([]byte("exit 7\n"))
	deadline := time.Now().Add(5 * time.Second)
	for s.Running() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if code, ok := s.ExitCode(); !ok || code != 7 {
		t.Fatalf("exit code got %d, %t (err=%v)", code, ok, s.WaitError())
	}
	if err := s.Start(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	_, _ = s.Write([]byte("printf restarted\n"))
	waitForScreen(t, s, "restarted")
}

func TestPTYResize(t *testing.T) {
	s := startTestSession(t)
	if err := s.Resize(101, 33); err != nil {
		t.Fatal(err)
	}
	cols, rows := s.Screen().Size()
	if cols != 101 || rows != 33 {
		t.Fatalf("screen resize %dx%d", cols, rows)
	}
	_, _ = s.Write([]byte("stty size\n"))
	waitForScreen(t, s, "33 101")
}

func TestPTYCloseKillsProcessGroup(t *testing.T) {
	s := startTestSession(t)
	_, _ = s.Write([]byte("sleep 30 & echo CHILD:$!\n"))
	var childPID int
	pattern := regexp.MustCompile(`CHILD:([0-9]+)`)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		match := pattern.FindStringSubmatch(s.Screen().Plain())
		if len(match) == 2 {
			childPID, _ = strconv.Atoi(match[1])
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if childPID == 0 {
		t.Fatal("background child PID was not reported")
	}
	s.mu.Lock()
	pid := s.cmd.Process.Pid
	s.mu.Unlock()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(-pid, 0); err == nil || (!errors.Is(err, syscall.ESRCH) && !errors.Is(err, os.ErrProcessDone)) {
		t.Fatalf("process group %d still exists or unexpected probe error: %v", pid, err)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(childPID, 0); errors.Is(err, syscall.ESRCH) || errors.Is(err, os.ErrProcessDone) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("background descendant %d survived terminal cleanup", childPID)
}
