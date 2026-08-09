//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package terminal

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

const Supported = true

type Config struct {
	Shell      string
	Args       []string
	Dir        string
	Env        []string
	Cols       int
	Rows       int
	Scrollback int
	KillAfter  time.Duration
}

type Session struct {
	mu sync.Mutex

	config   Config
	cmd      *exec.Cmd
	pty      *os.File
	writer   *ptyWriter
	screen   *Screen
	done     chan struct{}
	updates  chan struct{}
	exited   bool
	exitCode int
	waitErr  error
	closed   bool
	reader   sync.WaitGroup
}

func NewSession(config Config) *Session {
	config.Cols, config.Rows = saneSize(config.Cols, config.Rows)
	if config.KillAfter <= 0 {
		config.KillAfter = 750 * time.Millisecond
	}
	return &Session{config: config, updates: make(chan struct{}, 1), exited: true, exitCode: -1}
}

func (s *Session) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("terminal session is closed")
	}
	if !s.exited {
		return errors.New("terminal session is already running")
	}
	shell := s.config.Shell
	if shell == "" {
		shell = os.Getenv("SHELL")
	}
	if shell == "" {
		shell = "/bin/sh"
	}
	if !filepath.IsAbs(shell) {
		resolved, err := exec.LookPath(shell)
		if err != nil {
			return fmt.Errorf("find shell %q: %w", shell, err)
		}
		shell = resolved
	}
	cmd := exec.Command(shell, s.config.Args...)
	cmd.Dir = s.config.Dir
	cmd.Env = terminalEnvironment(s.config.Env)
	master, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(s.config.Cols), Rows: uint16(s.config.Rows)})
	if err != nil {
		return fmt.Errorf("start PTY shell: %w", err)
	}
	// A non-blocking master lets Close reliably stop the reader even when a
	// detached descendant still has the slave side open.
	if err := unix.SetNonblock(int(master.Fd()), true); err != nil {
		_ = master.Close()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return fmt.Errorf("make PTY non-blocking: %w", err)
	}
	s.cmd = cmd
	s.pty = master
	s.writer = &ptyWriter{file: master}
	s.screen = NewScreen(s.config.Cols, s.config.Rows, s.config.Scrollback, s.writer)
	s.done = make(chan struct{})
	s.exited = false
	s.exitCode = -1
	s.waitErr = nil

	s.reader.Add(1)
	go s.readPTY(master, s.screen)
	go s.waitProcess(cmd, master, s.done)
	s.notify()
	return nil
}

func terminalEnvironment(base []string) []string {
	if base == nil {
		base = os.Environ()
	}
	env := make([]string, 0, len(base)+1)
	for _, value := range base {
		if !strings.HasPrefix(value, "TERM=") {
			env = append(env, value)
		}
	}
	return append(env, "TERM=xterm-256color")
}

func (s *Session) readPTY(master *os.File, screen *Screen) {
	defer s.reader.Done()
	defer master.Close()
	buffer := make([]byte, 32*1024)
	for {
		n, err := master.Read(buffer)
		if n > 0 {
			_, _ = screen.Write(buffer[:n])
			s.notify()
		}
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			return
		}
	}
}

func (s *Session) waitProcess(cmd *exec.Cmd, master *os.File, done chan struct{}) {
	err := cmd.Wait()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}
	s.mu.Lock()
	if s.cmd == cmd {
		s.exited = true
		s.exitCode = code
		s.waitErr = err
	}
	close(done)
	s.mu.Unlock()
	// Closing the master unblocks the reader on platforms that do not return
	// EIO promptly after the slave exits.
	_ = master.Close()
	s.notify()
}

func (s *Session) notify() {
	select {
	case s.updates <- struct{}{}:
	default:
	}
}

func (s *Session) Updates() <-chan struct{} { return s.updates }

func (s *Session) Screen() *Screen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.screen
}

func (s *Session) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.exited
}

func (s *Session) ExitCode() (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exitCode, s.exited && s.cmd != nil
}

func (s *Session) WaitError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waitErr
}

func (s *Session) Write(p []byte) (int, error) {
	s.mu.Lock()
	writer, running := s.writer, !s.exited
	s.mu.Unlock()
	if writer == nil || !running {
		return 0, errors.New("terminal shell is not running")
	}
	return writer.Write(p)
}

type ptyWriter struct {
	mu   sync.Mutex
	file *os.File
}

func (w *ptyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	written := 0
	for written < len(p) {
		n, err := w.file.Write(p[written:])
		written += n
		if err == nil {
			continue
		}
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		return written, err
	}
	return written, nil
}

func (s *Session) Resize(cols, rows int) error {
	cols, rows = saneSize(cols, rows)
	s.mu.Lock()
	s.config.Cols, s.config.Rows = cols, rows
	master, screen := s.pty, s.screen
	s.mu.Unlock()
	if screen != nil {
		screen.Resize(cols, rows)
	}
	if master == nil {
		return nil
	}
	if err := pty.Setsize(master, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}); err != nil && !errors.Is(err, os.ErrClosed) {
		return fmt.Errorf("resize PTY: %w", err)
	}
	s.notify()
	return nil
}

// Close hangs up the entire shell process group, then forcibly kills it after
// the configured grace period. It is idempotent.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	cmd, master, done, running := s.cmd, s.pty, s.done, !s.exited
	killAfter := s.config.KillAfter
	s.mu.Unlock()

	if cmd != nil && cmd.Process != nil && running {
		signalSession(cmd.Process.Pid, syscall.SIGHUP)
		// Closing the master produces a real terminal hangup for whichever
		// process group currently owns the foreground (vim/top/etc.) and also
		// unblocks our non-blocking reader.
		if master != nil {
			_ = master.Close()
		}
		select {
		case <-done:
		case <-time.After(killAfter):
			signalSession(cmd.Process.Pid, syscall.SIGKILL)
			if done != nil {
				select {
				case <-done:
				case <-time.After(killAfter):
				}
			}
		}
	}
	if master != nil {
		_ = master.Close()
	}
	s.reader.Wait()
	s.notify()
	return nil
}
