//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris

package terminal

import (
	"errors"
	"io"
	"time"
)

const Supported = false

type Config struct {
	Shell      string
	Args       []string
	Dir        string
	Env        []string
	Cols, Rows int
	Scrollback int
	KillAfter  time.Duration
}

type Session struct{ updates chan struct{} }

func NewSession(Config) *Session { return &Session{updates: make(chan struct{})} }
func (*Session) Start() error {
	return errors.New("embedded PTY terminal is unsupported on this platform")
}
func (*Session) Screen() *Screen       { return nil }
func (*Session) Running() bool         { return false }
func (*Session) ExitCode() (int, bool) { return -1, false }
func (*Session) WaitError() error      { return nil }
func (*Session) Write([]byte) (int, error) {
	return 0, errors.New("embedded PTY terminal is unsupported on this platform")
}
func (*Session) Resize(int, int) error      { return nil }
func (s *Session) Updates() <-chan struct{} { return s.updates }
func (*Session) Close() error               { return nil }

var _ io.Closer = (*Session)(nil)
