// Package logging provides structured, rotating log writers shared by the
// firewall binaries. Logs are written to per-component files under a base
// directory (default /var/log/firewall) in JSON, matching the "every session
// is recorded to disk" behaviour of the control plane.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	DefaultDir     = "/var/log/firewall"
	maxFileBytes   = 10 << 20 // 10 MiB per file
	maxBackupFiles = 5
)

// Component is the logical log destination for a binary.
type Component string

const (
	Agent Component = "agent"
	Guard Component = "guard"
	Apply Component = "apply"
	Audit Component = "audit"
	CLI   Component = "cli"
)

// Config controls where logs are written and how they are rotated.
type Config struct {
	Dir      string
	MaxBytes int64
	Backups  int
}

func (c Config) dir() string {
	if c.Dir != "" {
		return c.Dir
	}
	if env := os.Getenv("FIREWALL_LOG_DIR"); env != "" {
		return env
	}
	return DefaultDir
}

// Open creates a rotating JSON file logger for the given component. It never
// returns an error for a failed directory creation; callers that require
// durable logging should check Err.
func Open(component Component, config Config) (*slog.Logger, error) {
	writer, err := fileWriter(component, config)
	if err != nil {
		return nil, err
	}
	return slog.New(slog.NewJSONHandler(writer, &slog.HandlerOptions{Level: slog.LevelInfo})), nil
}

// OpenMulti returns a logger that writes JSON both to the component log file
// and to stderr, so the same events also reach journald under systemd.
func OpenMulti(component Component, config Config) (*slog.Logger, error) {
	writer, err := fileWriter(component, config)
	if err != nil {
		return nil, err
	}
	multi := io.MultiWriter(writer, os.Stderr)
	return slog.New(slog.NewJSONHandler(multi, &slog.HandlerOptions{Level: slog.LevelInfo})), nil
}

// OpenMultiBestEffort returns the multi logger when possible and otherwise
// falls back to stderr-only logging so daemons never crash on missing dirs.
func OpenMultiBestEffort(component Component, config Config) *slog.Logger {
	logger, err := OpenMulti(component, config)
	if err != nil {
		return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	return logger
}

func fileWriter(component Component, config Config) (*rotatingWriter, error) {
	dir := config.dir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	maxBytes := config.MaxBytes
	if maxBytes <= 0 {
		maxBytes = maxFileBytes
	}
	backups := config.Backups
	if backups <= 0 {
		backups = maxBackupFiles
	}
	path := filepath.Join(dir, string(component)+".log")
	return &rotatingWriter{path: path, maxBytes: maxBytes, backups: backups}, nil
}

// rotatingWriter writes to path, rotating by renaming to .1, .2, ... once the
// active file exceeds maxBytes.
type rotatingWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	backups  int
	size     int64
	file     *os.File
}

func (w *rotatingWriter) Write(p []byte) (n int, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	defer func() {
		if w.file == nil {
			return
		}
		closeErr := w.file.Close()
		w.file = nil
		if err == nil {
			err = closeErr
		}
	}()
	if w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err = w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingWriter) open() error {
	file, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	w.file = file
	w.size = info.Size()
	return nil
}

func (w *rotatingWriter) rotate() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	// Remove the oldest backup first so the rename chain stays bounded.
	oldest := fmt.Sprintf("%s.%d", w.path, w.backups)
	_ = os.Remove(oldest)
	for i := w.backups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.path, i)
		dst := fmt.Sprintf("%s.%d", w.path, i+1)
		_ = os.Rename(src, dst)
	}
	_ = os.Rename(w.path, w.path+".1")
	return w.open()
}

// WriteEvent is a thin helper for emitting structured audit events to a JSON
// logger with a timestamp field.
func WriteEvent(logger *slog.Logger, kind string, fields ...any) {
	attrs := []any{"kind", kind, "time", time.Now().UTC().Format(time.RFC3339)}
	attrs = append(attrs, fields...)
	logger.Info("event", attrs...)
}
