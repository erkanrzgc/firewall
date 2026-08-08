package guard

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Source emits log lines as they arrive.
type Source interface {
	Run(ctx context.Context, emit func(string) error) error
}

// JournaldSource tails the systemd journal with journalctl.
type JournaldSource struct{}

func (JournaldSource) Run(ctx context.Context, emit func(string) error) error {
	command := exec.CommandContext(ctx, "journalctl", "-f", "-o", "short-iso", "--no-pager")
	stdout, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		return fmt.Errorf("start journalctl: %w", err)
	}
	defer func() {
		_ = command.Wait()
	}()
	return scanLines(ctx, stdout, emit)
}

// FileSource tails a regular log file from its current end.
type FileSource struct {
	Path string
}

func (s FileSource) Run(ctx context.Context, emit func(string) error) error {
	file, err := os.Open(s.Path)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	defer file.Close()
	// Skip the existing tail; only new lines matter for real-time guard.
	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	return scanLines(ctx, file, emit)
}

func scanLines(ctx context.Context, reader io.Reader, emit func(string) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if err := emit(line); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	// Wait for context cancellation or exit when the stream ends.
	<-ctx.Done()
	return ctx.Err()
}
