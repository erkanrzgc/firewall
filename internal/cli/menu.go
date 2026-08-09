package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

type menuTerminal interface {
	IsTerminal(int) bool
	MakeRaw(int) (*term.State, error)
	Restore(int, *term.State) error
}

type systemMenuTerminal struct{}

func (systemMenuTerminal) IsTerminal(fd int) bool                  { return term.IsTerminal(fd) }
func (systemMenuTerminal) MakeRaw(fd int) (*term.State, error)     { return term.MakeRaw(fd) }
func (systemMenuTerminal) Restore(fd int, state *term.State) error { return term.Restore(fd, state) }

type childRunner interface {
	Run(context.Context, string, []string, io.Reader, io.Writer, io.Writer) error
}

type execChildRunner struct{}

func (execChildRunner) Run(ctx context.Context, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	name = siblingBinary(name)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return cmd.Run()
}

type menuSession struct {
	cli      *CLI
	fd       int
	original *term.State
	raw      bool
	reader   *bufio.Reader
}

func (c *CLI) runMenu(ctx context.Context) (code int) {
	c.ensureInteractiveDefaults()
	fd, ok := descriptor(c.stdin)
	if !ok || !c.menuTerminal.IsTerminal(fd) {
		_, _ = fmt.Fprintln(c.stderr, "interactive menu requires a terminal")
		return ExitInvalidInput
	}
	original, err := c.menuTerminal.MakeRaw(fd)
	if err != nil {
		return c.fail(ExitInternal, fmt.Errorf("enter raw terminal mode: %w", err))
	}
	session := &menuSession{cli: c, fd: fd, original: original, raw: true, reader: bufio.NewReader(c.stdin)}
	defer func() {
		if session.raw {
			if restoreErr := c.menuTerminal.Restore(fd, original); restoreErr != nil {
				_, _ = fmt.Fprintln(c.stderr, "error: restore terminal mode:", restoreErr)
				if code == ExitOK {
					code = ExitInternal
				}
			}
			session.raw = false
		}
	}()

	items := []menuItem{
		{label: "Apply Policy", desc: "upload and enforce a firewall policy"},
		{label: "Start Guard", desc: "launch brute-force protection"},
		{label: "Stop Guard", desc: "stop the guard daemon"},
		{label: "View Status", desc: "current revision, bans, drift"},
		{label: "Live Monitor", desc: "follow events and counters"},
		{label: "Backup State", desc: "snapshot the state database"},
		{label: "Restore State", desc: "restore from a backup file"},
		{label: "Shell", desc: "drop into a command shell"},
	}

	selected := 0
	for {
		if err := ctx.Err(); err != nil {
			return ExitInterrupted
		}
		session.clear()
		session.draw(items, selected)
		key, err := session.readKey(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return ExitInterrupted
			}
			return c.fail(ExitInternal, err)
		}
		switch key {
		case arrowUp:
			selected = max(0, selected-1)
		case arrowDown:
			selected = min(len(items)-1, selected+1)
		case keyEnter:
			session.clear()
			session.draw(items, selected)
			_, _ = fmt.Fprintf(c.stdout, "\n─── %s ───\n\n", items[selected].label)
			operationCode := session.execute(ctx, items[selected])
			if operationCode == ExitInterrupted {
				return operationCode
			}
			if operationCode == ExitOK {
				_, _ = fmt.Fprintln(c.stdout, "\n─── completed. Press any key to return to menu. ───")
			} else {
				_, _ = fmt.Fprintf(c.stdout, "\n─── failed (exit %d). Press any key to return to menu. ───\n", operationCode)
			}
			if _, err := session.readKey(ctx); err != nil {
				if ctx.Err() != nil {
					return ExitInterrupted
				}
				return c.fail(ExitInternal, err)
			}
		case 'q', 'Q', keyCtrlC:
			session.clear()
			_, _ = fmt.Fprintln(c.stdout, "exited.")
			return ExitOK
		}
	}
}

type menuItem struct {
	label string
	desc  string
}

const (
	arrowUp = 1000 + iota
	arrowDown
	keyEnter
	keyCtrlC
)

func (s *menuSession) readKey(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	value, err := s.reader.ReadByte()
	if err != nil {
		return 0, err
	}
	if value == 0x1b {
		second, err := s.reader.ReadByte()
		if err != nil {
			return int(value), nil
		}
		if second == '[' {
			third, err := s.reader.ReadByte()
			if err != nil {
				return 0, err
			}
			switch third {
			case 'A':
				return arrowUp, nil
			case 'B':
				return arrowDown, nil
			}
		}
		return int(value), nil
	}
	if value == '\r' || value == '\n' {
		return keyEnter, nil
	}
	if value == 3 {
		return keyCtrlC, nil
	}
	return int(value), nil
}

func (s *menuSession) clear() {
	_, _ = fmt.Fprint(s.cli.stdout, "\x1b[2J\x1b[H")
}

func (s *menuSession) draw(items []menuItem, selected int) {
	host, _ := os.Hostname()
	who, _ := user.Current()
	name := "unknown"
	if who != nil {
		name = who.Username
	}
	_, _ = fmt.Fprintln(s.cli.stdout, "══════════════════════════════════════════════════════════════")
	_, _ = fmt.Fprintf(s.cli.stdout, "  FIREWALL CONTROL  |  %s@%s  |  %s\n", name, host, time.Now().Format("15:04:05"))
	_, _ = fmt.Fprintln(s.cli.stdout, "══════════════════════════════════════════════════════════════")
	_, _ = fmt.Fprintln(s.cli.stdout)
	for i, item := range items {
		if i == selected {
			_, _ = fmt.Fprintf(s.cli.stdout, " \x1b[7m ▶ %s \x1b[0m  \x1b[2m%s\x1b[0m\n", item.label, item.desc)
		} else {
			_, _ = fmt.Fprintf(s.cli.stdout, "     %s   \x1b[2m%s\x1b[0m\n", item.label, item.desc)
		}
	}
	_, _ = fmt.Fprintln(s.cli.stdout, "\n══════════════════════════════════════════════════════════════")
	_, _ = fmt.Fprintf(s.cli.stdout, "  ↑↓ navigate  Enter select  Q quit  |  firewall v%s\n", Version)
}

func (s *menuSession) execute(ctx context.Context, item menuItem) int {
	switch item.label {
	case "Apply Policy":
		path, err := s.readLine(ctx, "Policy file path: ")
		if err != nil {
			return menuErrorCode(err)
		}
		if path == "" {
			path = "examples/workstation-audit.yaml"
		}
		enforcerName, err := s.readLine(ctx, "Enforcer (audit/nftables, default audit): ")
		if err != nil {
			return menuErrorCode(err)
		}
		if enforcerName == "" {
			enforcerName = "audit"
		}
		return s.runCooked(ctx, "firewall-cli", "--enforcer", enforcerName, "policy", "apply", "--confirm", path)
	case "Start Guard":
		return s.runCooked(ctx, "firewall-cli", "guard", "start")
	case "Stop Guard":
		return s.runCooked(ctx, "firewall-cli", "guard", "stop")
	case "View Status":
		code := s.runCooked(ctx, "firewall-cli", "status")
		if code != ExitOK {
			return code
		}
		_, _ = fmt.Fprintln(s.cli.stdout)
		return s.runCooked(ctx, "firewall-cli", "guard", "status")
	case "Live Monitor":
		return s.runCooked(ctx, "firewall-cli", "events", "tail", "--follow")
	case "Backup State":
		path, err := s.readLine(ctx, "Backup path: ")
		if err != nil {
			return menuErrorCode(err)
		}
		if path == "" {
			path = "/tmp/firewall-backup.db"
		}
		return s.runCooked(ctx, "firewall-cli", "backup", "--output", path)
	case "Restore State":
		path, err := s.readLine(ctx, "Source path: ")
		if err != nil {
			return menuErrorCode(err)
		}
		if path == "" {
			_, _ = fmt.Fprintln(s.cli.stderr, "error: source path is required")
			return ExitInvalidInput
		}
		return s.runCooked(ctx, "firewall-cli", "restore", "--source", path)
	case "Shell":
		shell := os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/sh"
		}
		return s.runCooked(ctx, shell)
	}
	return ExitInvalidInput
}

func (s *menuSession) runCooked(ctx context.Context, name string, args ...string) int {
	if err := s.cli.menuTerminal.Restore(s.fd, s.original); err != nil {
		_, _ = fmt.Fprintln(s.cli.stderr, "error: leave raw terminal mode:", err)
		return ExitInternal
	}
	s.raw = false
	runErr := s.cli.menuRunner.Run(ctx, name, args, s.cli.stdin, s.cli.stdout, s.cli.stderr)
	_, rawErr := s.cli.menuTerminal.MakeRaw(s.fd)
	if rawErr != nil {
		_, _ = fmt.Fprintln(s.cli.stderr, "error: re-enter raw terminal mode:", rawErr)
		return ExitInternal
	}
	s.raw = true
	if runErr == nil {
		return ExitOK
	}
	if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) || ctx.Err() != nil {
		return ExitInterrupted
	}
	var exitErr interface {
		error
		ExitCode() int
	}
	if errors.As(runErr, &exitErr) {
		return exitErr.ExitCode()
	}
	_, _ = fmt.Fprintln(s.cli.stderr, "error:", runErr)
	return ExitInternal
}

func (s *menuSession) readLine(ctx context.Context, prompt string) (string, error) {
	_, _ = fmt.Fprint(s.cli.stdout, prompt)
	input := make([]rune, 0, 64)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		r, _, err := s.reader.ReadRune()
		if err != nil {
			return "", err
		}
		switch r {
		case '\r', '\n':
			_, _ = fmt.Fprintln(s.cli.stdout)
			return strings.TrimSpace(string(input)), nil
		case 127, 8:
			if len(input) > 0 {
				input = input[:len(input)-1]
				_, _ = fmt.Fprint(s.cli.stdout, "\b \b")
			}
		default:
			if r >= 32 && r != utf8.RuneError {
				input = append(input, r)
				_, _ = fmt.Fprint(s.cli.stdout, string(r))
			}
		}
	}
}

func menuErrorCode(err error) int {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ExitInterrupted
	}
	return ExitInternal
}

func descriptor(value any) (int, bool) {
	provider, ok := value.(interface{ Fd() uintptr })
	if !ok {
		return 0, false
	}
	return int(provider.Fd()), true
}

func siblingBinary(name string) string {
	if filepath.IsAbs(name) || strings.ContainsRune(name, filepath.Separator) {
		return name
	}
	executable, err := os.Executable()
	if err != nil {
		return name
	}
	candidate := filepath.Join(filepath.Dir(executable), name)
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	return name
}
