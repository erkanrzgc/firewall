package cli

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"golang.org/x/term"
)

type fdReader struct{ *bytes.Reader }

func (*fdReader) Fd() uintptr { return 42 }

type fakeMenuTerminal struct {
	terminal   bool
	makeCalls  int
	restores   int
	makeError  error
	restoreErr error
}

func (f *fakeMenuTerminal) IsTerminal(int) bool { return f.terminal }
func (f *fakeMenuTerminal) MakeRaw(int) (*term.State, error) {
	f.makeCalls++
	if f.makeError != nil {
		return nil, f.makeError
	}
	return &term.State{}, nil
}
func (f *fakeMenuTerminal) Restore(int, *term.State) error {
	f.restores++
	return f.restoreErr
}

type recordingRunner struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	name           string
	args           []string
	err            error
}

type childExitError int

func (e childExitError) Error() string { return "child exited" }
func (e childExitError) ExitCode() int { return int(e) }

func (r *recordingRunner) Run(_ context.Context, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	r.stdin, r.stdout, r.stderr = stdin, stdout, stderr
	r.name, r.args = name, append([]string(nil), args...)
	return r.err
}

func TestMenuUsesInjectedIOAndRestoresRawMode(t *testing.T) {
	input := &fdReader{bytes.NewReader([]byte("q"))}
	var stdout, stderr bytes.Buffer
	terminalControl := &fakeMenuTerminal{terminal: true}
	c := &CLI{stdin: input, stdout: &stdout, stderr: &stderr, menuTerminal: terminalControl, menuRunner: &recordingRunner{}}
	if code := c.runMenu(context.Background()); code != ExitOK {
		t.Fatalf("menu exit %d: %s", code, stderr.String())
	}
	if terminalControl.makeCalls != 1 || terminalControl.restores != 1 {
		t.Fatalf("raw lifecycle make=%d restore=%d", terminalControl.makeCalls, terminalControl.restores)
	}
	if !strings.Contains(stdout.String(), "FIREWALL CONTROL") || !strings.Contains(stdout.String(), "exited") {
		t.Fatalf("injected stdout missing menu output: %q", stdout.String())
	}
}

func TestMenuChildExitCodeAndStdioPropagation(t *testing.T) {
	input := &fdReader{bytes.NewReader(nil)}
	var stdout, stderr bytes.Buffer
	terminalControl := &fakeMenuTerminal{terminal: true}
	runner := &recordingRunner{err: childExitError(7)}
	c := &CLI{stdin: input, stdout: &stdout, stderr: &stderr, menuTerminal: terminalControl, menuRunner: runner}
	s := &menuSession{cli: c, fd: 42, original: &term.State{}, raw: true, reader: bufioReader(input)}
	code := s.runCooked(context.Background(), "firewall-cli", "status")
	if code != 7 {
		t.Fatalf("child exit code = %d", code)
	}
	if runner.stdin != input || runner.stdout != &stdout || runner.stderr != &stderr {
		t.Fatal("child did not receive injected stdio")
	}
	if terminalControl.restores != 1 || terminalControl.makeCalls != 1 || !s.raw {
		t.Fatalf("terminal mode not restored around child: restore=%d make=%d raw=%t", terminalControl.restores, terminalControl.makeCalls, s.raw)
	}
}

func TestMenuContextCancellationPropagates(t *testing.T) {
	input := &fdReader{bytes.NewReader(nil)}
	terminalControl := &fakeMenuTerminal{terminal: true}
	runner := &recordingRunner{err: context.Canceled}
	c := &CLI{stdin: input, stdout: io.Discard, stderr: io.Discard, menuTerminal: terminalControl, menuRunner: runner}
	s := &menuSession{cli: c, fd: 42, original: &term.State{}, raw: true, reader: bufioReader(input)}
	if code := s.runCooked(context.Background(), "firewall-cli", "status"); code != ExitInterrupted {
		t.Fatalf("cancel exit code = %d", code)
	}
}

func TestMenuRawModeFailuresAreReported(t *testing.T) {
	input := &fdReader{bytes.NewReader([]byte("q"))}
	terminalControl := &fakeMenuTerminal{terminal: true, makeError: io.ErrUnexpectedEOF}
	c := &CLI{stdin: input, stdout: io.Discard, stderr: io.Discard, menuTerminal: terminalControl, menuRunner: &recordingRunner{}}
	if code := c.runMenu(context.Background()); code != ExitInternal {
		t.Fatalf("raw-mode failure exit = %d", code)
	}
}

func bufioReader(reader io.Reader) *bufio.Reader { return bufio.NewReader(reader) }

func TestArgslessNonTTYPrintsUsageAndDashboardCommandRejectsPipe(t *testing.T) {
	for _, args := range [][]string{nil, {"dashboard"}} {
		var stdout, stderr bytes.Buffer
		code := RunIO(context.Background(), args, bytes.NewBuffer(nil), &stdout, &stderr)
		if code != ExitInvalidInput {
			t.Fatalf("args=%v exit=%d", args, code)
		}
		if len(args) == 0 && !strings.Contains(stdout.String(), "Usage:") {
			t.Fatalf("argsless non-TTY missing usage: %q", stdout.String())
		}
	}
}
