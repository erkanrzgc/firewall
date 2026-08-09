package tui

import (
	"bytes"
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	termemu "github.com/erkanrzgc/firewall/internal/terminal"
)

type fakeSession struct {
	screen     *termemu.Screen
	updates    chan struct{}
	writes     bytes.Buffer
	running    bool
	exited     bool
	exitCode   int
	starts     int
	closes     int
	cols, rows int
}

func newFakeSession() *fakeSession {
	return &fakeSession{screen: termemu.NewScreen(78, 8, 100, nil), updates: make(chan struct{}, 10)}
}

func (s *fakeSession) Start() error {
	s.starts++
	s.running, s.exited = true, false
	s.updates <- struct{}{}
	return nil
}
func (s *fakeSession) Screen() *termemu.Screen { return s.screen }
func (s *fakeSession) Running() bool           { return s.running }
func (s *fakeSession) ExitCode() (int, bool)   { return s.exitCode, s.exited }
func (s *fakeSession) Write(p []byte) (int, error) {
	return s.writes.Write(p)
}
func (s *fakeSession) Resize(cols, rows int) error {
	s.cols, s.rows = cols, rows
	s.screen.Resize(cols, rows)
	return nil
}
func (s *fakeSession) Updates() <-chan struct{} { return s.updates }
func (s *fakeSession) Close() error {
	s.closes++
	s.running = false
	return nil
}

func testModel(t *testing.T, euid int) (*Model, *fakeSession) {
	t.Helper()
	fake := newFakeSession()
	model, err := NewModel(context.Background(), Options{
		State: t.TempDir() + "/state.db", Enforcer: "audit",
		euid:       func() int { return euid },
		newSession: func(termemu.Config) session { return fake },
		supported:  func() bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = model.Close() })
	model.resize(100, 30)
	return model, fake
}

func press(code rune, text string, mod tea.KeyMod) tea.KeyPressMsg {
	return tea.KeyPressMsg(tea.Key{Code: code, Text: text, Mod: mod})
}

func TestDashboardAndFourThemesRender(t *testing.T) {
	m, _ := testModel(t, 1000)
	view := m.View().Content
	for _, want := range []string{"FIREWALL CONTROL CENTRE", "Apply", "Guard Start", "TERMINAL"} {
		if !strings.Contains(view, want) {
			t.Fatalf("view missing %q", want)
		}
	}
	for _, name := range ThemeOrder() {
		m.theme = palette(name)
		if got := m.theme.Name; got != name {
			t.Fatalf("theme got %s, want %s", got, name)
		}
	}
}

func TestDashboardButtonCanBeClicked(t *testing.T) {
	m, _ := testModel(t, 1000)
	_, _ = m.Update(tea.MouseClickMsg(tea.Mouse{X: 1, Y: 1, Button: tea.MouseLeft}))
	if m.formKind != formApply {
		t.Fatalf("click did not activate Apply: form=%d", m.formKind)
	}
}

func TestTerminalFocusGetsEnterAndDashboardKeys(t *testing.T) {
	m, fake := testModel(t, 1000)
	fake.running = true
	m.terminalFocused = true
	m.selected = 0
	_, cmd := m.Update(press(tea.KeyEnter, "", 0))
	if cmd != nil {
		t.Fatal("terminal Enter must not activate a dashboard command")
	}
	if got := fake.writes.String(); got != "\r" {
		t.Fatalf("PTY got %q", got)
	}
	_, _ = m.Update(press('q', "q", 0))
	_, _ = m.Update(press('c', "", tea.ModCtrl))
	if got := fake.writes.String(); got != "\rq\x03" {
		t.Fatalf("dashboard shortcuts were not forwarded: %q", got)
	}
	_, _ = m.Update(press(']', "]", tea.ModCtrl))
	if m.terminalFocused {
		t.Fatal("Ctrl+] should return dashboard focus")
	}
	if got := fake.writes.String(); got != "\rq\x03" {
		t.Fatal("Ctrl+] must not reach the PTY")
	}
}

func TestTerminalHideReopenPreservesSession(t *testing.T) {
	m, fake := testModel(t, 1000)
	fake.running, fake.starts = true, 1
	m.terminalStarted = true
	_ = m.View()
	top := m.terminalTop
	_, _ = m.Update(tea.MouseClickMsg(tea.Mouse{X: m.width - 2, Y: top, Button: tea.MouseLeft}))
	if m.terminalVisible || !fake.running {
		t.Fatal("close chrome should hide without terminating")
	}
	_, _ = m.Update(press('t', "t", 0))
	if !m.terminalVisible || !m.terminalFocused || fake.starts != 1 {
		t.Fatalf("reopen did not preserve session: visible=%t focused=%t starts=%d", m.terminalVisible, m.terminalFocused, fake.starts)
	}
}

func TestTerminalMaximizeAndDragResize(t *testing.T) {
	m, _ := testModel(t, 1000)
	_ = m.View()
	top := m.terminalTop
	_, _ = m.Update(tea.MouseClickMsg(tea.Mouse{X: m.width - 7, Y: top, Button: tea.MouseLeft}))
	if !m.terminalMaximized {
		t.Fatal("maximize chrome did not maximize")
	}
	_ = m.View()
	_, _ = m.Update(tea.MouseClickMsg(tea.Mouse{X: m.width - 7, Y: m.terminalTop, Button: tea.MouseLeft}))
	if m.terminalMaximized {
		t.Fatal("maximize chrome did not restore dock")
	}
	_ = m.View()
	_, _ = m.Update(tea.MouseClickMsg(tea.Mouse{X: 12, Y: m.terminalTop, Button: tea.MouseLeft}))
	if !m.terminalDragging {
		t.Fatal("separator drag did not start")
	}
	_, _ = m.Update(tea.MouseMotionMsg(tea.Mouse{X: 12, Y: 15, Button: tea.MouseLeft}))
	if m.terminalHeight < minTermHeight {
		t.Fatalf("terminal height below minimum: %d", m.terminalHeight)
	}
	_, _ = m.Update(tea.MouseReleaseMsg(tea.Mouse{X: 12, Y: 15, Button: tea.MouseLeft}))
	if m.terminalDragging {
		t.Fatal("separator drag did not end")
	}
}

func TestSmallScreenFallback(t *testing.T) {
	m, _ := testModel(t, 1000)
	m.resize(40, 10)
	if view := m.View().Content; !strings.Contains(view, "needs at least") {
		t.Fatalf("small screen warning missing: %q", view)
	}
}

func TestRootConfirmationCannotBeSkippedAndRepeats(t *testing.T) {
	m, fake := testModel(t, 0)
	if !m.rootConfirm || fake.starts != 0 {
		t.Fatal("root session should await explicit confirmation")
	}
	_, cmd := m.Update(press('x', "x", 0))
	if cmd != nil || !m.rootConfirm || fake.starts != 0 {
		t.Fatal("unrecognized root confirmation key bypassed prompt")
	}
	_, cmd = m.Update(press('y', "y", 0))
	if cmd == nil {
		t.Fatal("root approval should start session")
	}
	msg := cmd()
	_, _ = m.Update(msg)
	if fake.starts != 1 || m.rootConfirm {
		t.Fatalf("root session was not started: starts=%d confirm=%t", fake.starts, m.rootConfirm)
	}
	m.terminalFocused = false
	fake.running, fake.exited, fake.exitCode = false, true, 0
	_, _ = m.Update(press('r', "r", 0))
	if !m.rootConfirm || fake.starts != 1 {
		t.Fatal("each new root PTY must require a fresh confirmation")
	}
}

func TestTerminalChromeNeverForwardsMouse(t *testing.T) {
	m, fake := testModel(t, 1000)
	fake.running = true
	_, _ = fake.screen.Write([]byte("\x1b[?1002h\x1b[?1006h"))
	_ = m.View()
	_, _ = m.Update(tea.MouseClickMsg(tea.Mouse{X: 10, Y: m.terminalTop, Button: tea.MouseLeft}))
	if fake.writes.Len() != 0 {
		t.Fatalf("chrome event reached shell: %q", fake.writes.String())
	}
	m.terminalDragging = false
	_, _ = m.Update(tea.MouseClickMsg(tea.Mouse{X: 3, Y: m.terminalTop + 2, Button: tea.MouseLeft}))
	if got := fake.writes.String(); got != "\x1b[<0;3;2M" {
		t.Fatalf("content mouse encoding = %q", got)
	}
}

func TestTerminalWheelUsesScrollbackWithoutMouseMode(t *testing.T) {
	m, fake := testModel(t, 1000)
	fake.running = true
	_, _ = fake.screen.Write([]byte("one\r\ntwo\r\nthree\r\nfour\r\n"))
	_ = m.View()
	_, _ = m.Update(tea.MouseWheelMsg(tea.Mouse{X: 3, Y: m.terminalTop + 2, Button: tea.MouseWheelUp}))
	if m.terminalScroll == 0 || fake.writes.Len() != 0 {
		t.Fatalf("wheel did not scroll locally: offset=%d writes=%q", m.terminalScroll, fake.writes.String())
	}
}

func TestTerminalMouseMotionHonorsDECTrackingMode(t *testing.T) {
	m, fake := testModel(t, 1000)
	fake.running = true
	_, _ = fake.screen.Write([]byte("\x1b[?1000h\x1b[?1006h"))
	_ = m.View()
	motion := tea.MouseMotionMsg(tea.Mouse{X: 3, Y: m.terminalTop + 2, Button: tea.MouseNone})
	_, _ = m.Update(motion)
	if fake.writes.Len() != 0 {
		t.Fatalf("1000 mode received unwanted motion: %q", fake.writes.String())
	}
	_, _ = fake.screen.Write([]byte("\x1b[?1000l\x1b[?1003h"))
	_, _ = m.Update(motion)
	if got := fake.writes.String(); got != "\x1b[<35;3;2M" {
		t.Fatalf("1003 motion encoding = %q", got)
	}
}
