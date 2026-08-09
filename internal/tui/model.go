// Package tui implements the full-screen firewall dashboard and its docked
// real PTY terminal.
package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/hinshun/vt10x"

	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/policy"
	"github.com/erkanrzgc/firewall/internal/service"
	"github.com/erkanrzgc/firewall/internal/store"
	termemu "github.com/erkanrzgc/firewall/internal/terminal"
)

const (
	minWidth      = 60
	minHeight     = 18
	minTermHeight = 6
)

type dashboardView uint8

const (
	viewStatus dashboardView = iota
	viewEvents
	viewStats
	viewGuard
	viewHelp
)

type formKind uint8

const (
	formNone formKind = iota
	formApply
	formBackup
	formRestore
)

var buttons = []string{"Apply", "Guard Start", "Guard Stop", "Status", "Events", "Stats", "Backup", "Restore"}

type session interface {
	Start() error
	Screen() *termemu.Screen
	Running() bool
	ExitCode() (int, bool)
	Write([]byte) (int, error)
	Resize(int, int) error
	Updates() <-chan struct{}
	Close() error
}

type Options struct {
	State, Enforcer string
	Input           io.Reader
	Output          io.Writer
	Shell, Dir      string
	Runner          Runner

	euid       func() int
	newSession func(termemu.Config) session
	supported  func() bool
}

type Model struct {
	ctx context.Context

	statePath string
	enforcer  string
	store     *store.Store
	service   *service.Service
	collector *collector
	runner    Runner
	term      session
	closeOnce sync.Once

	width, height int
	theme         Theme
	view          dashboardView
	selected      int
	snapshot      Snapshot
	message       string
	busy          bool

	form         textinput.Model
	formKind     formKind
	formEnforcer string

	terminalVisible   bool
	terminalFocused   bool
	terminalMaximized bool
	terminalHeight    int
	terminalTop       int
	terminalDragging  bool
	terminalScroll    int
	terminalError     string
	terminalStarted   bool
	terminalSupported bool
	root              bool
	rootConfirm       bool
}

type tickMsg time.Time
type snapshotMsg Snapshot
type terminalUpdateMsg struct{}
type terminalStartedMsg struct{ err error }
type actionMsg struct {
	name, output string
	err          error
	store        *store.Store
	service      *service.Service
}

func NewModel(ctx context.Context, options Options) (*Model, error) {
	state, err := store.Open(options.State, store.Options{})
	if err != nil {
		return nil, err
	}
	svc := service.New(state, enforcer.New(options.Enforcer))
	if options.Runner == nil {
		options.Runner = execRunner{}
	}
	if options.euid == nil {
		options.euid = effectiveUID
	}
	if options.newSession == nil {
		options.newSession = func(config termemu.Config) session { return termemu.NewSession(config) }
	}
	if options.supported == nil {
		options.supported = func() bool { return termemu.Supported }
	}
	dir := options.Dir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	terminalSession := options.newSession(termemu.Config{Shell: options.Shell, Dir: dir, Cols: 80, Rows: 8, Scrollback: 5000})
	input := textinput.New()
	input.Placeholder = "path"
	input.CharLimit = 1024
	input.SetWidth(50)
	m := &Model{
		ctx: ctx, statePath: options.State, enforcer: options.Enforcer,
		store: state, service: svc, collector: newCollector(svc, state), runner: options.Runner,
		term: terminalSession, theme: palette(ThemeDark), view: viewStatus,
		form: input, formEnforcer: options.Enforcer,
		terminalVisible:   true,
		terminalSupported: options.supported(),
		root:              options.euid() == 0,
	}
	if !m.terminalSupported {
		m.terminalError = "embedded PTY terminal is unsupported on this platform"
	} else if m.root {
		m.rootConfirm = true
	}
	return m, nil
}

// New constructs a centrally managed Bubble Tea v2 program.
func New(ctx context.Context, options Options) (*tea.Program, *Model, error) {
	model, err := NewModel(ctx, options)
	if err != nil {
		return nil, nil, err
	}
	programOptions := []tea.ProgramOption{tea.WithContext(ctx)}
	if options.Input != nil {
		programOptions = append(programOptions, tea.WithInput(options.Input))
	}
	if options.Output != nil {
		programOptions = append(programOptions, tea.WithOutput(options.Output))
	}
	return tea.NewProgram(model, programOptions...), model, nil
}

func Run(ctx context.Context, options Options) error {
	program, model, err := New(ctx, options)
	if err != nil {
		return err
	}
	defer model.Close()
	_, err = program.Run()
	if errors.Is(err, tea.ErrInterrupted) || errors.Is(err, tea.ErrProgramKilled) || errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	return err
}

func (m *Model) Close() error {
	var result error
	m.closeOnce.Do(func() {
		if m.term != nil {
			result = m.term.Close()
		}
		if m.store != nil {
			if err := m.store.Close(); result == nil {
				result = err
			}
		}
	})
	return result
}

func (m *Model) Init() tea.Cmd {
	commands := []tea.Cmd{nextTick(), m.collectCmd()}
	if m.terminalSupported && !m.rootConfirm {
		commands = append(commands, m.startTerminalCmd())
	}
	return tea.Batch(commands...)
}

func nextTick() tea.Cmd {
	return tea.Tick(time.Second, func(now time.Time) tea.Msg { return tickMsg(now) })
}

func (m *Model) collectCmd() tea.Cmd {
	collector, ctx := m.collector, m.ctx
	return func() tea.Msg { return snapshotMsg(collector.collect(ctx)) }
}

func (m *Model) waitTerminalCmd() tea.Cmd {
	updates := m.term.Updates()
	return func() tea.Msg {
		<-updates
		return terminalUpdateMsg{}
	}
}

func (m *Model) startTerminalCmd() tea.Cmd {
	terminalSession := m.term
	return func() tea.Msg { return terminalStartedMsg{err: terminalSession.Start()} }
}

func (m *Model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		m.resize(msg.Width, msg.Height)
		return m, nil
	case tickMsg:
		return m, tea.Batch(nextTick(), m.collectCmd())
	case snapshotMsg:
		m.snapshot = Snapshot(msg)
		return m, nil
	case terminalUpdateMsg:
		return m, m.waitTerminalCmd()
	case terminalStartedMsg:
		m.busy = false
		if msg.err != nil {
			m.terminalError = msg.err.Error()
		} else {
			m.terminalStarted = true
			m.terminalError = ""
			m.terminalScroll = 0
			m.resizeTerminal()
			return m, m.waitTerminalCmd()
		}
		return m, nil
	case actionMsg:
		m.busy = false
		if msg.store != nil && msg.service != nil {
			m.store = msg.store
			m.service = msg.service
			m.collector = newCollector(msg.service, msg.store)
		}
		if msg.err != nil {
			m.message = msg.name + " failed: " + msg.err.Error()
			if msg.output != "" {
				m.message += " — " + oneLine(msg.output)
			}
		} else {
			m.message = msg.name + " completed"
			if msg.output != "" {
				m.message += ": " + oneLine(msg.output)
			}
		}
		m.formKind = formNone
		m.form.Blur()
		return m, m.collectCmd()
	case tea.PasteMsg:
		if m.rootConfirm {
			return m, nil
		}
		if m.terminalFocused {
			m.writePaste(msg.Content)
			return m, nil
		}
		if m.formKind != formNone {
			var cmd tea.Cmd
			m.form, cmd = m.form.Update(msg)
			return m, cmd
		}
	case tea.KeyPressMsg:
		return m.handleKey(msg)
	case tea.MouseMsg:
		return m.handleMouse(msg)
	}
	return m, nil
}

func (m *Model) resize(width, height int) {
	m.width, m.height = width, height
	if m.terminalHeight == 0 {
		m.terminalHeight = max(minTermHeight, height*40/100)
	}
	maxHeight := max(minTermHeight, height-7)
	m.terminalHeight = min(max(m.terminalHeight, minTermHeight), maxHeight)
	m.resizeTerminal()
}

func (m *Model) resizeTerminal() {
	cols, rows := m.terminalDimensions()
	if cols > 0 && rows > 0 {
		if err := m.term.Resize(cols, rows); err != nil {
			m.terminalError = err.Error()
		}
	}
}

func (m *Model) terminalDimensions() (int, int) {
	if m.width <= 2 || m.height <= 2 {
		return 0, 0
	}
	if m.terminalMaximized {
		return m.width - 2, max(1, m.height-4)
	}
	return m.width - 2, max(1, m.terminalHeight-2)
}

func (m *Model) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.Key()
	if m.rootConfirm {
		switch strings.ToLower(key.Text) {
		case "y":
			m.rootConfirm = false
			m.busy = true
			m.terminalFocused = true
			return m, m.startTerminalCmd()
		case "n":
			m.rootConfirm = false
			m.terminalVisible = false
			m.terminalFocused = false
			m.message = "root shell was not started"
		}
		return m, nil
	}

	// Terminal focus has priority over every dashboard binding. Ctrl+] is the
	// only escape hatch, so Enter, q, arrows and Ctrl+C always reach the PTY.
	if m.terminalFocused {
		if key.Mod&tea.ModCtrl != 0 && (key.Code == ']' || key.Text == "]") {
			m.terminalFocused = false
			return m, nil
		}
		encoded := encodeTeaKey(key, m.term.Screen())
		if len(encoded) > 0 {
			if _, err := m.term.Write(encoded); err != nil {
				m.terminalError = err.Error()
			}
		}
		return m, nil
	}

	if m.formKind != formNone {
		switch key.Code {
		case tea.KeyEscape:
			m.formKind = formNone
			m.form.Blur()
			return m, nil
		case tea.KeyEnter:
			return m, m.submitForm()
		case tea.KeyTab:
			if m.formKind == formApply {
				if m.formEnforcer == "audit" {
					m.formEnforcer = "nftables"
				} else {
					m.formEnforcer = "audit"
				}
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		return m, cmd
	}

	switch key.Code {
	case tea.KeyEscape:
		if m.terminalMaximized {
			m.terminalMaximized = false
			m.resizeTerminal()
			return m, nil
		}
		return m, tea.Quit
	case tea.KeyEnter, tea.KeySpace:
		return m.activateButton()
	case tea.KeyLeft:
		m.selected = max(0, m.selected-1)
	case tea.KeyRight, tea.KeyTab:
		m.selected = min(len(buttons)-1, m.selected+1)
	}
	if key.Mod&tea.ModCtrl != 0 && key.Code == 'c' {
		return m, tea.Quit
	}
	switch strings.ToLower(key.Text) {
	case "q":
		return m, tea.Quit
	case "f":
		m.theme = palette(NextTheme(m.theme.Name))
	case "?":
		m.view = viewHelp
	case "t":
		return m.focusOrOpenTerminal()
	case "r":
		if m.terminalVisible && m.terminalStarted && !m.term.Running() {
			return m.restartTerminal()
		}
	}
	return m, nil
}

func (m *Model) focusOrOpenTerminal() (tea.Model, tea.Cmd) {
	m.terminalVisible = true
	if m.term.Running() {
		m.terminalFocused = true
		return m, nil
	}
	if m.terminalStarted {
		return m.restartTerminal()
	}
	if m.root {
		m.rootConfirm = true
		return m, nil
	}
	m.busy = true
	return m, m.startTerminalCmd()
}

func (m *Model) restartTerminal() (tea.Model, tea.Cmd) {
	if m.root {
		m.rootConfirm = true
		m.terminalFocused = false
		return m, nil
	}
	m.busy = true
	m.terminalFocused = true
	return m, m.startTerminalCmd()
}

func (m *Model) activateButton() (tea.Model, tea.Cmd) {
	if m.busy {
		return m, nil
	}
	switch buttons[m.selected] {
	case "Apply":
		m.openForm(formApply, "examples/workstation-audit.yaml")
	case "Guard Start":
		return m.runGuard("start")
	case "Guard Stop":
		return m.runGuard("stop")
	case "Status":
		m.view = viewStatus
	case "Events":
		m.view = viewEvents
	case "Stats":
		m.view = viewStats
	case "Backup":
		m.openForm(formBackup, m.statePath+".bak")
	case "Restore":
		m.openForm(formRestore, "")
	}
	return m, nil
}

func (m *Model) openForm(kind formKind, value string) {
	m.formKind = kind
	m.form.SetValue(value)
	m.form.CursorEnd()
	m.form.SetWidth(max(10, m.width-20))
	_ = m.form.Focus()
}

func (m *Model) submitForm() tea.Cmd {
	if m.busy {
		return nil
	}
	path := strings.TrimSpace(m.form.Value())
	if path == "" {
		m.message = "a path is required"
		return nil
	}
	m.busy = true
	switch m.formKind {
	case formApply:
		return m.applyCmd(path, m.formEnforcer)
	case formBackup:
		return m.backupCmd(path)
	case formRestore:
		return m.restoreCmd(path)
	}
	return nil
}

func (m *Model) applyCmd(path, selectedEnforcer string) tea.Cmd {
	state, ctx := m.store, m.ctx
	return func() tea.Msg {
		data, err := os.ReadFile(path)
		if err != nil {
			return actionMsg{name: "policy apply", err: err}
		}
		desired, err := policy.Parse(data)
		if err != nil {
			return actionMsg{name: "policy apply", err: err}
		}
		svc := service.New(state, enforcer.New(selectedEnforcer))
		result, err := svc.Apply(ctx, service.ApplyRequest{Policy: desired, ConfirmTimeout: 120 * time.Second})
		if err != nil {
			return actionMsg{name: "policy apply", err: err}
		}
		if _, err = svc.Confirm(ctx, result.Revision.ConfirmationToken); err != nil {
			return actionMsg{name: "policy confirm", err: err}
		}
		return actionMsg{name: "policy apply", output: fmt.Sprintf("revision %d confirmed", result.Revision.Number)}
	}
}

func (m *Model) backupCmd(path string) tea.Cmd {
	state, ctx := m.store, m.ctx
	return func() tea.Msg {
		err := state.Backup(ctx, path)
		return actionMsg{name: "backup", output: path, err: err}
	}
}

func (m *Model) restoreCmd(source string) tea.Cmd {
	current, ctx, statePath, selectedEnforcer := m.store, m.ctx, m.statePath, m.enforcer
	return func() tea.Msg {
		if err := current.Close(); err != nil {
			return actionMsg{name: "restore", err: err}
		}
		if err := store.RestoreFile(ctx, source, statePath); err != nil {
			reopened, reopenErr := store.Open(statePath, store.Options{})
			if reopenErr == nil {
				svc := service.New(reopened, enforcer.New(selectedEnforcer))
				return actionMsg{name: "restore", err: err, store: reopened, service: svc}
			}
			return actionMsg{name: "restore", err: fmt.Errorf("%v; reopen state: %w", err, reopenErr)}
		}
		restored, err := store.Open(statePath, store.Options{})
		if err != nil {
			return actionMsg{name: "restore", err: err}
		}
		svc := service.New(restored, enforcer.New(selectedEnforcer))
		return actionMsg{name: "restore", output: source, store: restored, service: svc}
	}
}

func (m *Model) runGuard(action string) (tea.Model, tea.Cmd) {
	if m.busy {
		return m, nil
	}
	m.busy = true
	m.view = viewGuard
	runner, ctx := m.runner, m.ctx
	return m, func() tea.Msg {
		output, err := runner.Run(ctx, "firewall-cli", "guard", action)
		return actionMsg{name: "guard " + action, output: output, err: err}
	}
}

func (m *Model) writePaste(content string) {
	bracketed := false
	if screen := m.term.Screen(); screen != nil {
		_, bracketed = screen.Modes()
	}
	_, _ = m.term.Write(termemu.EncodePaste(content, bracketed))
}

func oneLine(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func encodeTeaKey(key tea.Key, screen *termemu.Screen) []byte {
	text := key.Text
	if text == "" && unicode.IsPrint(key.Code) {
		text = string(key.Code)
	}
	converted := termemu.Key{Code: termemu.KeyText, Text: text, Mod: teaModifiers(key.Mod)}
	switch key.Code {
	case tea.KeyEnter, tea.KeyKpEnter:
		converted.Code = termemu.KeyEnter
	case tea.KeyTab:
		converted.Code = termemu.KeyTab
	case tea.KeyBackspace:
		converted.Code = termemu.KeyBackspace
	case tea.KeyEscape:
		converted.Code = termemu.KeyEscape
	case tea.KeyUp:
		converted.Code = termemu.KeyUp
	case tea.KeyDown:
		converted.Code = termemu.KeyDown
	case tea.KeyRight:
		converted.Code = termemu.KeyRight
	case tea.KeyLeft:
		converted.Code = termemu.KeyLeft
	case tea.KeyHome:
		converted.Code = termemu.KeyHome
	case tea.KeyEnd:
		converted.Code = termemu.KeyEnd
	case tea.KeyInsert:
		converted.Code = termemu.KeyInsert
	case tea.KeyDelete:
		converted.Code = termemu.KeyDelete
	case tea.KeyPgUp:
		converted.Code = termemu.KeyPageUp
	case tea.KeyPgDown:
		converted.Code = termemu.KeyPageDown
	case tea.KeyF1, tea.KeyF2, tea.KeyF3, tea.KeyF4, tea.KeyF5, tea.KeyF6, tea.KeyF7, tea.KeyF8, tea.KeyF9, tea.KeyF10, tea.KeyF11, tea.KeyF12:
		converted.Code = termemu.KeyF1 + termemu.KeyCode(key.Code-tea.KeyF1)
	}
	appCursor := false
	if screen != nil {
		mode, _ := screen.Modes()
		appCursor = mode&vt10x.ModeAppCursor != 0
	}
	return termemu.EncodeKey(converted, appCursor)
}

func teaModifiers(mod tea.KeyMod) termemu.Modifiers {
	var result termemu.Modifiers
	if mod&tea.ModShift != 0 {
		result |= termemu.ModShift
	}
	if mod&tea.ModAlt != 0 {
		result |= termemu.ModAlt
	}
	if mod&tea.ModCtrl != 0 {
		result |= termemu.ModCtrl
	}
	return result
}
