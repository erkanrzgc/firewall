// Package tui implements the firewall dashboard: a mouse- and keyboard-driven
// terminal UI that mirrors the DDoS toolkit layout (status + stats panels on
// the left, live log on the right, footer shortcuts at the bottom).
package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/service"
	"github.com/erkanrzgc/firewall/internal/store"
)

type tickMsg struct{}

type panelID int

const (
	panelStatus panelID = iota
	panelStats
	panelEvents
	panelBans
)

// Model is the top-level Bubble Tea model for the dashboard.
type Model struct {
	ctx       context.Context
	cancel    context.CancelFunc
	collector *collector

	theme   Theme
	active  panelID
	width   int
	height  int
	snapshot Snapshot

	eventViewport viewport.Model
	banViewport   viewport.Model
}

// Options configures the dashboard.
type Options struct {
	State    string
	Enforcer string
}

// New builds the dashboard model and returns the Bubble Tea program ready to
// Run (or Start) from the CLI.
func New(options Options) *tea.Program {
	model := newModel(options)
	return tea.NewProgram(model,
		tea.WithAltScreen(),
		tea.WithMouseCellMotion(),
	)
}

func newModel(options Options) *Model {
	ctx, cancel := context.WithCancel(context.Background())
	s, err := store.Open(options.State, store.Options{})
	if err != nil {
		s = nil
	}
	var svc *service.Service
	if s != nil {
		svc = service.New(s, enforcer.New(options.Enforcer))
	} else {
		svc = service.New(nil, enforcer.New(options.Enforcer))
	}
	eventViewport := viewport.New(80, 10)
	banViewport := viewport.New(80, 10)
	return &Model{
		ctx:           ctx,
		cancel:        cancel,
		collector:     newCollector(svc, s),
		theme:         GetTheme(ThemeDark),
		active:        panelStatus,
		eventViewport: eventViewport,
		banViewport:   banViewport,
	}
}

// Init starts the periodic refresh ticker.
func (m *Model) Init() tea.Cmd {
	return tea.Tick(500*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
}

// Update handles messages: refresh ticks, window resize, and key input.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch event := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = event.Width
		m.height = event.Height
		return m, nil
	case tickMsg:
		m.refresh()
		return m, tea.Tick(500*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
	case tea.KeyMsg:
		return m.handleKey(event), nil
	default:
		return m, nil
	}
}

func (m *Model) handleKey(key tea.KeyMsg) tea.Model {
	switch key.String() {
	case "q", "ctrl+c":
		m.cancel()
		return m
	case "tab":
		m.active = panelID((int(m.active) + 1) % 4)
	case "shift+tab":
		m.active = panelID((int(m.active) + 3) % 4)
	case "f":
		m.theme = GetTheme(NextTheme(m.theme.Name))
	case "up", "down":
		// Scrolling handled by active panel via viewports.
	}
	return m
}

func (m *Model) refresh() {
	if m.collector != nil {
		m.snapshot = m.collector.collect(m.ctx)
		m.updateViewports()
	}
}

func (m *Model) updateViewports() {
	_, height := m.layoutSizes()
	// Keep viewports sized so scrolling is bounded to content.
	m.eventViewport.SetContent(m.renderEvents())
	m.eventViewport.Height = height
	m.banViewport.SetContent(m.renderBans())
	m.banViewport.Height = height
}

// View renders the full dashboard.
func (m *Model) View() string {
	if m.width == 0 || m.height == 0 {
		return "Loading…"
	}
	theme := m.theme

	header := theme.headerStyle().Render(fmt.Sprintf("FIREWALL DASHBOARD  ·  %s enforcer  ·  %s", m.snapshot.Capability, m.snapshot.Time.Format("15:04:05")))
	status := m.renderStatus()
	stats := m.renderStats()
	events := m.renderEvents()
	bans := m.renderBans()

	leftWidth := m.width * 45 / 100
	rightWidth := m.width - leftWidth - 3

	left := lipgloss.JoinVertical(lipgloss.Left,
		theme.panelWithTitle("Status", status),
		theme.panelWithTitle("Stats", stats),
		theme.panelWithTitle("Guard Bans", bans),
	)
	right := theme.panelWithTitle("Live Events", events)

	cols := lipgloss.JoinHorizontal(lipgloss.Top, left, right)
	_ = leftWidth
	_ = rightWidth

	footer := theme.footerStyle().Render("[Tab] switch  [↑↓] scroll  [F] theme  [Q] quit")
	return lipgloss.JoinVertical(lipgloss.Left, header, cols, footer)
}

func (m *Model) layoutSizes() (int, int) {
	return m.width, m.height - 4
}

func (m *Model) renderStatus() string {
	s := m.snapshot.Status
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Revision:    %d\n", s.ActiveRevision))
	b.WriteString(fmt.Sprintf("Last known:  %d\n", s.LastKnownGoodRevision))
	if s.PendingConfirmation {
		b.WriteString("Confirmation: PENDING\n")
	} else {
		b.WriteString("Confirmation: —\n")
	}
	if s.ConfirmationBy != nil {
		b.WriteString(fmt.Sprintf("Deadline:    %s\n", s.ConfirmationBy.Format("15:04:05")))
	}
	return b.String()
}

func (m *Model) renderStats() string {
	if len(m.snapshot.Stats) == 0 {
		return "No rule counters available\n(audit backend or idle nftables)"
	}
	var b strings.Builder
	for _, item := range m.snapshot.Stats {
		b.WriteString(fmt.Sprintf("%-20s %10d pkts %12d B\n", truncate(item.RuleID, 20), item.Packets, item.Bytes))
	}
	return b.String()
}

func (m *Model) renderEvents() string {
	if len(m.snapshot.Events) == 0 {
		return "No events yet"
	}
	var b strings.Builder
	for _, event := range m.snapshot.Events {
		b.WriteString(fmt.Sprintf("%s  %-12s  %s\n", event.Time.Format("15:04:05"), event.Kind, event.Severity))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *Model) renderBans() string {
	if len(m.snapshot.Bans) == 0 {
		return "No active bans"
	}
	return strings.Join(m.snapshot.Bans, "\n")
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max-1] + "…"
}
