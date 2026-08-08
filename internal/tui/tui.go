// Package tui implements the firewall dashboard: a mouse- and keyboard-driven
// terminal UI mirroring the DDoS toolkit's Textual layout — a clocked header,
// a severity-tinted status strip, a fixed-width stats panel on the left, a
// live scrolling log panel on the right, and a control footer at the bottom.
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
	panelEvents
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
	svc := service.New(s, enforcer.New(options.Enforcer))
	eventViewport := viewport.New(80, 10)
	return &Model{
		ctx:           ctx,
		cancel:        cancel,
		collector:     newCollector(svc, s),
		theme:         GetTheme(ThemeDark),
		active:        panelStatus,
		eventViewport: eventViewport,
	}
}

// Init starts the periodic refresh ticker (250 ms, matching the DDoS screen).
func (m *Model) Init() tea.Cmd {
	return tea.Tick(250*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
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
		return m, tea.Tick(250*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
	case tea.KeyMsg:
		return m.handleKey(event), nil
	case tea.MouseMsg:
		return m.handleMouse(event), nil
	default:
		return m, nil
	}
}

func (m *Model) handleKey(key tea.KeyMsg) tea.Model {
	switch key.String() {
	case "q", "ctrl+c":
		m.cancel()
		return m
	case "tab", "shift+tab":
		if m.active == panelStatus {
			m.active = panelEvents
		} else {
			m.active = panelStatus
		}
	case "f":
		m.theme = GetTheme(NextTheme(m.theme.Name))
	case "up":
		m.eventViewport.LineUp(1)
	case "down":
		m.eventViewport.LineDown(1)
	}
	return m
}

func (m *Model) handleMouse(msg tea.MouseMsg) tea.Model {
	switch msg.Button {
	case tea.MouseButtonWheelUp:
		m.eventViewport.LineUp(3)
	case tea.MouseButtonWheelDown:
		m.eventViewport.LineDown(3)
	case tea.MouseButtonLeft:
		// Left half selects the status panel, right half the event log.
		if msg.X < m.width/2 {
			m.active = panelStatus
		} else {
			m.active = panelEvents
		}
	}
	return m
}

func (m *Model) refresh() {
	if m.collector != nil {
		m.snapshot = m.collector.collect(m.ctx)
		m.eventViewport.SetContent(m.renderEvents())
		m.eventViewport.Height = m.height - 7
		m.eventViewport.GotoBottom()
	}
}

// View renders the full dashboard in the DDoS layout.
func (m *Model) View() string {
	if m.width == 0 || m.height == 0 {
		return "Loading…"
	}
	theme := m.theme
	now := m.snapshot.Time.Format("15:04:05")

	header := theme.headerStyle().
		Width(m.width).
		Render(lipgloss.JoinHorizontal(lipgloss.Left,
			"FIREWALL DASHBOARD",
			strings.Repeat(" ", m.width-40),
			now,
		))

	statusStrip := theme.statusBarStyle(m.statusLevel()).
		Render(fmt.Sprintf(" %s enforcer   ·   revision %d   ·   %s", m.snapshot.Capability, m.snapshot.Status.ActiveRevision, m.modeSummary()))

	leftWidth := 46
	rightWidth := m.width - leftWidth - 3

	left := theme.panelStyle(m.active == panelStatus).Width(leftWidth).Render(
		lipgloss.JoinVertical(lipgloss.Left,
			theme.sectionStyle("STATUS"),
			theme.statRow("Revision:", fmt.Sprintf("%d", m.snapshot.Status.ActiveRevision), levelLow)+"\n",
			theme.statRow("Last known:", fmt.Sprintf("%d", m.snapshot.Status.LastKnownGoodRevision), levelLow)+"\n",
			theme.statRow("Drift:", m.driftSummary(), m.driftLevel())+"\n",
			theme.statRow("Guard bans:", fmt.Sprintf("%d", len(m.snapshot.Bans)), m.banLevel())+"\n\n",
			theme.sectionStyle("STATS"),
			m.renderStats()+"\n\n",
			theme.sectionStyle("BANS"),
			m.renderBans(),
		),
	)

	right := theme.panelStyle(m.active == panelEvents).Width(rightWidth).Render(
		lipgloss.JoinVertical(lipgloss.Left,
			theme.sectionStyle("LIVE LOG"),
			m.eventViewport.View(),
		),
	)

	cols := lipgloss.JoinHorizontal(lipgloss.Top, left, right)

	controls := theme.footerStyle().Render(
		lipgloss.JoinHorizontal(lipgloss.Left,
			theme.buttonStyle("Tab", false), " switch   ",
			theme.buttonStyle("F", false), " theme   ",
			theme.buttonStyle("Q", true), " quit",
			strings.Repeat(" ", maxInt(0, m.width-46)),
			theme.valueStyle(fmt.Sprintf("%d events", len(m.snapshot.Events)), m.eventLevel()),
		),
	)

	return lipgloss.JoinVertical(lipgloss.Left, header, statusStrip, cols, controls)
}

func (m *Model) modeSummary() string {
	s := m.snapshot.Status
	switch {
	case s.PendingConfirmation:
		return "confirmation pending"
	case s.ActiveRevision == 0:
		return "no active policy"
	default:
		return "enforced"
	}
}

func (m *Model) statusLevel() level {
	s := m.snapshot.Status
	if s.PendingConfirmation {
		return levelHigh
	}
	if s.ActiveRevision == 0 {
		return levelMid
	}
	return levelLow
}

func (m *Model) driftSummary() string {
	// Best-effort drift status: if the enforcer advertises kernel enforcement
	// we cannot cheaply probe here, so reflect pending state instead.
	if m.snapshot.Status.PendingConfirmation {
		return "PENDING"
	}
	return "OK"
}

func (m *Model) driftLevel() level {
	if m.snapshot.Status.PendingConfirmation {
		return levelMid
	}
	return levelLow
}

func (m *Model) banLevel() level {
	switch n := len(m.snapshot.Bans); {
	case n >= 5:
		return levelHigh
	case n >= 1:
		return levelMid
	default:
		return levelLow
	}
}

func (m *Model) eventLevel() level {
	switch len(m.snapshot.Events) {
	case 0:
		return levelLow
	default:
		return levelMid
	}
}

func (m *Model) renderStats() string {
	if len(m.snapshot.Stats) == 0 {
		return "  No rule counters\n  (audit backend or idle nftables)"
	}
	var b strings.Builder
	for _, item := range m.snapshot.Stats {
		b.WriteString(fmt.Sprintf("  %-18s %9d pkts\n", truncate(item.RuleID, 18), item.Packets))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *Model) renderBans() string {
	if len(m.snapshot.Bans) == 0 {
		return "  No active bans"
	}
	return "  " + strings.Join(m.snapshot.Bans, "\n  ")
}

// renderEvents renders the live event log with severity-colored timestamps.
func (m *Model) renderEvents() string {
	if len(m.snapshot.Events) == 0 {
		return "Waiting for events…"
	}
	var b strings.Builder
	for _, event := range m.snapshot.Events {
		line := fmt.Sprintf("%s  %-14s %s", event.Time.Format("15:04:05"), event.Kind, event.Severity)
		switch event.Severity {
		case "warning", "error":
			b.WriteString(m.theme.valueStyle(line, levelHigh) + "\n")
		case "notice":
			b.WriteString(m.theme.valueStyle(line, levelMid) + "\n")
		default:
			b.WriteString(line + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max-1] + "…"
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
