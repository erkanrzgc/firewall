// Package tui implements an interactive terminal control centre with a
// clickable button bar, scrollable output area, and embedded command line.
// Arrow keys and mouse both navigate; every firewall operation is reachable
// from the button bar while the embedded shell accepts arbitrary commands.
package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/service"
	"github.com/erkanrzgc/firewall/internal/store"
)

type tickMsg struct{}

const buttonGap = "  "

// screen is the active view inside the control centre.
type screen int

const (
	scrMenu screen = iota
	scrTerminal
	scrApply
	scrGuard
	scrStatus
	scrWatch
	scrBackup
	scrRestore
	scrHelp
)

type button struct {
	label string
}

var menuButtons = [][]button{
	{
		{label: "Apply Policy"},
		{label: "Guard Start"},
		{label: "Guard Stop"},
	},
	{
		{label: "Status"},
		{label: "Live Watch"},
		{label: "Backup"},
		{label: "Restore"},
	},
}

// Model is the root tea.Model for the control centre.
type Model struct {
	ctx       context.Context
	cancel    context.CancelFunc
	collector *collector
	state     screen
	theme     Theme
	width     int
	height    int
	snapshot  Snapshot

	// Button bar navigation
	buttonRow int
	buttonCol int

	// Output viewport
	output    viewport.Model
	logLines  []string

	// Embedded terminal
	terminal     textinput.Model
	terminalOut  []string
	termActive   bool

	// Forms
	formFile     textinput.Model
	formEnforcer int // 0=audit, 1=nftables

	// Live watch auto-refresh
	watchOn bool
}

// Options configures the control centre.
type Options struct {
	State    string
	Enforcer string
}

// New builds the tea.Program.
func New(options Options) *tea.Program {
	ctx, cancel := context.WithCancel(context.Background())
	s, _ := store.Open(options.State, store.Options{})
	svc := service.New(s, enforcer.New(options.Enforcer))

	// Output viewport
	ov := viewport.New(80, 10)

	// Terminal input
	ti := textinput.New()
	ti.Placeholder = "type a command…"
	ti.Prompt = "$> "
	ti.CharLimit = 0

	// Form file input
	fi := textinput.New()
	fi.Placeholder = "examples/workstation-audit.yaml"
	fi.CharLimit = 256

	return tea.NewProgram(
		&Model{
			ctx:       ctx,
			cancel:    cancel,
			collector: newCollector(svc, s),
			state:     scrMenu,
			theme:     GetTheme(ThemeDark),
			output:    ov,
			terminal:  ti,
			formFile:  fi,
			logLines:  make([]string, 0, 200),
		},
		tea.WithAltScreen(),
		tea.WithMouseCellMotion(),
	)
}

func (m *Model) Init() tea.Cmd {
	return tea.Batch(
		tea.Tick(250*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} }),
		textinput.Blink,
	)
}

// ---- Update ---------------------------------------------------------------

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch ev := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = ev.Width
		m.height = ev.Height
		m.output.Width = ev.Width - 4
		m.output.Height = ev.Height - 8 // header(1)+guide(1)+buttons(2)+compact terminal(1)+footer(1)+pad(2)
		return m, nil

	case tickMsg:
		m.refresh()
		if m.state == scrWatch {
			m.updateWatch()
		}
		if m.state == scrGuard {
			m.updateGuard()
		}
		cmd := tea.Tick(250*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
		return m, cmd

	case tea.KeyMsg:
		return m.handleKey(ev)

	case tea.MouseMsg:
		return m.handleMouse(ev)

	default:
		if m.termActive || m.state == scrTerminal {
			var cmd tea.Cmd
			m.terminal, cmd = m.terminal.Update(msg)
			return m, cmd
		}
		if m.state == scrApply || m.state == scrBackup || m.state == scrRestore {
			var cmd tea.Cmd
			m.formFile, cmd = m.formFile.Update(msg)
			return m, cmd
		}
	}

	return m, nil
}

func (m *Model) handleKey(key tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch key.String() {
	case "q":
		if m.state == scrMenu {
			m.cancel()
			return m, tea.Quit
		}
		return m.resetMenu(), nil

	case "esc":
		if m.state != scrMenu {
			return m.resetMenu(), nil
		}
		return m, tea.Quit

	case "ctrl+c":
		m.cancel()
		return m, tea.Quit

	case "f":
		m.theme = GetTheme(NextTheme(m.theme.Name))
		return m, nil

	case "?":
		if m.state == scrHelp {
			return m.resetMenu(), nil
		}
		m.state = scrHelp
		return m, nil

	case "tab":
		return m.tabNavigate()
	case "shift+tab":
		m.state = scrMenu
		m.terminal.Blur()
		return m, nil
	case "t":
		if m.state == scrMenu {
			m.state = scrTerminal
			return m, m.terminal.Focus()
		}
		if m.state == scrTerminal {
			m.state = scrMenu
			m.terminal.Blur()
			return m, nil
		}
	case "left", "right":
		if m.state != scrMenu {
			return m, nil
		}
		return m.horizNavigate(key.String())
	case "up":
		if m.state != scrMenu {
			m.output.LineUp(1)
			return m, nil
		}
		return m.vertNavigate(key.String())
	case "down":
		if m.state != scrMenu {
			m.output.LineDown(1)
			return m, nil
		}
		return m.vertNavigate(key.String())

	case "enter":
		return m.activate()
	case " ":
		return m.activate()

	default:
		if m.state == scrTerminal || m.termActive {
			if key.String() == "enter" {
				return m.runEmbeddedCmd()
			}
			var cmd tea.Cmd
			m.terminal, cmd = m.terminal.Update(key)
			return m, cmd
		}
		if m.state == scrApply || m.state == scrBackup || m.state == scrRestore {
			if key.String() == "enter" {
				return m.executeForm()
			}
			var cmd tea.Cmd
			m.formFile, cmd = m.formFile.Update(key)
			return m, cmd
		}
		switch key.String() {
		case "1", "2", "3", "4", "5", "6", "7":
			return m.numSelect(key.String())
		}
	}
	return m, nil
}

func (m *Model) handleMouse(msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	switch msg.Button {
	case tea.MouseButtonWheelUp:
		if m.state == scrWatch {
			m.output.LineUp(3)
		} else {
			m.output.LineUp(1)
		}
	case tea.MouseButtonWheelDown:
		if m.state == scrWatch {
			m.output.LineDown(3)
		} else {
			m.output.LineDown(1)
		}
	case tea.MouseButtonLeft:
		return m.clickAt(msg.X, msg.Y)
	}
	return m, nil
}

// ---- Navigation -----------------------------------------------------------

func (m *Model) tabNavigate() (tea.Model, tea.Cmd) {
	switch m.state {
	case scrMenu:
		flat := flatButtons()
		idx := flatIndex(m.buttonRow, m.buttonCol)
		idx = (idx + 1) % (len(flat) + 1)
		if idx >= len(flat) {
			m.state = scrTerminal
			return m, m.terminal.Focus()
		}
		m.buttonRow, m.buttonCol = indexToRowCol(idx)
		return m, nil
	case scrTerminal:
		m.state = scrMenu
		m.terminal.Blur()
		return m, nil
	case scrApply, scrBackup, scrRestore:
		return m.resetMenu(), nil
	default:
		// Status, watch, guard, help: Tab goes back to menu.
		return m.resetMenu(), nil
	}
}

func flatIndex(row, col int) int {
	idx := 0
	for r := 0; r < row; r++ {
		idx += len(menuButtons[r])
	}
	return idx + col
}

func indexToRowCol(idx int) (int, int) {
	rest := idx
	for r, row := range menuButtons {
		if rest < len(row) {
			return r, rest
		}
		rest -= len(row)
	}
	return 0, 0
}

func (m *Model) horizNavigate(dir string) (tea.Model, tea.Cmd) {
	if m.buttonRow < 0 || m.buttonRow >= len(menuButtons) {
		m.buttonRow = 0
	}
	if dir == "left" {
		if m.buttonCol > 0 {
			m.buttonCol--
		}
	} else {
		row := menuButtons[m.buttonRow]
		if m.buttonCol < len(row)-1 {
			m.buttonCol++
		}
	}
	return m, nil
}

func (m *Model) vertNavigate(dir string) (tea.Model, tea.Cmd) {
	if dir == "up" && m.buttonRow > 0 {
		m.buttonRow--
		m.clampCol()
	}
	if dir == "down" && m.buttonRow < len(menuButtons)-1 {
		m.buttonRow++
		m.clampCol()
	}
	return m, nil
}

func (m *Model) clampCol() {
	if m.buttonCol >= len(menuButtons[m.buttonRow]) {
		m.buttonCol = len(menuButtons[m.buttonRow]) - 1
	}
	if m.buttonCol < 0 {
		m.buttonCol = 0
	}
}

func (m *Model) numSelect(key string) (tea.Model, tea.Cmd) {
	flat := flatButtons()
	idx := int(key[0] - '1')
	if idx < 0 || idx >= len(flat) {
		return m, nil
	}
	m.buttonRow = idx / len(menuButtons[0])
	m.buttonCol = idx % len(menuButtons[0])
	return m.activate()
}

func (m *Model) clickAt(x, y int) (tea.Model, tea.Cmd) {
	// Y ranges: row 0 = header, row 1 = button row 0, row 2 = button row 1,
	// then output, then terminal, then footer.
	headerHeight := 1
	if y == headerHeight {
		m.buttonRow = 0
		m.state = scrMenu
		return m.resolveButtonClick(x, 0)
	}
	if y == headerHeight+1 {
		m.buttonRow = 1
		m.state = scrMenu
		return m.resolveButtonClick(x, 1)
	}
	termY := m.height - 2
	if y == termY || y == termY+1 {
		m.state = scrTerminal
		return m, m.terminal.Focus()
	}
	footerY := m.height - 1
	if y == footerY && x < 30 {
		if x < 10 {
			return m.tabNavigate()
		}
		m.state = scrHelp
		return m, nil
	}
	if y > footerY {
		return m, nil
	}
	// Clicked output area → switch to terminal on double-click-like.
	// Single click on output: stay in current state.
	return m, nil
}

func (m *Model) resolveButtonClick(x int, row int) (tea.Model, tea.Cmd) {
	// Scan across the rendered buttons to find which one was clicked.
	var rendered []string
	for _, b := range menuButtons[row] {
		rendered = append(rendered, renderButton(b.label, false, m.theme))
	}
	rowText := strings.Join(rendered, buttonGap)
	cursor := 0
	for i, b := range menuButtons[row] {
		btnStr := renderButton(b.label, false, m.theme) + buttonGap
		w := lipgloss.Width(btnStr)
		if x >= cursor && x < cursor+w {
			m.buttonRow = row
			m.buttonCol = i
			m.state = scrMenu
			return m.activate()
		}
		_ = rowText
		cursor += w
	}
	return m, nil
}

func (m *Model) activate() (tea.Model, tea.Cmd) {
	b := menuButtons[m.buttonRow][m.buttonCol]
	switch b.label {
	case "Apply Policy":
		m.state = scrApply
		m.formFile.Reset()
		return m, m.formFile.Focus()
	case "Guard Start":
		return m.execGuardStart(), nil
	case "Guard Stop":
		return m.execGuardStop(), nil
	case "Status":
		m.state = scrStatus
		return m, nil
	case "Live Watch":
		m.state = scrWatch
		m.watchOn = true
		m.updateWatch()
		return m, nil
	case "Backup":
		m.state = scrBackup
		m.formFile.Reset()
		return m, m.formFile.Focus()
	case "Restore":
		m.state = scrRestore
		m.formFile.Reset()
		return m, m.formFile.Focus()
	}
	return m, nil
}

func (m *Model) resetMenu() tea.Model {
	m.state = scrMenu
	return m
}

// ---- Forms ----------------------------------------------------------------

func (m *Model) executeForm() (tea.Model, tea.Cmd) {
	switch m.state {
	case scrApply:
		return m.execApply()
	case scrBackup:
		return m.execBackup()
	case scrRestore:
		return m.execRestore()
	}
	return m, nil
}

func (m *Model) execApply() (tea.Model, tea.Cmd) {
	path := strings.TrimSpace(m.formFile.Value())
	if path == "" {
		path = "examples/workstation-audit.yaml"
	}
	enforcerName := "audit"
	if m.formEnforcer == 1 {
		enforcerName = "nftables"
	}
	out := runCmd("firewall-cli", "--enforcer", enforcerName, "policy", "apply", "--confirm", path)
	m.addLog(out)
	return m.resetMenu(), nil
}

func (m *Model) execBackup() (tea.Model, tea.Cmd) {
	path := strings.TrimSpace(m.formFile.Value())
	args := []string{"backup"}
	if path != "" {
		args = append(args, "--output", path)
	}
	out := runCmd("firewall-cli", args...)
	m.addLog(out)
	return m.resetMenu(), nil
}

func (m *Model) execRestore() (tea.Model, tea.Cmd) {
	path := strings.TrimSpace(m.formFile.Value())
	if path == "" {
		m.addLog("error: --source PATH required")
		return m.resetMenu(), nil
	}
	out := runCmd("firewall-cli", "restore", "--source", path)
	m.addLog(out)
	return m.resetMenu(), nil
}

func (m *Model) execGuardStart() tea.Model {
	out := runCmd("firewall-cli", "guard", "start")
	m.addLog(out)
	return m.resetMenu()
}

func (m *Model) execGuardStop() tea.Model {
	out := runCmd("firewall-cli", "guard", "stop")
	m.addLog(out)
	return m.resetMenu()
}

func (m *Model) execGuardUnban(ip string) tea.Model {
	out := runCmd("firewall-cli", "guard", "unban", ip)
	m.addLog(out)
	return m.resetMenu()
}

// ---- Embedded terminal ----------------------------------------------------

func (m *Model) runEmbeddedCmd() (tea.Model, tea.Cmd) {
	command := strings.TrimSpace(m.terminal.Value())
	if command == "" {
		m.terminal.Reset()
		return m, nil
	}
	m.addLog("$> " + command)
	out := shellCmd(command)
	m.addLog(out)
	m.terminal.Reset()
	return m, nil
}

func shellCmd(command string) string {
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return ""
	}
	cmd := exec.Command(parts[0], parts[1:]...)
	output, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(output))
}

func runCmd(name string, args ...string) string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		if _, statErr := os.Stat(filepath.Join(dir, name)); statErr == nil {
			name = filepath.Join(dir, name)
		}
	}
	cmd := exec.Command(name, args...)
	output, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(output))
}

// ---- Logging ---------------------------------------------------------------

func (m *Model) addLog(msg string) {
	now := time.Now().Format("15:04:05")
	for _, line := range strings.Split(msg, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m.logLines = append(m.logLines, "["+now+"] "+line)
	}
	if len(m.logLines) > 500 {
		m.logLines = m.logLines[len(m.logLines)-500:]
	}
	m.output.SetContent(strings.Join(m.logLines, "\n"))
	m.output.GotoBottom()
}

// ---- Refresh ---------------------------------------------------------------

func (m *Model) refresh() {
	if m.collector != nil {
		m.snapshot = m.collector.collect(m.ctx)
	}
}

func (m *Model) updateWatch() {
	if !m.watchOn || m.collector == nil {
		return
	}
	m.refresh()
	m.output.SetContent(m.renderWatch())
	m.output.GotoBottom()
}

func (m *Model) updateGuard() {
	m.output.SetContent(m.renderGuardPanel())
	m.output.GotoBottom()
}

// ---- View -----------------------------------------------------------------

func (m *Model) View() string {
	if m.width == 0 {
		return "Initialising…"
	}
	header := m.renderHeader()
	buttons := m.renderButtonBar()
	var body string
	switch m.state {
	case scrApply, scrBackup, scrRestore:
		body = m.renderForm()
	case scrWatch:
		body = m.renderWatch()
	case scrGuard:
		body = m.renderGuardPanel()
	case scrStatus:
		body = m.renderStatusView()
	case scrHelp:
		body = m.renderHelpView()
	default:
		body = m.output.View()
	}
	terminal := m.renderTerminal()
	footer := m.renderFooter()
	return lipgloss.JoinVertical(lipgloss.Left, header, buttons, body, terminal, footer)
}

func (m *Model) renderTerminal() string {
	if m.state == scrTerminal {
		return lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder(), true).
			BorderForeground(m.theme.Accent).
			Foreground(m.theme.Text).
			Padding(0, 1).
			Width(m.width - 4).
			Render(m.terminal.View())
	}
	return lipgloss.NewStyle().
		Foreground(m.theme.TextMuted).
		Render("[ T: open terminal ]")
}

func (m *Model) renderHeader() string {
	now := time.Now().Format("15:04:05")
	left := lipgloss.NewStyle().Bold(true).Render("  FIREWALL CONTROL CENTRE  " + m.enforcerBadge())
	gap := maxInt(0, m.width+10-lipgloss.Width(left)-10)
	return m.theme.headerStyle().Width(m.width).Render(
		lipgloss.JoinHorizontal(lipgloss.Left, left, strings.Repeat(" ", gap), now),
	)
}

func (m *Model) enforcerBadge() string {
	if m.snapshot.Capability == "nftables" {
		return lipgloss.NewStyle().Foreground(m.theme.Success).Render("● nftables")
	}
	return lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render("○ audit")
}

func (m *Model) renderButtonBar() string {
	guide := lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render("  Tab:cycle  T:terminal  ↑↓←→:navigate  Enter:select  F:theme  Q:quit")
	var lines []string
	lines = append(lines, guide, "")
	for rowIdx, row := range menuButtons {
		var parts []string
		for colIdx, b := range row {
			active := m.state == scrMenu && m.buttonRow == rowIdx && m.buttonCol == colIdx
			parts = append(parts, renderButton(b.label, active, m.theme))
		}
		lines = append(lines, strings.Join(parts, buttonGap))
	}
	return lipgloss.NewStyle().Padding(0, 2).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderForm() string {
	var sb strings.Builder
	switch m.state {
	case scrApply:
		sb.WriteString(m.theme.sectionStyle("APPLY POLICY") + "\n\n")
		sb.WriteString("File:  ")
		sb.WriteString(m.formFile.View())
		sb.WriteString("\n\nEnforcer:  ")
		m.writeToggle(&sb, "audit", "nftables", &m.formEnforcer)
		sb.WriteString("\n\n  [Enter] execute    [Esc] back")
	case scrBackup:
		sb.WriteString(m.theme.sectionStyle("BACKUP") + "\n\n")
		sb.WriteString("Path (optional):  ")
		sb.WriteString(m.formFile.View())
		sb.WriteString("\n\n  [Enter] execute    [Esc] back")
	case scrRestore:
		sb.WriteString(m.theme.sectionStyle("RESTORE") + "\n\n")
		sb.WriteString("Source path:  ")
		sb.WriteString(m.formFile.View())
		sb.WriteString("\n\n  [Enter] execute    [Esc] back")
	}
	return m.theme.panelStyle(false).Width(m.width - 4).Render(sb.String())
}

func (m *Model) writeToggle(sb *strings.Builder, left, right string, value *int) {
	lStyle := m.theme.textStyle()
	rStyle := m.theme.textStyle()
	if *value == 0 {
		lStyle = lStyle.Bold(true).Foreground(m.theme.Accent)
	} else {
		rStyle = rStyle.Bold(true).Foreground(m.theme.Accent)
	}
	sb.WriteString(lStyle.Render("< " + left + " ") + " · " + rStyle.Render(" " + right + " >"))
}

func (m *Model) renderWatch() string {
	var sb strings.Builder
	sb.WriteString(m.theme.sectionStyle("LIVE WATCH") + "\n\n")
	// Two columns: events | counters
	events := m.renderCompactEvents()
	counters := m.renderCompactStats()
	sep := "  "
	if len(m.snapshot.Events) == 0 {
		sb.WriteString("Waiting for events…  |  " + counters)
	} else {
		sb.WriteString(events + sep + counters)
	}
	sb.WriteString("\n\n  [Esc] back    [R] refresh")
	return sb.String()
}

func (m *Model) renderCompactEvents() string {
	if len(m.snapshot.Events) == 0 {
		return "No events"
	}
	var lines []string
	start := 0
	if len(m.snapshot.Events) > 10 {
		start = len(m.snapshot.Events) - 10
	}
	for _, e := range m.snapshot.Events[start:] {
		sevs := e.Severity
		style := m.theme.textStyle()
		if sevs == "warning" || sevs == "error" {
			style = style.Foreground(m.theme.Danger)
		}
		lines = append(lines, style.Render(fmt.Sprintf("%s %-12s %s", e.Time.Format("15:04:05"), e.Kind, sevs)))
	}
	return strings.Join(lines, "\n")
}

func (m *Model) renderCompactStats() string {
	if len(m.snapshot.Stats) == 0 {
		return "No counters"
	}
	var lines []string
	for _, s := range m.snapshot.Stats {
		lines = append(lines, fmt.Sprintf("%-18s %8d", truncate(s.RuleID, 18), s.Packets))
	}
	return strings.Join(lines, "\n")
}

func (m *Model) renderGuardPanel() string {
	var sb strings.Builder
	sb.WriteString(m.theme.sectionStyle("GUARD") + "\n\n")
	n := len(m.snapshot.Bans)
	if n == 0 {
		sb.WriteString("No active bans.\n")
	} else {
		sb.WriteString(fmt.Sprintf("%d active ban(s):\n\n", n))
		for i, ip := range m.snapshot.Bans {
			m.writeClickableLine(&sb, ip, i)
		}
	}
	sb.WriteString("\n\n  [Esc] back")
	return m.theme.panelStyle(false).Width(m.width - 4).Render(sb.String())
}

func (m *Model) writeClickableLine(sb *strings.Builder, ip string, idx int) {
	style := m.theme.textStyle()
	if idx%2 == 1 {
		style = style.Foreground(m.theme.TextMuted)
	}
	sb.WriteString("  " + style.Render(ip) + "\n")
}

func (m *Model) renderStatusView() string {
	var sb strings.Builder
	s := m.snapshot.Status
	sb.WriteString(m.theme.sectionStyle("STATUS") + "\n\n")
	fmt.Fprintf(&sb, "Revision:        %d\n", s.ActiveRevision)
	fmt.Fprintf(&sb, "Last known good: %d\n", s.LastKnownGoodRevision)
	if s.PendingConfirmation {
		sb.WriteString("Confirmation:    PENDING\n")
	} else {
		sb.WriteString("Confirmation:    —\n")
	}
	sb.WriteString("\n" + m.theme.sectionStyle("NETWORK") + "\n\n")
	fmt.Fprintf(&sb, "Listening ports: %d\n", m.snapshot.System.Ports)
	fmt.Fprintf(&sb, "nftables:        %s\n", m.snapshot.System.NFTables)
	fmt.Fprintf(&sb, "Conntrack:       %s\n", m.snapshot.System.Conntrack)
	sb.WriteString("\n  [Esc] back")
	return m.theme.panelStyle(false).Width(m.width - 4).Render(sb.String())
}

func (m *Model) renderHelpView() string {
	var sb strings.Builder
	sb.WriteString(m.theme.sectionStyle("HELP") + "\n\n")
	for _, line := range []string{
		"↑↓ ← →    navigate button bar",
		"Tab       cycle: buttons → terminal",
		"T         jump directly to terminal / back",
		"Enter     activate button / run command",
		"1-8       quick-select button by number",
		"F         cycle theme (dark, light, neon, matrix)",
		"?         show / hide this help",
		"Q / Esc   back to menu or quit",
		"Mouse     click buttons, scroll output, click terminal",
		"",
		"Embedded terminal: type any command, Enter to run.",
		"Works like a normal shell inside the control panel.",
	} {
		sb.WriteString("  " + line + "\n")
	}
	return m.theme.panelStyle(false).Width(m.width - 4).Render(sb.String())
}

func (m *Model) renderFooter() string {
	flat := flatButtons()
	right := fmt.Sprintf("%d/%d", flatIndex(m.buttonRow, m.buttonCol)+1, len(flat))
	if m.state == scrTerminal {
		right = "TERMINAL ACTIVE — type then Enter, T to exit"
	}
	footer := fmt.Sprintf("[Tab] cycle  [T] terminal  [F] theme  [?] help  [Q] quit    %s", right)
	return m.theme.footerStyle().Render(footer)
}

// ---- Helpers ---------------------------------------------------------------

func renderButton(label string, active bool, theme Theme) string {
	if active {
		return lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("0")).
			Background(theme.Accent).
			Padding(0, 2).
			Render("▶ " + label + " ◀")
	}
	return lipgloss.NewStyle().
		Foreground(theme.Text).
		Padding(0, 2).
		Render("  " + label + "  ")
}

func flatButtons() []button {
	var result []button
	for _, row := range menuButtons {
		result = append(result, row...)
	}
	return result
}

func (t Theme) textStyle() lipgloss.Style {
	return lipgloss.NewStyle().Foreground(t.Text)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max-1] + "…"
}
