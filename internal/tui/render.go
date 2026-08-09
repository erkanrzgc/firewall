package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/hinshun/vt10x"

	termemu "github.com/erkanrzgc/firewall/internal/terminal"
)

func (m *Model) View() tea.View {
	var content string
	if m.width == 0 || m.height == 0 {
		content = "Initialising firewall dashboard…"
	} else if m.width < minWidth || m.height < minHeight {
		content = m.renderSmall()
	} else if m.rootConfirm {
		content = m.renderRootConfirmation()
	} else {
		content = m.renderDashboard()
	}
	view := tea.NewView(content)
	view.AltScreen = true
	view.MouseMode = tea.MouseModeAllMotion
	view.WindowTitle = "Firewall Control Centre"
	return view
}

func (m *Model) renderSmall() string {
	message := fmt.Sprintf("Firewall dashboard needs at least %dx%d cells.\nCurrent terminal: %dx%d\n\nResize the outer terminal to continue.", minWidth, minHeight, m.width, m.height)
	return lipgloss.NewStyle().Foreground(m.theme.Warning).Bold(true).Padding(1, 2).Render(message)
}

func (m *Model) renderRootConfirmation() string {
	box := lipgloss.NewStyle().
		Border(lipgloss.DoubleBorder()).BorderForeground(m.theme.Danger).
		Foreground(m.theme.Text).Padding(1, 3).Width(min(70, max(30, m.width-10))).
		Render(m.theme.title("ROOT SHELL") + "\n\nThe embedded shell will run as root because the dashboard's effective UID is 0.\nNo privilege escalation will be attempted.\n\nStart a new root PTY session?  [Y] yes   [N] no")
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m *Model) renderDashboard() string {
	header := m.renderHeader()
	if m.terminalMaximized && m.terminalVisible {
		m.terminalTop = 1
		terminal := m.renderTerminal(m.height - 2)
		return strings.Join([]string{header, terminal, m.renderFooter()}, "\n")
	}

	nav := m.renderNavigation()
	termHeight := 0
	if m.terminalVisible {
		termHeight = m.terminalHeight
	}
	bodyHeight := max(1, m.height-3-termHeight)
	body := m.renderBody(bodyHeight)
	parts := []string{header, nav, body}
	if m.terminalVisible {
		m.terminalTop = 2 + bodyHeight
		parts = append(parts, m.renderTerminal(termHeight))
	} else {
		m.terminalTop = -1
	}
	parts = append(parts, m.renderFooter())
	return strings.Join(parts, "\n")
}

func (m *Model) renderHeader() string {
	backend := m.snapshot.Capability
	if backend == "" {
		backend = m.enforcer
	}
	left := " FIREWALL CONTROL CENTRE  " + backend
	right := m.theme.Name.String() + "  " + m.snapshot.Time.Format("15:04:05") + " "
	gap := max(1, m.width-lipgloss.Width(left)-lipgloss.Width(right))
	return m.theme.header().Width(m.width).Render(left + strings.Repeat(" ", gap) + right)
}

func (name ThemeName) String() string { return string(name) }

func (m *Model) renderNavigation() string {
	parts := make([]string, len(buttons))
	for i, button := range buttons {
		parts[i] = m.theme.button(button, i == m.selected)
	}
	line := strings.Join(parts, " ")
	return fitStyled(line, m.width)
}

func (m *Model) renderBody(height int) string {
	contentHeight := max(1, height-2)
	var content string
	switch {
	case m.formKind != formNone:
		content = m.renderForm()
	case m.view == viewEvents:
		content = m.renderEvents(contentHeight)
	case m.view == viewStats:
		content = m.renderStats(contentHeight)
	case m.view == viewGuard:
		content = m.renderGuard(contentHeight)
	case m.view == viewHelp:
		content = m.renderHelp()
	default:
		content = m.renderStatus()
	}
	if m.message != "" {
		content += "\n" + lipgloss.NewStyle().Foreground(m.theme.Warning).Render(fitPlain(m.message, max(10, m.width-6)))
	}
	if m.busy {
		content += "\n" + lipgloss.NewStyle().Foreground(m.theme.Accent).Render("working…")
	}
	return m.theme.panel().Width(max(1, m.width-4)).Height(contentHeight).MaxHeight(contentHeight).Render(content)
}

func (m *Model) renderStatus() string {
	s := m.snapshot.Status
	system := m.snapshot.System
	confirmation := "none"
	if s.PendingConfirmation {
		confirmation = "PENDING"
	}
	return fmt.Sprintf("%s\n\nActive revision      %d\nLast known good      %d\nConfirmation         %s\n\n%s\n\nHost                 %s\nOS / architecture    %s / %s\nKernel               %s\nUptime               %s\nListening ports      %d\nnftables             %s\nConntrack            %s",
		m.theme.title("Policy Status"), s.ActiveRevision, s.LastKnownGoodRevision, confirmation,
		m.theme.title("Host"), system.Hostname, system.OS, system.Architecture, system.Kernel, system.Uptime, system.Ports, system.NFTables, system.Conntrack)
}

func (m *Model) renderEvents(height int) string {
	lines := []string{m.theme.title("Recent Events"), ""}
	start := max(0, len(m.snapshot.Events)-max(1, height-3))
	for _, event := range m.snapshot.Events[start:] {
		line := fmt.Sprintf("%s  %-8s  %-20s  rev %d", event.Time.Format("15:04:05"), event.Severity, event.Kind, event.Revision)
		lines = append(lines, fitPlain(line, max(10, m.width-6)))
	}
	if len(m.snapshot.Events) == 0 {
		lines = append(lines, "No events have been recorded.")
	}
	return strings.Join(lines, "\n")
}

func (m *Model) renderStats(height int) string {
	lines := []string{m.theme.title("Rule Counters"), "", fmt.Sprintf("%-18s %-24s %12s %14s", "CHAIN", "RULE", "PACKETS", "BYTES")}
	for _, item := range m.snapshot.Stats[:min(len(m.snapshot.Stats), max(0, height-4))] {
		lines = append(lines, fmt.Sprintf("%-18s %-24s %12d %14d", item.Chain, fitPlain(item.RuleID, 24), item.Packets, item.Bytes))
	}
	if len(m.snapshot.Stats) == 0 {
		lines = append(lines, "No counters are available for the selected enforcer.")
	}
	return strings.Join(lines, "\n")
}

func (m *Model) renderGuard(height int) string {
	lines := []string{m.theme.title("Dynamic Guard"), ""}
	if len(m.snapshot.Bans) == 0 {
		lines = append(lines, "No active bans.")
	} else {
		lines = append(lines, fmt.Sprintf("%d active ban(s):", len(m.snapshot.Bans)))
		for _, address := range m.snapshot.Bans[:min(len(m.snapshot.Bans), max(0, height-4))] {
			lines = append(lines, "  "+address)
		}
	}
	return strings.Join(lines, "\n")
}

func (m *Model) renderHelp() string {
	return m.theme.title("Help") + `

← / → / Tab   select a dashboard action
Enter          activate selected action
T              show and focus the docked terminal
F              cycle dark, light, neon and matrix themes
?              show this help
Q / Ctrl+C     quit while dashboard has focus

Terminal focus
All keys, including Enter, Q and Ctrl+C, are sent to the shell.
Ctrl+]          return focus to the dashboard
Mouse wheel     scrollback, unless the child requested mouse input
R               restart an exited shell (from dashboard focus)

Use the terminal title bar to drag its height, maximize it, or hide it.
Hiding the panel does not stop the shell or its current command.`
}

func (m *Model) renderForm() string {
	var title, hint string
	switch m.formKind {
	case formApply:
		title = "Apply Policy"
		hint = "Tab toggles enforcer: " + m.formEnforcer
	case formBackup:
		title = "Backup State"
		hint = "Destination path"
	case formRestore:
		title = "Restore State"
		hint = "Source backup path"
	}
	return fmt.Sprintf("%s\n\n%s\n%s\n\nEnter executes · Esc cancels", m.theme.title(title), m.form.View(), hint)
}

func (m *Model) renderTerminal(height int) string {
	height = max(3, height)
	rows := height - 2
	icon := "□"
	if m.terminalMaximized {
		icon = "▣"
	}
	focus := ""
	if m.terminalFocused {
		focus = " · FOCUSED (Ctrl+] dashboard)"
	}
	title := " TERMINAL" + focus
	if m.terminalScroll > 0 {
		title += fmt.Sprintf(" · scroll -%d", m.terminalScroll)
	}
	controls := fmt.Sprintf(" [%s] [×] ", icon)
	filler := max(1, m.width-2-lipgloss.Width(title)-lipgloss.Width(controls))
	borderColor := m.theme.Border
	if m.terminalFocused {
		borderColor = m.theme.Accent
	}
	border := lipgloss.NewStyle().Foreground(borderColor)
	top := border.Render("┌" + title + strings.Repeat("─", filler) + controls + "┐")

	lines := make([]string, rows)
	for i := range lines {
		lines[i] = strings.Repeat(" ", max(1, m.width-2))
	}
	if screen := m.term.Screen(); screen != nil {
		rendered := strings.Split(screen.Render(m.terminalScroll), "\n")
		for i := 0; i < min(rows, len(rendered)); i++ {
			lines[i] = fitStyled(rendered[i], m.width-2)
		}
	} else if m.terminalError != "" {
		lines[0] = fitPlain(" "+m.terminalError, m.width-2)
	} else {
		lines[0] = fitPlain(" starting shell…", m.width-2)
	}
	if code, exited := m.term.ExitCode(); exited && !m.term.Running() && rows > 0 {
		lines[rows-1] = fitPlain(fmt.Sprintf(" shell exited with code %d · press R to restart", code), m.width-2)
	}
	for i := range lines {
		lines[i] = border.Render("│") + lines[i] + border.Render("│")
	}
	bottom := border.Render("└" + strings.Repeat("─", max(1, m.width-2)) + "┘")
	return strings.Join(append(append([]string{top}, lines...), bottom), "\n")
}

func (m *Model) renderFooter() string {
	terminalHint := "T terminal"
	if !m.terminalVisible {
		terminalHint = "T reopen terminal (session preserved)"
	}
	text := fmt.Sprintf(" ←→ select · Enter run · %s · F theme · ? help · Q quit ", terminalHint)
	return lipgloss.NewStyle().Foreground(m.theme.Muted).Width(m.width).Render(fitPlain(text, m.width))
}

func fitPlain(value string, width int) string {
	if width <= 0 {
		return ""
	}
	value = strings.ReplaceAll(value, "\n", " ")
	if lipgloss.Width(value) > width {
		value = ansi.Truncate(value, width, "")
	}
	return value + strings.Repeat(" ", max(0, width-lipgloss.Width(value)))
}

func fitStyled(value string, width int) string {
	if width <= 0 {
		return ""
	}
	if lipgloss.Width(value) > width {
		value = ansi.Truncate(value, width, "")
	}
	return value + strings.Repeat(" ", max(0, width-lipgloss.Width(value)))
}

func (m *Model) handleMouse(message tea.MouseMsg) (tea.Model, tea.Cmd) {
	event := message.Mouse()
	if m.rootConfirm || m.width < minWidth || m.height < minHeight {
		return m, nil
	}
	if _, clicked := message.(tea.MouseClickMsg); clicked && event.Button == tea.MouseLeft && event.Y == 1 && !m.terminalMaximized {
		cursor := 0
		for index, button := range buttons {
			buttonWidth := lipgloss.Width(m.theme.button(button, index == m.selected))
			if event.X >= cursor && event.X < cursor+buttonWidth {
				m.selected = index
				return m.activateButton()
			}
			cursor += buttonWidth + 1
		}
		return m, nil
	}
	if m.terminalDragging {
		switch message.(type) {
		case tea.MouseMotionMsg:
			m.terminalHeight = min(max(minTermHeight, m.height-1-event.Y), max(minTermHeight, m.height-7))
			m.resizeTerminal()
			return m, nil
		case tea.MouseReleaseMsg:
			m.terminalDragging = false
			return m, nil
		}
	}
	if !m.terminalVisible || m.terminalTop < 0 {
		return m, nil
	}
	if event.Y == m.terminalTop {
		if _, ok := message.(tea.MouseClickMsg); !ok || event.Button != tea.MouseLeft {
			return m, nil
		}
		switch {
		case event.X >= m.width-5:
			m.terminalVisible = false
			m.terminalFocused = false
		case event.X >= m.width-10:
			m.terminalMaximized = !m.terminalMaximized
			m.resizeTerminal()
		default:
			if !m.terminalMaximized {
				m.terminalDragging = true
			}
		}
		return m, nil
	}
	rows := m.terminalHeight - 2
	if m.terminalMaximized {
		rows = m.height - 4
	}
	if event.Y <= m.terminalTop || event.Y > m.terminalTop+rows || event.X <= 0 || event.X >= m.width-1 {
		return m, nil
	}
	if _, ok := message.(tea.MouseClickMsg); ok {
		m.terminalFocused = true
	}
	screen := m.term.Screen()
	if screen == nil {
		return m, nil
	}
	mouseEnabled, sgr := screen.MouseMode()
	if wheel, ok := message.(tea.MouseWheelMsg); ok && !mouseEnabled {
		if wheel.Button == tea.MouseWheelUp {
			m.terminalScroll = min(screen.ScrollLimit(), m.terminalScroll+3)
		} else if wheel.Button == tea.MouseWheelDown {
			m.terminalScroll = max(0, m.terminalScroll-3)
		}
		return m, nil
	}
	if !mouseEnabled {
		return m, nil
	}
	mode, _ := screen.Modes()
	if _, motion := message.(tea.MouseMotionMsg); motion {
		// DECSET 1000 requests buttons only, 1002 requests movement while a
		// button is held, and 1003 requests all movement.
		if mode&vt10x.ModeMouseMany == 0 && (mode&vt10x.ModeMouseMotion == 0 || event.Button == tea.MouseNone) {
			return m, nil
		}
	}
	mouseEvent := termemu.MouseEvent{X: event.X - 1, Y: event.Y - m.terminalTop - 1, Mod: teaModifiers(event.Mod)}
	switch message.(type) {
	case tea.MouseClickMsg:
		mouseEvent.Kind = termemu.MousePress
	case tea.MouseReleaseMsg:
		mouseEvent.Kind = termemu.MouseRelease
	case tea.MouseMotionMsg:
		mouseEvent.Kind = termemu.MouseMotion
	case tea.MouseWheelMsg:
		mouseEvent.Kind = termemu.MouseWheel
	}
	switch event.Button {
	case tea.MouseLeft:
		mouseEvent.Button = termemu.MouseButtonLeft
	case tea.MouseMiddle:
		mouseEvent.Button = termemu.MouseButtonMiddle
	case tea.MouseRight:
		mouseEvent.Button = termemu.MouseButtonRight
	case tea.MouseWheelUp:
		mouseEvent.Button = termemu.MouseButtonWheelUp
	case tea.MouseWheelDown:
		mouseEvent.Button = termemu.MouseButtonWheelDown
	}
	if encoded := termemu.EncodeMouse(mouseEvent, sgr); len(encoded) > 0 {
		_, _ = m.term.Write(encoded)
	}
	return m, nil
}
