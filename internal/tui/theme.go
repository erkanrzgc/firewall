package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// ThemeName identifies one of the four terminal themes, mirroring the palette
// used by the DDoS toolkit's Textual UI.
type ThemeName string

const (
	ThemeDark   ThemeName = "dark"
	ThemeLight  ThemeName = "light"
	ThemeNeon   ThemeName = "neon"
	ThemeMatrix ThemeName = "matrix"
)

// Theme holds the resolved lipgloss styles for a single palette.
type Theme struct {
	Name ThemeName

	Primary   lipgloss.Color
	Secondary lipgloss.Color
	Accent    lipgloss.Color
	Danger    lipgloss.Color
	Success   lipgloss.Color
	Warning   lipgloss.Color
	Info      lipgloss.Color

	Background lipgloss.Color
	Surface    lipgloss.Color
	Border     lipgloss.Color
	Text       lipgloss.Color
	TextMuted  lipgloss.Color

	Header  lipgloss.Color
	HeaderBg lipgloss.Color
	Progress lipgloss.Color
	Gauge   lipgloss.Color
	Spark   lipgloss.Color
}

var themes = map[ThemeName]Theme{
	ThemeDark: {
		Name:       ThemeDark,
		Primary:    lipgloss.Color("14"), // bold cyan
		Secondary:  lipgloss.Color("8"),  // dim white
		Accent:     lipgloss.Color("11"), // bold yellow
		Danger:     lipgloss.Color("9"),  // bold red
		Success:    lipgloss.Color("10"), // bold green
		Warning:    lipgloss.Color("3"),
		Info:       lipgloss.Color("4"),
		Background: lipgloss.Color("#0d1117"),
		Surface:    lipgloss.Color("#161b22"),
		Border:     lipgloss.Color("#30363d"),
		Text:       lipgloss.Color("#c9d1d9"),
		TextMuted:  lipgloss.Color("#8b949e"),
		Header:     lipgloss.Color("#1f6feb"),
		HeaderBg:   lipgloss.Color("7"),
		Progress:   lipgloss.Color("#58a6ff"),
		Gauge:      lipgloss.Color("#3fb950"),
		Spark:      lipgloss.Color("#d2a8ff"),
	},
	ThemeLight: {
		Name:       ThemeLight,
		Primary:    lipgloss.Color("4"),
		Secondary:  lipgloss.Color("8"),
		Accent:     lipgloss.Color("5"),
		Danger:     lipgloss.Color("1"),
		Success:    lipgloss.Color("2"),
		Warning:    lipgloss.Color("3"),
		Info:       lipgloss.Color("4"),
		Background: lipgloss.Color("#ffffff"),
		Surface:    lipgloss.Color("#f6f8fa"),
		Border:     lipgloss.Color("#d0d7de"),
		Text:       lipgloss.Color("#24292f"),
		TextMuted:  lipgloss.Color("#656d76"),
		Header:     lipgloss.Color("#0969da"),
		HeaderBg:   lipgloss.Color("7"),
		Progress:   lipgloss.Color("#0969da"),
		Gauge:      lipgloss.Color("#1a7f37"),
		Spark:      lipgloss.Color("#8250df"),
	},
	ThemeNeon: {
		Name:       ThemeNeon,
		Primary:    lipgloss.Color("5"),
		Secondary:  lipgloss.Color("6"),
		Accent:     lipgloss.Color("3"),
		Danger:     lipgloss.Color("1"),
		Success:    lipgloss.Color("2"),
		Warning:    lipgloss.Color("3"),
		Info:       lipgloss.Color("6"),
		Background: lipgloss.Color("#000000"),
		Surface:    lipgloss.Color("#0a0a0a"),
		Border:     lipgloss.Color("#ff00ff"),
		Text:       lipgloss.Color("#00ff00"),
		TextMuted:  lipgloss.Color("#005500"),
		Header:     lipgloss.Color("#ff00ff"),
		HeaderBg:   lipgloss.Color("0"),
		Progress:   lipgloss.Color("#00ff00"),
		Gauge:      lipgloss.Color("#ffff00"),
		Spark:      lipgloss.Color("#00ffff"),
	},
	ThemeMatrix: {
		Name:       ThemeMatrix,
		Primary:    lipgloss.Color("2"),
		Secondary:  lipgloss.Color("2"),
		Accent:     lipgloss.Color("10"),
		Danger:     lipgloss.Color("1"),
		Success:    lipgloss.Color("10"),
		Warning:    lipgloss.Color("3"),
		Info:       lipgloss.Color("10"),
		Background: lipgloss.Color("#000000"),
		Surface:    lipgloss.Color("#0a1a0a"),
		Border:     lipgloss.Color("#003300"),
		Text:       lipgloss.Color("#00ff00"),
		TextMuted:  lipgloss.Color("#005500"),
		Header:     lipgloss.Color("#003300"),
		HeaderBg:   lipgloss.Color("2"),
		Progress:   lipgloss.Color("#00ff00"),
		Gauge:      lipgloss.Color("#00ff00"),
		Spark:      lipgloss.Color("#00cc00"),
	},
}

// ThemeOrder returns the four theme names in display order.
func ThemeOrder() []ThemeName {
	return []ThemeName{ThemeDark, ThemeLight, ThemeNeon, ThemeMatrix}
}

// GetTheme resolves a theme by name, falling back to dark.
func GetTheme(name ThemeName) Theme {
	if theme, ok := themes[name]; ok {
		return theme
	}
	return themes[ThemeDark]
}

// NextTheme returns the theme following name in the cycle.
func NextTheme(name ThemeName) ThemeName {
	order := ThemeOrder()
	for i, candidate := range order {
		if candidate == name {
			return order[(i+1)%len(order)]
		}
	}
	return ThemeDark
}

func (t Theme) headerStyle() lipgloss.Style {
	return lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("15")).
		Background(t.Header).
		Padding(0, 1)
}

func (t Theme) footerStyle() lipgloss.Style {
	return lipgloss.NewStyle().
		Foreground(t.TextMuted).
		Padding(0, 1)
}

func (t Theme) panelStyle(active bool) lipgloss.Style {
	borderColor := t.Border
	if active {
		borderColor = t.Accent
	}
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderColor).
		Foreground(t.Text).
		Padding(0, 1).
		Width(40)
}

// sectionStyle renders a bold, accent-colored section heading like the STATS /
// LATENCY / STATUS CODES group headings in the DDoS toolkit.
func (t Theme) sectionStyle(title string) string {
	return lipgloss.NewStyle().
		Bold(true).
		Foreground(t.Accent).
		Render("  " + strings.ToUpper(title))
}

// statRow renders a label + value pair, with the value colored by severity
// (low = success, mid = warning, high = danger), mirroring the .low/.mid/.high
// classes in the DDoS live screen.
func (t Theme) statRow(label, value string, level level) string {
	color := t.Success
	switch level {
	case levelMid:
		color = t.Warning
	case levelHigh:
		color = t.Danger
	}
	return lipgloss.NewStyle().Render(label) + "  " + lipgloss.NewStyle().Bold(true).Foreground(color).Render(value)
}

// valueStyle colors a bare value by level.
func (t Theme) valueStyle(value string, level level) string {
	color := t.Success
	switch level {
	case levelMid:
		color = t.Warning
	case levelHigh:
		color = t.Danger
	}
	return lipgloss.NewStyle().Bold(true).Foreground(color).Render(value)
}

// statusBarStyle renders the top status strip (dock: top) with the mode's
// severity-tinted background, like the #1a0000 strip in the DDoS attack screen.
func (t Theme) statusBarStyle(level level) lipgloss.Style {
	bg := t.Header
	fg := lipgloss.Color("15")
	switch level {
	case levelMid:
		bg = t.Warning
	case levelHigh:
		bg = t.Danger
	}
	return lipgloss.NewStyle().
		Foreground(fg).
		Background(bg).
		Bold(true).
		Padding(0, 2)
}

// buttonStyle renders an interactive control pill.
func (t Theme) buttonStyle(label string, danger bool) string {
	fg := t.Text
	if danger {
		fg = t.Danger
	}
	return lipgloss.NewStyle().
		Foreground(fg).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(fg).
		Padding(0, 1).
		Render(label)
}

func (t Theme) accentTitle(title string) string {
	return lipgloss.NewStyle().
		Bold(true).
		Foreground(t.Accent).
		Render(title)
}

// level is a severity used to tint values and bars.
type level int

const (
	levelLow level = iota
	levelMid
	levelHigh
)
