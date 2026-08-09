package tui

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
)

type ThemeName string

const (
	ThemeDark   ThemeName = "dark"
	ThemeLight  ThemeName = "light"
	ThemeNeon   ThemeName = "neon"
	ThemeMatrix ThemeName = "matrix"
)

type Theme struct {
	Name                         ThemeName
	Primary, Accent, Danger      color.Color
	Success, Warning, Background color.Color
	Surface, Border, Text        color.Color
	Muted, Header                color.Color
}

func palette(name ThemeName) Theme {
	switch name {
	case ThemeLight:
		return Theme{name, lipgloss.Color("4"), lipgloss.Color("5"), lipgloss.Color("1"), lipgloss.Color("2"), lipgloss.Color("3"), lipgloss.Color("#ffffff"), lipgloss.Color("#f6f8fa"), lipgloss.Color("#d0d7de"), lipgloss.Color("#24292f"), lipgloss.Color("#656d76"), lipgloss.Color("#0969da")}
	case ThemeNeon:
		return Theme{name, lipgloss.Color("5"), lipgloss.Color("3"), lipgloss.Color("1"), lipgloss.Color("2"), lipgloss.Color("3"), lipgloss.Color("#000000"), lipgloss.Color("#0a0a0a"), lipgloss.Color("#ff00ff"), lipgloss.Color("#00ff00"), lipgloss.Color("#007700"), lipgloss.Color("#ff00ff")}
	case ThemeMatrix:
		return Theme{name, lipgloss.Color("2"), lipgloss.Color("10"), lipgloss.Color("1"), lipgloss.Color("10"), lipgloss.Color("3"), lipgloss.Color("#000000"), lipgloss.Color("#071207"), lipgloss.Color("#005500"), lipgloss.Color("#00ff00"), lipgloss.Color("#006600"), lipgloss.Color("#004400")}
	default:
		return Theme{ThemeDark, lipgloss.Color("14"), lipgloss.Color("11"), lipgloss.Color("9"), lipgloss.Color("10"), lipgloss.Color("3"), lipgloss.Color("#0d1117"), lipgloss.Color("#161b22"), lipgloss.Color("#30363d"), lipgloss.Color("#c9d1d9"), lipgloss.Color("#8b949e"), lipgloss.Color("#1f6feb")}
	}
}

func ThemeOrder() []ThemeName {
	return []ThemeName{ThemeDark, ThemeLight, ThemeNeon, ThemeMatrix}
}

func NextTheme(name ThemeName) ThemeName {
	order := ThemeOrder()
	for i, candidate := range order {
		if candidate == name {
			return order[(i+1)%len(order)]
		}
	}
	return ThemeDark
}

func (t Theme) header() lipgloss.Style {
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.BrightWhite).Background(t.Header)
}

func (t Theme) panel() lipgloss.Style {
	return lipgloss.NewStyle().Foreground(t.Text).Background(t.Surface).Border(lipgloss.RoundedBorder()).BorderForeground(t.Border).Padding(0, 1)
}

func (t Theme) title(value string) string {
	return lipgloss.NewStyle().Bold(true).Foreground(t.Accent).Render(strings.ToUpper(value))
}

func (t Theme) button(value string, active bool) string {
	style := lipgloss.NewStyle().Foreground(t.Text).Padding(0, 1)
	if active {
		style = style.Bold(true).Foreground(t.Background).Background(t.Accent)
	}
	return style.Render(value)
}
