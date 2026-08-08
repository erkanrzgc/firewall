package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/bubbles/textinput"
)

func testModel() *Model {
	_, cancel := context.WithCancel(context.Background())
	ov := viewport.New(80, 10)
	ti := textinput.New()
	fi := textinput.New()
	return &Model{
		ctx:       context.Background(),
		cancel:    cancel,
		state:     scrMenu,
		theme:     GetTheme(ThemeDark),
		width:     100,
		height:    24,
		output:    ov,
		terminal:  ti,
		formFile:  fi,
		logLines:  make([]string, 0),
		collector: nil,
	}
}

func TestRenderHeader(t *testing.T) {
	m := testModel()
	m.snapshot.Capability = "audit"
	view := m.View()
	if !strings.Contains(view, "FIREWALL CONTROL CENTRE") {
		t.Errorf("missing header:\n%s", view)
	}
}

func TestButtonBarRendered(t *testing.T) {
	m := testModel()
	view := m.View()
	for _, want := range []string{
		"Apply Policy", "Guard Start", "Guard Stop",
		"Status", "Live Watch", "Backup", "Restore",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestKeyHandling(t *testing.T) {
	m := testModel()
	themeBefore := m.theme.Name
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("f")})
	model := updated.(*Model)
	if model.theme.Name == themeBefore {
		t.Fatal("F did not cycle theme")
	}
	_, cmd := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd == nil {
		t.Fatal("Q should return quit command")
	}
}

func TestButtonActivation(t *testing.T) {
	m := testModel()
	m.buttonRow = 0
	m.buttonCol = 0
	updated, _ := m.activate()
	model := updated.(*Model)
	if model.state != scrApply {
		t.Fatalf("expected scrApply, got %d", model.state)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model = updated.(*Model)
	if model.state != scrMenu {
		t.Fatalf("expected scrMenu, got %d", model.state)
	}
}

func TestTerminalToggleWithT(t *testing.T) {
	m := testModel()
	// T from menu → terminal
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("t")})
	model := updated.(*Model)
	if model.state != scrTerminal {
		t.Fatalf("expected scrTerminal, got %d", model.state)
	}
	// T from terminal → menu
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("t")})
	model = updated.(*Model)
	if model.state != scrMenu {
		t.Fatalf("expected scrMenu after second T, got %d", model.state)
	}
}

func TestFormViewRenders(t *testing.T) {
	m := testModel()
	m.state = scrApply
	m.formFile.SetValue("examples/test.yaml")
	view := m.View()
	for _, want := range []string{"APPLY POLICY", "examples/test.yaml"} {
		if !strings.Contains(view, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestRenderButtons(t *testing.T) {
	btn := renderButton("Test", true, GetTheme(ThemeDark))
	if !strings.Contains(btn, "Test") {
		t.Fatalf("missing label: %q", btn)
	}
}

func TestModelInitReturnsTicker(t *testing.T) {
	m := testModel()
	if cmd := m.Init(); cmd == nil {
		t.Fatal("Init should return cmd")
	}
}

func TestFlatButtons(t *testing.T) {
	flat := flatButtons()
	if len(flat) != 7 {
		t.Fatalf("expected 7, got %d", len(flat))
	}
}

func TestThemeCycle(t *testing.T) {
	order := ThemeOrder()
	for i, n := range order {
		if NextTheme(n) != order[(i+1)%len(order)] {
			t.Fatalf("cycle broken at %s", n)
		}
	}
}

func TestTruncate(t *testing.T) {
	if truncate("abcdef", 4) != "abc…" {
		t.Fatal("truncate broken")
	}
}

func TestFormatUptime(t *testing.T) {
	d := 3*24*time.Hour + 4*time.Hour + 12*time.Minute
	if formatUptime(d) != "3d 4h 12m" {
		t.Fatal("uptime format broken")
	}
}

func TestCollectSystem(t *testing.T) {
	sys := collectSystem()
	if sys.OS == "" || sys.Architecture == "" {
		t.Fatal("missing OS/arch in system info")
	}
}

func TestModelDimensionsDefaultToLoading(t *testing.T) {
	m := testModel()
	m.width = 0
	if m.View() != "Initialising…" {
		t.Fatal("should show initialising")
	}
}
