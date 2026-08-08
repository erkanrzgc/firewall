package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/erkanrzgc/firewall/internal/store"
)

func TestModelRendersDashboard(t *testing.T) {
	model := newModel(Options{State: "", Enforcer: "audit"})
	model.width = 100
	model.height = 30
	model.snapshot.Time = time.Now()
	// Populate activity so the LIVE LOG panel renders instead of quickstart.
	model.snapshot.Status.ActiveRevision = 3
	model.snapshot.Events = []store.Event{{Time: time.Now(), Kind: "policy.apply", Severity: "notice"}}
	model.eventViewport.SetContent(model.renderEvents())
	view := model.View()
	for _, want := range []string{
		"FIREWALL DASHBOARD",
		"STATUS",
		"STATS",
		"BANS",
		"LIVE LOG",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("view missing %q:\n%s", want, view)
		}
	}
}

func TestEmptyStateShowsQuickstart(t *testing.T) {
	model := newModel(Options{State: "", Enforcer: "audit"})
	model.width = 110
	model.height = 30
	model.snapshot.Time = time.Now()
	model.snapshot.System = SystemInfo{Hostname: "demo", OS: "linux", Architecture: "amd64", Kernel: "6.8.0", NFTables: "available", Conntrack: "active", Ports: 3}
	view := model.View()
	for _, want := range []string{
		"SYSTEM",
		"Host:",
		"Kernel:",
		"Backend:",
		"nftables:",
		"Listening ports:",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("system info missing %q:\n%s", want, view)
		}
	}
}

func TestModelKeyHandling(t *testing.T) {
	model := newModel(Options{State: "", Enforcer: "audit"})
	start := model.active
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyTab})
	next := updated.(*Model).active
	if next == start {
		t.Fatalf("tab did not switch panel: %d", next)
	}
	// F cycles the theme.
	themeBefore := model.theme.Name
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("f")})
	model = updated.(*Model)
	if model.theme.Name == themeBefore {
		t.Fatalf("F did not cycle theme: %s", model.theme.Name)
	}
}

func TestQuitReturnsQuitCmd(t *testing.T) {
	model := newModel(Options{State: "", Enforcer: "audit"})
	updated, cmd := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	model = updated.(*Model)
	if cmd == nil {
		t.Fatal("expected tea.Quit command for q")
	}
	if model.ctx.Err() == nil {
		t.Fatal("expected context to be cancelled on quit")
	}
}

func TestHelpToggle(t *testing.T) {
	model := newModel(Options{State: "", Enforcer: "audit"})
	model.width = 80
	model.height = 24
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("?")})
	model = updated.(*Model)
	if !model.showHelp {
		t.Fatal("? should toggle help on")
	}
	view := model.View()
	if !strings.Contains(view, "KEYBOARD") || !strings.Contains(view, "MOUSE") {
		t.Fatalf("help view missing sections:\n%s", view)
	}
}

func TestThemeCycle(t *testing.T) {
	order := ThemeOrder()
	for i, name := range order {
		next := NextTheme(name)
		expected := order[(i+1)%len(order)]
		if next != expected {
			t.Fatalf("NextTheme(%s) = %s, want %s", name, next, expected)
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("abcdef", 4); got != "abc…" {
		t.Fatalf("unexpected truncate: %q", got)
	}
	if got := truncate("abc", 5); got != "abc" {
		t.Fatalf("unexpected truncate: %q", got)
	}
}

func TestRenderStatus(t *testing.T) {
	model := newModel(Options{State: "", Enforcer: "audit"})
	model.width = 100
	model.height = 30
	model.snapshot.Status.ActiveRevision = 3
	model.snapshot.Status.LastKnownGoodRevision = 3
	view := model.View()
	if !strings.Contains(view, "revision 3") {
		t.Fatalf("status missing revision: %q", view)
	}
}

func TestRenderStatsEmpty(t *testing.T) {
	model := newModel(Options{State: "", Enforcer: "audit"})
	view := model.renderStats()
	if view == "" {
		t.Fatal("expected fallback message")
	}
}

func TestRenderEventsEmpty(t *testing.T) {
	model := newModel(Options{State: "", Enforcer: "audit"})
	view := model.renderEvents()
	if view == "" {
		t.Fatal("expected fallback message")
	}
}

func TestRenderBansEmpty(t *testing.T) {
	model := newModel(Options{State: "", Enforcer: "audit"})
	view := model.renderBans()
	if view == "" {
		t.Fatal("expected fallback message")
	}
}
