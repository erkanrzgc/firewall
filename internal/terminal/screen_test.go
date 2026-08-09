package terminal

import (
	"strings"
	"testing"

	"github.com/hinshun/vt10x"
)

func TestScreenUnicodeCursorAndColors(t *testing.T) {
	s := NewScreen(12, 3, 10, nil)
	_, _ = s.Write([]byte("hi \x1b[38;5;196m世界\x1b[0m"))
	plain := s.Plain()
	if !strings.Contains(plain, "hi 世界") {
		t.Fatalf("unicode missing from screen: %q", plain)
	}
	cell := s.Cell(3, 0)
	if cell.FG != vt10x.Color(196) {
		t.Fatalf("256-color not parsed: %+v", cell)
	}
	if rendered := s.Render(0); !strings.Contains(rendered, "38;5;196") {
		t.Fatalf("256-color not rendered: %q", rendered)
	}
	_, _ = s.Write([]byte("\x1b[2;2HX"))
	if got := s.Cell(1, 1).Char; got != 'X' {
		t.Fatalf("cursor movement failed: %q", got)
	}
}

func TestScreenModesAndBracketedPaste(t *testing.T) {
	s := NewScreen(20, 4, 10, nil)
	_, _ = s.Write([]byte("\x1b[?1049h\x1b[?1002h\x1b[?1006h\x1b[?200"))
	_, _ = s.Write([]byte("4h"))
	mode, bracketed := s.Modes()
	if mode&vt10x.ModeAltScreen == 0 || mode&vt10x.ModeMouseMotion == 0 || mode&vt10x.ModeMouseSgr == 0 {
		t.Fatalf("missing DEC modes: %032b", mode)
	}
	if !bracketed {
		t.Fatal("bracketed paste mode not tracked across writes")
	}
	_, _ = s.Write([]byte("\x1b[?2004l\x1b[?1006l\x1b[?1002l\x1b[?1049l"))
	mode, bracketed = s.Modes()
	if mode&vt10x.ModeAltScreen != 0 || mode&vt10x.ModeMouseMask != 0 || bracketed {
		t.Fatalf("modes not reset: mode=%032b paste=%t", mode, bracketed)
	}
}

func TestScreenScrollbackAndResize(t *testing.T) {
	s := NewScreen(10, 2, 3, nil)
	_, _ = s.Write([]byte("one\r\ntwo\r\nthree\r\nfour\r\n"))
	if limit := s.ScrollLimit(); limit != 3 {
		t.Fatalf("scrollback limit = %d", limit)
	}
	if view := s.Render(2); !strings.Contains(view, "three") {
		t.Fatalf("scrollback view missing history: %q", view)
	}
	s.Resize(30, 6)
	cols, rows := s.Size()
	if cols != 30 || rows != 6 {
		t.Fatalf("resize got %dx%d", cols, rows)
	}
}

func TestScreenMalformedSequencesDoNotPanic(t *testing.T) {
	s := NewScreen(10, 2, 10, nil)
	inputs := [][]byte{
		[]byte("\x1b[999999999999999999999999999999999999J"),
		[]byte("\xff\xfe\x1b[?;h"),
		[]byte("\x1b]4;bad;color\aafter"),
	}
	for _, input := range inputs {
		_, _ = s.Write(input)
	}
}
