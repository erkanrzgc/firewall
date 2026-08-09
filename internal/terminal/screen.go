// Package terminal owns the pseudo-terminal process and its virtual terminal
// state. It deliberately has no dependency on the dashboard UI.
package terminal

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/hinshun/vt10x"
)

const defaultScrollback = 5000

// Screen is a synchronized VT10x screen with a bounded plain-text scrollback.
// VT10x supplies the live grid, cursor, alternate-screen and DEC mouse modes;
// the small capture parser retains completed logical lines for scrollback.
type Screen struct {
	mu sync.Mutex

	vt        vt10x.Terminal
	responder io.Writer
	cols      int
	rows      int
	limit     int

	history        []string
	line           []rune
	cr             bool
	escape         captureEscape
	utf8Tail       []byte
	modeTail       []byte
	bracketedPaste bool
}

type captureEscape uint8

const (
	escapeNone captureEscape = iota
	escapeStart
	escapeCSI
	escapeOSC
	escapeOSCEscape
)

// NewScreen creates a virtual screen. Terminal replies (for example cursor
// position reports) are written to responder when it is non-nil.
func NewScreen(cols, rows, scrollback int, responder io.Writer) *Screen {
	cols, rows = saneSize(cols, rows)
	if scrollback <= 0 {
		scrollback = defaultScrollback
	}
	if responder == nil {
		responder = io.Discard
	}
	s := &Screen{cols: cols, rows: rows, limit: scrollback, responder: responder}
	s.vt = vt10x.New(vt10x.WithSize(cols, rows), vt10x.WithWriter(responder))
	return s
}

// Write feeds PTY output into both the VT emulator and scrollback parser.
// A defensive recovery keeps malformed or hostile control streams from
// crashing the dashboard; the live grid is reset if the third-party parser
// panics, while subsequent output continues normally.
func (s *Screen) Write(p []byte) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n = len(p)
	defer func() {
		if recovered := recover(); recovered != nil {
			s.vt = vt10x.New(vt10x.WithSize(s.cols, s.rows), vt10x.WithWriter(s.responder))
			err = fmt.Errorf("recover VT parser: %v", recovered)
		}
	}()

	s.trackPrivateModes(p)
	data := append(append([]byte(nil), s.utf8Tail...), p...)
	prefix := completeUTF8Prefix(data)
	s.utf8Tail = append(s.utf8Tail[:0], data[prefix:]...)
	if prefix == 0 {
		return n, nil
	}
	chunk := data[:prefix]
	_, vtErr := s.vt.Write(chunk)
	s.capture(chunk)
	return n, vtErr
}

func completeUTF8Prefix(p []byte) int {
	if len(p) == 0 {
		return 0
	}
	// Keep only an incomplete final encoding. Invalid bytes are intentionally
	// passed through so VT10x can render replacement glyphs and make progress.
	start := len(p) - 1
	for start > 0 && len(p)-start < utf8.UTFMax && p[start]&0xc0 == 0x80 {
		start--
	}
	if !utf8.FullRune(p[start:]) {
		return start
	}
	return len(p)
}

func (s *Screen) trackPrivateModes(p []byte) {
	data := append(append([]byte(nil), s.modeTail...), p...)
	for i := 0; i < len(data); i++ {
		rest := data[i:]
		switch {
		case bytes.HasPrefix(rest, []byte("\x1b[?2004h")):
			s.bracketedPaste = true
			i += len("\x1b[?2004h") - 1
		case bytes.HasPrefix(rest, []byte("\x1b[?2004l")):
			s.bracketedPaste = false
			i += len("\x1b[?2004l") - 1
		}
	}
	const tail = 10
	if len(data) > tail {
		data = data[len(data)-tail:]
	}
	s.modeTail = append(s.modeTail[:0], data...)
}

func (s *Screen) capture(p []byte) {
	for _, r := range string(p) {
		switch s.escape {
		case escapeStart:
			switch r {
			case '[':
				s.escape = escapeCSI
			case ']':
				s.escape = escapeOSC
			default:
				s.escape = escapeNone
			}
			continue
		case escapeCSI:
			if r >= 0x40 && r <= 0x7e {
				s.escape = escapeNone
			}
			continue
		case escapeOSC:
			if r == '\a' {
				s.escape = escapeNone
			} else if r == '\x1b' {
				s.escape = escapeOSCEscape
			}
			continue
		case escapeOSCEscape:
			if r == '\\' {
				s.escape = escapeNone
			} else {
				s.escape = escapeOSC
			}
			continue
		}

		switch r {
		case '\x1b':
			s.escape = escapeStart
		case '\r':
			s.cr = true
		case '\n':
			s.commitLine()
		case '\b':
			if len(s.line) > 0 {
				s.line = s.line[:len(s.line)-1]
			}
		default:
			if r < 0x20 || r == 0x7f {
				continue
			}
			if s.cr {
				s.line = s.line[:0]
				s.cr = false
			}
			s.line = append(s.line, r)
		}
	}
}

func (s *Screen) commitLine() {
	s.history = append(s.history, strings.TrimRight(string(s.line), " "))
	if extra := len(s.history) - s.limit; extra > 0 {
		copy(s.history, s.history[extra:])
		s.history = s.history[:s.limit]
	}
	s.line = s.line[:0]
	s.cr = false
}

// Resize changes the VT grid dimensions. The Session separately applies the
// same dimensions to the kernel PTY.
func (s *Screen) Resize(cols, rows int) {
	cols, rows = saneSize(cols, rows)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cols, s.rows = cols, rows
	s.vt.Resize(cols, rows)
}

func saneSize(cols, rows int) (int, int) {
	if cols < 1 {
		cols = 1
	}
	if rows < 1 {
		rows = 1
	}
	if cols > 1000 {
		cols = 1000
	}
	if rows > 1000 {
		rows = 1000
	}
	return cols, rows
}

// Size returns the current grid dimensions.
func (s *Screen) Size() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cols, s.rows
}

// Modes returns the VT mode flags and the independently tracked bracketed
// paste flag.
func (s *Screen) Modes() (vt10x.ModeFlag, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vt.Mode(), s.bracketedPaste
}

// MouseMode reports whether the child requested mouse reporting and SGR mode.
func (s *Screen) MouseMode() (enabled, sgr bool) {
	mode, _ := s.Modes()
	return mode&vt10x.ModeMouseMask != 0, mode&vt10x.ModeMouseSgr != 0
}

// Cell returns a copy of one live-grid cell.
func (s *Screen) Cell(x, y int) vt10x.Glyph {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x < 0 || y < 0 || x >= s.cols || y >= s.rows {
		return vt10x.Glyph{Char: ' ', FG: vt10x.DefaultFG, BG: vt10x.DefaultBG}
	}
	return s.vt.Cell(x, y)
}

// Plain returns the current screen without styling.
func (s *Screen) Plain() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.plainLinesLocked(), "\n")
}

func (s *Screen) plainLinesLocked() []string {
	lines := make([]string, s.rows)
	for y := 0; y < s.rows; y++ {
		var b strings.Builder
		for x := 0; x < s.cols; x++ {
			r := s.vt.Cell(x, y).Char
			if r == 0 {
				r = ' '
			}
			b.WriteRune(r)
		}
		lines[y] = strings.TrimRight(b.String(), " ")
	}
	return lines
}

// Render returns the live grid with ANSI styling. When offset is positive it
// returns a plain-text window over scrollback plus the current grid.
func (s *Screen) Render(offset int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if offset > 0 {
		all := append(append([]string(nil), s.history...), s.plainLinesLocked()...)
		end := len(all) - offset
		if end < s.rows {
			end = s.rows
		}
		if end > len(all) {
			end = len(all)
		}
		start := end - s.rows
		if start < 0 {
			start = 0
		}
		return strings.Join(all[start:end], "\n")
	}

	var out strings.Builder
	for y := 0; y < s.rows; y++ {
		var previous vt10x.Glyph
		havePrevious := false
		for x := 0; x < s.cols; x++ {
			cell := s.vt.Cell(x, y)
			if !havePrevious || cell.FG != previous.FG || cell.BG != previous.BG || cell.Mode != previous.Mode {
				out.WriteString(glyphEscape(cell))
				previous = cell
				havePrevious = true
			}
			r := cell.Char
			if r == 0 {
				r = ' '
			}
			out.WriteRune(r)
		}
		out.WriteString("\x1b[0m")
		if y+1 < s.rows {
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func glyphEscape(g vt10x.Glyph) string {
	parts := []string{"0"}
	// vt10x intentionally keeps these attribute constants private. Glyph.Mode
	// is public and its stable bit layout is reverse, underline, bold, gfx,
	// italic, blink, wrap.
	if g.Mode&1 != 0 {
		parts = append(parts, "7")
	}
	if g.Mode&2 != 0 {
		parts = append(parts, "4")
	}
	if g.Mode&4 != 0 {
		parts = append(parts, "1")
	}
	if g.Mode&16 != 0 {
		parts = append(parts, "3")
	}
	if g.Mode&32 != 0 {
		parts = append(parts, "5")
	}
	parts = append(parts, colorEscape(g.FG, true), colorEscape(g.BG, false))
	return "\x1b[" + strings.Join(parts, ";") + "m"
}

func colorEscape(c vt10x.Color, foreground bool) string {
	base := 38
	defaultCode := 39
	if !foreground {
		base, defaultCode = 48, 49
	}
	if c == vt10x.DefaultFG || c == vt10x.DefaultBG || c == vt10x.DefaultCursor {
		return fmt.Sprint(defaultCode)
	}
	if c <= 255 {
		return fmt.Sprintf("%d;5;%d", base, c)
	}
	if c < 1<<24 {
		return fmt.Sprintf("%d;2;%d;%d;%d", base, (c>>16)&0xff, (c>>8)&0xff, c&0xff)
	}
	return fmt.Sprint(defaultCode)
}

// ScrollLimit returns the maximum meaningful scroll offset.
func (s *Screen) ScrollLimit() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.history)
}
