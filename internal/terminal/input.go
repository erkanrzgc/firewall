package terminal

import (
	"fmt"
	"strings"
)

// Modifiers are shared by key and mouse encoding.
type Modifiers uint8

const (
	ModShift Modifiers = 1 << iota
	ModAlt
	ModCtrl
)

// KeyCode identifies non-text terminal keys.
type KeyCode uint8

const (
	KeyText KeyCode = iota
	KeyEnter
	KeyTab
	KeyBackspace
	KeyEscape
	KeyUp
	KeyDown
	KeyRight
	KeyLeft
	KeyHome
	KeyEnd
	KeyInsert
	KeyDelete
	KeyPageUp
	KeyPageDown
	KeyF1
	KeyF2
	KeyF3
	KeyF4
	KeyF5
	KeyF6
	KeyF7
	KeyF8
	KeyF9
	KeyF10
	KeyF11
	KeyF12
)

type Key struct {
	Code KeyCode
	Text string
	Mod  Modifiers
}

// EncodeKey translates a UI key event to the bytes expected by an xterm-256color
// child. appCursor selects the DECCKM arrow-key variants.
func EncodeKey(key Key, appCursor bool) []byte {
	if key.Code == KeyText {
		return encodeText(key.Text, key.Mod)
	}
	if key.Code == KeyTab && key.Mod&ModShift != 0 {
		return []byte("\x1b[Z")
	}
	if key.Code == KeyEnter {
		return withAlt([]byte{'\r'}, key.Mod)
	}
	if key.Code == KeyTab {
		return withAlt([]byte{'\t'}, key.Mod)
	}
	if key.Code == KeyBackspace {
		return withAlt([]byte{0x7f}, key.Mod)
	}
	if key.Code == KeyEscape {
		return []byte{0x1b}
	}

	finals := map[KeyCode]byte{KeyUp: 'A', KeyDown: 'B', KeyRight: 'C', KeyLeft: 'D', KeyHome: 'H', KeyEnd: 'F'}
	if final, ok := finals[key.Code]; ok {
		if key.Mod == 0 {
			if appCursor && key.Code >= KeyUp && key.Code <= KeyLeft {
				return []byte{'\x1b', 'O', final}
			}
			return []byte{'\x1b', '[', final}
		}
		return []byte(fmt.Sprintf("\x1b[1;%d%c", xtermModifier(key.Mod), final))
	}

	if key.Code >= KeyF1 && key.Code <= KeyF4 && key.Mod == 0 {
		return []byte{0x1b, 'O', byte('P' + key.Code - KeyF1)}
	}
	params := map[KeyCode]int{
		KeyInsert: 2, KeyDelete: 3, KeyPageUp: 5, KeyPageDown: 6,
		KeyF5: 15, KeyF6: 17, KeyF7: 18, KeyF8: 19,
		KeyF9: 20, KeyF10: 21, KeyF11: 23, KeyF12: 24,
	}
	if param, ok := params[key.Code]; ok {
		if key.Mod == 0 {
			return []byte(fmt.Sprintf("\x1b[%d~", param))
		}
		return []byte(fmt.Sprintf("\x1b[%d;%d~", param, xtermModifier(key.Mod)))
	}
	if key.Code >= KeyF1 && key.Code <= KeyF4 {
		return []byte(fmt.Sprintf("\x1b[1;%d%c", xtermModifier(key.Mod), byte('P'+key.Code-KeyF1)))
	}
	return nil
}

func encodeText(value string, mod Modifiers) []byte {
	if value == "" {
		return nil
	}
	data := []byte(value)
	if mod&ModCtrl != 0 {
		runes := []rune(value)
		if len(runes) == 1 {
			r := runes[0]
			switch {
			case r >= 'a' && r <= 'z':
				data = []byte{byte(r - 'a' + 1)}
			case r >= 'A' && r <= 'Z':
				data = []byte{byte(r - 'A' + 1)}
			case r == '@' || r == ' ':
				data = []byte{0}
			case r >= '[' && r <= '_':
				data = []byte{byte(r - '[' + 27)}
			case r == '?':
				data = []byte{0x7f}
			}
		}
	}
	return withAlt(data, mod)
}

func withAlt(data []byte, mod Modifiers) []byte {
	if mod&ModAlt == 0 {
		return data
	}
	return append([]byte{0x1b}, data...)
}

func xtermModifier(mod Modifiers) int {
	value := 1
	if mod&ModShift != 0 {
		value++
	}
	if mod&ModAlt != 0 {
		value += 2
	}
	if mod&ModCtrl != 0 {
		value += 4
	}
	return value
}

// EncodePaste wraps content when the child enabled bracketed paste.
func EncodePaste(content string, bracketed bool) []byte {
	if !bracketed {
		return []byte(content)
	}
	return []byte("\x1b[200~" + content + "\x1b[201~")
}

type MouseKind uint8

const (
	MousePress MouseKind = iota
	MouseRelease
	MouseMotion
	MouseWheel
)

type MouseButton uint8

const (
	MouseButtonNone MouseButton = iota
	MouseButtonLeft
	MouseButtonMiddle
	MouseButtonRight
	MouseButtonWheelUp
	MouseButtonWheelDown
)

type MouseEvent struct {
	Kind   MouseKind
	Button MouseButton
	X, Y   int // zero-based coordinates inside the child grid
	Mod    Modifiers
}

// EncodeMouse emits SGR 1006 or traditional X10 mouse reporting.
func EncodeMouse(event MouseEvent, sgr bool) []byte {
	if event.X < 0 || event.Y < 0 {
		return nil
	}
	button := 3
	switch event.Button {
	case MouseButtonLeft:
		button = 0
	case MouseButtonMiddle:
		button = 1
	case MouseButtonRight:
		button = 2
	case MouseButtonWheelUp:
		button = 64
	case MouseButtonWheelDown:
		button = 65
	}
	if event.Kind == MouseRelease {
		button = 3
	}
	if event.Kind == MouseMotion {
		button += 32
	}
	if event.Mod&ModShift != 0 {
		button += 4
	}
	if event.Mod&ModAlt != 0 {
		button += 8
	}
	if event.Mod&ModCtrl != 0 {
		button += 16
	}
	if sgr {
		final := "M"
		if event.Kind == MouseRelease {
			final = "m"
		}
		return []byte(fmt.Sprintf("\x1b[<%d;%d;%d%s", button, event.X+1, event.Y+1, final))
	}
	// Classic reporting only has one-byte coordinates. Clamp rather than wrap.
	x, y := min(event.X, 222), min(event.Y, 222)
	return []byte{0x1b, '[', 'M', byte(button + 32), byte(x + 33), byte(y + 33)}
}

// DebugBytes is useful in status messages without leaking control characters.
func DebugBytes(p []byte) string {
	return strings.ReplaceAll(fmt.Sprintf("%q", p), "\\x1b", "ESC")
}
