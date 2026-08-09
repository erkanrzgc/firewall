package terminal

import "testing"

func TestEncodeKeys(t *testing.T) {
	tests := []struct {
		name string
		key  Key
		app  bool
		want string
	}{
		{"printable", Key{Code: KeyText, Text: "ş"}, false, "ş"},
		{"ctrl", Key{Code: KeyText, Text: "c", Mod: ModCtrl}, false, "\x03"},
		{"alt", Key{Code: KeyText, Text: "x", Mod: ModAlt}, false, "\x1bx"},
		{"enter", Key{Code: KeyEnter}, false, "\r"},
		{"arrow", Key{Code: KeyUp}, false, "\x1b[A"},
		{"app-arrow", Key{Code: KeyUp}, true, "\x1bOA"},
		{"modified-arrow", Key{Code: KeyRight, Mod: ModCtrl}, false, "\x1b[1;5C"},
		{"function", Key{Code: KeyF5}, false, "\x1b[15~"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := string(EncodeKey(test.key, test.app)); got != test.want {
				t.Fatalf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestCtrlRightBracketIsDashboardEscapeByte(t *testing.T) {
	got := EncodeKey(Key{Code: KeyText, Text: "]", Mod: ModCtrl}, false)
	if string(got) != "\x1d" {
		t.Fatalf("got %q", got)
	}
}

func TestEncodePaste(t *testing.T) {
	if got := string(EncodePaste("a\nb", true)); got != "\x1b[200~a\nb\x1b[201~" {
		t.Fatalf("unexpected bracketed paste %q", got)
	}
	if got := string(EncodePaste("plain", false)); got != "plain" {
		t.Fatalf("unexpected plain paste %q", got)
	}
}

func TestEncodeMouse(t *testing.T) {
	event := MouseEvent{Kind: MousePress, Button: MouseButtonLeft, X: 4, Y: 2, Mod: ModCtrl}
	if got := string(EncodeMouse(event, true)); got != "\x1b[<16;5;3M" {
		t.Fatalf("unexpected SGR mouse %q", got)
	}
	event.Kind = MouseRelease
	if got := string(EncodeMouse(event, true)); got != "\x1b[<19;5;3m" {
		t.Fatalf("unexpected SGR release %q", got)
	}
	wheel := MouseEvent{Kind: MouseWheel, Button: MouseButtonWheelDown, X: 0, Y: 0}
	if got := string(EncodeMouse(wheel, true)); got != "\x1b[<65;1;1M" {
		t.Fatalf("unexpected wheel %q", got)
	}
	if got := EncodeMouse(MouseEvent{X: -1}, true); got != nil {
		t.Fatalf("negative coordinates should be rejected: %q", got)
	}
}
