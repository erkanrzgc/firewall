package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"time"

	"golang.org/x/term"
)

var menuTermFD int
var menuTermState *term.State

func (c *CLI) runMenu(ctx context.Context) int {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		fmt.Fprintln(c.stderr, "interactive menu requires a terminal")
		return ExitInvalidInput
	}

	state, err := term.MakeRaw(fd)
	if err != nil {
		fmt.Fprintln(c.stderr, "error:", err)
		return ExitInternal
	}
	defer term.Restore(fd, state)
	menuTermFD = fd
	menuTermState = state

	items := []menuItem{
		{label: "Apply Policy", desc: "upload and enforce a firewall policy"},
		{label: "Start Guard", desc: "launch brute-force protection"},
		{label: "Stop Guard", desc: "stop the guard daemon"},
		{label: "View Status", desc: "current revision, bans, drift"},
		{label: "Live Monitor", desc: "follow events and counters"},
		{label: "Backup State", desc: "snapshot the state database"},
		{label: "Restore State", desc: "restore from a backup file"},
		{label: "Shell", desc: "drop into a command shell"},
	}

	selected := 0
	for {
		clearTerm()
		drawMenu(items, selected)

		key := readKey()
		switch key {
		case arrowUp:
			if selected > 0 {
				selected--
			}
		case arrowDown:
			if selected < len(items)-1 {
				selected++
			}
		case keyEnter:
			clearTerm()
			drawMenu(items, selected)
			fmt.Printf("\n─── %s ───\n\n", items[selected].label)
			c.executeMenuItem(items[selected])
			fmt.Println("\n─── done. Press any key to return to menu. ───")
			readKey()
		case 'q', 'Q', keyCtrlC:
			clearTerm()
			fmt.Fprintln(c.stdout, "exited.")
			return ExitOK
		}
	}
}

type menuItem struct {
	label string
	desc  string
}

const (
	arrowUp    = 1000 + iota
	arrowDown
	keyEnter
	keyCtrlC
)

func readKey() int {
	var buf [3]byte
	n, _ := os.Stdin.Read(buf[:])
	if n == 0 {
		return 0
	}
	// Arrow keys: ESC [ A/B/C/D
	if n == 3 && buf[0] == 27 && buf[1] == '[' {
		switch buf[2] {
		case 'A':
			return arrowUp
		case 'B':
			return arrowDown
		}
	}
	// Enter
	if buf[0] == '\r' || buf[0] == '\n' {
		return keyEnter
	}
	// Ctrl+C
	if buf[0] == 3 {
		return keyCtrlC
	}
	return int(buf[0])
}

func clearTerm() {
	fmt.Print("\033[2J\033[H")
}

func drawMenu(items []menuItem, selected int) {
	host, _ := os.Hostname()
	who, _ := user.Current()
	name := "unknown"
	if who != nil {
		name = who.Username
	}
	fmt.Printf("══════════════════════════════════════════════════════════════\n")
	fmt.Printf("  FIREWALL CONTROL  |  %s@%s  |  %s\n", name, host, time.Now().Format("15:04:05"))
	fmt.Printf("══════════════════════════════════════════════════════════════\n\n")
	for i, item := range items {
		if i == selected {
			fmt.Printf(" \033[7m ▶ %s \033[0m  \033[2m%s\033[0m\n", item.label, item.desc)
		} else {
			fmt.Printf("     %s   \033[2m%s\033[0m\n", item.label, item.desc)
		}
	}
	fmt.Printf("\n══════════════════════════════════════════════════════════════\n")
	fmt.Printf("  ↑↓ navigate  Enter select  Q quit  |  firewall v%s\n", Version)
}

func (c *CLI) executeMenuItem(item menuItem) {
	switch item.label {
	case "Apply Policy":
		path := readLine("Policy file path: ")
		if path == "" {
			path = "examples/workstation-audit.yaml"
		}
		enf := readLine("Enforcer (audit/nftables, default audit): ")
		if enf == "" {
			enf = "audit"
		}
		restoreTermThen(func() {
			runAndPrint("firewall-cli", "--enforcer", enf, "policy", "apply", "--confirm", path)
		})
	case "Start Guard":
		restoreTermThen(func() { runAndPrint("firewall-cli", "guard", "start") })
	case "Stop Guard":
		restoreTermThen(func() { runAndPrint("firewall-cli", "guard", "stop") })
	case "View Status":
		restoreTermThen(func() {
			runAndPrint("firewall-cli", "status")
			fmt.Println()
			runAndPrint("firewall-cli", "guard", "status")
		})
	case "Live Monitor":
		restoreTermThen(func() { runAndPrint("firewall-cli", "events", "tail", "--follow") })
	case "Backup State":
		path := readLine("Backup path: ")
		if path == "" {
			path = "/tmp/firewall-backup.db"
		}
		restoreTermThen(func() { runAndPrint("firewall-cli", "backup", "--output", path) })
	case "Restore State":
		path := readLine("Source path: ")
		if path == "" {
			fmt.Println("source path is required")
			return
		}
		restoreTermThen(func() { runAndPrint("firewall-cli", "restore", "--source", path) })
	case "Shell":
		term.Restore(menuTermFD, menuTermState)
		shell := os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/sh"
		}
		cmd := exec.Command(shell)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		_ = cmd.Run()
		term.MakeRaw(menuTermFD)
	}
}

func restoreTermThen(fn func()) {
	if menuTermState != nil {
		term.Restore(menuTermFD, menuTermState)
	}
	fn()
	if menuTermState != nil {
		term.MakeRaw(menuTermFD)
	}
}

func readLine(prompt string) string {
	fmt.Print(prompt)
	var input strings.Builder
	var buf [1]byte
	for {
		_, _ = os.Stdin.Read(buf[:])
		if buf[0] == '\r' || buf[0] == '\n' {
			fmt.Println()
			return strings.TrimSpace(input.String())
		}
		if buf[0] == 127 || buf[0] == 8 {
			if input.Len() > 0 {
				str := input.String()
				input.Reset()
				input.WriteString(str[:len(str)-1])
				fmt.Print("\b \b")
			}
			continue
		}
		if buf[0] >= 32 {
			input.WriteByte(buf[0])
			fmt.Print(string(buf[0]))
		}
	}
}

func runAndPrint(name string, args ...string) {
	exe, err := os.Executable()
	if err == nil {
		dir := strings.TrimSuffix(exe, "/firewall-cli")
		candidate := dir + "/" + name
		if _, err := os.Stat(candidate); err == nil {
			name = candidate
		}
	}
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	_ = cmd.Run()
}
