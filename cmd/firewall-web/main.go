package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/erkanrzgc/firewall/internal/webui"
)

func main() {
	state := flag.String("state", defaultState(), "SQLite state path")
	bootstrap := flag.String("bootstrap-token", os.Getenv("FIREWALL_WEB_BOOTSTRAP_TOKEN"), "single-use bootstrap token")
	flag.Parse()
	if strings.TrimSpace(*bootstrap) == "" {
		fmt.Fprintln(os.Stderr, "firewall-web: --bootstrap-token is required")
		os.Exit(2)
	}
	server, err := webui.New(*state, *bootstrap)
	if err != nil {
		fmt.Fprintln(os.Stderr, "firewall-web:", err)
		os.Exit(1)
	}
	defer server.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	err = server.ListenAndServe(ctx, func(address string) {
		fmt.Printf("%s/bootstrap?token=%s\n", address, *bootstrap)
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "firewall-web:", err)
		os.Exit(1)
	}
}

func defaultState() string {
	if value := os.Getenv("FIREWALL_STATE_DB"); value != "" {
		return value
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "firewall", "state.db")
}
