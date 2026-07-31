package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/service"
	"github.com/erkanrzgc/firewall/internal/store"
)

func main() {
	state := flag.String("state", defaultAgentState(), "SQLite state path")
	interval := flag.Duration("reconcile-interval", time.Second, "pending apply reconciliation interval")
	flag.Parse()
	s, err := store.Open(*state, store.Options{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "firewall-agent:", err)
		os.Exit(1)
	}
	defer s.Close()
	svc := service.New(s, enforcer.Audit{})
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rolledBack, err := svc.Reconcile(ctx)
			if err != nil {
				fmt.Fprintln(os.Stderr, "firewall-agent reconcile:", err)
			} else if rolledBack {
				fmt.Fprintln(os.Stderr, "firewall-agent: unconfirmed policy rolled back")
			}
		}
	}
}

func defaultAgentState() string {
	if value := os.Getenv("FIREWALL_STATE_DB"); value != "" {
		return value
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "firewall", "state.db")
}
