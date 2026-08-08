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
	enforcerName := flag.String("enforcer", enforcerDefault(), "enforcement backend: audit or nftables")
	driftInterval := flag.Duration("drift-interval", 30*time.Second, "kernel state drift check interval")
	flag.Parse()
	s, err := store.Open(*state, store.Options{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "firewall-agent:", err)
		os.Exit(1)
	}
	defer s.Close()
	svc := service.New(s, enforcer.New(*enforcerName))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	driftTicker := time.NewTicker(*driftInterval)
	defer driftTicker.Stop()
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
		case <-driftTicker.C:
			observed, drifted, err := svc.CheckDrift(ctx)
			if err != nil {
				fmt.Fprintln(os.Stderr, "firewall-agent drift:", err)
			} else if drifted {
				fmt.Fprintf(os.Stderr, "firewall-agent: kernel state drifted (observed %s)\n", observed)
			}
		}
	}
}

func enforcerDefault() string {
	switch os.Getenv("FIREWALL_ENFORCER") {
	case "nftables":
		return "nftables"
	default:
		return "audit"
	}
}

func defaultAgentState() string {
	if value := os.Getenv("FIREWALL_STATE_DB"); value != "" {
		return value
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "firewall", "state.db")
}
