package main

import (
	"context"
	"flag"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/logging"
	"github.com/erkanrzgc/firewall/internal/service"
	"github.com/erkanrzgc/firewall/internal/store"
)

func main() {
	state := flag.String("state", defaultAgentState(), "SQLite state path")
	interval := flag.Duration("reconcile-interval", time.Second, "pending apply reconciliation interval")
	enforcerName := flag.String("enforcer", enforcerDefault(), "enforcement backend: audit or nftables")
	driftInterval := flag.Duration("drift-interval", 30*time.Second, "kernel state drift check interval")
	logDir := flag.String("log-dir", "", "log directory (default /var/log/firewall or FIREWALL_LOG_DIR)")
	flag.Parse()

	logger := logging.OpenMultiBestEffort(logging.Agent, logging.Config{Dir: *logDir})
	s, err := store.Open(*state, store.Options{})
	if err != nil {
		logger.Error("open state database", "error", err)
		os.Exit(1)
	}
	defer s.Close()
	svc := service.New(s, enforcer.New(*enforcerName))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	logger.Info("agent started", "state", *state, "enforcer", *enforcerName)
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	driftTicker := time.NewTicker(*driftInterval)
	defer driftTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			logger.Info("agent stopped")
			return
		case <-ticker.C:
			rolledBack, err := svc.Reconcile(ctx)
			if err != nil {
				logger.Warn("reconcile failed", "error", err)
			} else if rolledBack {
				logger.Warn("unconfirmed policy rolled back")
			}
		case <-driftTicker.C:
			observed, drifted, err := svc.CheckDrift(ctx)
			if err != nil {
				logger.Warn("drift check failed", "error", err)
			} else if drifted {
				logger.Warn("kernel state drifted", "observed", observed)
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
