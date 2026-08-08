package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"time"

	"github.com/erkanrzgc/firewall/internal/guard"
	"github.com/erkanrzgc/firewall/internal/logging"
)

func main() {
	configPath := flag.String("config", "", "guard YAML config; default built-in rules")
	interval := flag.Duration("retry-interval", 5*time.Second, "retry delay when a source fails")
	logDir := flag.String("log-dir", "", "log directory (default /var/log/firewall or FIREWALL_LOG_DIR)")
	flag.Parse()

	logger, err := logging.OpenMulti(logging.Guard, logging.Config{Dir: *logDir})
	if err != nil {
		slog.Error("guard logging unavailable", "error", err)
		logger = slog.Default()
	}
	config, err := guard.LoadConfig(*configPath)
	if err != nil {
		logger.Error("load config", "error", err)
		os.Exit(1)
	}
	g, err := guard.New(config, logger)
	if err != nil {
		logger.Error("initialize guard", "error", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	logger.Info("guard started")
	for {
		err := g.Run(ctx)
		if ctx.Err() != nil {
			return
		}
		logger.Warn("source stream ended, restarting", "error", err, "interval", interval.String())
		select {
		case <-time.After(*interval):
		case <-ctx.Done():
			return
		}
	}
}
