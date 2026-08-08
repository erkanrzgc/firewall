package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/erkanrzgc/firewall/internal/guard"
)

func main() {
	configPath := flag.String("config", "", "guard YAML config; default built-in rules")
	interval := flag.Duration("retry-interval", 5*time.Second, "retry delay when a source fails")
	flag.Parse()

	logger := log.New(os.Stderr, "firewall-guard: ", log.LstdFlags)
	config, err := guard.LoadConfig(*configPath)
	if err != nil {
		logger.Fatalf("load config: %v", err)
	}
	g, err := guard.New(config, logger)
	if err != nil {
		logger.Fatalf("initialize guard: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	for {
		err := g.Run(ctx)
		if ctx.Err() != nil {
			return
		}
		logger.Printf("source stream ended: %v; restarting in %s", err, *interval)
		select {
		case <-time.After(*interval):
		case <-ctx.Done():
			return
		}
	}
}
