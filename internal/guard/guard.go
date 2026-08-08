package guard

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Guard coordinates log sources, the scoring engine, and the nftables blocker.
type Guard struct {
	config  *Config
	rules   []CompiledRule
	engine  *Engine
	blocker Blocker
	logger  *slog.Logger
	mu      sync.Mutex
	bans    map[string]time.Time
}

// Blocker applies and removes dynamic source bans.
type Blocker interface {
	Init() error
	Block(address, duration string) error
	Unblock(address string) error
	Banned() ([]string, error)
}

func New(config *Config, logger *slog.Logger) (*Guard, error) {
	rules, err := CompileRules(config)
	if err != nil {
		return nil, err
	}
	engine, err := NewEngine(rules, config.Whitelist)
	if err != nil {
		return nil, err
	}
	return &Guard{
		config: config, rules: rules, engine: engine,
		blocker: nil, logger: logger, bans: make(map[string]time.Time),
	}, nil
}

// Run tails all configured sources and applies bans until ctx is cancelled.
func (g *Guard) Run(ctx context.Context) error {
	sources := buildSources(g.config)
	if len(sources) == 0 {
		return fmt.Errorf("guard requires at least one log source")
	}
	if err := g.ensureBlocker(ctx); err != nil {
		return err
	}
	var wg sync.WaitGroup
	errChan := make(chan error, len(sources))
	for _, source := range sources {
		source := source
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := source.Run(ctx, g.handleLine); err != nil && ctx.Err() == nil {
				errChan <- err
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-ctx.Done():
		<-done
		return ctx.Err()
	case err := <-errChan:
		return err
	case <-done:
		return nil
	}
}

// handleLine evaluates a single log line against the engine.
func (g *Guard) handleLine(line string) error {
	event := g.engine.Match(line, time.Now())
	if event == nil {
		return nil
	}
	if g.blocker == nil {
		return nil
	}
	if err := g.blocker.Block(event.IP, formatDuration(event.Duration)); err != nil {
		return err
	}
	g.mu.Lock()
	g.bans[event.IP] = time.Now().Add(event.Duration)
	g.mu.Unlock()
	if g.logger != nil {
		g.logger.Info("source banned",
			"ip", event.IP,
			"rule", event.Rule,
			"duration", event.Duration.String(),
		)
	}
	return nil
}

// ensureBlocker initializes the nftables guard table lazily so unit tests can
// exercise the engine without root privileges.
func (g *Guard) ensureBlocker(ctx context.Context) error {
	if g.blocker != nil {
		return nil
	}
	blocker := NewBlocker(ctx)
	if err := blocker.Init(); err != nil {
		return err
	}
	g.blocker = blocker
	return nil
}

// SetBlocker injects a blocker for testing.
func (g *Guard) SetBlocker(b Blocker) { g.blocker = b }

// Bans returns the active ban map.
func (g *Guard) Bans() map[string]time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	result := make(map[string]time.Time, len(g.bans))
	for ip, until := range g.bans {
		result[ip] = until
	}
	return result
}

func buildSources(config *Config) []Source {
	var sources []Source
	for _, source := range config.Sources {
		if source.Journald != nil && *source.Journald {
			sources = append(sources, JournaldSource{})
		}
		if source.File != "" {
			sources = append(sources, FileSource{Path: source.File})
		}
	}
	return sources
}

func formatDuration(d time.Duration) string {
	return d.String()
}
