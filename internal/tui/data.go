package tui

import (
	"context"
	"time"

	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/guard"
	"github.com/erkanrzgc/firewall/internal/service"
	"github.com/erkanrzgc/firewall/internal/store"
)

// Snapshot is the immutable data collected for one render cycle.
type Snapshot struct {
	Status     store.Status
	Events     []store.Event
	Stats      []enforcer.RuleStats
	Bans       []string
	Time       time.Time
	Capability string
}

// collector fetches live data from the store, enforcer, and guard blocker.
type collector struct {
	service *service.Service
	store   *store.Store
	blocker guard.Blocker
}

func newCollector(svc *service.Service, s *store.Store) *collector {
	return &collector{service: svc, store: s, blocker: guard.NewBlocker(context.Background())}
}

// collect gathers a snapshot. Individual failures degrade to zero values so
// the dashboard keeps rendering even when nftables is unavailable.
func (c *collector) collect(ctx context.Context) Snapshot {
	snapshot := Snapshot{Time: time.Now()}
	if c.service != nil {
		status, err := c.service.Status(ctx)
		if err == nil {
			snapshot.Status = status
		}
		caps := c.service.Capabilities(ctx)
		snapshot.Capability = caps.Enforcement
	}
	if c.store != nil {
		if events, err := c.store.Events(ctx, 0, 100); err == nil {
			snapshot.Events = events
		}
	}
	if c.service != nil {
		if stats, err := c.service.EnforcerStats(ctx); err == nil {
			snapshot.Stats = stats
		}
	}
	if c.blocker != nil {
		if bans, err := c.blocker.Banned(); err == nil {
			snapshot.Bans = bans
		}
	}
	return snapshot
}
