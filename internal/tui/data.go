package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/erkanrzgc/firewall/internal/discovery"
	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/guard"
	"github.com/erkanrzgc/firewall/internal/service"
	"github.com/erkanrzgc/firewall/internal/store"
)

type Snapshot struct {
	Status     store.Status
	Events     []store.Event
	Stats      []enforcer.RuleStats
	Bans       []string
	Time       time.Time
	Capability string
	System     SystemInfo
}

type SystemInfo struct {
	Hostname, OS, Architecture string
	Kernel, Uptime             string
	NFTables, Conntrack        string
	Ports                      int
}

type collector struct {
	service *service.Service
	store   *store.Store
	blocker guard.Blocker
}

func newCollector(svc *service.Service, state *store.Store) *collector {
	return &collector{service: svc, store: state, blocker: guard.NewBlocker(context.Background())}
}

func (c *collector) collect(ctx context.Context) Snapshot {
	snapshot := Snapshot{Time: time.Now(), System: collectSystem(ctx)}
	if c == nil {
		return snapshot
	}
	if c.service != nil {
		if value, err := c.service.Status(ctx); err == nil {
			snapshot.Status = value
		}
		snapshot.Capability = c.service.Capabilities(ctx).Enforcement
		if value, err := c.service.EnforcerStats(ctx); err == nil {
			snapshot.Stats = value
		}
	}
	if c.store != nil {
		if value, err := c.store.Events(ctx, 0, 100); err == nil {
			snapshot.Events = value
		}
	}
	if c.blocker != nil {
		if value, err := c.blocker.Banned(); err == nil {
			snapshot.Bans = value
		}
	}
	return snapshot
}

func collectSystem(ctx context.Context) SystemInfo {
	info := SystemInfo{OS: runtime.GOOS, Architecture: runtime.GOARCH, NFTables: "not installed", Conntrack: "inactive"}
	info.Hostname, _ = os.Hostname()
	if data, err := os.ReadFile("/proc/version"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 2 {
			info.Kernel = fields[2]
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if seconds, parseErr := strconv.ParseFloat(fields[0], 64); parseErr == nil {
				info.Uptime = formatUptime(time.Duration(seconds) * time.Second)
			}
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		info.NFTables = "available"
	}
	if _, err := os.Stat("/proc/net/nf_conntrack"); err == nil {
		info.Conntrack = "active"
	}
	// Inventory is bounded and metadata-only. It can fail on unsupported
	// platforms without making the dashboard unusable.
	if sockets, err := discovery.Inventory(discovery.PortOptions{ListeningOnly: true, Limit: 200}); err == nil {
		seen := make(map[uint16]struct{})
		for _, socket := range sockets {
			seen[socket.LocalPort] = struct{}{}
		}
		info.Ports = len(seen)
	}
	_ = ctx
	return info
}

func formatUptime(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	}
	return fmt.Sprintf("%dh %dm", hours, minutes)
}
