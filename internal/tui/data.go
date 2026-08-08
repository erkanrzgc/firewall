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

// Snapshot is the immutable data collected for one render cycle.
type Snapshot struct {
	Status     store.Status
	Events     []store.Event
	Stats      []enforcer.RuleStats
	Bans       []string
	Time       time.Time
	Capability string
	System     SystemInfo
}

// SystemInfo is lightweight, always-available host information shown so the
// dashboard is useful even before any policy is applied.
type SystemInfo struct {
	Hostname     string
	OS           string
	Architecture string
	Kernel       string
	Uptime       string
	NFTables     string
	Conntrack    string
	Ports        int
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
	snapshot.System = collectSystem()
	return snapshot
}

// collectSystem gathers host facts that never require root. Failures degrade
// to "n/a" so the dashboard always renders.
func collectSystem() SystemInfo {
	info := SystemInfo{
		OS:           runtime.GOOS,
		Architecture: runtime.GOARCH,
	}
	if hostname, err := os.Hostname(); err == nil {
		info.Hostname = hostname
	}
	if data, err := os.ReadFile("/proc/version"); err == nil {
		parts := strings.Fields(string(data))
		if len(parts) >= 3 {
			info.Kernel = parts[2]
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 1 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil {
				info.Uptime = formatUptime(time.Duration(seconds) * time.Second)
			}
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		info.NFTables = "available"
	} else {
		info.NFTables = "not installed"
	}
	if _, err := os.Stat("/proc/net/nf_conntrack"); err == nil {
		info.Conntrack = "active"
	} else {
		info.Conntrack = "inactive"
	}
	if sockets, err := inventoryPorts(); err == nil {
		info.Ports = len(sockets)
	}
	return info
}

func inventoryPorts() ([]string, error) {
	sockets, err := discovery.Inventory(discovery.PortOptions{ListeningOnly: true, Limit: 200})
	if err != nil {
		return nil, err
	}
	seen := make(map[uint16]struct{})
	var ports []string
	for _, socket := range sockets {
		if _, ok := seen[socket.LocalPort]; ok {
			continue
		}
		seen[socket.LocalPort] = struct{}{}
		ports = append(ports, strconv.Itoa(int(socket.LocalPort)))
	}
	return ports, nil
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
