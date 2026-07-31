// Package enforcer exposes typed policy operations to platform backends.
package enforcer

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/erkanrzgc/firewall/internal/policy"
)

type Enforcer interface {
	Capabilities(context.Context) policy.Capabilities
	Apply(context.Context, *policy.Policy) error
	Health(context.Context) error
}

// Audit records policy state without changing kernel firewall state. Installations
// intentionally start with this backend until a native enforcer is configured.
type Audit struct{}

func (Audit) Capabilities(context.Context) policy.Capabilities {
	features := map[string]bool{
		"tcp":                true,
		"udp":                true,
		"icmp":               true,
		"ipv6":               true,
		"packet_metadata":    runtime.GOOS == "linux",
		"port_inventory":     runtime.GOOS == "linux",
		"connect_scan":       true,
		"nftables":           false,
		"nftables_detected":  commandExists("nft"),
		"cgroup_v2_identity": false,
		"cgroup_v2_detected": fileExists("/sys/fs/cgroup/cgroup.controllers"),
		"wfp":                false,
		"wfp_platform":       runtime.GOOS == "windows",
		"xdp":                false,
		"bpffs_detected":     fileExists("/sys/fs/bpf"),
		"kernel_enforcement": false,
	}
	return policy.Capabilities{
		Platform:     runtime.GOOS,
		Architecture: runtime.GOARCH,
		Enforcement:  "audit",
		Modes:        []policy.Mode{policy.ModeAudit},
		Features:     features,
		Limits: map[string]uint64{
			"maxPolicyBytes": 4 << 20,
			"maxRules":       10000,
			"maxEventBytes":  64 << 10,
		},
		DetectedAt: time.Now().UTC(),
	}
}

func (Audit) Apply(context.Context, *policy.Policy) error { return nil }
func (Audit) Health(context.Context) error                { return nil }

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
