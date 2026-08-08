// Package enforcer exposes typed policy operations to platform backends.
package enforcer

import (
	"context"
	"fmt"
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
	// Hash returns a stable digest of the currently enforced kernel state, or
	// an empty string when the backend has no kernel state to fingerprint.
	Hash(context.Context) (string, error)
	// Stats returns per-rule packet/byte counters when the backend tracks them.
	Stats(context.Context) ([]RuleStats, error)
	// Simulate validates that the policy renders to a syntactically correct
	// kernel ruleset without applying it. The audit backend cannot simulate.
	Simulate(context.Context, *policy.Policy) error
}

type RuleStats struct {
	Chain   string `json:"chain" yaml:"chain"`
	RuleID  string `json:"ruleID,omitempty" yaml:"ruleID,omitempty"`
	Comment string `json:"comment,omitempty" yaml:"comment,omitempty"`
	Packets uint64 `json:"packets" yaml:"packets"`
	Bytes   uint64 `json:"bytes" yaml:"bytes"`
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

// Hash returns empty for the audit backend because it never writes kernel
// state; there is no enforced ruleset to fingerprint.
func (Audit) Hash(context.Context) (string, error) { return "", nil }

// Stats returns no counters for the audit backend.
func (Audit) Stats(context.Context) ([]RuleStats, error) { return nil, nil }

// Simulate is unsupported for the audit backend.
func (Audit) Simulate(context.Context, *policy.Policy) error {
	return fmt.Errorf("simulation requires a kernel enforcer")
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
