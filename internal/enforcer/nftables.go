package enforcer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/erkanrzgc/firewall/internal/policy"
)

var counterPattern = regexp.MustCompile(`counter packets \d+ bytes \d+`)

// parseRuleStats extracts per-rule counters from `nft -j list table` JSON.
func parseRuleStats(data []byte) ([]RuleStats, error) {
	var root struct {
		Nftables []struct {
			Chain *struct {
				Name  string `json:"name"`
				Rules []struct {
					Rule *struct {
						Handle  int64 `json:"handle"`
						Comment *string
						Expr    []struct {
							Counter *struct {
								Packets *uint64
								Bytes   *uint64
							}
						}
					} `json:"rule"`
				} `json:"rules"`
			} `json:"chain"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse nftables JSON: %w", err)
	}
	var stats []RuleStats
	for _, item := range root.Nftables {
		if item.Chain == nil {
			continue
		}
		for _, wrapped := range item.Chain.Rules {
			rule := wrapped.Rule
			if rule == nil || rule.Comment == nil {
				continue
			}
			var packets, bytes uint64
			for _, expr := range rule.Expr {
				if expr.Counter != nil {
					if expr.Counter.Packets != nil {
						packets = *expr.Counter.Packets
					}
					if expr.Counter.Bytes != nil {
						bytes = *expr.Counter.Bytes
					}
				}
			}
			stats = append(stats, RuleStats{
				Chain:   item.Chain.Name,
				RuleID:  *rule.Comment,
				Comment: *rule.Comment,
				Packets: packets,
				Bytes:   bytes,
			})
		}
	}
	return stats, nil
}

// NFTables enforces policies through the nftables kernel subsystem using the
// nft CLI with atomic batch files. It owns a dedicated inet table and only
// ever manages chains within that table, leaving foreign rulesets intact.
type NFTables struct{}

func (NFTables) Capabilities(context.Context) policy.Capabilities {
	base := (Audit{}).Capabilities(context.Background())
	hasNFT := commandExists("nft")
	base.Enforcement = "nftables"
	base.Modes = []policy.Mode{policy.ModeAudit, policy.ModeAdditive, policy.ModeAuthoritative}
	base.Features["nftables"] = hasNFT
	base.Features["kernel_enforcement"] = hasNFT
	base.Features["nftables_detected"] = hasNFT
	base.Features["conntrack"] = fileExists("/proc/net/nf_conntrack")
	return base
}

func (NFTables) Apply(ctx context.Context, p *policy.Policy) error {
	ruleset, err := Render(p)
	if err != nil {
		return err
	}
	return applyRuleset(ctx, ruleset)
}

func (NFTables) Health(ctx context.Context) error {
	command := exec.CommandContext(ctx, "nft", "list", "table", tableFamily, tableName)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nftables health check: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

// Simulate renders the policy and validates the ruleset with nft in check
// mode (-c), which parses without touching kernel state.
func (NFTables) Simulate(ctx context.Context, p *policy.Policy) error {
	ruleset, err := Render(p)
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, "nft", "-c", "-f", "-")
	command.Stdin = strings.NewReader(ruleset)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nftables simulation: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

// Hash fingerprints the owned nftables table. Live packet counters are
// stripped before hashing so transient traffic does not produce false drift.
func (NFTables) Hash(ctx context.Context) (string, error) {
	command := exec.CommandContext(ctx, "nft", "list", "table", tableFamily, tableName)
	output, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nftables fingerprint: %w: %s", err, strings.TrimSpace(string(output)))
	}
	normalized := counterPattern.ReplaceAllString(string(output), "counter")
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:]), nil
}

// Stats parses packet/byte counters from the owned nftables table.
func (NFTables) Stats(ctx context.Context) ([]RuleStats, error) {
	command := exec.CommandContext(ctx, "nft", "-j", "list", "table", tableFamily, tableName)
	output, err := command.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nftables stats: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return parseRuleStats(output)
}

// applyRuleset feeds the rendered ruleset to nft via stdin. A single -f batch
// is transactional: if any rule fails, the kernel applies none of them.
func applyRuleset(ctx context.Context, ruleset string) error {
	command := exec.CommandContext(ctx, "nft", "-f", "-")
	command.Stdin = strings.NewReader(ruleset)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nftables apply: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

// New returns the enforcer for the given backend name. The empty string and
// "audit" select the audit backend; "nftables" selects kernel enforcement.
func New(name string) Enforcer {
	switch name {
	case "nftables":
		return NFTables{}
	default:
		return Audit{}
	}
}
