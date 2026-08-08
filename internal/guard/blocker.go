package guard

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// NFTablesBlocker applies and removes dynamic source bans through nftables sets.
type NFTablesBlocker struct {
	ctx context.Context
}

func NewBlocker(ctx context.Context) *NFTablesBlocker {
	return &NFTablesBlocker{ctx: ctx}
}

const guardRuleset = `add table inet firewalld-guard
flush table inet firewalld-guard
table inet firewalld-guard {
    set banned {
        type ipv4_addr
        flags dynamic
    }
    set banned6 {
        type ipv6_addr
        flags dynamic
    }
    chain input {
        type filter hook input priority filter; policy accept;
        ip saddr @banned counter drop
        ip6 saddr @banned6 counter drop
    }
    chain output {
        type filter hook output priority filter; policy accept;
        ip daddr @banned counter drop
        ip6 daddr @banned6 counter drop
    }
}`

// Init creates the guard table idempotently.
func (b *NFTablesBlocker) Init() error {
	command := exec.CommandContext(b.ctx, "nft", "-f", "-")
	command.Stdin = strings.NewReader(guardRuleset)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("initialize guard table: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

// Block adds the address to the banned set with a kernel-managed timeout.
func (b *NFTablesBlocker) Block(address, duration string) error {
	prefix, err := netip.ParsePrefix(address)
	if err != nil {
		return err
	}
	set := "banned"
	if prefix.Addr().Is6() {
		set = "banned6"
	}
	command := exec.CommandContext(b.ctx, "nft", "add", "element", "inet", "firewalld-guard", set, "{"+prefix.String()+"}", "timeout", duration)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("block %s: %w: %s", address, err, strings.TrimSpace(string(output)))
	}
	return nil
}

// Unblock removes the address from the banned sets.
func (b *NFTablesBlocker) Unblock(address string) error {
	prefix, err := netip.ParsePrefix(address)
	if err != nil {
		return err
	}
	for _, set := range []string{"banned", "banned6"} {
		command := exec.CommandContext(b.ctx, "nft", "delete", "element", "inet", "firewalld-guard", set, "{"+prefix.String()+"}")
		// Ignore "element not found" errors and only fail on other issues.
		if output, err := command.CombinedOutput(); err != nil && !strings.Contains(string(output), "does not exist") && !strings.Contains(string(output), "No such") {
			return fmt.Errorf("unblock %s: %w: %s", address, err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

// Banned lists addresses currently present in the banned sets.
func (b *NFTablesBlocker) Banned() ([]string, error) {
	var result []string
	for _, set := range []string{"banned", "banned6"} {
		command := exec.CommandContext(b.ctx, "nft", "-j", "list", "set", "inet", "firewalld-guard", set)
		output, err := command.CombinedOutput()
		if err != nil {
			// The set may not exist if Init was never called.
			continue
		}
		parsed := parseSetElements(output)
		result = append(result, parsed...)
	}
	return result, nil
}
