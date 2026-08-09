package enforcer

import (
	"strings"
	"testing"

	"github.com/erkanrzgc/firewall/internal/policy"
)

func TestRenderAuthoritative(t *testing.T) {
	p, err := policy.NewProfile(policy.ProfileServer, "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Mode = policy.ModeAuthoritative
	ruleset, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ruleset, "add table inet firewalld") {
		t.Fatalf("missing add table: %s", ruleset)
	}
	if !strings.Contains(ruleset, "flush table inet firewalld") {
		t.Fatalf("missing flush table: %s", ruleset)
	}
	if !strings.Contains(ruleset, "chain input") || !strings.Contains(ruleset, "chain output") {
		t.Fatalf("missing chains: %s", ruleset)
	}
	if !strings.Contains(ruleset, "policy drop") {
		t.Fatalf("authoritative default should drop: %s", ruleset)
	}
	if !strings.Contains(ruleset, `comment "allow-loopback-in"`) {
		t.Fatalf("missing rule comment: %s", ruleset)
	}
	if !strings.Contains(ruleset, `ip saddr 127.0.0.0/8`) {
		t.Fatalf("missing loopback source match: %s", ruleset)
	}
	if !strings.Contains(ruleset, "ct state established,related") {
		t.Fatalf("missing conntrack state match: %s", ruleset)
	}
}

func TestRenderAdditiveKeepsDefaultAccept(t *testing.T) {
	p, err := policy.NewProfile(policy.ProfileServer, "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Mode = policy.ModeAdditive
	ruleset, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ruleset, "policy drop") {
		t.Fatalf("additive mode must not drop by default: %s", ruleset)
	}
}

func TestRenderPortAndCIDRTranslation(t *testing.T) {
	p, err := policy.NewProfile(policy.ProfileWorkstation, "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Rules = []policy.Rule{
		{
			ID: "allow-https", Precedence: 100, Direction: policy.DirectionInbound,
			Action: policy.ActionAllow, Family: policy.FamilyIPv4, Protocol: policy.ProtocolTCP,
			RemoteCIDRs: []string{"10.0.0.0/8", "192.168.0.0/16"},
			Ports:       []policy.PortRange{{From: 443}},
		},
		{
			ID: "allow-multi-port", Precedence: 110, Direction: policy.DirectionInbound,
			Action: policy.ActionAllow, Family: policy.FamilyIPv4, Protocol: policy.ProtocolUDP,
			Ports: []policy.PortRange{{From: 53}, {From: 123}, {From: 5353, To: 5355}},
		},
		{
			ID: "deny-out", Precedence: 120, Direction: policy.DirectionOutbound,
			Action: policy.ActionDeny, Family: policy.FamilyAny, Protocol: policy.ProtocolTCP,
			RemoteCIDRs: []string{"203.0.113.0/24"},
			Ports:       []policy.PortRange{{From: 1, To: 1024}},
		},
	}
	ruleset, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`ip saddr { 10.0.0.0/8, 192.168.0.0/16 }`,
		"tcp dport 443",
		"udp dport { 53, 123, 5353-5355 }",
		`comment "deny-out"`,
		"ip daddr 203.0.113.0/24",
		"tcp sport 1-1024",
	} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("ruleset missing %q:\n%s", want, ruleset)
		}
	}
}

func TestRenderFamilyAnyMixedCIDR(t *testing.T) {
	p, err := policy.NewProfile(policy.ProfileWorkstation, "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Rules = []policy.Rule{
		{
			ID: "allow-mixed", Precedence: 10, Direction: policy.DirectionInbound,
			Action: policy.ActionAllow, Family: policy.FamilyAny, Protocol: policy.ProtocolTCP,
			RemoteCIDRs: []string{"10.0.0.0/8", "2001:db8::/32"},
			Ports:       []policy.PortRange{{From: 22}},
		},
	}
	ruleset, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ruleset, "ip saddr 10.0.0.0/8") {
		t.Errorf("missing ipv4 match: %s", ruleset)
	}
	if !strings.Contains(ruleset, "ip6 saddr 2001:db8::/32") {
		t.Errorf("missing ipv6 match: %s", ruleset)
	}
}

func TestRenderRateLimitAndLog(t *testing.T) {
	p, err := policy.NewProfile(policy.ProfileWorkstation, "test")
	if err != nil {
		t.Fatal(err)
	}
	sample := uint32(60)
	p.Spec.Rules = []policy.Rule{
		{
			ID: "audit-ssh", Precedence: 10, Direction: policy.DirectionInbound,
			Action: policy.ActionAudit, Family: policy.FamilyIPv4, Protocol: policy.ProtocolTCP,
			Ports:     []policy.PortRange{{From: 22}},
			Log:       policy.LogOptions{Enabled: true, Prefix: "ssh-in", SamplePerMinute: sample},
			RateLimit: &policy.RateLimit{Rate: 5, Burst: 10, Unit: "minute"},
		},
	}
	ruleset, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`log prefix "ssh-in"`,
		"limit rate 60/minute",
		"limit rate 5/minute burst 10",
		"tcp dport 22",
	} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("ruleset missing %q:\n%s", want, ruleset)
		}
	}
}

func TestRenderSkipsDisabledAndWindowsRules(t *testing.T) {
	p, err := policy.NewProfile(policy.ProfileWorkstation, "test")
	if err != nil {
		t.Fatal(err)
	}
	enabled := true
	disabled := false
	p.Spec.Rules = []policy.Rule{
		{
			ID: "disabled-rule", Precedence: 10, Direction: policy.DirectionInbound,
			Action: policy.ActionAllow, Family: policy.FamilyIPv4, Protocol: policy.ProtocolTCP,
			Enabled: &disabled, Ports: []policy.PortRange{{From: 22}},
		},
		{
			ID: "windows-only", Precedence: 20, Direction: policy.DirectionInbound,
			Action: policy.ActionAllow, Family: policy.FamilyIPv4, Protocol: policy.ProtocolTCP,
			Enabled: &enabled, Platforms: []string{"windows"}, Ports: []policy.PortRange{{From: 3389}},
		},
	}
	ruleset, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ruleset, "disabled-rule") {
		t.Errorf("disabled rule rendered: %s", ruleset)
	}
	if strings.Contains(ruleset, "windows-only") || strings.Contains(ruleset, "3389") {
		t.Errorf("windows-only rule rendered: %s", ruleset)
	}
}

func TestRenderICMPTypes(t *testing.T) {
	p, err := policy.NewProfile(policy.ProfileWorkstation, "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Rules = []policy.Rule{
		{
			ID: "icmpv6-control", Precedence: 10, Direction: policy.DirectionInbound,
			Action: policy.ActionAllow, Family: policy.FamilyIPv6, Protocol: policy.ProtocolICMPv6,
			ICMPTypes: []uint8{128, 129, 133},
		},
	}
	ruleset, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ruleset, "icmpv6 type { echo-request, echo-reply, router-solicitation }") {
		t.Errorf("unexpected icmpv6 rendering: %s", ruleset)
	}
}

func TestRenderRejectsNilPolicy(t *testing.T) {
	if _, err := Render(nil); err == nil {
		t.Fatal("expected error for nil policy")
	}
}

func TestParseRuleStats(t *testing.T) {
	input := `{"nftables":[{"metainfo":{"version":"1.0.9"}},{"chain":{"family":"inet","table":"firewalld","name":"input","handle":2,"rules":[{"rule":{"family":"inet","table":"firewalld","chain":"input","handle":3,"comment":"allow-loopback-in","expr":[{"counter":{"packets":42,"bytes":8400}},{"accept":null}]}}]}}]}`
	stats, err := parseRuleStats([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(stats))
	}
	if stats[0].RuleID != "allow-loopback-in" || stats[0].Packets != 42 || stats[0].Bytes != 8400 || stats[0].Chain != "input" {
		t.Fatalf("unexpected stats: %+v", stats[0])
	}
}

func TestParseRuleStatsIgnoresNonCounterRules(t *testing.T) {
	input := `{"nftables":[{"chain":{"name":"input","rules":[{"rule":{"handle":1}}]}}]}`
	stats, err := parseRuleStats([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 0 {
		t.Fatalf("expected 0 rules, got %d", len(stats))
	}
}

func TestParseRuleStatsInvalidJSON(t *testing.T) {
	if _, err := parseRuleStats([]byte("not json")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestNewSelectsBackend(t *testing.T) {
	if _, ok := New("nftables").(NFTables); !ok {
		t.Fatal("expected NFTables backend")
	}
	if _, ok := New("audit").(Audit); !ok {
		t.Fatal("expected Audit backend")
	}
	if _, ok := New("").(Audit); !ok {
		t.Fatal("expected Audit backend for empty name")
	}
}

func TestAuditCapabilities(t *testing.T) {
	caps := (Audit{}).Capabilities(t.Context())
	if caps.Enforcement != "audit" {
		t.Fatalf("unexpected enforcement: %s", caps.Enforcement)
	}
	if len(caps.Modes) != 1 || caps.Modes[0] != policy.ModeAudit {
		t.Fatalf("unexpected modes: %+v", caps.Modes)
	}
	if !caps.Features["tcp"] || !caps.Features["udp"] {
		t.Fatal("expected tcp/udp features")
	}
}

func TestNFTablesCapabilities(t *testing.T) {
	caps := (NFTables{}).Capabilities(t.Context())
	if caps.Enforcement != "nftables" {
		t.Fatalf("unexpected enforcement: %s", caps.Enforcement)
	}
	// Audit, additive, and authoritative must all be advertised.
	found := map[policy.Mode]bool{}
	for _, mode := range caps.Modes {
		found[mode] = true
	}
	if !found[policy.ModeAudit] || !found[policy.ModeAdditive] || !found[policy.ModeAuthoritative] {
		t.Fatalf("unexpected modes: %+v", caps.Modes)
	}
}
