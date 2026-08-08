package enforcer

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/erkanrzgc/firewall/internal/policy"
)

const (
	tableFamily      = "inet"
	tableName        = "firewalld"
	ownershipComment = "firewall.erkanrzgc.dev/v1"
)

var (
	icmpv4TypeNames = map[uint8]string{
		0:  "echo-reply",
		3:  "destination-unreachable",
		4:  "source-quench",
		5:  "redirect",
		8:  "echo-request",
		11: "time-exceeded",
		12: "parameter-problem",
		13: "timestamp-request",
		14: "timestamp-reply",
		15: "info-request",
		16: "info-reply",
		17: "address-mask-request",
		18: "address-mask-reply",
	}
	icmpv6TypeNames = map[uint8]string{
		1:   "destination-unreachable",
		2:   "packet-too-big",
		3:   "time-exceeded",
		4:   "parameter-problem",
		128: "echo-request",
		129: "echo-reply",
		130: "multicast-listener-query",
		131: "multicast-listener-report",
		132: "multicast-listener-done",
		133: "router-solicitation",
		134: "router-advertisement",
		135: "neighbor-solicitation",
		136: "neighbor-advertisement",
		137: "redirect",
	}
)

// Render converts a typed policy into a single atomic nftables batch script.
// The ruleset is idempotent: "add table" tolerates an existing table, "flush
// table" resets owned state, and the full chain definitions rebuild it.
func Render(p *policy.Policy) (string, error) {
	if p == nil {
		return "", fmt.Errorf("policy is required")
	}
	authoritative := p.Spec.Mode == policy.ModeAuthoritative
	var b strings.Builder
	fmt.Fprintf(&b, "add table %s %s\n", tableFamily, tableName)
	fmt.Fprintf(&b, "flush table %s %s\n", tableFamily, tableName)
	fmt.Fprintf(&b, "table %s %s {\n", tableFamily, tableName)
	if err := renderChain(&b, "input", "input", chainVerdict(authoritative, p.Spec.DefaultInbound), p.Spec.Rules, policy.DirectionInbound); err != nil {
		return "", err
	}
	if err := renderChain(&b, "output", "output", chainVerdict(authoritative, p.Spec.DefaultOutbound), p.Spec.Rules, policy.DirectionOutbound); err != nil {
		return "", err
	}
	b.WriteString("}\n")
	return b.String(), nil
}

func chainVerdict(authoritative bool, action policy.Action) string {
	if authoritative {
		return verdict(action)
	}
	return "accept"
}

func verdict(action policy.Action) string {
	if action == policy.ActionDeny {
		return "drop"
	}
	return "accept"
}

func renderChain(b *strings.Builder, name, hook, chainVerdict string, rules []policy.Rule, direction policy.Direction) error {
	fmt.Fprintf(b, "    chain %s {\n", name)
	fmt.Fprintf(b, "        type filter hook %s priority filter; policy %s;\n", hook, chainVerdict)
	fmt.Fprintf(b, "        comment %q\n", ownershipComment)
	for _, r := range rulesInDirection(rules, direction) {
		lines, err := renderRule(r)
		if err != nil {
			return err
		}
		for _, line := range lines {
			fmt.Fprintf(b, "        %s\n", line)
		}
	}
	b.WriteString("    }\n")
	return nil
}

func rulesInDirection(rules []policy.Rule, direction policy.Direction) []policy.Rule {
	var out []policy.Rule
	for _, r := range rules {
		if !r.IsEnabled() {
			continue
		}
		if len(r.Platforms) > 0 && !containsString(r.Platforms, "linux") {
			continue
		}
		if r.Direction != direction {
			continue
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Precedence < out[j].Precedence })
	return out
}

func renderRule(r policy.Rule) ([]string, error) {
	families := ruleFamilies(r)
	lines := make([]string, 0, len(families))
	for _, family := range families {
		line, err := renderRuleForFamily(r, family)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	return lines, nil
}

// ruleFamilies splits a family-agnostic rule into concrete families when its
// CIDRs span both address families; nftables cannot AND ip and ip6 matches in
// a single rule.
func ruleFamilies(r policy.Rule) []policy.Family {
	if r.Family != policy.FamilyAny {
		return []policy.Family{r.Family}
	}
	cidrs := make([]string, 0, len(r.RemoteCIDRs)+len(r.LocalCIDRs))
	cidrs = append(cidrs, r.RemoteCIDRs...)
	cidrs = append(cidrs, r.LocalCIDRs...)
	var v4, v6 bool
	for _, value := range cidrs {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			continue
		}
		if prefix.Addr().Is4() {
			v4 = true
		} else {
			v6 = true
		}
	}
	switch {
	case v4 && v6:
		return []policy.Family{policy.FamilyIPv4, policy.FamilyIPv6}
	case v4:
		return []policy.Family{policy.FamilyIPv4}
	case v6:
		return []policy.Family{policy.FamilyIPv6}
	default:
		return []policy.Family{policy.FamilyAny}
	}
}

func renderRuleForFamily(r policy.Rule, family policy.Family) (string, error) {
	var expr []string
	if len(r.Interfaces) > 0 {
		expr = append(expr, interfaceExpr(r, r.Interfaces))
	}
	if len(r.States) > 0 {
		expr = append(expr, "ct state "+strings.Join(r.States, ","))
	}
	if len(r.RemoteCIDRs) > 0 {
		if value := cidrExpr(family, directionKey(r.Direction, "saddr", "daddr"), r.RemoteCIDRs); value != "" {
			expr = append(expr, value)
		}
	}
	if len(r.LocalCIDRs) > 0 {
		if value := cidrExpr(family, directionKey(r.Direction, "daddr", "saddr"), r.LocalCIDRs); value != "" {
			expr = append(expr, value)
		}
	}
	if len(r.Ports) > 0 {
		value, err := portExpr(r)
		if err != nil {
			return "", err
		}
		expr = append(expr, value)
	}
	if len(r.ICMPTypes) > 0 && (r.Protocol == policy.ProtocolICMP || r.Protocol == policy.ProtocolICMPv6) {
		expr = append(expr, icmpTypeExpr(r))
	}
	if r.RateLimit != nil {
		expr = append(expr, limitExpr(*r.RateLimit))
	}
	if r.Log.Enabled {
		expr = append(expr, logExpr(r))
	}
	expr = append(expr, "counter")
	expr = append(expr, actionExpr(r))
	line := strings.Join(expr, " ")
	if r.ID != "" {
		line += ` comment "` + r.ID + `"`
	}
	return line, nil
}

func directionKey(direction policy.Direction, inbound, outbound string) string {
	if direction == policy.DirectionInbound {
		return inbound
	}
	return outbound
}

func cidrExpr(family policy.Family, key string, cidrs []string) string {
	var selected []string
	for _, value := range cidrs {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			continue
		}
		switch family {
		case policy.FamilyIPv4:
			if !prefix.Addr().Is4() {
				continue
			}
		case policy.FamilyIPv6:
			if !prefix.Addr().Is6() {
				continue
			}
		}
		selected = append(selected, prefix.Masked().String())
	}
	if len(selected) == 0 {
		return ""
	}
	sort.Strings(selected)
	prefix := "ip"
	if family == policy.FamilyIPv6 {
		prefix = "ip6"
	}
	key = prefix + " " + key
	if len(selected) == 1 {
		return key + " " + selected[0]
	}
	return key + " { " + strings.Join(selected, ", ") + " }"
}

func interfaceExpr(r policy.Rule, interfaces []string) string {
	key := "iifname"
	if r.Direction == policy.DirectionOutbound {
		key = "oifname"
	}
	quoted := make([]string, 0, len(interfaces))
	for _, name := range interfaces {
		quoted = append(quoted, strconv.Quote(name))
	}
	if len(quoted) == 1 {
		return key + " " + quoted[0]
	}
	return key + " { " + strings.Join(quoted, ", ") + " }"
}

func portExpr(r policy.Rule) (string, error) {
	key := "dport"
	if r.Direction == policy.DirectionOutbound {
		key = "sport"
	}
	var proto string
	switch r.Protocol {
	case policy.ProtocolTCP:
		proto = "tcp"
	case policy.ProtocolUDP:
		proto = "udp"
	default:
		return "", fmt.Errorf("rule %q: ports require tcp or udp", r.ID)
	}
	parts := make([]string, 0, len(r.Ports))
	for _, pr := range r.Ports {
		to := pr.To
		if to == 0 {
			to = pr.From
		}
		if pr.From == to {
			parts = append(parts, strconv.Itoa(int(pr.From)))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", pr.From, to))
		}
	}
	value := proto + " " + key + " "
	if len(parts) == 1 {
		return value + parts[0], nil
	}
	return value + "{ " + strings.Join(parts, ", ") + " }", nil
}

func icmpTypeExpr(r policy.Rule) string {
	base := "icmp"
	names := icmpv4TypeNames
	if r.Protocol == policy.ProtocolICMPv6 {
		base = "icmpv6"
		names = icmpv6TypeNames
	}
	values := make([]string, 0, len(r.ICMPTypes))
	for _, t := range r.ICMPTypes {
		if name, ok := names[t]; ok {
			values = append(values, name)
		} else {
			values = append(values, strconv.Itoa(int(t)))
		}
	}
	base += " type "
	if len(values) == 1 {
		return base + values[0]
	}
	return base + "{ " + strings.Join(values, ", ") + " }"
}

func limitExpr(rl policy.RateLimit) string {
	return fmt.Sprintf("limit rate %d/%s burst %d", rl.Rate, rl.Unit, rl.Burst)
}

func logExpr(r policy.Rule) string {
	prefix := r.Log.Prefix
	if prefix == "" {
		prefix = "fw:"
	}
	var b strings.Builder
	b.WriteString("log prefix ")
	b.WriteString(strconv.Quote(prefix))
	if r.Log.SamplePerMinute > 0 {
		fmt.Fprintf(&b, " limit rate %d/minute", r.Log.SamplePerMinute)
	}
	return b.String()
}

func actionExpr(r policy.Rule) string {
	if r.Action == policy.ActionDeny {
		return "drop"
	}
	return "accept"
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
