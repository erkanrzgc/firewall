package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
)

type Plan struct {
	FromHash string       `json:"fromHash,omitempty" yaml:"fromHash,omitempty"`
	ToHash   string       `json:"toHash" yaml:"toHash"`
	Added    []RuleChange `json:"added,omitempty" yaml:"added,omitempty"`
	Changed  []RuleChange `json:"changed,omitempty" yaml:"changed,omitempty"`
	Removed  []RuleChange `json:"removed,omitempty" yaml:"removed,omitempty"`
	Warnings []Warning    `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

type RuleChange struct {
	ID         string `json:"id" yaml:"id"`
	Precedence uint32 `json:"precedence" yaml:"precedence"`
	Summary    string `json:"summary" yaml:"summary"`
}

type Warning struct {
	Code    string `json:"code" yaml:"code"`
	RuleID  string `json:"ruleID,omitempty" yaml:"ruleID,omitempty"`
	Message string `json:"message" yaml:"message"`
}

func BuildPlan(current, desired *Policy) (Plan, error) {
	var result Plan
	if current != nil {
		_, result.FromHash, _ = Canonical(current)
	}
	_, hash, err := Canonical(desired)
	if err != nil {
		return result, err
	}
	result.ToHash = hash
	oldRules := map[string]Rule{}
	if current != nil {
		for _, r := range current.Spec.Rules {
			oldRules[r.ID] = r
		}
	}
	newRules := map[string]Rule{}
	for _, r := range desired.Spec.Rules {
		newRules[r.ID] = r
		if old, ok := oldRules[r.ID]; !ok {
			result.Added = append(result.Added, ruleChange(r, "new rule"))
		} else if !rulesEqual(old, r) {
			result.Changed = append(result.Changed, ruleChange(r, "rule definition changed"))
		}
	}
	for id, r := range oldRules {
		if _, ok := newRules[id]; !ok {
			result.Removed = append(result.Removed, ruleChange(r, "rule removed"))
		}
	}
	if current != nil {
		if current.Spec.DefaultInbound != desired.Spec.DefaultInbound {
			result.Warnings = append(result.Warnings, Warning{Code: "default_changed", Message: fmt.Sprintf("default inbound changes from %s to %s", current.Spec.DefaultInbound, desired.Spec.DefaultInbound)})
		}
		if current.Spec.DefaultOutbound != desired.Spec.DefaultOutbound {
			result.Warnings = append(result.Warnings, Warning{Code: "default_changed", Message: fmt.Sprintf("default outbound changes from %s to %s", current.Spec.DefaultOutbound, desired.Spec.DefaultOutbound)})
		}
	}
	result.Warnings = append(result.Warnings, ShadowWarnings(desired)...)
	sortChanges(result.Added)
	sortChanges(result.Changed)
	sortChanges(result.Removed)
	return result, nil
}

func ShadowWarnings(p *Policy) []Warning {
	rules := append([]Rule(nil), p.Spec.Rules...)
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Precedence < rules[j].Precedence })
	var warnings []Warning
	for later := 1; later < len(rules); later++ {
		if !rules[later].IsEnabled() {
			continue
		}
		for earlier := 0; earlier < later; earlier++ {
			if !rules[earlier].IsEnabled() || rules[earlier].Action == ActionAudit {
				continue
			}
			if subsumes(rules[earlier], rules[later]) {
				warnings = append(warnings, Warning{
					Code:    "shadowed_rule",
					RuleID:  rules[later].ID,
					Message: fmt.Sprintf("rule %q is unreachable because %q at precedence %d matches first", rules[later].ID, rules[earlier].ID, rules[earlier].Precedence),
				})
				break
			}
		}
	}
	return warnings
}

func subsumes(a, b Rule) bool {
	if a.Direction != b.Direction {
		return false
	}
	if !scalarSubsumes(string(a.Family), string(b.Family), "any") ||
		!scalarSubsumes(string(a.Protocol), string(b.Protocol), "any") {
		return false
	}
	if !stringSetSubsumes(a.Platforms, b.Platforms) ||
		!cidrSetSubsumes(a.RemoteCIDRs, b.RemoteCIDRs) ||
		!cidrSetSubsumes(a.LocalCIDRs, b.LocalCIDRs) ||
		!stringSetSubsumes(a.Interfaces, b.Interfaces) ||
		!stringSetSubsumes(a.States, b.States) ||
		!portSetSubsumes(a.Ports, b.Ports) ||
		!uint8SetSubsumes(a.ICMPTypes, b.ICMPTypes) ||
		a.RateLimit != nil {
		return false
	}
	return reflect.DeepEqual(a.Identity, b.Identity) || (a.Identity.Linux == nil && a.Identity.Windows == nil)
}

func cidrSetSubsumes(a, b []string) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	for _, wantedValue := range b {
		wanted, err := netip.ParsePrefix(wantedValue)
		if err != nil {
			return false
		}
		covered := false
		for _, candidateValue := range a {
			candidate, err := netip.ParsePrefix(candidateValue)
			if err == nil && candidate.Addr().BitLen() == wanted.Addr().BitLen() &&
				candidate.Bits() <= wanted.Bits() && candidate.Contains(wanted.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func uint8SetSubsumes(a, b []uint8) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	set := make(map[uint8]struct{}, len(a))
	for _, value := range a {
		set[value] = struct{}{}
	}
	for _, value := range b {
		if _, ok := set[value]; !ok {
			return false
		}
	}
	return true
}

func scalarSubsumes(a, b, wildcard string) bool { return a == wildcard || a == b }

func stringSetSubsumes(a, b []string) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(a))
	for _, value := range a {
		set[value] = struct{}{}
	}
	for _, value := range b {
		if _, ok := set[value]; !ok {
			return false
		}
	}
	return true
}

func portSetSubsumes(a, b []PortRange) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	for _, wanted := range b {
		wantedTo := wanted.To
		if wantedTo == 0 {
			wantedTo = wanted.From
		}
		covered := false
		for _, candidate := range a {
			candidateTo := candidate.To
			if candidateTo == 0 {
				candidateTo = candidate.From
			}
			if candidate.From <= wanted.From && candidateTo >= wantedTo {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func rulesEqual(a, b Rule) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return string(left) == string(right)
}

func ruleChange(r Rule, summary string) RuleChange {
	return RuleChange{ID: r.ID, Precedence: r.Precedence, Summary: summary}
}

func sortChanges(changes []RuleChange) {
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Precedence == changes[j].Precedence {
			return changes[i].ID < changes[j].ID
		}
		return changes[i].Precedence < changes[j].Precedence
	})
}
