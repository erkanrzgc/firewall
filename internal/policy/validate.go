package policy

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

type Violation struct {
	Path    string `json:"path" yaml:"path"`
	Code    string `json:"code" yaml:"code"`
	Message string `json:"message" yaml:"message"`
}

type ValidationError struct {
	Violations []Violation `json:"violations" yaml:"violations"`
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("policy validation failed with %d violation(s)", len(e.Violations))
}

var (
	namePattern  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$`)
	idPattern    = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,63}$`)
	ifacePattern = regexp.MustCompile(`^[a-zA-Z0-9_.:@-]{1,64}$`)
	sidPattern   = regexp.MustCompile(`^S-\d(?:-\d+)+$`)
)

func Validate(p *Policy, caps *Capabilities) error {
	var v []Violation
	add := func(path, code, message string) {
		v = append(v, Violation{Path: path, Code: code, Message: message})
	}
	if p == nil {
		add("$", "required", "policy is required")
		return &ValidationError{Violations: v}
	}
	if p.APIVersion != APIVersion {
		add("$.apiVersion", "unsupported", "must be "+APIVersion)
	}
	if p.Kind != Kind {
		add("$.kind", "unsupported", "must be "+Kind)
	}
	if !namePattern.MatchString(p.Metadata.Name) {
		add("$.metadata.name", "format", "must be a lowercase DNS-style name")
	}
	if len(p.Metadata.Description) > 1024 {
		add("$.metadata.description", "limit", "must be at most 1024 characters")
	}
	for key, value := range p.Metadata.Labels {
		if !idPattern.MatchString(key) {
			add("$.metadata.labels."+key, "format", "label keys must use lowercase rule-ID syntax")
		}
		if len(value) > 256 {
			add("$.metadata.labels."+key, "limit", "label values must be at most 256 characters")
		}
	}
	switch p.Spec.Mode {
	case ModeAudit, ModeAdditive, ModeAuthoritative:
	default:
		add("$.spec.mode", "enum", "must be audit, additive, or authoritative")
	}
	switch p.Spec.Profile {
	case ProfileServer, ProfileWorkstation, ProfileZeroTrust:
	default:
		add("$.spec.profile", "enum", "must be server, workstation, or zero-trust")
	}
	validateDefault := func(path string, action Action) {
		if action != ActionAllow && action != ActionDeny {
			add(path, "enum", "must be allow or deny")
		}
	}
	validateDefault("$.spec.defaultInbound", p.Spec.DefaultInbound)
	validateDefault("$.spec.defaultOutbound", p.Spec.DefaultOutbound)
	if p.Spec.Profile == ProfileZeroTrust && (p.Spec.DefaultInbound != ActionDeny || p.Spec.DefaultOutbound != ActionDeny) {
		add("$.spec", "profile_conflict", "zero-trust requires deny defaults in both directions")
	}

	platform := runtime.GOOS
	if caps != nil && caps.Platform != "" {
		platform = caps.Platform
		if !containsMode(caps.Modes, p.Spec.Mode) {
			add("$.spec.mode", "capability", fmt.Sprintf("mode %q is not supported by the active enforcer", p.Spec.Mode))
		}
	}
	validateRequirements(p.Spec.Requirements, caps, add)
	if len(p.Spec.Rules) > 10000 {
		add("$.spec.rules", "limit", "must contain at most 10000 rules")
	}

	ids := make(map[string]int)
	precedence := make(map[uint32]int)
	for i := range p.Spec.Rules {
		rulePath := fmt.Sprintf("$.spec.rules[%d]", i)
		r := &p.Spec.Rules[i]
		if !idPattern.MatchString(r.ID) {
			add(rulePath+".id", "format", "must match ^[a-z][a-z0-9_-]{2,63}$")
		}
		if prior, ok := ids[r.ID]; ok {
			add(rulePath+".id", "duplicate", fmt.Sprintf("duplicates rule %d", prior))
		}
		ids[r.ID] = i
		if r.Precedence == 0 {
			add(rulePath+".precedence", "range", "must be between 1 and 2147483647")
		} else if prior, ok := precedence[r.Precedence]; ok {
			add(rulePath+".precedence", "duplicate", fmt.Sprintf("duplicates rule %d", prior))
		}
		precedence[r.Precedence] = i
		if r.Precedence > 1<<31-1 {
			add(rulePath+".precedence", "range", "must be between 1 and 2147483647")
		}
		if r.Direction != DirectionInbound && r.Direction != DirectionOutbound {
			add(rulePath+".direction", "enum", "must be inbound or outbound")
		}
		switch r.Action {
		case ActionAllow, ActionDeny, ActionAudit:
		default:
			add(rulePath+".action", "enum", "must be allow, deny, or audit")
		}
		switch r.Family {
		case FamilyAny, FamilyIPv4, FamilyIPv6:
		default:
			add(rulePath+".family", "enum", "must be any, ipv4, or ipv6")
		}
		switch r.Protocol {
		case ProtocolAny, ProtocolTCP, ProtocolUDP, ProtocolICMP, ProtocolICMPv6:
		default:
			add(rulePath+".protocol", "enum", "must be any, tcp, udp, icmp, or icmpv6")
		}
		if r.Protocol == ProtocolICMP && r.Family == FamilyIPv6 {
			add(rulePath+".protocol", "family_conflict", "icmp cannot be used with ipv6; use icmpv6")
		}
		if r.Protocol == ProtocolICMPv6 && r.Family == FamilyIPv4 {
			add(rulePath+".protocol", "family_conflict", "icmpv6 cannot be used with ipv4")
		}
		if len(r.Ports) > 0 && r.Protocol != ProtocolTCP && r.Protocol != ProtocolUDP {
			add(rulePath+".ports", "protocol_conflict", "ports require tcp or udp")
		}
		for j, pr := range r.Ports {
			path := fmt.Sprintf("%s.ports[%d]", rulePath, j)
			to := pr.To
			if to == 0 {
				to = pr.From
			}
			if pr.From == 0 || to < pr.From {
				add(path, "range", "port range must be within 1..65535 and from <= to")
			}
		}
		seenPorts := make(map[string]int, len(r.Ports))
		for j, pr := range r.Ports {
			to := pr.To
			if to == 0 {
				to = pr.From
			}
			key := fmt.Sprintf("%d-%d", pr.From, to)
			if prior, ok := seenPorts[key]; ok {
				add(fmt.Sprintf("%s.ports[%d]", rulePath, j), "duplicate", fmt.Sprintf("duplicates item %d", prior))
			} else {
				seenPorts[key] = j
			}
		}
		validateCIDRs(rulePath+".remoteCIDRs", r.RemoteCIDRs, r.Family, add)
		validateCIDRs(rulePath+".localCIDRs", r.LocalCIDRs, r.Family, add)
		validateUniqueStrings(rulePath+".remoteCIDRs", r.RemoteCIDRs, add)
		validateUniqueStrings(rulePath+".localCIDRs", r.LocalCIDRs, add)
		validateUniqueStrings(rulePath+".interfaces", r.Interfaces, add)
		validateUniqueStrings(rulePath+".states", r.States, add)
		validateUniqueStrings(rulePath+".platforms", r.Platforms, add)
		for j, iface := range r.Interfaces {
			if !ifacePattern.MatchString(iface) {
				add(fmt.Sprintf("%s.interfaces[%d]", rulePath, j), "format", "invalid interface name")
			}
		}
		for j, state := range r.States {
			switch state {
			case "new", "established", "related", "invalid":
			default:
				add(fmt.Sprintf("%s.states[%d]", rulePath, j), "enum", "must be new, established, related, or invalid")
			}
		}
		if len(r.ICMPTypes) > 0 && r.Protocol != ProtocolICMP && r.Protocol != ProtocolICMPv6 {
			add(rulePath+".icmpTypes", "protocol_conflict", "ICMP types require icmp or icmpv6")
		}
		seenICMPTypes := make(map[uint8]int, len(r.ICMPTypes))
		for j, icmpType := range r.ICMPTypes {
			if prior, ok := seenICMPTypes[icmpType]; ok {
				add(fmt.Sprintf("%s.icmpTypes[%d]", rulePath, j), "duplicate", fmt.Sprintf("duplicates item %d", prior))
			} else {
				seenICMPTypes[icmpType] = j
			}
		}
		validatePlatforms(rulePath, r, platform, add)
		validateIdentity(rulePath, r, add)
		if r.Log.SamplePerMinute > 60000 {
			add(rulePath+".log.samplePerMinute", "limit", "must be at most 60000")
		}
		if len(r.Log.Prefix) > 32 {
			add(rulePath+".log.prefix", "limit", "must be at most 32 characters")
		}
		if r.RateLimit != nil {
			if r.RateLimit.Rate == 0 || r.RateLimit.Burst == 0 {
				add(rulePath+".rateLimit", "range", "rate and burst must be greater than zero")
			}
			if r.RateLimit.Unit != "second" && r.RateLimit.Unit != "minute" {
				add(rulePath+".rateLimit.unit", "enum", "must be second or minute")
			}
		}
	}
	if len(v) > 0 {
		sort.SliceStable(v, func(i, j int) bool {
			if v[i].Path == v[j].Path {
				return v[i].Code < v[j].Code
			}
			return v[i].Path < v[j].Path
		})
		return &ValidationError{Violations: v}
	}
	return nil
}

func validateCIDRs(path string, values []string, family Family, add func(string, string, string)) {
	for i, value := range values {
		prefix, err := netip.ParsePrefix(value)
		itemPath := fmt.Sprintf("%s[%d]", path, i)
		if err != nil {
			add(itemPath, "format", "must be an IPv4 or IPv6 CIDR")
			continue
		}
		if prefix != prefix.Masked() {
			add(itemPath, "canonical", "CIDR contains host bits; use "+prefix.Masked().String())
		}
		if family == FamilyIPv4 && !prefix.Addr().Is4() {
			add(itemPath, "family_conflict", "IPv6 CIDR cannot be used with ipv4")
		}
		if family == FamilyIPv6 && !prefix.Addr().Is6() {
			add(itemPath, "family_conflict", "IPv4 CIDR cannot be used with ipv6")
		}
	}
}

func validateRequirements(req Requirements, caps *Capabilities, add func(string, string, string)) {
	for i, p := range req.Platforms {
		if p != "linux" && p != "windows" {
			add(fmt.Sprintf("$.spec.requirements.platforms[%d]", i), "enum", "must be linux or windows")
		}
	}
	validateUniqueStrings("$.spec.requirements.platforms", req.Platforms, add)
	validateUniqueStrings("$.spec.requirements.capabilities", req.Capabilities, add)
	if caps == nil {
		return
	}
	if caps.Platform != "" && len(req.Platforms) > 0 && !containsString(req.Platforms, caps.Platform) {
		add("$.spec.requirements.platforms", "capability", "active platform is "+caps.Platform)
	}
	for i, feature := range req.Capabilities {
		if !caps.Features[feature] {
			add(fmt.Sprintf("$.spec.requirements.capabilities[%d]", i), "capability", "required capability is unavailable")
		}
	}
}

func validatePlatforms(path string, r *Rule, active string, add func(string, string, string)) {
	for j, p := range r.Platforms {
		if p != "linux" && p != "windows" {
			add(fmt.Sprintf("%s.platforms[%d]", path, j), "enum", "must be linux or windows")
		}
	}
	if r.Identity.Linux != nil && len(r.Platforms) > 0 && !containsString(r.Platforms, "linux") {
		add(path+".identity.linux", "platform_conflict", "Linux identity requires linux in rule platforms")
	}
	if r.Identity.Windows != nil && len(r.Platforms) > 0 && !containsString(r.Platforms, "windows") {
		add(path+".identity.windows", "platform_conflict", "Windows identity requires windows in rule platforms")
	}
	if len(r.Platforms) > 0 && !containsString(r.Platforms, active) {
		return
	}
	if r.Identity.Linux != nil && active == "windows" {
		add(path+".identity.linux", "capability", "Linux identity selector cannot be enforced on Windows")
	}
	if r.Identity.Windows != nil && active == "linux" {
		add(path+".identity.windows", "capability", "Windows identity selector cannot be enforced on Linux")
	}
}

func validateUniqueStrings(path string, values []string, add func(string, string, string)) {
	seen := make(map[string]int, len(values))
	for i, value := range values {
		if prior, ok := seen[value]; ok {
			add(fmt.Sprintf("%s[%d]", path, i), "duplicate", fmt.Sprintf("duplicates item %d", prior))
		} else {
			seen[value] = i
		}
	}
}

func validateIdentity(path string, r *Rule, add func(string, string, string)) {
	if r.Identity.Linux != nil && r.Identity.Windows != nil {
		add(path+".identity", "platform_ambiguous", "Linux and Windows identity selectors must be split into separate platform rules")
	}
	if li := r.Identity.Linux; li != nil {
		if li.CgroupV2 == "" && li.SystemdUnit == "" && li.Container == "" && li.Pod == "" && li.PodNamespace == "" {
			add(path+".identity.linux", "required", "at least one Linux identity selector is required")
		}
		if li.CgroupV2 != "" && (!filepath.IsAbs(li.CgroupV2) || strings.Contains(li.CgroupV2, "..")) {
			add(path+".identity.linux.cgroupV2", "format", "must be an absolute cgroup path without parent traversal")
		}
	}
	if wi := r.Identity.Windows; wi != nil {
		if wi.AppID == "" && wi.Executable == "" && wi.Publisher == "" && wi.UserSID == "" {
			add(path+".identity.windows", "required", "at least one Windows identity selector is required")
		}
		if wi.UserSID != "" && !sidPattern.MatchString(wi.UserSID) {
			add(path+".identity.windows.userSID", "format", "invalid Windows SID")
		}
	}
}

func containsMode(values []Mode, wanted Mode) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
