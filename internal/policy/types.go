// Package policy defines the versioned, platform-neutral firewall policy IR.
package policy

import "time"

const (
	APIVersion = "firewall.erkanrzgc.dev/v1"
	Kind       = "HostFirewallPolicy"
)

type Policy struct {
	APIVersion string   `json:"apiVersion" yaml:"apiVersion"`
	Kind       string   `json:"kind" yaml:"kind"`
	Metadata   Metadata `json:"metadata" yaml:"metadata"`
	Spec       Spec     `json:"spec" yaml:"spec"`
}

type Metadata struct {
	Name        string            `json:"name" yaml:"name"`
	Description string            `json:"description,omitempty" yaml:"description,omitempty"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
}

type Spec struct {
	Mode            Mode         `json:"mode" yaml:"mode"`
	Profile         Profile      `json:"profile" yaml:"profile"`
	DefaultInbound  Action       `json:"defaultInbound" yaml:"defaultInbound"`
	DefaultOutbound Action       `json:"defaultOutbound" yaml:"defaultOutbound"`
	Requirements    Requirements `json:"requirements,omitempty" yaml:"requirements,omitempty"`
	Rules           []Rule       `json:"rules,omitempty" yaml:"rules,omitempty"`
}

type Mode string

const (
	ModeAudit         Mode = "audit"
	ModeAdditive      Mode = "additive"
	ModeAuthoritative Mode = "authoritative"
)

type Profile string

const (
	ProfileServer      Profile = "server"
	ProfileWorkstation Profile = "workstation"
	ProfileZeroTrust   Profile = "zero-trust"
)

type Direction string

const (
	DirectionInbound  Direction = "inbound"
	DirectionOutbound Direction = "outbound"
)

type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
	ActionAudit Action = "audit"
)

type Family string

const (
	FamilyAny  Family = "any"
	FamilyIPv4 Family = "ipv4"
	FamilyIPv6 Family = "ipv6"
)

type Protocol string

const (
	ProtocolAny    Protocol = "any"
	ProtocolTCP    Protocol = "tcp"
	ProtocolUDP    Protocol = "udp"
	ProtocolICMP   Protocol = "icmp"
	ProtocolICMPv6 Protocol = "icmpv6"
)

type Rule struct {
	ID          string      `json:"id" yaml:"id"`
	Description string      `json:"description,omitempty" yaml:"description,omitempty"`
	Precedence  uint32      `json:"precedence" yaml:"precedence"`
	Enabled     *bool       `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Platforms   []string    `json:"platforms,omitempty" yaml:"platforms,omitempty"`
	Direction   Direction   `json:"direction" yaml:"direction"`
	Action      Action      `json:"action" yaml:"action"`
	Family      Family      `json:"family" yaml:"family"`
	Protocol    Protocol    `json:"protocol" yaml:"protocol"`
	RemoteCIDRs []string    `json:"remoteCIDRs,omitempty" yaml:"remoteCIDRs,omitempty"`
	LocalCIDRs  []string    `json:"localCIDRs,omitempty" yaml:"localCIDRs,omitempty"`
	Ports       []PortRange `json:"ports,omitempty" yaml:"ports,omitempty"`
	Interfaces  []string    `json:"interfaces,omitempty" yaml:"interfaces,omitempty"`
	States      []string    `json:"states,omitempty" yaml:"states,omitempty"`
	ICMPTypes   []uint8     `json:"icmpTypes,omitempty" yaml:"icmpTypes,omitempty"`
	Identity    Identity    `json:"identity,omitempty" yaml:"identity,omitempty"`
	Log         LogOptions  `json:"log,omitempty" yaml:"log,omitempty"`
	RateLimit   *RateLimit  `json:"rateLimit,omitempty" yaml:"rateLimit,omitempty"`
}

type PortRange struct {
	From uint16 `json:"from" yaml:"from"`
	To   uint16 `json:"to,omitempty" yaml:"to,omitempty"`
}

type Identity struct {
	Linux   *LinuxIdentity   `json:"linux,omitempty" yaml:"linux,omitempty"`
	Windows *WindowsIdentity `json:"windows,omitempty" yaml:"windows,omitempty"`
}

type LinuxIdentity struct {
	CgroupV2     string `json:"cgroupV2,omitempty" yaml:"cgroupV2,omitempty"`
	SystemdUnit  string `json:"systemdUnit,omitempty" yaml:"systemdUnit,omitempty"`
	Container    string `json:"container,omitempty" yaml:"container,omitempty"`
	PodNamespace string `json:"podNamespace,omitempty" yaml:"podNamespace,omitempty"`
	Pod          string `json:"pod,omitempty" yaml:"pod,omitempty"`
}

type WindowsIdentity struct {
	AppID      string `json:"appID,omitempty" yaml:"appID,omitempty"`
	Executable string `json:"executable,omitempty" yaml:"executable,omitempty"`
	Publisher  string `json:"publisher,omitempty" yaml:"publisher,omitempty"`
	UserSID    string `json:"userSID,omitempty" yaml:"userSID,omitempty"`
}

type Requirements struct {
	Platforms    []string `json:"platforms,omitempty" yaml:"platforms,omitempty"`
	Capabilities []string `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
}

type LogOptions struct {
	Enabled         bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Prefix          string `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	SamplePerMinute uint32 `json:"samplePerMinute,omitempty" yaml:"samplePerMinute,omitempty"`
}

type RateLimit struct {
	Rate  uint32 `json:"rate" yaml:"rate"`
	Burst uint32 `json:"burst" yaml:"burst"`
	Unit  string `json:"unit" yaml:"unit"`
}

type Capabilities struct {
	Platform     string            `json:"platform" yaml:"platform"`
	Architecture string            `json:"architecture" yaml:"architecture"`
	Enforcement  string            `json:"enforcement" yaml:"enforcement"`
	Modes        []Mode            `json:"modes" yaml:"modes"`
	Features     map[string]bool   `json:"features" yaml:"features"`
	Limits       map[string]uint64 `json:"limits" yaml:"limits"`
	DetectedAt   time.Time         `json:"detectedAt" yaml:"detectedAt"`
}

func (r Rule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}
