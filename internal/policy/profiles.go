package policy

import "fmt"

func NewProfile(name Profile, policyName string) (*Policy, error) {
	p := &Policy{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata:   Metadata{Name: policyName},
		Spec: Spec{
			Mode:            ModeAudit,
			Profile:         name,
			DefaultInbound:  ActionDeny,
			DefaultOutbound: ActionAllow,
			Rules: []Rule{
				{ID: "allow-loopback-in", Precedence: 10, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyAny, Protocol: ProtocolAny, RemoteCIDRs: []string{"127.0.0.0/8", "::1/128"}},
				{ID: "allow-loopback-out", Precedence: 11, Direction: DirectionOutbound, Action: ActionAllow, Family: FamilyAny, Protocol: ProtocolAny, RemoteCIDRs: []string{"127.0.0.0/8", "::1/128"}},
				{ID: "allow-established-in", Precedence: 20, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyAny, Protocol: ProtocolAny, States: []string{"established", "related"}},
				{ID: "allow-established-out", Precedence: 21, Direction: DirectionOutbound, Action: ActionAllow, Family: FamilyAny, Protocol: ProtocolAny, States: []string{"established", "related"}},
				{ID: "allow-icmpv6-control-in", Precedence: 30, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyIPv6, Protocol: ProtocolICMPv6, ICMPTypes: []uint8{1, 2, 3, 4, 128, 129, 133, 134, 135, 136}},
				{ID: "allow-icmpv6-control-out", Precedence: 31, Direction: DirectionOutbound, Action: ActionAllow, Family: FamilyIPv6, Protocol: ProtocolICMPv6, ICMPTypes: []uint8{1, 2, 3, 4, 128, 129, 133, 134, 135, 136}},
			},
		},
	}
	switch name {
	case ProfileServer, ProfileWorkstation:
	case ProfileZeroTrust:
		p.Spec.DefaultOutbound = ActionDeny
	default:
		return nil, fmt.Errorf("unknown profile %q", name)
	}
	return p, nil
}
