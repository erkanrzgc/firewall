package policy

import (
	"testing"
)

func TestBuildPlanAddedChangedRemoved(t *testing.T) {
	current, err := NewProfile(ProfileServer, "test")
	if err != nil {
		t.Fatal(err)
	}
	current.Spec.Rules = []Rule{
		{ID: "keep", Precedence: 10, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyIPv4, Protocol: ProtocolTCP, Ports: []PortRange{{From: 80}}},
		{ID: "remove", Precedence: 20, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyIPv4, Protocol: ProtocolTCP, Ports: []PortRange{{From: 443}}},
	}
	desired := *current
	desired.Spec.Rules = []Rule{
		{ID: "keep", Precedence: 10, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyIPv4, Protocol: ProtocolTCP, Ports: []PortRange{{From: 80}}},
		{ID: "change", Precedence: 30, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyIPv4, Protocol: ProtocolTCP, Ports: []PortRange{{From: 8080}}},
	}
	plan, err := BuildPlan(current, &desired)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Added) != 1 || plan.Added[0].ID != "change" {
		t.Fatalf("unexpected added: %+v", plan.Added)
	}
	if len(plan.Removed) != 1 || plan.Removed[0].ID != "remove" {
		t.Fatalf("unexpected removed: %+v", plan.Removed)
	}
	if len(plan.Changed) != 0 {
		t.Fatalf("unexpected changed: %+v", plan.Changed)
	}
	if plan.FromHash == "" || plan.ToHash == "" {
		t.Fatalf("missing hashes: %+v", plan)
	}
}

func TestBuildPlanChangedDetectsSameIDDifferentRule(t *testing.T) {
	current := &Policy{APIVersion: APIVersion, Kind: Kind, Metadata: Metadata{Name: "test"},
		Spec: Spec{Mode: ModeAudit, Profile: ProfileServer, DefaultInbound: ActionDeny, DefaultOutbound: ActionAllow,
			Rules: []Rule{{ID: "web", Precedence: 10, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyIPv4, Protocol: ProtocolTCP, Ports: []PortRange{{From: 80}}}}}}
	desired := *current
	desired.Spec.Rules = make([]Rule, len(current.Spec.Rules))
	copy(desired.Spec.Rules, current.Spec.Rules)
	desired.Spec.Rules[0].Ports = []PortRange{{From: 8080}}
	plan, err := BuildPlan(current, &desired)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Changed) != 1 || plan.Changed[0].ID != "web" {
		t.Fatalf("expected change to web, got: %+v", plan.Changed)
	}
}

func TestBuildPlanWarnsOnDefaultChange(t *testing.T) {
	current := &Policy{APIVersion: APIVersion, Kind: Kind, Metadata: Metadata{Name: "test"},
		Spec: Spec{Mode: ModeAudit, Profile: ProfileServer, DefaultInbound: ActionAllow, DefaultOutbound: ActionAllow}}
	desired := *current
	desired.Spec.DefaultInbound = ActionDeny
	plan, err := BuildPlan(current, &desired)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Warnings) == 0 {
		t.Fatal("expected default-changed warning")
	}
	found := false
	for _, w := range plan.Warnings {
		if w.Code == "default_changed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing default_changed warning: %+v", plan.Warnings)
	}
}

func TestSubsumesFunctions(t *testing.T) {
	cases := []struct {
		name string
		a, b Rule
		want bool
	}{
		{
			name: "identical rules",
			a:    Rule{Direction: DirectionInbound, Family: FamilyIPv4, Protocol: ProtocolTCP, Ports: []PortRange{{From: 80}}},
			b:    Rule{Direction: DirectionInbound, Family: FamilyIPv4, Protocol: ProtocolTCP, Ports: []PortRange{{From: 80}}},
			want: true,
		},
		{
			name: "broader CIDR subsumes narrower",
			a:    Rule{Direction: DirectionInbound, Family: FamilyIPv4, Protocol: ProtocolTCP, RemoteCIDRs: []string{"10.0.0.0/8"}},
			b:    Rule{Direction: DirectionInbound, Family: FamilyIPv4, Protocol: ProtocolTCP, RemoteCIDRs: []string{"10.1.0.0/16"}},
			want: true,
		},
		{
			name: "narrower CIDR does not subsume broader",
			a:    Rule{Direction: DirectionInbound, Family: FamilyIPv4, Protocol: ProtocolTCP, RemoteCIDRs: []string{"10.1.0.0/16"}},
			b:    Rule{Direction: DirectionInbound, Family: FamilyIPv4, Protocol: ProtocolTCP, RemoteCIDRs: []string{"10.0.0.0/8"}},
			want: false,
		},
		{
			name: "port range covers",
			a:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolTCP, Ports: []PortRange{{From: 1, To: 1024}}},
			b:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolTCP, Ports: []PortRange{{From: 80}}},
			want: true,
		},
		{
			name: "port range does not cover",
			a:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolTCP, Ports: []PortRange{{From: 80}}},
			b:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolTCP, Ports: []PortRange{{From: 1, To: 1024}}},
			want: false,
		},
		{
			name: "empty ports means all, subsumes specific",
			a:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolTCP},
			b:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolTCP, Ports: []PortRange{{From: 22}}},
			want: true,
		},
		{
			name: "state set covers",
			a:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolAny, States: []string{"new", "established"}},
			b:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolAny, States: []string{"established"}},
			want: true,
		},
		{
			name: "different direction never subsumes",
			a:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolAny},
			b:    Rule{Direction: DirectionOutbound, Family: FamilyAny, Protocol: ProtocolAny},
			want: false,
		},
		{
			name: "wildcard family subsumes specific",
			a:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolAny},
			b:    Rule{Direction: DirectionInbound, Family: FamilyIPv4, Protocol: ProtocolTCP},
			want: true,
		},
		{
			name: "rate limited rule does not subsume",
			a:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolAny, RateLimit: &RateLimit{Rate: 5, Burst: 10, Unit: "second"}},
			b:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolAny},
			want: false,
		},
		{
			name: "interface mismatch does not subsume",
			a:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolAny, Interfaces: []string{"eth0"}},
			b:    Rule{Direction: DirectionInbound, Family: FamilyAny, Protocol: ProtocolAny, Interfaces: []string{"eth1"}},
			want: false,
		},
		{
			name: "icmp types covered",
			a:    Rule{Direction: DirectionInbound, Family: FamilyIPv4, Protocol: ProtocolICMP, ICMPTypes: []uint8{8}},
			b:    Rule{Direction: DirectionInbound, Family: FamilyIPv4, Protocol: ProtocolICMP, ICMPTypes: []uint8{8}},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := subsumes(tc.a, tc.b); got != tc.want {
				t.Errorf("subsumes(%+v, %+v) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestShadowWarningsDisabledRules(t *testing.T) {
	p := &Policy{APIVersion: APIVersion, Kind: Kind, Metadata: Metadata{Name: "test"},
		Spec: Spec{Mode: ModeAudit, Profile: ProfileServer, DefaultInbound: ActionDeny, DefaultOutbound: ActionAllow}}
	disabled := false
	p.Spec.Rules = []Rule{
		{ID: "deny-all", Precedence: 10, Direction: DirectionInbound, Action: ActionDeny, Family: FamilyAny, Protocol: ProtocolAny},
		{ID: "disabled-allow", Precedence: 20, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyAny, Protocol: ProtocolAny, Enabled: &disabled},
		{ID: "audit-observer", Precedence: 30, Direction: DirectionInbound, Action: ActionAudit, Family: FamilyAny, Protocol: ProtocolAny},
	}
	warnings := ShadowWarnings(p)
	for _, w := range warnings {
		if w.RuleID == "disabled-allow" {
			t.Errorf("disabled rule should not produce shadow warning: %+v", warnings)
		}
	}
}

func TestCanonicalNormalizesEnabledPointer(t *testing.T) {
	base := &Policy{APIVersion: APIVersion, Kind: Kind, Metadata: Metadata{Name: "test"},
		Spec: Spec{Mode: ModeAudit, Profile: ProfileServer, DefaultInbound: ActionDeny, DefaultOutbound: ActionAllow,
			Rules: []Rule{{ID: "web", Precedence: 10, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyAny, Protocol: ProtocolTCP}}}}
	withNil := *base
	enabled := true
	withEnabled := *base
	withEnabled.Spec.Rules[0].Enabled = &enabled
	_, h1, _ := Canonical(base)
	_, h2, _ := Canonical(&withEnabled)
	if h1 != h2 {
		t.Errorf("explicit enabled=true should canonicalize identically to nil: %s vs %s", h1, h2)
	}
	_ = withNil
}
