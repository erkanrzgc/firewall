package policy

import (
	"strings"
	"testing"
)

func TestParseValidateCanonicalDeterministic(t *testing.T) {
	input := `
apiVersion: firewall.erkanrzgc.dev/v1
kind: HostFirewallPolicy
metadata:
  name: test-host
  labels:
    zone: edge
    owner: ops
spec:
  mode: audit
  profile: server
  defaultInbound: deny
  defaultOutbound: allow
  rules:
    - id: allow-https
      precedence: 100
      direction: inbound
      action: allow
      family: ipv4
      protocol: tcp
      remoteCIDRs: [10.1.0.0/16, 10.0.0.0/8]
      ports:
        - from: 443
`
	p, err := Parse([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(p, nil); err != nil {
		t.Fatal(err)
	}
	first, firstHash, err := Canonical(p)
	if err != nil {
		t.Fatal(err)
	}
	second, secondHash, err := Canonical(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) || firstHash != secondHash {
		t.Fatal("canonical output is not deterministic")
	}
}

func TestRejectsUnknownAndNonCanonicalCIDR(t *testing.T) {
	_, err := Parse([]byte(`
apiVersion: firewall.erkanrzgc.dev/v1
kind: HostFirewallPolicy
metadata: {name: test}
spec:
  mode: audit
  profile: server
  defaultInbound: deny
  defaultOutbound: allow
  surprise: true
`))
	if err == nil || !strings.Contains(err.Error(), "field surprise not found") {
		t.Fatalf("expected unknown field error, got %v", err)
	}

	p, err := Parse([]byte(`
apiVersion: firewall.erkanrzgc.dev/v1
kind: HostFirewallPolicy
metadata: {name: test}
spec:
  mode: audit
  profile: server
  defaultInbound: deny
  defaultOutbound: allow
  rules:
    - id: deny-net
      precedence: 10
      direction: inbound
      action: deny
      family: ipv4
      protocol: tcp
      remoteCIDRs: [10.0.0.1/8]
`))
	if err != nil {
		t.Fatal(err)
	}
	err = Validate(p, nil)
	if err == nil {
		t.Fatal("expected validation error")
	}
	validation := err.(*ValidationError)
	found := false
	for _, violation := range validation.Violations {
		if strings.Contains(violation.Message, "10.0.0.0/8") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected canonical CIDR violation, got %v", err)
	}
}

func TestShadowWarning(t *testing.T) {
	p, err := NewProfile(ProfileServer, "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Rules = append(p.Spec.Rules,
		Rule{ID: "deny-all-tcp", Precedence: 100, Direction: DirectionInbound, Action: ActionDeny, Family: FamilyAny, Protocol: ProtocolTCP},
		Rule{ID: "allow-ssh", Precedence: 110, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyAny, Protocol: ProtocolTCP, Ports: []PortRange{{From: 22}}},
	)
	warnings := ShadowWarnings(p)
	found := false
	for _, warning := range warnings {
		if warning.RuleID == "allow-ssh" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected shadow warning")
	}
}

func TestSupernetShadowWarning(t *testing.T) {
	p, err := NewProfile(ProfileServer, "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Rules = []Rule{
		{ID: "deny-corp", Precedence: 100, Direction: DirectionInbound, Action: ActionDeny, Family: FamilyIPv4, Protocol: ProtocolTCP, RemoteCIDRs: []string{"10.0.0.0/8"}},
		{ID: "allow-team", Precedence: 110, Direction: DirectionInbound, Action: ActionAllow, Family: FamilyIPv4, Protocol: ProtocolTCP, RemoteCIDRs: []string{"10.20.0.0/16"}},
	}
	warnings := ShadowWarnings(p)
	if len(warnings) != 1 || warnings[0].RuleID != "allow-team" {
		t.Fatalf("expected supernet shadow warning, got %+v", warnings)
	}
}

func FuzzParseNeverPanics(f *testing.F) {
	f.Add([]byte(`{"apiVersion":"firewall.erkanrzgc.dev/v1","kind":"HostFirewallPolicy"}`))
	f.Add([]byte("not: [valid"))
	f.Fuzz(func(t *testing.T, input []byte) {
		p, err := Parse(input)
		if err == nil {
			_ = Validate(p, nil)
			_, _, _ = Canonical(p)
		}
	})
}
