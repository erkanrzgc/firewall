package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sort"
)

func Canonical(p *Policy) ([]byte, string, error) {
	copyPolicy := clone(p)
	normalize(&copyPolicy)
	data, err := json.Marshal(copyPolicy)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func clone(p *Policy) Policy {
	data, _ := json.Marshal(p)
	var result Policy
	_ = json.Unmarshal(data, &result)
	return result
}

func normalize(p *Policy) {
	if p.Metadata.Labels == nil {
		p.Metadata.Labels = map[string]string{}
	}
	sort.Strings(p.Spec.Requirements.Platforms)
	sort.Strings(p.Spec.Requirements.Capabilities)
	for i := range p.Spec.Rules {
		r := &p.Spec.Rules[i]
		sort.Strings(r.Platforms)
		r.RemoteCIDRs = normalizeCIDRs(r.RemoteCIDRs)
		r.LocalCIDRs = normalizeCIDRs(r.LocalCIDRs)
		sort.Strings(r.Interfaces)
		sort.Strings(r.States)
		sort.Slice(r.ICMPTypes, func(i, j int) bool { return r.ICMPTypes[i] < r.ICMPTypes[j] })
		for j := range r.Ports {
			if r.Ports[j].To == 0 {
				r.Ports[j].To = r.Ports[j].From
			}
		}
		sort.Slice(r.Ports, func(i, j int) bool {
			if r.Ports[i].From == r.Ports[j].From {
				return r.Ports[i].To < r.Ports[j].To
			}
			return r.Ports[i].From < r.Ports[j].From
		})
	}
	sort.SliceStable(p.Spec.Rules, func(i, j int) bool {
		if p.Spec.Rules[i].Precedence == p.Spec.Rules[j].Precedence {
			return p.Spec.Rules[i].ID < p.Spec.Rules[j].ID
		}
		return p.Spec.Rules[i].Precedence < p.Spec.Rules[j].Precedence
	})
}

func normalizeCIDRs(values []string) []string {
	result := append([]string(nil), values...)
	for i, value := range result {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			result[i] = prefix.Masked().String()
		}
	}
	sort.Strings(result)
	return result
}
