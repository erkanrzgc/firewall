package guard

import (
	"net/netip"
	"sync"
	"time"
)

// Engine tracks offenders per compiled rule and reports when a threshold is
// crossed within the configured window.
type Engine struct {
	mu        sync.Mutex
	rules     []CompiledRule
	whitelist []netip.Prefix
	offenders map[string][]time.Time
}

func NewEngine(rules []CompiledRule, whitelist []string) (*Engine, error) {
	engine := &Engine{
		rules:     rules,
		offenders: make(map[string][]time.Time),
	}
	for _, value := range whitelist {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			// Allow a bare address as a full-length prefix.
			address, addrErr := netip.ParseAddr(value)
			if addrErr != nil {
				return nil, addrErr
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		engine.whitelist = append(engine.whitelist, prefix.Masked())
	}
	return engine, nil
}

// BanEvent describes a source that crossed a threshold and should be blocked.
type BanEvent struct {
	Rule     string
	IP       string
	Duration time.Duration
}

// Match evaluates one log line. It returns a BanEvent when a rule threshold is
// crossed. Returns nil when the line matches no rule or the source is whitelisted.
func (e *Engine) Match(line string, now time.Time) *BanEvent {
	for _, rule := range e.rules {
		match := rule.Pattern.FindStringSubmatch(line)
		if match == nil || rule.IPIndex >= len(match) {
			continue
		}
		raw := match[rule.IPIndex]
		address, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		if e.isWhitelisted(address) {
			return nil
		}
		key := rule.Name + "\x00" + address.String()
		e.mu.Lock()
		entries := append(e.offenders[key], now)
		cutoff := now.Add(-rule.Window)
		kept := entries[:0]
		for _, entry := range entries {
			if entry.After(cutoff) {
				kept = append(kept, entry)
			}
		}
		e.offenders[key] = kept
		e.mu.Unlock()
		if len(kept) >= rule.Threshold {
			e.clear(key)
			return &BanEvent{Rule: rule.Name, IP: address.String(), Duration: rule.Ban}
		}
		return nil
	}
	return nil
}

func (e *Engine) clear(key string) {
	e.mu.Lock()
	delete(e.offenders, key)
	e.mu.Unlock()
}

func (e *Engine) isWhitelisted(address netip.Addr) bool {
	for _, prefix := range e.whitelist {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
