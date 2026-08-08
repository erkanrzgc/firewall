// Package guard implements fail2ban-style dynamic source blocking: it tails
// log sources, scores repeated offenders against per-rule thresholds, and
// enforces temporary bans through an owned nftables set with kernel timeout.
package guard

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Sources     []SourceConfig `yaml:"sources"`
	Rules       []RuleConfig   `yaml:"rules"`
	Whitelist   []string       `yaml:"whitelist"`
	BanDuration time.Duration  `yaml:"banDuration"`
}

type SourceConfig struct {
	Journald *bool  `yaml:"journald,omitempty"`
	File     string `yaml:"file,omitempty"`
}

type RuleConfig struct {
	Name      string        `yaml:"name"`
	Pattern   string        `yaml:"pattern"`
	Threshold int           `yaml:"threshold"`
	Window    time.Duration `yaml:"window"`
	Ban       time.Duration `yaml:"ban"`
}

func DefaultConfig() *Config {
	return &Config{
		Sources: []SourceConfig{
			{Journald: boolPtr(true)},
			{File: "/var/log/auth.log"},
		},
		Rules: []RuleConfig{
			{Name: "ssh-password", Pattern: `Failed password for .* from (?P<ip>[\d.:a-fA-F]+)`, Threshold: 5, Window: time.Minute},
			{Name: "ssh-invalid-user", Pattern: `Invalid user .* from (?P<ip>[\d.:a-fA-F]+)`, Threshold: 3, Window: time.Minute},
			{Name: "http-auth", Pattern: `(401 Unauthorized|authentication failure).* from (?P<ip>[\d.:a-fA-F]+)`, Threshold: 20, Window: 30 * time.Second},
		},
		BanDuration: 10 * time.Minute,
	}
}

func LoadConfig(path string) (*Config, error) {
	if path == "" {
		return DefaultConfig(), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var config Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("parse guard config: %w", err)
	}
	if len(config.Rules) == 0 {
		config.Rules = DefaultConfig().Rules
	}
	if config.BanDuration <= 0 {
		config.BanDuration = 10 * time.Minute
	}
	return &config, nil
}

type CompiledRule struct {
	Name      string
	Pattern   *regexp.Regexp
	IPIndex   int
	Threshold int
	Window    time.Duration
	Ban       time.Duration
}

func CompileRules(config *Config) ([]CompiledRule, error) {
	rules := make([]CompiledRule, 0, len(config.Rules))
	for _, rule := range config.Rules {
		if strings.TrimSpace(rule.Pattern) == "" {
			continue
		}
		pattern, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return nil, fmt.Errorf("compile pattern %q: %w", rule.Name, err)
		}
		ipIndex := pattern.SubexpIndex("ip")
		if ipIndex < 0 {
			return nil, fmt.Errorf("pattern %q must define a named group (?P<ip>...)", rule.Name)
		}
		threshold := rule.Threshold
		if threshold <= 0 {
			threshold = 5
		}
		window := rule.Window
		if window <= 0 {
			window = time.Minute
		}
		ban := rule.Ban
		if ban <= 0 {
			ban = config.BanDuration
		}
		rules = append(rules, CompiledRule{
			Name: rule.Name, Pattern: pattern, IPIndex: ipIndex,
			Threshold: threshold, Window: window, Ban: ban,
		})
	}
	return rules, nil
}

func boolPtr(value bool) *bool { return &value }
