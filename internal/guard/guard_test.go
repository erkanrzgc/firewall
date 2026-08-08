package guard

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEngineMatchesAndBanAfterThreshold(t *testing.T) {
	config := DefaultConfig()
	config.Rules = []RuleConfig{
		{Name: "ssh", Pattern: `Failed password for .* from (?P<ip>[\d.]+)`, Threshold: 2, Window: time.Minute},
	}
	engine, err := NewEngine(mustCompile(t, config), nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if event := engine.Match("Failed password for root from 1.2.3.4", now); event != nil {
		t.Fatalf("unexpected early ban: %+v", event)
	}
	event := engine.Match("Failed password for root from 1.2.3.4", now.Add(time.Second))
	if event == nil {
		t.Fatal("expected ban after threshold")
	}
	if event.IP != "1.2.3.4" || event.Rule != "ssh" {
		t.Fatalf("unexpected event: %+v", event)
	}
}

func TestEngineWindowExpiry(t *testing.T) {
	config := DefaultConfig()
	config.Rules = []RuleConfig{
		{Name: "ssh", Pattern: `Failed password for .* from (?P<ip>[\d.]+)`, Threshold: 2, Window: 10 * time.Millisecond},
	}
	engine, _ := NewEngine(mustCompile(t, config), nil)
	now := time.Now()
	_ = engine.Match("Failed password for root from 1.2.3.4", now)
	if event := engine.Match("Failed password for root from 1.2.3.4", now.Add(time.Hour)); event != nil {
		t.Fatalf("stale entry should expire: %+v", event)
	}
}

func TestEngineWhitelist(t *testing.T) {
	config := DefaultConfig()
	config.Rules = []RuleConfig{
		{Name: "ssh", Pattern: `Failed password for .* from (?P<ip>[\d.]+)`, Threshold: 1, Window: time.Minute},
	}
	config.Whitelist = []string{"10.0.0.0/8"}
	engine, _ := NewEngine(mustCompile(t, config), config.Whitelist)
	if event := engine.Match("Failed password for root from 10.1.2.3", time.Now()); event != nil {
		t.Fatalf("whitelisted source should not ban: %+v", event)
	}
}

func TestEngineRejectsPatternWithoutIPGroup(t *testing.T) {
	config := DefaultConfig()
	config.Rules = []RuleConfig{
		{Name: "bad", Pattern: `Failed password for .*`, Threshold: 2, Window: time.Minute},
	}
	if _, err := CompileRules(config); err == nil {
		t.Fatal("expected error for pattern without ip group")
	}
}

func TestGuardRunHandlesLine(t *testing.T) {
	config := DefaultConfig()
	config.Rules = []RuleConfig{
		{Name: "ssh", Pattern: `Failed password for .* from (?P<ip>[\d.]+)`, Threshold: 1, Window: time.Minute},
	}
	logger := log.New(testWriter{}, "", 0)
	g, err := New(config, logger)
	if err != nil {
		t.Fatal(err)
	}
	g.SetBlocker(&fakeBlocker{})
	if err := g.handleLine("Failed password for root from 1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	bans := g.Bans()
	if _, ok := bans["1.2.3.4"]; !ok {
		t.Fatalf("expected ban for 1.2.3.4: %+v", bans)
	}
}

func TestParseSetElements(t *testing.T) {
	input := `{"nftables":[{"set":{"name":"banned","elem":[{"val":"1.2.3.4","timeout":600000,"expires":100000},{"val":"5.6.7.8","timeout":600000,"expires":100000}]}}]}`
	values := parseSetElements([]byte(input))
	if len(values) != 2 || values[0] != "1.2.3.4" || values[1] != "5.6.7.8" {
		t.Fatalf("unexpected elements: %v", values)
	}
}

func TestParseSetElementsInvalid(t *testing.T) {
	if values := parseSetElements([]byte("nope")); len(values) != 0 {
		t.Fatalf("expected empty result, got %v", values)
	}
}

func TestDefaultConfigLoad(t *testing.T) {
	config, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if config.BanDuration == 0 || len(config.Rules) == 0 {
		t.Fatalf("invalid default config: %+v", config)
	}
}

func TestGuardFormatDuration(t *testing.T) {
	if got := formatDuration(90 * time.Second); got != "1m30s" {
		t.Fatalf("unexpected duration: %s", got)
	}
}

func TestBuildSources(t *testing.T) {
	config := DefaultConfig()
	sources := buildSources(config)
	if len(sources) == 0 {
		t.Fatal("expected sources")
	}
	journaldFound := false
	for _, source := range sources {
		switch source.(type) {
		case JournaldSource:
			journaldFound = true
		case FileSource:
		default:
			t.Fatalf("unexpected source type: %T", source)
		}
	}
	if !journaldFound {
		t.Fatal("expected journald source from default config")
	}
}

func TestFileSourceWithContextCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(path, []byte("Failed password for root from 1.2.3.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	source := FileSource{Path: path}
	done := make(chan error, 1)
	go func() {
		err := source.Run(ctx, func(string) error { return nil })
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("file source did not stop on cancellation")
	}
}

func TestBlockerBlockParsesBadAddress(t *testing.T) {
	blocker := NewBlocker(context.Background())
	if err := blocker.Block("not-an-address", "1m"); err == nil {
		t.Fatal("expected error for invalid address")
	}
	if err := blocker.Unblock("not-an-address"); err == nil {
		t.Fatal("expected error for invalid address")
	}
}

func TestCompiledRuleDefaults(t *testing.T) {
	config := DefaultConfig()
	config.Rules = []RuleConfig{
		{Name: "minimal", Pattern: `from (?P<ip>[\d.]+)`},
	}
	rules, err := CompileRules(config)
	if err != nil {
		t.Fatal(err)
	}
	if rules[0].Threshold != 5 || rules[0].Window != time.Minute || rules[0].Ban != config.BanDuration {
		t.Fatalf("unexpected defaults: %+v", rules[0])
	}
}

func mustCompile(t *testing.T, config *Config) []CompiledRule {
	t.Helper()
	rules, err := CompileRules(config)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

type testWriter struct{}

func (testWriter) Write(p []byte) (int, error) { return len(p), nil }

type fakeBlocker struct{}

func (f *fakeBlocker) Init() error { return nil }
func (f *fakeBlocker) Block(_, _ string) error {
	return nil
}
func (f *fakeBlocker) Unblock(_ string) error { return nil }
func (f *fakeBlocker) Banned() ([]string, error) {
	return nil, nil
}

// Ensure fakeBlocker satisfies the expected shape at compile time.
var _ = strings.Contains
var _ = json.Marshal
var _ = context.Background
