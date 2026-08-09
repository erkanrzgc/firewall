// Package cli implements the stable command-line interface.
package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/erkanrzgc/firewall/internal/discovery"
	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/guard"
	"github.com/erkanrzgc/firewall/internal/logging"
	"github.com/erkanrzgc/firewall/internal/policy"
	"github.com/erkanrzgc/firewall/internal/service"
	"github.com/erkanrzgc/firewall/internal/store"
	"github.com/erkanrzgc/firewall/internal/tui"
	"gopkg.in/yaml.v3"
)

const (
	ExitOK           = 0
	ExitInvalidInput = 2
	ExitValidation   = 3
	ExitConflict     = 4
	ExitUnavailable  = 5
	ExitPermission   = 6
	ExitInternal     = 10
	ExitInterrupted  = 130
)

const Version = "0.1.0-dev"

type CLI struct {
	stdin    io.Reader
	stdout   io.Writer
	stderr   io.Writer
	format   string
	state    string
	enforcer string

	menuTerminal menuTerminal
	menuRunner   childRunner
}

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return RunIO(ctx, args, os.Stdin, stdout, stderr)
}

// RunIO is the fully injected entry point used by interactive frontends and
// tests. Run retains the stable public signature and supplies os.Stdin.
func RunIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	c := &CLI{stdin: stdin, stdout: stdout, stderr: stderr, format: "table", state: defaultStatePath(), enforcer: "audit"}
	c.ensureInteractiveDefaults()
	remaining, err := c.globalFlags(args)
	if err != nil {
		return c.fail(ExitInvalidInput, err)
	}
	if len(remaining) == 0 {
		if !c.hasDashboardTerminal() {
			c.usage()
			return ExitInvalidInput
		}
		return c.dashboard(ctx)
	}
	switch remaining[0] {
	case "dashboard":
		return c.dashboard(ctx)
	case "menu":
		return c.runMenu(ctx)
	case "version":
		return c.write(map[string]string{"version": Version}, "version\t"+Version)
	case "doctor":
		return c.doctor(ctx)
	case "status":
		return c.status(ctx)
	case "capabilities":
		return c.capabilities(ctx)
	case "policy":
		return c.policy(ctx, remaining[1:])
	case "events":
		return c.events(ctx, remaining[1:])
	case "stats":
		return c.stats(ctx, remaining[1:])
	case "guard":
		return c.guard(ctx, remaining[1:])
	case "backup":
		return c.backup(ctx, remaining[1:])
	case "restore":
		return c.restore(ctx, remaining[1:])
	case "inspect":
		return c.inspect(ctx, remaining[1:])
	case "scan":
		return c.scan(ctx, remaining[1:])
	case "ui":
		return c.ui(ctx, remaining[1:])
	case "help", "-h", "--help":
		c.usage()
		return ExitOK
	default:
		return c.fail(ExitInvalidInput, fmt.Errorf("unknown command %q", remaining[0]))
	}
}

func (c *CLI) ensureInteractiveDefaults() {
	if c.stdin == nil {
		c.stdin = os.Stdin
	}
	if c.menuTerminal == nil {
		c.menuTerminal = systemMenuTerminal{}
	}
	if c.menuRunner == nil {
		c.menuRunner = execChildRunner{}
	}
}

func (c *CLI) hasTerminalInput() bool {
	c.ensureInteractiveDefaults()
	fd, ok := descriptor(c.stdin)
	return ok && c.menuTerminal.IsTerminal(fd)
}

func (c *CLI) hasDashboardTerminal() bool {
	if !c.hasTerminalInput() {
		return false
	}
	fd, ok := descriptor(c.stdout)
	return ok && c.menuTerminal.IsTerminal(fd)
}

func (c *CLI) dashboard(ctx context.Context) int {
	if !c.hasDashboardTerminal() {
		return c.fail(ExitInvalidInput, fmt.Errorf("dashboard requires a terminal"))
	}
	err := tui.Run(ctx, tui.Options{State: c.state, Enforcer: c.enforcer, Input: c.stdin, Output: c.stdout})
	if err != nil {
		return c.errorCode(err)
	}
	return ExitOK
}

func (c *CLI) globalFlags(args []string) ([]string, error) {
	for len(args) > 0 {
		value := args[0]
		if value == "--" {
			return args[1:], nil
		}
		if !strings.HasPrefix(value, "--") {
			break
		}
		switch {
		case value == "--output" && len(args) > 1:
			c.format, args = args[1], args[2:]
		case strings.HasPrefix(value, "--output="):
			c.format, args = strings.TrimPrefix(value, "--output="), args[1:]
		case value == "--state" && len(args) > 1:
			c.state, args = args[1], args[2:]
		case strings.HasPrefix(value, "--state="):
			c.state, args = strings.TrimPrefix(value, "--state="), args[1:]
		case value == "--enforcer" && len(args) > 1:
			c.enforcer, args = args[1], args[2:]
		case strings.HasPrefix(value, "--enforcer="):
			c.enforcer, args = strings.TrimPrefix(value, "--enforcer="), args[1:]
		default:
			return nil, fmt.Errorf("unknown or incomplete global flag %q", value)
		}
	}
	switch c.format {
	case "table", "json", "yaml":
	default:
		return nil, fmt.Errorf("output must be table, json, or yaml")
	}
	switch c.enforcer {
	case "audit", "nftables":
	default:
		return nil, fmt.Errorf("enforcer must be audit or nftables")
	}
	return args, nil
}

func (c *CLI) doctor(ctx context.Context) int {
	type check struct {
		Name    string `json:"name" yaml:"name"`
		OK      bool   `json:"ok" yaml:"ok"`
		Details string `json:"details" yaml:"details"`
	}
	checks := []check{
		{Name: "platform", OK: runtime.GOOS == "linux" || runtime.GOOS == "windows", Details: runtime.GOOS + "/" + runtime.GOARCH},
		{Name: "audit backend", OK: true, Details: "available"},
	}
	if runtime.GOOS == "linux" {
		_, nftErr := exec.LookPath("nft")
		_, cgroupErr := os.Stat("/sys/fs/cgroup/cgroup.controllers")
		checks = append(checks,
			check{Name: "nftables", OK: nftErr == nil, Details: detail(nftErr, "nft found")},
			check{Name: "cgroup v2", OK: cgroupErr == nil, Details: detail(cgroupErr, "unified hierarchy detected")},
		)
	}
	s, err := c.openStore()
	checks = append(checks, check{Name: "state store", OK: err == nil, Details: detail(err, c.state)})
	if err == nil {
		_ = s.Close()
	}
	failed := false
	for _, item := range checks {
		if !item.OK {
			failed = true
		}
	}
	lines := []string{"CHECK\tOK\tDETAILS"}
	for _, item := range checks {
		lines = append(lines, fmt.Sprintf("%s\t%t\t%s", item.Name, item.OK, item.Details))
	}
	code := c.write(checks, strings.Join(lines, "\n"))
	if code == ExitOK && failed {
		return ExitUnavailable
	}
	_ = ctx
	return code
}

func (c *CLI) capabilities(ctx context.Context) int {
	caps := enforcer.New(c.enforcer).Capabilities(ctx)
	lines := []string{
		"FIELD\tVALUE",
		"platform\t" + caps.Platform,
		"architecture\t" + caps.Architecture,
		"enforcement\t" + caps.Enforcement,
	}
	for _, mode := range caps.Modes {
		lines = append(lines, "mode\t"+string(mode))
	}
	names := make([]string, 0, len(caps.Features))
	for name := range caps.Features {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		lines = append(lines, fmt.Sprintf("feature.%s\t%t", name, caps.Features[name]))
	}
	return c.write(caps, strings.Join(lines, "\n"))
}

func (c *CLI) status(ctx context.Context) int {
	s, err := c.openStore()
	if err != nil {
		return c.errorCode(err)
	}
	defer s.Close()
	if _, err := s.ReconcileExpired(ctx); err != nil {
		return c.errorCode(err)
	}
	status, err := s.Status(ctx)
	if err != nil {
		return c.errorCode(err)
	}
	human := fmt.Sprintf("FIELD\tVALUE\nactive revision\t%d\nlast known good\t%d\npending confirmation\t%t",
		status.ActiveRevision, status.LastKnownGoodRevision, status.PendingConfirmation)
	if status.ConfirmationBy != nil {
		human += "\nconfirmation by\t" + status.ConfirmationBy.Format(time.RFC3339)
	}
	return c.write(status, human)
}

func (c *CLI) policy(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.fail(ExitInvalidInput, fmt.Errorf("policy subcommand is required"))
	}
	switch args[0] {
	case "init":
		return c.policyInit(args[1:])
	case "validate":
		if len(args) != 2 {
			return c.fail(ExitInvalidInput, fmt.Errorf("usage: policy validate FILE"))
		}
		p, err := loadPolicy(args[1])
		if err != nil {
			return c.errorCode(err)
		}
		caps := enforcer.New(c.enforcer).Capabilities(ctx)
		if err := policy.Validate(p, &caps); err != nil {
			return c.errorCode(err)
		}
		_, hash, _ := policy.Canonical(p)
		return c.write(map[string]any{"valid": true, "hash": hash, "warnings": policy.ShadowWarnings(p)}, "valid\ttrue\nhash\t"+hash)
	case "plan":
		if len(args) != 2 {
			return c.fail(ExitInvalidInput, fmt.Errorf("usage: policy plan FILE"))
		}
		return c.policyPlan(ctx, args[1])
	case "simulate":
		if len(args) != 2 {
			return c.fail(ExitInvalidInput, fmt.Errorf("usage: policy simulate FILE"))
		}
		return c.policySimulate(ctx, args[1])
	case "apply":
		return c.policyApply(ctx, args[1:])
	case "confirm":
		if len(args) != 2 {
			return c.fail(ExitInvalidInput, fmt.Errorf("usage: policy confirm TOKEN"))
		}
		return c.policyConfirm(ctx, args[1])
	case "rollback":
		return c.policyRollback(ctx, args[1:])
	case "drift":
		return c.policyDrift(ctx)
	case "export":
		return c.policyExport(ctx, args[1:])
	default:
		return c.fail(ExitInvalidInput, fmt.Errorf("unknown policy subcommand %q", args[0]))
	}
}

func (c *CLI) policyInit(args []string) int {
	flags := flag.NewFlagSet("policy init", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	profile := flags.String("profile", "workstation", "server, workstation, or zero-trust")
	name := flags.String("name", "local-host", "policy name")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	p, err := policy.NewProfile(policy.Profile(*profile), *name)
	if err != nil {
		return c.errorCode(err)
	}
	if err := policy.Validate(p, nil); err != nil {
		return c.errorCode(err)
	}
	data, err := yaml.Marshal(p)
	if err != nil {
		return c.errorCode(err)
	}
	_, _ = c.stdout.Write(data)
	return ExitOK
}

func (c *CLI) policyPlan(ctx context.Context, file string) int {
	p, err := loadPolicy(file)
	if err != nil {
		return c.errorCode(err)
	}
	s, err := c.openStore()
	if err != nil {
		return c.errorCode(err)
	}
	defer s.Close()
	svc := service.New(s, enforcer.New(c.enforcer))
	plan, err := svc.Plan(ctx, p)
	if err != nil {
		return c.errorCode(err)
	}
	lines := []string{"CHANGE\tRULE\tPRECEDENCE"}
	for _, change := range plan.Added {
		lines = append(lines, fmt.Sprintf("add\t%s\t%d", change.ID, change.Precedence))
	}
	for _, change := range plan.Changed {
		lines = append(lines, fmt.Sprintf("change\t%s\t%d", change.ID, change.Precedence))
	}
	for _, change := range plan.Removed {
		lines = append(lines, fmt.Sprintf("remove\t%s\t%d", change.ID, change.Precedence))
	}
	for _, warning := range plan.Warnings {
		lines = append(lines, fmt.Sprintf("warning\t%s\t-", warning.Message))
	}
	if len(lines) == 1 {
		lines = append(lines, "none\t-\t-")
	}
	human := strings.Join(lines, "\n")
	return c.write(plan, human)
}

func (c *CLI) policySimulate(ctx context.Context, file string) int {
	p, err := loadPolicy(file)
	if err != nil {
		return c.errorCode(err)
	}
	svc := service.New(nil, enforcer.New(c.enforcer))
	if err := svc.Simulate(ctx, p); err != nil {
		return c.errorCode(err)
	}
	return c.write(map[string]any{"simulated": true, "enforcer": c.enforcer}, "simulated\ttrue")
}

func (c *CLI) policyApply(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("policy apply", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	expected := flags.Int64("expected-revision", -1, "active revision required for compare-and-swap")
	key := flags.String("idempotency-key", "", "retry-safe request key")
	timeout := flags.Duration("confirm-timeout", 120*time.Second, "automatic rollback deadline")
	autoConfirm := flags.Bool("confirm", false, "confirm immediately after apply (single-command flow)")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	if flags.NArg() != 1 {
		return c.fail(ExitInvalidInput, fmt.Errorf("usage: policy apply [FLAGS] FILE"))
	}
	p, err := loadPolicy(flags.Arg(0))
	if err != nil {
		return c.errorCode(err)
	}
	s, err := c.openStore()
	if err != nil {
		return c.errorCode(err)
	}
	defer s.Close()
	svc := service.New(s, enforcer.New(c.enforcer))
	var expectedPtr *int64
	if *expected >= 0 {
		expectedPtr = expected
	}
	result, err := svc.Apply(ctx, service.ApplyRequest{
		Policy: p, ExpectedRevision: expectedPtr, IdempotencyKey: *key, ConfirmTimeout: *timeout,
	})
	if err != nil {
		return c.errorCode(err)
	}
	c.logEvent("policy.apply", "revision", result.Revision.Number, "hash", result.Revision.Hash, "idempotencyKey", result.IdempotencyKey)
	// Single-command flow: apply and confirm at once.
	if *autoConfirm {
		if _, err := svc.Confirm(ctx, result.Revision.ConfirmationToken); err != nil {
			return c.errorCode(err)
		}
		c.logEvent("policy.confirm", "revision", result.Revision.Number)
		return c.write(map[string]any{"applied": true, "confirmed": true, "revision": result.Revision.Number}, fmt.Sprintf("applied\ttrue\nconfirmed\ttrue\nrevision\t%d", result.Revision.Number))
	}
	deadline := ""
	if result.Revision.ConfirmationBy != nil {
		deadline = result.Revision.ConfirmationBy.Format(time.RFC3339)
	}
	human := fmt.Sprintf("revision\t%d\nstate\t%s\nhash\t%s\nidempotency key\t%s\nconfirmation token\t%s\nconfirmation by\t%s",
		result.Revision.Number, result.Revision.State, result.Revision.Hash,
		result.IdempotencyKey, result.Revision.ConfirmationToken, deadline)
	return c.write(result, human)
}

func (c *CLI) policyConfirm(ctx context.Context, token string) int {
	s, err := c.openStore()
	if err != nil {
		return c.errorCode(err)
	}
	defer s.Close()
	revision, err := service.New(s, enforcer.New(c.enforcer)).Confirm(ctx, token)
	if err != nil {
		return c.errorCode(err)
	}
	c.logEvent("policy.confirm", "revision", revision.Number)
	return c.write(revision, fmt.Sprintf("revision\t%d\nstate\tconfirmed", revision.Number))
}

func (c *CLI) policyRollback(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("policy rollback", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	reason := flags.String("reason", "manual rollback", "audit reason")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	s, err := c.openStore()
	if err != nil {
		return c.errorCode(err)
	}
	defer s.Close()
	target, err := service.New(s, enforcer.New(c.enforcer)).Rollback(ctx, *reason)
	if err != nil {
		return c.errorCode(err)
	}
	c.logEvent("policy.rollback", "revision", target, "reason", *reason)
	return c.write(map[string]any{"rolledBack": true, "activeRevision": target}, fmt.Sprintf("rolled back\ttrue\nactive revision\t%d", target))
}

// logEvent writes a structured event to the apply log file without failing the
// command when logging is unavailable.
func (c *CLI) logEvent(kind string, fields ...any) {
	logger, err := logging.OpenMulti(logging.Apply, logging.Config{})
	if err != nil {
		return
	}
	logging.WriteEvent(logger, kind, fields...)
}

func (c *CLI) policyExport(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("policy export", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	revisionNumber := flags.Int64("revision", 0, "revision number; default active")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	s, err := c.openStore()
	if err != nil {
		return c.errorCode(err)
	}
	defer s.Close()
	var revision *store.Revision
	if *revisionNumber > 0 {
		revision, err = s.Revision(ctx, *revisionNumber)
	} else {
		revision, err = s.ActivePolicy(ctx)
	}
	if err != nil {
		return c.errorCode(err)
	}
	if c.format == "table" {
		data, marshalErr := yaml.Marshal(revision.Policy)
		if marshalErr != nil {
			return c.errorCode(marshalErr)
		}
		_, _ = c.stdout.Write(data)
		return ExitOK
	}
	return c.write(revision.Policy, policyHuman(revision.Policy))
}

func (c *CLI) policyDrift(ctx context.Context) int {
	s, err := c.openStore()
	if err != nil {
		return c.errorCode(err)
	}
	defer s.Close()
	svc := service.New(s, enforcer.New(c.enforcer))
	observed, drifted, err := svc.CheckDrift(ctx)
	if err != nil {
		return c.errorCode(err)
	}
	if observed == "" {
		return c.fail(ExitUnavailable, fmt.Errorf("selected enforcer has no kernel state to fingerprint"))
	}
	return c.write(map[string]any{"observed": observed, "drifted": drifted}, fmt.Sprintf("observed hash\t%s\ndrifted\t%t", observed, drifted))
}

func (c *CLI) events(ctx context.Context, args []string) int {
	if len(args) == 0 || args[0] != "tail" {
		return c.fail(ExitInvalidInput, fmt.Errorf("usage: events tail [--after ID] [--limit N] [--follow]"))
	}
	flags := flag.NewFlagSet("events tail", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	after := flags.Int64("after", 0, "return events after ID")
	limit := flags.Int("limit", 100, "maximum events (max 1000)")
	follow := flags.Bool("follow", false, "stream new events as they arrive")
	if err := flags.Parse(args[1:]); err != nil {
		return ExitInvalidInput
	}
	s, err := c.openStore()
	if err != nil {
		return c.errorCode(err)
	}
	defer s.Close()

	if *follow {
		return c.eventsFollow(ctx, s, *after)
	}

	events, err := s.Events(ctx, *after, *limit)
	if err != nil {
		return c.errorCode(err)
	}
	lines := []string{"ID\tTIME\tSEVERITY\tKIND\tREVISION"}
	for _, event := range events {
		lines = append(lines, fmt.Sprintf("%d\t%s\t%s\t%s\t%d", event.ID, event.Time.Format(time.RFC3339), event.Severity, event.Kind, event.Revision))
	}
	return c.write(events, strings.Join(lines, "\n"))
}

// eventsFollow streams new events continuously until interrupted (Ctrl+C).
func (c *CLI) eventsFollow(ctx context.Context, s *store.Store, after int64) int {
	if _, err := fmt.Fprintf(c.stdout, "following events… (Ctrl+C to stop)\n"); err != nil {
		return ExitInternal
	}
	cursor := after
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		events, err := s.Events(ctx, cursor, 1000)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return ExitInterrupted
			}
			return c.errorCode(err)
		}
		for _, event := range events {
			if _, err := fmt.Fprintf(c.stdout, "%s  %-7s  %-16s  %d\n",
				event.Time.Format("15:04:05"), event.Severity, event.Kind, event.Revision); err != nil {
				return ExitInternal
			}
			cursor = event.ID
		}
		select {
		case <-ctx.Done():
			return ExitInterrupted
		case <-ticker.C:
		}
	}
}

func (c *CLI) stats(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("stats", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	watch := flags.Bool("watch", false, "live-refresh rule counters every second")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	enforcerInst := enforcer.New(c.enforcer)
	if *watch {
		return c.statsWatch(ctx, enforcerInst)
	}
	stats, err := enforcerInst.Stats(ctx)
	if err != nil {
		return c.errorCode(err)
	}
	if len(stats) == 0 {
		return c.fail(ExitUnavailable, fmt.Errorf("no rule counters available for the %s enforcer", c.enforcer))
	}
	lines := []string{"CHAIN\tRULE\tPACKETS\tBYTES"}
	for _, item := range stats {
		lines = append(lines, fmt.Sprintf("%s\t%s\t%d\t%d", item.Chain, item.RuleID, item.Packets, item.Bytes))
	}
	return c.write(stats, strings.Join(lines, "\n"))
}

// statsWatch polls rule counters every second until interrupted.
func (c *CLI) statsWatch(ctx context.Context, stats enforcer.Enforcer) int {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ExitInterrupted
		case <-ticker.C:
			value, err := stats.Stats(ctx)
			if err != nil {
				return c.errorCode(err)
			}
			clearScreen := "\x1b[2J\x1b[H"
			if _, werr := fmt.Fprintf(c.stdout, "%s%20s %12s %14s\n", clearScreen, "RULE", "PACKETS", "BYTES"); werr != nil {
				return ExitInternal
			}
			for _, item := range value {
				if _, werr := fmt.Fprintf(c.stdout, "%20s %12d %14d\n", truncateCLI(item.RuleID, 20), item.Packets, item.Bytes); werr != nil {
					return ExitInternal
				}
			}
		}
	}
}

func truncateCLI(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max-1] + "…"
}

func (c *CLI) guard(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.fail(ExitInvalidInput, fmt.Errorf("usage: guard start|stop|status|unban IP"))
	}
	switch args[0] {
	case "start":
		return c.guardStart(ctx, args[1:])
	case "stop":
		return c.guardStop(ctx)
	case "status":
		return c.guardStatus(ctx)
	case "unban":
		if len(args) != 2 {
			return c.fail(ExitInvalidInput, fmt.Errorf("usage: guard unban IP"))
		}
		return c.guardUnban(ctx, args[1])
	default:
		return c.fail(ExitInvalidInput, fmt.Errorf("unknown guard subcommand %q", args[0]))
	}
}

// guardStart launches the firewall-guard daemon as a child process so the
// dynamic blocker can be managed entirely from the CLI.
func (c *CLI) guardStart(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("guard start", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	binary := flags.String("binary", "firewall-guard", "guard daemon binary")
	config := flags.String("config", "", "guard YAML config")
	detached := flags.Bool("detach", true, "run in background and return immediately")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	path, err := exec.LookPath(*binary)
	if err != nil {
		return c.fail(ExitUnavailable, fmt.Errorf("find %s: %w", *binary, err))
	}
	if *detached {
		command := exec.Command(path, "--config", *config)
		if err := command.Start(); err != nil {
			return c.errorCode(err)
		}
		return c.write(map[string]any{"started": true, "pid": command.Process.Pid}, fmt.Sprintf("started\ttrue\npid\t%d", command.Process.Pid))
	}
	command := exec.CommandContext(ctx, path, "--config", *config)
	command.Stdout = c.stdout
	command.Stderr = c.stderr
	command.Stdin = os.Stdin
	if err := command.Run(); err != nil {
		return c.errorCode(err)
	}
	return ExitOK
}

// guardStop terminates any running firewall-guard process.
func (c *CLI) guardStop(ctx context.Context) int {
	path, err := exec.LookPath("firewall-guard")
	if err != nil {
		return c.fail(ExitUnavailable, fmt.Errorf("find firewall-guard: %w", err))
	}
	// pkill only targets our daemon by exact binary name.
	command := exec.CommandContext(ctx, "pkill", "-TERM", "-x", filepath.Base(path))
	if output, err := command.CombinedOutput(); err != nil {
		if len(output) == 0 {
			return c.write(map[string]any{"stopped": true}, "stopped\ttrue")
		}
		return c.fail(ExitInternal, fmt.Errorf("stop guard: %w: %s", err, strings.TrimSpace(string(output))))
	}
	return c.write(map[string]any{"stopped": true}, "stopped\ttrue")
}

func (c *CLI) guardStatus(ctx context.Context) int {
	blocker := guard.NewBlocker(ctx)
	addresses, err := blocker.Banned()
	if err != nil {
		return c.errorCode(err)
	}
	if len(addresses) == 0 {
		addresses = []string{}
	}
	lines := []string{"BANNED"}
	for _, address := range addresses {
		lines = append(lines, address)
	}
	return c.write(addresses, strings.Join(lines, "\n"))
}

func (c *CLI) guardUnban(ctx context.Context, address string) int {
	blocker := guard.NewBlocker(ctx)
	if err := blocker.Unblock(address); err != nil {
		return c.errorCode(err)
	}
	return c.write(map[string]any{"unbanned": address}, "unbanned\t"+address)
}

func (c *CLI) backup(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	output := flags.String("output", "", "backup destination path (default STATE.bak)")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	destination := *output
	if destination == "" {
		destination = c.state + ".bak"
	}
	s, err := c.openStore()
	if err != nil {
		return c.errorCode(err)
	}
	defer s.Close()
	if err := s.Backup(ctx, destination); err != nil {
		return c.errorCode(err)
	}
	return c.write(map[string]any{"backedUp": true, "path": destination}, "backed up\ttrue\npath\t"+destination)
}

func (c *CLI) restore(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("restore", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	source := flags.String("source", "", "backup file to restore")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	if *source == "" {
		return c.fail(ExitInvalidInput, fmt.Errorf("usage: restore --source FILE"))
	}
	if err := store.RestoreFile(ctx, *source, c.state); err != nil {
		return c.errorCode(err)
	}
	// Open the restored store once to initialize any missing schema.
	restored, err := store.Open(c.state, store.Options{})
	if err != nil {
		return c.errorCode(err)
	}
	_ = restored.Close()
	return c.write(map[string]any{"restored": true, "path": c.state}, "restored\ttrue\npath\t"+c.state)
}

func (c *CLI) inspect(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.fail(ExitInvalidInput, fmt.Errorf("usage: inspect ports|packets"))
	}
	switch args[0] {
	case "ports":
		flags := flag.NewFlagSet("inspect ports", flag.ContinueOnError)
		flags.SetOutput(c.stderr)
		listening := flags.Bool("listening", false, "only listening TCP and unconnected UDP sockets")
		processes := flags.Bool("processes", false, "resolve socket owner when permitted")
		limit := flags.Int("limit", 10000, "maximum sockets")
		if err := flags.Parse(args[1:]); err != nil {
			return ExitInvalidInput
		}
		sockets, err := discovery.Inventory(discovery.PortOptions{ListeningOnly: *listening, WithProcess: *processes, Limit: *limit})
		if err != nil {
			return c.errorCode(err)
		}
		lines := []string{"PROTO\tLOCAL\tREMOTE\tSTATE\tPROCESS"}
		for _, socket := range sockets {
			process := socket.Process
			if socket.PID > 0 {
				process += "(" + strconv.Itoa(socket.PID) + ")"
			}
			lines = append(lines, fmt.Sprintf("%s\t%s\t%s\t%s\t%s", socket.Protocol,
				hostPort(socket.LocalAddress, socket.LocalPort), hostPort(socket.RemoteAddress, socket.RemotePort), socket.State, process))
		}
		return c.write(sockets, strings.Join(lines, "\n"))
	case "packets":
		flags := flag.NewFlagSet("inspect packets", flag.ContinueOnError)
		flags.SetOutput(c.stderr)
		iface := flags.String("interface", "", "capture interface; default all")
		count := flags.Int("count", 100, "metadata records (max 10000)")
		duration := flags.Duration("duration", 30*time.Second, "capture deadline")
		if err := flags.Parse(args[1:]); err != nil {
			return ExitInvalidInput
		}
		var packets []discovery.Packet
		err := discovery.Capture(ctx, discovery.CaptureOptions{Interface: *iface, Count: *count, Duration: *duration}, func(packet discovery.Packet) error {
			packets = append(packets, packet)
			if c.format == "table" {
				_, _ = fmt.Fprintf(c.stdout, "%s\t%s\t%s\t%s\t%s\t%d\n", packet.Time.Format(time.RFC3339Nano), packet.Interface,
					hostPort(packet.Source, packet.SourcePort), hostPort(packet.Destination, packet.DestPort), packet.Protocol, packet.Length)
			}
			return nil
		})
		if err != nil {
			return c.errorCode(err)
		}
		if c.format == "table" {
			return ExitOK
		}
		return c.write(packets, "")
	default:
		return c.fail(ExitInvalidInput, fmt.Errorf("unknown inspect subcommand %q", args[0]))
	}
}

func (c *CLI) scan(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	target := flags.String("target", "", "single host name or IP")
	portSpec := flags.String("ports", "", "comma-separated TCP ports/ranges (max 1024)")
	timeout := flags.Duration("timeout", 750*time.Millisecond, "per-port timeout (max 5s)")
	concurrency := flags.Int("concurrency", 64, "parallel connects (max 128)")
	showClosed := flags.Bool("show-closed", false, "include closed/filtered results")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	ports, err := discovery.ParsePorts(*portSpec)
	if err != nil {
		return c.errorCode(err)
	}
	results, err := discovery.ConnectScan(ctx, discovery.ScanOptions{Target: *target, Ports: ports, Timeout: *timeout, Concurrency: *concurrency})
	if err != nil {
		return c.errorCode(err)
	}
	if !*showClosed {
		filtered := results[:0]
		for _, result := range results {
			if result.State == "open" {
				filtered = append(filtered, result)
			}
		}
		results = filtered
	}
	lines := []string{"ADDRESS\tPORT\tSTATE\tLATENCY"}
	for _, result := range results {
		lines = append(lines, fmt.Sprintf("%s\t%d/tcp\t%s\t%s", result.Address, result.Port, result.State, result.Latency.Round(time.Microsecond)))
	}
	return c.write(results, strings.Join(lines, "\n"))
}

func (c *CLI) ui(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("ui", flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	binary := flags.String("binary", "firewall-web", "local console binary")
	if err := flags.Parse(args); err != nil {
		return ExitInvalidInput
	}
	path, err := exec.LookPath(*binary)
	if err != nil {
		return c.fail(ExitUnavailable, fmt.Errorf("find firewall-web: %w", err))
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return c.errorCode(err)
	}
	command := exec.CommandContext(ctx, path, "--state", c.state)
	command.Env = append(os.Environ(), "FIREWALL_WEB_BOOTSTRAP_TOKEN="+hex.EncodeToString(raw))
	command.Stdout = c.stdout
	command.Stderr = c.stderr
	command.Stdin = os.Stdin
	if err := command.Run(); err != nil {
		return c.errorCode(err)
	}
	return ExitOK
}

func (c *CLI) openStore() (*store.Store, error) {
	return store.Open(c.state, store.Options{})
}

func (c *CLI) write(value any, table string) int {
	switch c.format {
	case "json":
		encoder := json.NewEncoder(c.stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(value); err != nil {
			return c.fail(ExitInternal, err)
		}
	case "yaml":
		data, err := yaml.Marshal(value)
		if err != nil {
			return c.fail(ExitInternal, err)
		}
		if _, err := c.stdout.Write(data); err != nil {
			return c.fail(ExitInternal, err)
		}
	default:
		writer := tabwriter.NewWriter(c.stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(writer, table)
		_ = writer.Flush()
	}
	return ExitOK
}

func (c *CLI) errorCode(err error) int {
	var validation *policy.ValidationError
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return ExitInterrupted
	case errors.As(err, &validation):
		if c.format == "json" || c.format == "yaml" {
			_ = c.write(validation, "")
		}
		return c.fail(ExitValidation, err)
	case errors.Is(err, store.ErrRevisionConflict):
		return c.fail(ExitConflict, err)
	case errors.Is(err, os.ErrPermission):
		return c.fail(ExitPermission, err)
	case errors.Is(err, store.ErrNoActivePolicy), errors.Is(err, store.ErrNoPendingApply):
		return c.fail(ExitUnavailable, err)
	default:
		return c.fail(ExitInternal, err)
	}
}

func (c *CLI) fail(code int, err error) int {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ExitInterrupted
	}
	_, _ = fmt.Fprintln(c.stderr, "error:", err)
	return code
}

func (c *CLI) usage() {
	_, _ = fmt.Fprintln(c.stdout, `Usage: firewall-cli [--output table|json|yaml] [--state PATH] [--enforcer audit|nftables] [COMMAND]

Commands:
  dashboard                      Open the full terminal dashboard (default on a TTY)
  menu                           Open the simple interactive menu
  doctor                         Check runtime prerequisites
  status                         Show revision and confirmation state
  capabilities                   Show probed platform capabilities
  policy init|validate|plan      Create and inspect typed policies
  policy simulate                Validate nftables syntax without applying
  policy apply [--confirm]       Apply (and optionally confirm) a revision
  policy confirm|rollback        Confirm or roll back the pending revision
  policy drift                  Compare enforced kernel state to active revision
  policy export                  Export the active or selected revision
  events tail                    Read or follow audit events
  stats                          Show per-rule kernel counters (nftables)
  guard start|stop|status|unban  Manage the dynamic guard
  backup|restore                 Snapshot and restore the state database
  inspect ports                  List local TCP/UDP sockets
  inspect packets                Capture packet metadata only (Linux)
  scan                           Bounded TCP connect scan of one target
  ui                             Start the optional local console (if built)
  version                        Print version`)
}

func loadPolicy(path string) (*policy.Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return policy.Parse(data)
}

func defaultStatePath() string {
	if value := os.Getenv("FIREWALL_STATE_DB"); value != "" {
		return value
	}
	if value := os.Getenv("XDG_STATE_HOME"); value != "" {
		return filepath.Join(value, "firewall", "state.db")
	}
	home, err := os.UserHomeDir()
	if err == nil {
		return filepath.Join(home, ".local", "state", "firewall", "state.db")
	}
	return filepath.Join(os.TempDir(), "firewall-state.db")
}

func detail(err error, success string) string {
	if err != nil {
		return err.Error()
	}
	return success
}

func hostPort(host string, port uint16) string {
	if host == "" {
		return ""
	}
	if port == 0 {
		return host
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + strconv.Itoa(int(port))
	}
	return host + ":" + strconv.Itoa(int(port))
}

func policyHuman(p policy.Policy) string {
	return fmt.Sprintf("name\t%s\nmode\t%s\nprofile\t%s\nrules\t%d", p.Metadata.Name, p.Spec.Mode, p.Spec.Profile, len(p.Spec.Rules))
}
