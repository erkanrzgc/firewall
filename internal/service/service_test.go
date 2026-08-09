package service

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/policy"
	"github.com/erkanrzgc/firewall/internal/store"
)

type mockEnforcer struct {
	caps        policy.Capabilities
	applyErr    error
	hash        string
	hashErr     error
	simulateErr error
}

func (m *mockEnforcer) Capabilities(context.Context) policy.Capabilities { return m.caps }
func (m *mockEnforcer) Apply(context.Context, *policy.Policy) error      { return m.applyErr }
func (m *mockEnforcer) Health(context.Context) error                     { return nil }
func (m *mockEnforcer) Hash(context.Context) (string, error)             { return m.hash, m.hashErr }
func (m *mockEnforcer) Stats(context.Context) ([]enforcer.RuleStats, error) {
	return nil, nil
}
func (m *mockEnforcer) Simulate(context.Context, *policy.Policy) error { return m.simulateErr }

func testService(t *testing.T) *Service {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return New(s, &mockEnforcer{caps: auditCapabilities()})
}

func auditCapabilities() policy.Capabilities {
	return policy.Capabilities{
		Platform: "linux", Enforcement: "audit",
		Modes: []policy.Mode{policy.ModeAudit},
	}
}

func TestApplyValidatesAndStores(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)
	p, err := policy.NewProfile(policy.ProfileServer, "test")
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Apply(ctx, ApplyRequest{Policy: p, ConfirmTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if result.Revision.Number == 0 || result.Revision.State != "pending" {
		t.Fatalf("unexpected apply result: %+v", result)
	}
	if result.IdempotencyKey == "" {
		t.Fatal("expected generated idempotency key")
	}
}

func TestApplyRejectsUnsupportedMode(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)
	p, err := policy.NewProfile(policy.ProfileServer, "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Mode = policy.ModeAuthoritative
	if _, err := svc.Apply(ctx, ApplyRequest{Policy: p, ConfirmTimeout: time.Minute}); err == nil {
		t.Fatal("expected validation error for unsupported mode")
	}
}

func TestApplyPropagatesEnforcerError(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	svc := New(s, &mockEnforcer{caps: auditCapabilities(), applyErr: errors.New("boom")})
	p, _ := policy.NewProfile(policy.ProfileServer, "test")
	if _, err := svc.Apply(ctx, ApplyRequest{Policy: p, ConfirmTimeout: time.Minute}); err == nil {
		t.Fatal("expected enforcer apply error to propagate")
	}
}

func TestApplyRespectsExpectedRevision(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)
	p, _ := policy.NewProfile(policy.ProfileServer, "test")
	if _, err := svc.Apply(ctx, ApplyRequest{Policy: p, ConfirmTimeout: time.Minute}); err != nil {
		t.Fatal(err)
	}
	wrong := int64(999)
	if _, err := svc.Apply(ctx, ApplyRequest{Policy: p, ExpectedRevision: &wrong, ConfirmTimeout: time.Minute}); !errors.Is(err, store.ErrRevisionConflict) {
		t.Fatalf("expected revision conflict, got %v", err)
	}
}

func TestValidateAgainstCapabilities(t *testing.T) {
	svc := testService(t)
	p, _ := policy.NewProfile(policy.ProfileServer, "test")
	p.Spec.Mode = policy.ModeAuthoritative
	if err := svc.Validate(context.Background(), p); err == nil {
		t.Fatal("expected validation failure for unsupported mode")
	}
}

func TestCheckDrift(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	svc := New(s, &mockEnforcer{caps: auditCapabilities(), hash: "abc123"})
	p, _ := policy.NewProfile(policy.ProfileServer, "test")
	if _, err := svc.Apply(ctx, ApplyRequest{Policy: p, ConfirmTimeout: time.Minute}); err != nil {
		t.Fatal(err)
	}
	_, drifted, err := svc.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !drifted {
		t.Fatal("expected drift because mock hash does not match policy hash")
	}
}

func TestCheckDriftNoDrift(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	svc := New(s, &mockEnforcer{caps: auditCapabilities()})
	p, _ := policy.NewProfile(policy.ProfileServer, "test")
	result, err := svc.Apply(ctx, ApplyRequest{Policy: p, ConfirmTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	// Set mock hash to the applied revision hash for a no-drift result.
	svc.enforcer = &mockEnforcer{caps: auditCapabilities(), hash: result.Revision.Hash}
	_, drifted, err := svc.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if drifted {
		t.Fatal("expected no drift when hashes match")
	}
}

func TestCheckDriftSkipsNoKernelState(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	svc := New(s, &mockEnforcer{caps: auditCapabilities()})
	_, drifted, err := svc.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if drifted {
		t.Fatal("no drift expected when backend returns empty hash")
	}
}

func TestConfirmRollbackReconcileWorkflow(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)
	p, _ := policy.NewProfile(policy.ProfileServer, "test")
	result, err := svc.Apply(ctx, ApplyRequest{Policy: p, ConfirmTimeout: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	revision, err := svc.Confirm(ctx, result.Revision.ConfirmationToken)
	if err != nil {
		t.Fatal(err)
	}
	if revision.State != "confirmed" {
		t.Fatalf("unexpected state: %s", revision.State)
	}
	// Rollback the confirmed revision.
	target, err := svc.Rollback(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	if target != 0 {
		t.Fatalf("unexpected rollback target: %d", target)
	}
}
