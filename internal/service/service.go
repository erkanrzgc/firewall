// Package service coordinates validation, planning, enforcement and revision state.
package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/policy"
	"github.com/erkanrzgc/firewall/internal/store"
)

type Service struct {
	store    *store.Store
	enforcer enforcer.Enforcer
}

type ApplyRequest struct {
	Policy           *policy.Policy
	ExpectedRevision *int64
	IdempotencyKey   string
	ConfirmTimeout   time.Duration
}

func New(s *store.Store, e enforcer.Enforcer) *Service {
	return &Service{store: s, enforcer: e}
}

func (s *Service) Capabilities(ctx context.Context) policy.Capabilities {
	return s.enforcer.Capabilities(ctx)
}

// EnforcerStats returns per-rule kernel counters from the active backend.
func (s *Service) EnforcerStats(ctx context.Context) ([]enforcer.RuleStats, error) {
	return s.enforcer.Stats(ctx)
}

func (s *Service) Validate(ctx context.Context, p *policy.Policy) error {
	caps := s.Capabilities(ctx)
	return policy.Validate(p, &caps)
}

func (s *Service) Plan(ctx context.Context, desired *policy.Policy) (policy.Plan, error) {
	if err := s.Validate(ctx, desired); err != nil {
		return policy.Plan{}, err
	}
	var current *policy.Policy
	revision, err := s.store.ActivePolicy(ctx)
	if err == nil {
		current = &revision.Policy
	} else if err != store.ErrNoActivePolicy {
		return policy.Plan{}, err
	}
	return policy.BuildPlan(current, desired)
}

// Simulate validates the policy against the enforcer's kernel syntax without
// applying any changes.
func (s *Service) Simulate(ctx context.Context, p *policy.Policy) error {
	if err := s.Validate(ctx, p); err != nil {
		return err
	}
	return s.enforcer.Simulate(ctx, p)
}

func (s *Service) Apply(ctx context.Context, request ApplyRequest) (store.ApplyResult, error) {
	if request.ConfirmTimeout == 0 {
		request.ConfirmTimeout = 120 * time.Second
	}
	if request.IdempotencyKey == "" {
		value, err := randomToken(16)
		if err != nil {
			return store.ApplyResult{}, err
		}
		request.IdempotencyKey = value
	}
	if err := s.Validate(ctx, request.Policy); err != nil {
		return store.ApplyResult{}, err
	}
	if request.ExpectedRevision != nil {
		status, err := s.store.Status(ctx)
		if err != nil {
			return store.ApplyResult{}, err
		}
		if status.ActiveRevision != *request.ExpectedRevision {
			return store.ApplyResult{}, fmt.Errorf("%w: expected %d, active %d", store.ErrRevisionConflict, *request.ExpectedRevision, status.ActiveRevision)
		}
	}
	if err := s.enforcer.Apply(ctx, request.Policy); err != nil {
		return store.ApplyResult{}, fmt.Errorf("apply typed policy to enforcer: %w", err)
	}
	if err := s.enforcer.Health(ctx); err != nil {
		return store.ApplyResult{}, fmt.Errorf("enforcer health check: %w", err)
	}
	token, err := randomToken(24)
	if err != nil {
		return store.ApplyResult{}, err
	}
	return s.store.Apply(ctx, request.Policy, request.ExpectedRevision, request.IdempotencyKey, token, request.ConfirmTimeout)
}

func (s *Service) Confirm(ctx context.Context, token string) (store.Revision, error) {
	return s.store.Confirm(ctx, token)
}

func (s *Service) Rollback(ctx context.Context, reason string) (int64, error) {
	return s.store.Rollback(ctx, reason)
}

func (s *Service) Reconcile(ctx context.Context) (bool, error) {
	return s.store.ReconcileExpired(ctx)
}

// CheckDrift fingerprints the enforced kernel state and compares it with the
// active revision's canonical hash. It returns the observed hash, whether a
// mismatch exists, and an audit event describing the drift. A drift event is
// only recorded once per transition to avoid flooding the event store.
func (s *Service) CheckDrift(ctx context.Context) (string, bool, error) {
	observed, err := s.enforcer.Hash(ctx)
	if err != nil {
		return "", false, err
	}
	if observed == "" {
		return "", false, nil
	}
	revision, err := s.store.ActivePolicy(ctx)
	if err != nil {
		if errors.Is(err, store.ErrNoActivePolicy) {
			return observed, false, nil
		}
		return "", false, err
	}
	if observed == revision.Hash {
		return observed, false, nil
	}
	_ = s.store.AddEvent(ctx, "policy.drift", "warning", revision.Number, map[string]any{
		"expected": revision.Hash,
		"observed": observed,
	})
	return observed, true, nil
}

func (s *Service) Status(ctx context.Context) (store.Status, error) {
	return s.store.Status(ctx)
}

func randomToken(bytes int) (string, error) {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}
