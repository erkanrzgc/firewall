package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/erkanrzgc/firewall/internal/policy"
	"github.com/erkanrzgc/firewall/internal/store"
	"gopkg.in/yaml.v3"
)

func TestContextCancellationExitsCleanly(t *testing.T) {
	var stderr bytes.Buffer
	c := &CLI{stdout: &bytes.Buffer{}, stderr: &stderr, format: "table", enforcer: "audit"}
	code := c.errorCode(context.Canceled)
	if code != ExitInterrupted {
		t.Fatalf("expected ExitInterrupted, got %d", code)
	}
	if stderr.Len() != 0 {
		t.Fatalf("context cancellation should not print an error, got: %q", stderr.String())
	}
}

func TestFailSilencesContextCancellation(t *testing.T) {
	var stderr bytes.Buffer
	c := &CLI{stdout: &bytes.Buffer{}, stderr: &stderr}
	code := c.fail(ExitInternal, context.Canceled)
	if code != ExitInterrupted {
		t.Fatalf("expected ExitInterrupted, got %d", code)
	}
	if stderr.Len() != 0 {
		t.Fatalf("fail should not print context cancellation, got: %q", stderr.String())
	}
}

func TestFailPrintsOtherErrors(t *testing.T) {
	var stderr bytes.Buffer
	c := &CLI{stdout: &bytes.Buffer{}, stderr: &stderr}
	code := c.fail(ExitInternal, errors.New("boom"))
	if code != ExitInternal {
		t.Fatalf("expected ExitInternal, got %d", code)
	}
	if stderr.Len() == 0 {
		t.Fatal("expected error message on stderr")
	}
}

func TestVersionCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"version"}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("version exit %d: %s", code, stderr.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte(Version)) {
		t.Fatalf("version output missing version: %s", stdout.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"nope"}, &stdout, &stderr)
	if code != ExitInvalidInput {
		t.Fatalf("expected invalid input exit, got %d", code)
	}
}

func TestInvalidEnforcerFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"--enforcer=banana", "version"}, &stdout, &stderr)
	if code != ExitInvalidInput {
		t.Fatalf("expected invalid input exit, got %d", code)
	}
}

func TestStatusNoActivePolicy(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"--output=json", "--state=" + filepath.Join(t.TempDir(), "state.db"), "status",
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("status exit %d: %s", code, stderr.String())
	}
	var status store.Status
	if err := json.Unmarshal(stdout.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.ActiveRevision != 0 {
		t.Fatalf("expected no active revision: %+v", status)
	}
}

func TestEventsTailEmpty(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"--output=json", "--state=" + filepath.Join(t.TempDir(), "state.db"), "events", "tail",
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("events exit %d: %s", code, stderr.String())
	}
	if stdout.String() == "" {
		t.Fatal("expected events output")
	}
}

func TestPolicyApplyConfirmWorkflow(t *testing.T) {
	directory := t.TempDir()
	statePath := filepath.Join(directory, "state.db")
	policyPath := filepath.Join(directory, "policy.yaml")
	p, err := policy.NewProfile(policy.ProfileWorkstation, "cli-test")
	if err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"--output=json", "--state=" + statePath, "policy", "apply",
		"--expected-revision=0", "--idempotency-key=cli-test-1", policyPath,
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("apply exit %d: %s", code, stderr.String())
	}
	var applied store.ApplyResult
	if err := json.Unmarshal(stdout.Bytes(), &applied); err != nil {
		t.Fatal(err)
	}
	if applied.Revision.Number != 1 || applied.Revision.ConfirmationToken == "" {
		t.Fatalf("unexpected apply result: %+v", applied)
	}

	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{
		"--output=json", "--state=" + statePath, "policy", "confirm",
		applied.Revision.ConfirmationToken,
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("confirm exit %d: %s", code, stderr.String())
	}
	var revision store.Revision
	if err := json.Unmarshal(stdout.Bytes(), &revision); err != nil {
		t.Fatal(err)
	}
	if revision.State != "confirmed" {
		t.Fatalf("unexpected confirmed revision: %+v", revision)
	}
}

func TestRejectsUnsupportedEnforcementMode(t *testing.T) {
	directory := t.TempDir()
	policyPath := filepath.Join(directory, "policy.yaml")
	p, err := policy.NewProfile(policy.ProfileServer, "native-not-ready")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Mode = policy.ModeAuthoritative
	data, _ := yaml.Marshal(p)
	if err := os.WriteFile(policyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"--state=" + filepath.Join(directory, "state.db"), "policy", "validate", policyPath,
	}, &stdout, &stderr)
	if code != ExitValidation {
		t.Fatalf("validation exit %d, want %d; stdout=%s stderr=%s", code, ExitValidation, stdout.String(), stderr.String())
	}
}

func TestPolicyApplyAutoConfirm(t *testing.T) {
	directory := t.TempDir()
	statePath := filepath.Join(directory, "state.db")
	policyPath := filepath.Join(directory, "policy.yaml")
	p, err := policy.NewProfile(policy.ProfileServer, "cli-auto")
	if err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"--output=json", "--state=" + statePath, "policy", "apply",
		"--expected-revision=0", "--idempotency-key=cli-auto-1", "--confirm", policyPath,
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("apply --confirm exit %d: %s", code, stderr.String())
	}
	var result map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result["confirmed"] != true {
		t.Fatalf("expected confirmed=true, got %+v", result)
	}
	// The revision must now be active and confirmed.
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{
		"--output=json", "--state=" + statePath, "status",
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("status exit %d: %s", code, stderr.String())
	}
	var status store.Status
	if err := json.Unmarshal(stdout.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.ActiveRevision != 1 || status.LastKnownGoodRevision != 1 {
		t.Fatalf("expected confirmed revision, got %+v", status)
	}
}
