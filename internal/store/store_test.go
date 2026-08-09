package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/erkanrzgc/firewall/internal/policy"
)

func testPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.NewProfile(policy.ProfileServer, "test")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestApplyConfirmAndIdempotency(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	expected := int64(0)
	result, err := s.Apply(ctx, testPolicy(t), &expected, "request-1", "token-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if result.Revision.Number != 1 || result.Revision.State != "pending" {
		t.Fatalf("unexpected revision: %+v", result.Revision)
	}
	repeated, err := s.Apply(ctx, testPolicy(t), &expected, "request-1", "ignored-token", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !repeated.Existing || repeated.Revision.Number != 1 {
		t.Fatalf("idempotency failed: %+v", repeated)
	}
	confirmed, err := s.Confirm(ctx, "token-1")
	if err != nil {
		t.Fatal(err)
	}
	if confirmed.State != "confirmed" {
		t.Fatalf("expected confirmed state: %+v", confirmed)
	}
	status, err := s.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.ActiveRevision != 1 || status.LastKnownGoodRevision != 1 || status.PendingConfirmation {
		t.Fatalf("unexpected status: %+v", status)
	}
}

func TestExpectedRevisionAndTimeoutRollback(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	wrong := int64(4)
	if _, err := s.Apply(ctx, testPolicy(t), &wrong, "request-1", "token", time.Minute); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("expected revision conflict, got %v", err)
	}
	expected := int64(0)
	if _, err := s.Apply(ctx, testPolicy(t), &expected, "request-2", "token", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	rolledBack, err := s.ReconcileExpired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !rolledBack {
		t.Fatal("expected timeout rollback")
	}
	status, err := s.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.ActiveRevision != 0 {
		t.Fatalf("expected no active revision, got %+v", status)
	}
}

func TestBoundedEventPruning(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"), Options{
		RetentionAge: time.Hour, RetentionBytes: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := 0; i < 5; i++ {
		if err := s.AddEvent(ctx, "test", "info", 0, map[string]string{"value": "0123456789"}); err != nil {
			t.Fatal(err)
		}
	}
	events, err := s.Events(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) >= 5 {
		t.Fatalf("expected event budget to prune old rows, got %d", len(events))
	}
	if len(events) == 0 {
		t.Fatal("event pruning removed the entire bounded tail")
	}
}

func TestDatabasePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses service ACLs rather than POSIX mode bits")
	}
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("database mode is %o, want 600", mode)
	}
}

func TestBackup(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	statePath := filepath.Join(directory, "state.db")
	s, err := Open(statePath, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	expected := int64(0)
	if _, err := s.Apply(ctx, testPolicy(t), &expected, "backup-key", "token", time.Minute); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(directory, "backup.db")
	if err := s.Backup(ctx, backupPath); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(backupPath, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	status, err := restored.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.ActiveRevision != 1 {
		t.Fatalf("backup lost state: %+v", status)
	}
	revision, err := restored.ActivePolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if revision.Hash == "" || revision.Number != 1 {
		t.Fatalf("backup policy invalid: %+v", revision)
	}
}

func TestRestoreFileIsAtomicAndPreservesSource(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	sourcePath := filepath.Join(directory, "backup.db")
	destinationPath := filepath.Join(directory, "state.db")

	source, err := Open(sourcePath, Options{})
	if err != nil {
		t.Fatal(err)
	}
	expected := int64(0)
	if _, err := source.Apply(ctx, testPolicy(t), &expected, "restore-key", "restore-token", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}

	destination, err := Open(destinationPath, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := destination.Close(); err != nil {
		t.Fatal(err)
	}
	if err := RestoreFile(ctx, sourcePath, destinationPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sourcePath); err != nil {
		t.Fatalf("restore consumed source: %v", err)
	}
	restored, err := Open(destinationPath, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	status, err := restored.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.ActiveRevision != 1 {
		t.Fatalf("restored status = %+v", status)
	}
	if err := RestoreFile(ctx, destinationPath, destinationPath); err == nil {
		t.Fatal("same source and destination should be rejected")
	}
	missing := filepath.Join(directory, "missing.db")
	if err := RestoreFile(ctx, missing, destinationPath); err == nil {
		t.Fatal("missing backup should be rejected")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("validation created a missing backup: %v", err)
	}
	invalid := filepath.Join(directory, "invalid.db")
	if err := os.WriteFile(invalid, []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreFile(ctx, invalid, destinationPath); err == nil {
		t.Fatal("invalid backup should be rejected")
	}
}
