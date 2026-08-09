// Package store persists policy revisions and bounded audit events in SQLite.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/erkanrzgc/firewall/internal/policy"
	_ "modernc.org/sqlite"
)

const (
	DefaultRetentionAge   = 7 * 24 * time.Hour
	DefaultRetentionBytes = 256 << 20
)

var (
	ErrRevisionConflict = errors.New("expected revision does not match active revision")
	ErrNoActivePolicy   = errors.New("no active policy")
	ErrNoPendingApply   = errors.New("no apply is awaiting confirmation")
	ErrInvalidToken     = errors.New("invalid confirmation token")
	ErrConfirmationLate = errors.New("confirmation deadline has passed; policy rolled back")
)

type Options struct {
	RetentionAge   time.Duration
	RetentionBytes int64
	FileMode       os.FileMode
}

type Store struct {
	db             *sql.DB
	retentionAge   time.Duration
	retentionBytes int64
}

type Revision struct {
	Number            int64         `json:"number" yaml:"number"`
	Hash              string        `json:"hash" yaml:"hash"`
	Policy            policy.Policy `json:"policy" yaml:"policy"`
	State             string        `json:"state" yaml:"state"`
	PreviousRevision  int64         `json:"previousRevision,omitempty" yaml:"previousRevision,omitempty"`
	ConfirmationToken string        `json:"confirmationToken,omitempty" yaml:"confirmationToken,omitempty"`
	ConfirmationBy    *time.Time    `json:"confirmationBy,omitempty" yaml:"confirmationBy,omitempty"`
	CreatedAt         time.Time     `json:"createdAt" yaml:"createdAt"`
	RollbackReason    string        `json:"rollbackReason,omitempty" yaml:"rollbackReason,omitempty"`
}

type ApplyResult struct {
	Revision       Revision `json:"revision" yaml:"revision"`
	Existing       bool     `json:"existing" yaml:"existing"`
	IdempotencyKey string   `json:"idempotencyKey" yaml:"idempotencyKey"`
}

type Status struct {
	ActiveRevision        int64      `json:"activeRevision" yaml:"activeRevision"`
	LastKnownGoodRevision int64      `json:"lastKnownGoodRevision" yaml:"lastKnownGoodRevision"`
	PendingConfirmation   bool       `json:"pendingConfirmation" yaml:"pendingConfirmation"`
	ConfirmationBy        *time.Time `json:"confirmationBy,omitempty" yaml:"confirmationBy,omitempty"`
}

type Event struct {
	ID       int64           `json:"id" yaml:"id"`
	Time     time.Time       `json:"time" yaml:"time"`
	Kind     string          `json:"kind" yaml:"kind"`
	Severity string          `json:"severity" yaml:"severity"`
	Revision int64           `json:"revision,omitempty" yaml:"revision,omitempty"`
	Data     json.RawMessage `json:"data" yaml:"data"`
}

func Open(path string, options Options) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("database path is required")
	}
	if options.RetentionAge <= 0 {
		options.RetentionAge = DefaultRetentionAge
	}
	if options.RetentionBytes <= 0 {
		options.RetentionBytes = DefaultRetentionBytes
	}
	if options.FileMode == 0 {
		options.FileMode = 0o600
	}
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}
	dsn := path
	if path == ":memory:" {
		dsn = "file:firewall-memory?mode=memory&cache=shared"
		dsn += "&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_txlock=immediate"
	} else {
		dsn = "file:" + filepath.ToSlash(path) + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_txlock=immediate"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open SQLite: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, retentionAge: options.RetentionAge, retentionBytes: options.RetentionBytes}
	if err := s.init(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	if path != ":memory:" {
		for _, candidate := range []string{path, path + "-wal", path + "-shm"} {
			if err := os.Chmod(candidate, options.FileMode); err != nil && !os.IsNotExist(err) {
				_ = db.Close()
				return nil, fmt.Errorf("secure SQLite permissions for %s: %w", candidate, err)
			}
		}
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Backup writes a consistent snapshot of the database to the given path using
// SQLite's VACUUM INTO, which is safe to run while the store is open.
func (s *Store) Backup(ctx context.Context, destination string) error {
	if destination == "" {
		return fmt.Errorf("backup path is required")
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", destination); err != nil {
		return fmt.Errorf("backup database: %w", err)
	}
	return nil
}

// RestoreFile validates and atomically copies a backup database into
// destination. The source remains intact. Callers must close any Store that
// has destination open before invoking this function, then reopen it after
// success.
func RestoreFile(ctx context.Context, source, destination string) error {
	if source == "" || destination == "" {
		return fmt.Errorf("source and destination paths are required")
	}
	sourceAbs, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	destinationAbs, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	if sourceAbs == destinationAbs {
		return fmt.Errorf("backup source and state destination must differ")
	}
	if err := validateBackupFile(ctx, source); err != nil {
		return err
	}

	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open backup source: %w", err)
	}
	defer input.Close()
	if err := os.MkdirAll(filepath.Dir(destination), 0o750); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".firewall-restore-*")
	if err != nil {
		return fmt.Errorf("create restore staging file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := io.Copy(temporary, input); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("copy backup database: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync restored database: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close restored database: %w", err)
	}
	if err := validateBackupFile(ctx, temporaryPath); err != nil {
		return fmt.Errorf("validate staged database: %w", err)
	}
	// A cleanly closed SQLite WAL normally removes these. Remove stale
	// sidecars so they cannot be associated with the replacement database.
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(destination + suffix); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale SQLite sidecar: %w", err)
		}
	}
	if err := os.Rename(temporaryPath, destination); err != nil {
		return fmt.Errorf("replace state database: %w", err)
	}
	return nil
}

func validateBackupFile(ctx context.Context, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat backup database: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("backup database must be a non-empty regular file")
	}
	dsn := "file:" + filepath.ToSlash(path) + "?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open backup database read-only: %w", err)
	}
	defer db.Close()
	var active, lastKnownGood int64
	if err := db.QueryRowContext(ctx, "SELECT active_revision, last_known_good_revision FROM state WHERE singleton = 1").Scan(&active, &lastKnownGood); err != nil {
		return fmt.Errorf("validate backup state schema: %w", err)
	}
	var integrity string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&integrity); err != nil {
		return fmt.Errorf("check backup database integrity: %w", err)
	}
	if integrity != "ok" {
		return fmt.Errorf("backup database integrity check: %s", integrity)
	}
	return nil
}

func (s *Store) init(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS revisions (
    revision INTEGER PRIMARY KEY AUTOINCREMENT,
    hash TEXT NOT NULL,
    policy_json BLOB NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','confirmed','rolled_back')),
    previous_revision INTEGER NOT NULL DEFAULT 0,
    confirmation_token TEXT NOT NULL DEFAULT '',
    confirmation_deadline INTEGER,
    idempotency_key TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    rollback_reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    active_revision INTEGER NOT NULL DEFAULT 0,
    last_known_good_revision INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO state(singleton) VALUES(1);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    data_json BLOB NOT NULL,
    data_size INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_created_at_idx ON events(created_at);
`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("initialize SQLite schema: %w", err)
	}
	return nil
}

func (s *Store) Apply(ctx context.Context, p *policy.Policy, expectedRevision *int64, idempotencyKey, token string, timeout time.Duration) (ApplyResult, error) {
	if idempotencyKey == "" {
		return ApplyResult{}, fmt.Errorf("idempotency key is required")
	}
	if token == "" {
		return ApplyResult{}, fmt.Errorf("confirmation token is required")
	}
	if timeout <= 0 || timeout > 15*time.Minute {
		return ApplyResult{}, fmt.Errorf("confirmation timeout must be greater than zero and at most 15 minutes")
	}
	canonical, hash, err := policy.Canonical(p)
	if err != nil {
		return ApplyResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ApplyResult{}, err
	}
	defer tx.Rollback()

	if existing, ok, err := revisionByIdempotency(ctx, tx, idempotencyKey); err != nil {
		return ApplyResult{}, err
	} else if ok {
		if existing.Hash != hash {
			return ApplyResult{}, fmt.Errorf("idempotency key was already used for a different policy")
		}
		return ApplyResult{Revision: existing, Existing: true, IdempotencyKey: idempotencyKey}, tx.Commit()
	}

	status, err := statusTx(ctx, tx)
	if err != nil {
		return ApplyResult{}, err
	}
	if expectedRevision != nil && *expectedRevision != status.ActiveRevision {
		return ApplyResult{}, fmt.Errorf("%w: expected %d, active %d", ErrRevisionConflict, *expectedRevision, status.ActiveRevision)
	}
	now := time.Now().UTC()
	deadline := now.Add(timeout)
	result, err := tx.ExecContext(ctx, `
INSERT INTO revisions(hash, policy_json, state, previous_revision, confirmation_token, confirmation_deadline, idempotency_key, created_at)
VALUES(?, ?, 'pending', ?, ?, ?, ?, ?)`,
		hash, canonical, status.ActiveRevision, token, deadline.UnixMilli(), idempotencyKey, now.UnixMilli())
	if err != nil {
		return ApplyResult{}, fmt.Errorf("insert revision: %w", err)
	}
	revision, err := result.LastInsertId()
	if err != nil {
		return ApplyResult{}, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE state SET active_revision = ? WHERE singleton = 1", revision); err != nil {
		return ApplyResult{}, err
	}
	eventData, _ := json.Marshal(map[string]any{"hash": hash, "confirmationBy": deadline})
	if err := insertEventTx(ctx, tx, "policy.apply", "notice", revision, eventData); err != nil {
		return ApplyResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApplyResult{}, err
	}
	return ApplyResult{Revision: Revision{
		Number:            revision,
		Hash:              hash,
		Policy:            *p,
		State:             "pending",
		PreviousRevision:  status.ActiveRevision,
		ConfirmationToken: token,
		ConfirmationBy:    &deadline,
		CreatedAt:         now,
	}, IdempotencyKey: idempotencyKey}, s.Prune(ctx)
}

func (s *Store) Confirm(ctx context.Context, token string) (Revision, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Revision{}, err
	}
	defer tx.Rollback()
	status, err := statusTx(ctx, tx)
	if err != nil {
		return Revision{}, err
	}
	if status.ActiveRevision == 0 {
		return Revision{}, ErrNoPendingApply
	}
	current, err := revisionByNumber(ctx, tx, status.ActiveRevision)
	if err != nil {
		return Revision{}, err
	}
	if current.State != "pending" {
		return Revision{}, ErrNoPendingApply
	}
	if current.ConfirmationToken != token {
		return Revision{}, ErrInvalidToken
	}
	if current.ConfirmationBy == nil || !time.Now().UTC().Before(*current.ConfirmationBy) {
		if _, err := rollbackTx(ctx, tx, "confirmation timeout"); err != nil {
			return Revision{}, err
		}
		if err := tx.Commit(); err != nil {
			return Revision{}, err
		}
		return Revision{}, ErrConfirmationLate
	}
	if _, err := tx.ExecContext(ctx, "UPDATE revisions SET state = 'confirmed', confirmation_token = '', confirmation_deadline = NULL WHERE revision = ?", current.Number); err != nil {
		return Revision{}, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE state SET last_known_good_revision = ? WHERE singleton = 1", current.Number); err != nil {
		return Revision{}, err
	}
	if err := insertEventTx(ctx, tx, "policy.confirm", "notice", current.Number, json.RawMessage(`{}`)); err != nil {
		return Revision{}, err
	}
	if err := tx.Commit(); err != nil {
		return Revision{}, err
	}
	current.State = "confirmed"
	current.ConfirmationToken = ""
	current.ConfirmationBy = nil
	return current, nil
}

func (s *Store) Rollback(ctx context.Context, reason string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	target, err := rollbackTx(ctx, tx, reason)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return target, nil
}

func rollbackTx(ctx context.Context, tx *sql.Tx, reason string) (int64, error) {
	status, err := statusTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	if status.ActiveRevision == 0 {
		return 0, ErrNoActivePolicy
	}
	current, err := revisionByNumber(ctx, tx, status.ActiveRevision)
	if err != nil {
		return 0, err
	}
	target := current.PreviousRevision
	if target == current.Number {
		target = status.LastKnownGoodRevision
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE revisions SET state = 'rolled_back', rollback_reason = ?, confirmation_token = '', confirmation_deadline = NULL
WHERE revision = ?`, reason, current.Number); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE state SET active_revision = ?, last_known_good_revision = CASE WHEN last_known_good_revision = ? THEN ? ELSE last_known_good_revision END WHERE singleton = 1", target, current.Number, target); err != nil {
		return 0, err
	}
	eventData, _ := json.Marshal(map[string]any{"reason": reason, "targetRevision": target})
	if err := insertEventTx(ctx, tx, "policy.rollback", "warning", current.Number, eventData); err != nil {
		return 0, err
	}
	return target, nil
}

func (s *Store) ReconcileExpired(ctx context.Context) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	status, err := statusTx(ctx, tx)
	if err != nil || !status.PendingConfirmation || status.ConfirmationBy == nil {
		return false, err
	}
	if time.Now().UTC().Before(*status.ConfirmationBy) {
		return false, nil
	}
	if _, err := rollbackTx(ctx, tx, "confirmation timeout"); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (s *Store) Status(ctx context.Context) (Status, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT s.active_revision, s.last_known_good_revision,
       CASE WHEN r.state = 'pending' THEN 1 ELSE 0 END,
       r.confirmation_deadline
FROM state s LEFT JOIN revisions r ON r.revision = s.active_revision
WHERE s.singleton = 1`)
	var status Status
	var pending bool
	var deadline sql.NullInt64
	if err := row.Scan(&status.ActiveRevision, &status.LastKnownGoodRevision, &pending, &deadline); err != nil {
		return status, err
	}
	status.PendingConfirmation = pending
	if deadline.Valid {
		value := time.UnixMilli(deadline.Int64).UTC()
		status.ConfirmationBy = &value
	}
	return status, nil
}

func statusTx(ctx context.Context, tx *sql.Tx) (Status, error) {
	row := tx.QueryRowContext(ctx, `
SELECT s.active_revision, s.last_known_good_revision,
       CASE WHEN r.state = 'pending' THEN 1 ELSE 0 END,
       r.confirmation_deadline
FROM state s LEFT JOIN revisions r ON r.revision = s.active_revision
WHERE s.singleton = 1`)
	var status Status
	var pending bool
	var deadline sql.NullInt64
	if err := row.Scan(&status.ActiveRevision, &status.LastKnownGoodRevision, &pending, &deadline); err != nil {
		return status, err
	}
	status.PendingConfirmation = pending
	if deadline.Valid {
		value := time.UnixMilli(deadline.Int64).UTC()
		status.ConfirmationBy = &value
	}
	return status, nil
}

func (s *Store) ActivePolicy(ctx context.Context) (*Revision, error) {
	status, err := s.Status(ctx)
	if err != nil {
		return nil, err
	}
	if status.ActiveRevision == 0 {
		return nil, ErrNoActivePolicy
	}
	return s.Revision(ctx, status.ActiveRevision)
}

func (s *Store) Revision(ctx context.Context, number int64) (*Revision, error) {
	revision, err := revisionByNumber(ctx, s.db, number)
	if err != nil {
		return nil, err
	}
	return &revision, nil
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func revisionByNumber(ctx context.Context, q rowQuerier, number int64) (Revision, error) {
	return scanRevision(q.QueryRowContext(ctx, `
SELECT revision, hash, policy_json, state, previous_revision, confirmation_token,
       confirmation_deadline, created_at, rollback_reason
FROM revisions WHERE revision = ?`, number))
}

func revisionByIdempotency(ctx context.Context, q rowQuerier, key string) (Revision, bool, error) {
	revision, err := scanRevision(q.QueryRowContext(ctx, `
SELECT revision, hash, policy_json, state, previous_revision, confirmation_token,
       confirmation_deadline, created_at, rollback_reason
FROM revisions WHERE idempotency_key = ?`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return Revision{}, false, nil
	}
	return revision, err == nil, err
}

func scanRevision(row *sql.Row) (Revision, error) {
	var r Revision
	var raw []byte
	var deadline sql.NullInt64
	var created int64
	if err := row.Scan(&r.Number, &r.Hash, &raw, &r.State, &r.PreviousRevision, &r.ConfirmationToken, &deadline, &created, &r.RollbackReason); err != nil {
		return r, err
	}
	if err := json.Unmarshal(raw, &r.Policy); err != nil {
		return r, fmt.Errorf("decode stored policy: %w", err)
	}
	r.CreatedAt = time.UnixMilli(created).UTC()
	if deadline.Valid {
		value := time.UnixMilli(deadline.Int64).UTC()
		r.ConfirmationBy = &value
	}
	return r, nil
}

func (s *Store) AddEvent(ctx context.Context, kind, severity string, revision int64, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if len(raw) > 64<<10 {
		return fmt.Errorf("event data exceeds 64 KiB")
	}
	if _, err := s.db.ExecContext(ctx, `
INSERT INTO events(created_at, kind, severity, revision, data_json, data_size)
VALUES(?, ?, ?, ?, ?, ?)`, time.Now().UTC().UnixMilli(), kind, severity, revision, raw, eventSize(kind, severity, raw)); err != nil {
		return err
	}
	return s.Prune(ctx)
}

func insertEventTx(ctx context.Context, tx *sql.Tx, kind, severity string, revision int64, data []byte) error {
	_, err := tx.ExecContext(ctx, `
INSERT INTO events(created_at, kind, severity, revision, data_json, data_size)
VALUES(?, ?, ?, ?, ?, ?)`, time.Now().UTC().UnixMilli(), kind, severity, revision, data, eventSize(kind, severity, data))
	return err
}

func eventSize(kind, severity string, data []byte) int {
	// Include a conservative allowance for row/index metadata so the configured
	// budget bounds more than just the JSON blob.
	return len(kind) + len(severity) + len(data) + 96
}

func (s *Store) Events(ctx context.Context, afterID int64, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, created_at, kind, severity, revision, data_json
FROM events WHERE id > ? ORDER BY id ASC LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var event Event
		var millis int64
		if err := rows.Scan(&event.ID, &millis, &event.Kind, &event.Severity, &event.Revision, &event.Data); err != nil {
			return nil, err
		}
		event.Time = time.UnixMilli(millis).UTC()
		events = append(events, event)
	}
	return events, rows.Err()
}

func (s *Store) Prune(ctx context.Context) error {
	cutoff := time.Now().UTC().Add(-s.retentionAge).UnixMilli()
	if _, err := s.db.ExecContext(ctx, "DELETE FROM events WHERE created_at < ?", cutoff); err != nil {
		return err
	}
	var total sql.NullInt64
	if err := s.db.QueryRowContext(ctx, "SELECT SUM(data_size) FROM events").Scan(&total); err != nil {
		return err
	}
	if !total.Valid || total.Int64 <= s.retentionBytes {
		return nil
	}
	excess := total.Int64 - s.retentionBytes
	_, err := s.db.ExecContext(ctx, `
DELETE FROM events WHERE id <= (
  SELECT id FROM (
    SELECT id, SUM(data_size) OVER (ORDER BY id ASC) AS running
    FROM events
  )
  WHERE running >= ?
  ORDER BY id ASC
  LIMIT 1
)`, excess)
	return err
}
