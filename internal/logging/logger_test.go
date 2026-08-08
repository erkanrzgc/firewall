package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenWritesJSON(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(Agent, Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	WriteEvent(logger, "policy.apply", "revision", 3, "hash", "abc")
	_ = logger
	data, err := os.ReadFile(filepath.Join(dir, "agent.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"kind":"policy.apply"`) {
		t.Fatalf("expected JSON event in log, got: %s", data)
	}
	if !strings.Contains(string(data), `"revision":3`) {
		t.Fatalf("expected revision field, got: %s", data)
	}
}

func TestOpenCreatesDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "logs")
	logger, err := Open(Guard, Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("started")
	if _, err := os.Stat(filepath.Join(dir, "guard.log")); err != nil {
		t.Fatalf("guard log not created: %v", err)
	}
}

func TestOpenUsesEnvDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FIREWALL_LOG_DIR", dir)
	logger, err := Open(Audit, Config{})
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("test")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range entries {
		if entry.Name() == "audit.log" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected audit.log in env-configured directory")
	}
}

func TestRotatingWriterRotates(t *testing.T) {
	dir := t.TempDir()
	writer := &rotatingWriter{
		path:     filepath.Join(dir, "test.log"),
		maxBytes: 100,
		backups:  3,
	}
	line := strings.Repeat("x", 60) + "\n"
	for i := 0; i < 10; i++ {
		if _, err := writer.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	// At least one backup must exist after exceeding the size budget.
	if _, err := os.Stat(writer.path + ".1"); err != nil {
		t.Fatalf("expected rotated backup: %v", err)
	}
}

func TestRotatingWriterBoundedBackups(t *testing.T) {
	dir := t.TempDir()
	writer := &rotatingWriter{
		path:     filepath.Join(dir, "test.log"),
		maxBytes: 50,
		backups:  2,
	}
	line := strings.Repeat("y", 40) + "\n"
	for i := 0; i < 20; i++ {
		if _, err := writer.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(writer.path + ".3"); err == nil {
		t.Fatal("backup .3 should not exist beyond backups=2")
	}
}
