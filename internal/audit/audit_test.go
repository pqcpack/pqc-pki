package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"pqcpki/internal/audit"
	"pqcpki/internal/filesystem"
)

func TestAuditEventRedactsSensitiveMaterial(t *testing.T) {
	var buf bytes.Buffer
	logger := audit.NewJSONLineLogger(&buf)

	ev := audit.NewEvent(
		"key.generate",
		"cli",
		"root",
		"key",
		"root-ca-key",
		"file",
		"ML-DSA-65",
		audit.OutcomeFailure,
		"-----BEGIN PRIVATE KEY-----\nTOPSECRET\n-----END PRIVATE KEY-----",
		map[string]string{
			"leak": "-----BEGIN PRIVATE KEY-----\nANOTHERSECRET\n-----END PRIVATE KEY-----",
		},
	)
	if err := logger.Log(context.Background(), ev); err != nil {
		t.Fatalf("log failed: %v", err)
	}

	out := buf.String()
	if strings.Contains(out, "TOPSECRET") || strings.Contains(out, "ANOTHERSECRET") {
		t.Fatalf("audit output leaked private key material: %s", out)
	}

	var decoded audit.AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &decoded); err != nil {
		t.Fatalf("invalid audit JSON line: %v", err)
	}
	if decoded.Timestamp.Location().String() != "UTC" {
		t.Fatalf("expected UTC timestamp, got %s", decoded.Timestamp.Location())
	}
}

func TestFileLoggerConcurrentWritesAndPermissions(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	logger, err := audit.NewFileLogger(logPath)
	if err != nil {
		t.Fatalf("NewFileLogger failed: %v", err)
	}

	const workers = 10
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			ev := audit.NewEvent("key.verify", "test", "key-management", "key", "k1", "file", "ML-DSA-65", audit.OutcomeSuccess, "", nil)
			if err := logger.Log(context.Background(), ev); err != nil {
				t.Errorf("concurrent Log failed: %v", err)
			}
		}()
	}
	wg.Wait()

	if err := filesystem.CheckPrivateFilePermissions(logPath); err != nil {
		t.Fatalf("expected audit log file to have restricted permissions: %v", err)
	}
	data, err := filesystem.ReadRegularFile(logPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		t.Fatalf("read audit log failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != workers {
		t.Fatalf("expected %d audit lines, got %d", workers, len(lines))
	}

	// Reopen FileLogger (simulating restart) and append another event.
	reopened, err := audit.NewFileLogger(logPath)
	if err != nil {
		t.Fatalf("reopen NewFileLogger failed: %v", err)
	}
	if err := reopened.Log(context.Background(), audit.NewEvent("root.init", "admin", "root", "certificate", "root-ca", "file", "ML-DSA-65", audit.OutcomeSuccess, "", nil)); err != nil {
		t.Fatalf("reopened Log failed: %v", err)
	}

	count, err := audit.VerifyAuditLogFile(logPath)
	if err != nil || count != workers+1 {
		t.Fatalf("VerifyAuditLogFile failed: count=%d err=%v", count, err)
	}

	// Tampering with any line must be detected immediately.
	tampered := strings.Replace(string(data), "key.verify", "key.tamper", 1)
	tamperPath := filepath.Join(dir, "tampered.jsonl")
	if err := os.WriteFile(tamperPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered log failed: %v", err)
	}
	if _, err := audit.VerifyAuditLogFile(tamperPath); err == nil {
		t.Fatalf("expected VerifyAuditLogFile to reject modified audit log")
	}
}

func TestAuditStreamingMultiChunkTailAndImmutableCallerMetadata(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "large-audit.jsonl")

	logger, err := audit.NewFileLogger(logPath)
	if err != nil {
		t.Fatalf("NewFileLogger failed: %v", err)
	}

	// Write enough events (>100 KiB) to exceed the 64 KiB initial tail window.
	padding := strings.Repeat("x", 512)
	for i := 0; i < 160; i++ {
		ev := audit.NewEvent("leaf.issue", "operator", "intermediate", "certificate", fmt.Sprintf("cert-%03d", i), "file", "ML-DSA-65", audit.OutcomeSuccess, "", map[string]string{
			"pad": padding,
		})
		if err := logger.Log(context.Background(), ev); err != nil {
			t.Fatalf("Log(%d) failed: %v", i, err)
		}
	}

	// Reopen logger across process restart boundary and append one more event.
	reopened, err := audit.NewFileLogger(logPath)
	if err != nil {
		t.Fatalf("reopen NewFileLogger failed: %v", err)
	}
	if err := reopened.Log(context.Background(), audit.NewEvent("root.export", "operator", "root", "certificate", "root-ca", "file", "ML-DSA-65", audit.OutcomeSuccess, "", nil)); err != nil {
		t.Fatalf("reopened Log failed: %v", err)
	}

	count, err := audit.VerifyAuditLogFile(logPath)
	if err != nil || count != 161 {
		t.Fatalf("VerifyAuditLogFile failed on multi-chunk log: count=%d err=%v", count, err)
	}

	// Verify caller metadata map is not mutated when Log redacts values or runs concurrently.
	sharedMeta := map[string]string{
		"secret": "-----BEGIN PRIVATE KEY-----\nDO_NOT_MUTATE\n-----END PRIVATE KEY-----",
	}
	mem := &audit.MemoryLogger{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ev := audit.NewEvent("key.inspect", "actor", "leaf", "key", "k1", "file", "ML-DSA-65", audit.OutcomeFailure, "", sharedMeta)
			if err := mem.Log(context.Background(), ev); err != nil {
				t.Errorf("MemoryLogger.Log failed: %v", err)
			}
		}()
	}
	wg.Wait()

	if !strings.Contains(sharedMeta["secret"], "DO_NOT_MUTATE") {
		t.Fatalf("caller Metadata map was mutated by logger: %v", sharedMeta)
	}
	for _, recorded := range mem.Events() {
		if strings.Contains(recorded.Metadata["secret"], "DO_NOT_MUTATE") {
			t.Fatalf("expected recorded Metadata to be redacted")
		}
	}
}
