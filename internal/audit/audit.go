// Package audit defines the canonical AuditEvent structure and tamper-evident
// hash-chained structured audit logging utilities shared across all
// IntelliDiode PQC-PKI components.
package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

// Outcome constants for AuditEvent.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
)

var genesisHash = strings.Repeat("0", 64)

// AuditEvent is the canonical structured audit record shared across Root CA,
// Intermediate CA, Leaf, KeyManager, and SerialNumberManager operations.
type AuditEvent struct {
	EventID      string            `json:"event_id"`
	Timestamp    time.Time         `json:"timestamp"`
	Action       string            `json:"action"`
	Actor        string            `json:"actor"`
	Role         string            `json:"role,omitempty"`
	ResourceType string            `json:"resource_type"`
	ResourceID   string            `json:"resource_id"`
	Backend      string            `json:"backend,omitempty"`
	Algorithm    string            `json:"algorithm,omitempty"`
	Outcome      string            `json:"outcome"`
	Reason       string            `json:"reason,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	PrevHash     string            `json:"prev_hash,omitempty"`
	EventHash    string            `json:"event_hash,omitempty"`
}

// Logger writes canonical AuditEvent records.
type Logger interface {
	Log(ctx context.Context, event AuditEvent) error
}

// NewEvent constructs a sanitized AuditEvent with a random EventID and UTC timestamp.
func NewEvent(action, actor, role, resourceType, resourceID, backend, algorithm, outcome, reason string, meta map[string]string) AuditEvent {
	var idBytes [16]byte
	_, _ = rand.Read(idBytes[:])

	var cleanMeta map[string]string
	if len(meta) > 0 {
		cleanMeta = make(map[string]string, len(meta))
		for k, v := range meta {
			cleanMeta[k] = pkierrors.RedactSensitive(v)
		}
	}

	return AuditEvent{
		EventID:      hex.EncodeToString(idBytes[:]),
		Timestamp:    time.Now().UTC().Round(0),
		Action:       action,
		Actor:        actor,
		Role:         role,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Backend:      backend,
		Algorithm:    algorithm,
		Outcome:      outcome,
		Reason:       pkierrors.RedactSensitive(reason),
		Metadata:     cleanMeta,
	}
}

// NopLogger discards audit events. Suitable for unit tests that do not assert on audit trails.
type NopLogger struct{}

// Log implements Logger as a no-op.
func (NopLogger) Log(context.Context, AuditEvent) error {
	return nil
}

// JSONLineLogger writes tamper-evident hash-chained JSON-encoded AuditEvent records to an io.Writer.
type JSONLineLogger struct {
	mu       sync.Mutex
	w        io.Writer
	lastHash string
}

// NewJSONLineLogger wraps w in a concurrency-safe hash-chained JSON line audit logger.
func NewJSONLineLogger(w io.Writer) *JSONLineLogger {
	return &JSONLineLogger{w: w, lastHash: genesisHash}
}

// Log writes event as a hash-chained JSON line after redacting sensitive values.
//
// Audit records are written even when ctx is already cancelled or past its
// deadline: an operation that failed BECAUSE it timed out must still leave
// evidence. Callers bound the write itself, not the decision to record it.
func (l *JSONLineLogger) Log(_ context.Context, event AuditEvent) error {
	if l == nil || l.w == nil {
		return nil
	}
	sanitizeEvent(&event)

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.lastHash == "" {
		l.lastHash = genesisHash
	}
	line, nextHash, err := chainAndMarshal(l.lastHash, &event)
	if err != nil {
		return err
	}
	if _, err := l.w.Write(line); err != nil {
		return err
	}
	l.lastHash = nextHash
	return nil
}

// FileLogger appends tamper-evident hash-chained JSON lines to a dedicated
// audit log file with restrictive 0600 permissions.
//
// Every append runs under an exclusive cross-process file lock and re-reads the
// chain head from the file itself, so several pqc-pki processes writing the
// same log (for example concurrent `leaf issue` runs) extend one consistent
// hash chain instead of forking it.
type FileLogger struct {
	mu   sync.Mutex
	path string
}

// NewFileLogger initializes an audit file logger at path, ensuring parent
// directory creation without following symlinks.
func NewFileLogger(path string) (*FileLogger, error) {
	dir := filepath.Dir(path)
	if err := filesystem.EnsureDir(dir, filesystem.PrivateDirPerm, false); err != nil {
		return nil, err
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	safePath, err := filesystem.ResolveSafePath(absDir, filepath.Base(path))
	if err != nil {
		return nil, err
	}
	return &FileLogger{path: safePath}, nil
}

// Path returns the absolute audit log path.
func (l *FileLogger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Log appends the sanitized, hash-chained AuditEvent as a JSON line and syncs the file.
// Like JSONLineLogger.Log, it records the event even if ctx is cancelled.
func (l *FileLogger) Log(ctx context.Context, event AuditEvent) error {
	_, _, err := l.Append(ctx, event)
	return err
}

// Append is Log that also returns the chained event and the exact JSON line
// written, so forwarders can ship byte-identical records to remote storage.
func (l *FileLogger) Append(ctx context.Context, event AuditEvent) (AuditEvent, []byte, error) {
	if l == nil {
		return AuditEvent{}, nil, nil
	}
	sanitizeEvent(&event)

	l.mu.Lock()
	defer l.mu.Unlock()

	lockCtx := context.Background()
	if ctx != nil {
		lockCtx = context.WithoutCancel(ctx)
	}
	lock, err := filesystem.LockPath(lockCtx, l.path, 0)
	if err != nil {
		return AuditEvent{}, nil, err
	}
	defer lock.Unlock()

	lastHash, err := readLastEventHash(l.path)
	if err != nil {
		return AuditEvent{}, nil, err
	}
	line, _, err := chainAndMarshal(lastHash, &event)
	if err != nil {
		return AuditEvent{}, nil, err
	}

	f, err := filesystem.OpenAppendPrivate(l.path)
	if err != nil {
		return AuditEvent{}, nil, err
	}
	defer f.Close()

	if _, err := f.Write(line); err != nil {
		return AuditEvent{}, nil, err
	}
	if err := f.Sync(); err != nil {
		return AuditEvent{}, nil, err
	}
	return event, line, nil
}

// MemoryLogger records hash-chained audit events in memory for verification in unit and integration tests.
type MemoryLogger struct {
	mu       sync.Mutex
	lastHash string
	events   []AuditEvent
}

// Log records a copy of event in memory (even when ctx is cancelled, matching FileLogger).
func (m *MemoryLogger) Log(_ context.Context, event AuditEvent) error {
	sanitizeEvent(&event)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastHash == "" {
		m.lastHash = genesisHash
	}
	event.PrevHash = m.lastHash
	nextHash, err := computeEventHash(event)
	if err != nil {
		return err
	}
	event.EventHash = nextHash
	m.lastHash = nextHash
	m.events = append(m.events, event)
	return nil
}

// Events returns a snapshot of recorded AuditEvent items.
func (m *MemoryLogger) Events() []AuditEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AuditEvent, len(m.events))
	for i, ev := range m.events {
		if len(ev.Metadata) > 0 {
			metaCopy := make(map[string]string, len(ev.Metadata))
			for k, v := range ev.Metadata {
				metaCopy[k] = v
			}
			ev.Metadata = metaCopy
		}
		out[i] = ev
	}
	return out
}

// VerifyAuditLogFile validates the SHA-256 hash chain across every JSON line in path
// by streaming line-by-line without loading the entire log into memory.
func VerifyAuditLogFile(path string) (int, error) {
	f, _, err := filesystem.OpenRegularFile(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), int(filesystem.MaxKeyFileBytes))

	expectedPrev := genesisHash
	count := 0
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return count, fmt.Errorf("audit line %d invalid JSON: %w", count+1, err)
		}
		if ev.PrevHash != expectedPrev {
			return count, fmt.Errorf("audit tamper detected on line %d: prev_hash mismatch", count+1)
		}
		recordedHash := ev.EventHash
		if recordedHash == "" {
			return count, fmt.Errorf("audit line %d missing event_hash", count+1)
		}
		expectedHash, err := computeEventHash(ev)
		if err != nil {
			return count, err
		}
		if recordedHash != expectedHash {
			return count, fmt.Errorf("audit tamper detected on line %d: event_hash mismatch", count+1)
		}
		expectedPrev = recordedHash
		count++
	}
	if err := scanner.Err(); err != nil {
		return count, err
	}
	return count, nil
}

func readLastEventHash(path string) (string, error) {
	f, info, err := filesystem.OpenRegularFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return genesisHash, nil
		}
		return "", err
	}
	defer f.Close()

	size := info.Size()
	if size == 0 {
		return genesisHash, nil
	}

	var lastLine []byte
	for tailSize := int64(64 * 1024); ; tailSize *= 2 {
		if tailSize > filesystem.MaxKeyFileBytes {
			tailSize = filesystem.MaxKeyFileBytes
		}
		start := size - tailSize
		if start < 0 {
			start = 0
		}
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return "", err
		}
		buf := make([]byte, size-start)
		if _, err := io.ReadFull(f, buf); err != nil {
			return "", err
		}
		trimmed := bytes.TrimRight(buf, " \t\r\n")
		if len(trimmed) == 0 {
			if start == 0 {
				return genesisHash, nil
			}
			if tailSize >= filesystem.MaxKeyFileBytes {
				break
			}
			continue
		}
		if idx := bytes.LastIndexByte(trimmed, '\n'); idx >= 0 {
			lastLine = bytes.TrimSpace(trimmed[idx+1:])
			break
		}
		if start == 0 {
			lastLine = bytes.TrimSpace(trimmed)
			break
		}
		if tailSize >= filesystem.MaxKeyFileBytes {
			break
		}
	}

	// Fallback to streaming scan only if trailing line/whitespace exceeded MaxKeyFileBytes.
	if len(lastLine) == 0 {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), int(filesystem.MaxKeyFileBytes))
		for scanner.Scan() {
			if line := bytes.TrimSpace(scanner.Bytes()); len(line) > 0 {
				lastLine = append(lastLine[:0], line...)
			}
		}
		if err := scanner.Err(); err != nil {
			return "", err
		}
		if len(lastLine) == 0 {
			return genesisHash, nil
		}
	}

	var ev AuditEvent
	if err := json.Unmarshal(lastLine, &ev); err != nil {
		return "", fmt.Errorf("corrupted final audit entry: %w", err)
	}
	if ev.EventHash == "" {
		return "", errors.New("final audit entry missing event_hash")
	}
	return ev.EventHash, nil
}

func chainAndMarshal(prevHash string, event *AuditEvent) ([]byte, string, error) {
	event.PrevHash = prevHash
	event.EventHash = ""
	hash, err := computeEventHash(*event)
	if err != nil {
		return nil, "", err
	}
	event.EventHash = hash
	line, err := json.Marshal(event)
	if err != nil {
		return nil, "", err
	}
	line = append(line, '\n')
	return line, hash, nil
}

func computeEventHash(event AuditEvent) (string, error) {
	event.EventHash = ""
	event.Timestamp = event.Timestamp.UTC().Round(0)
	payload, err := json.Marshal(event)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

func sanitizeEvent(event *AuditEvent) {
	if event.EventID == "" {
		var idBytes [16]byte
		_, _ = rand.Read(idBytes[:])
		event.EventID = hex.EncodeToString(idBytes[:])
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC().Round(0)
	} else {
		event.Timestamp = event.Timestamp.UTC().Round(0)
	}
	event.Reason = pkierrors.RedactSensitive(event.Reason)
	if len(event.Metadata) > 0 {
		cloned := make(map[string]string, len(event.Metadata))
		for k, v := range event.Metadata {
			cloned[k] = pkierrors.RedactSensitive(v)
		}
		event.Metadata = cloned
	}
}
