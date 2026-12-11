package certificate

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"pqcpki/internal/audit"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

const (
	// serialRandomBytes uses 16 bytes with MSB masked (127 bits positive),
	// ensuring ASN.1 DER value octets are strictly <= 16 (well below RFC 5280's 20-octet limit).
	serialRandomBytes = 16
	maxSerialRetries  = 32
)

// SerialAllocation records a persisted serial number allocation for an issuer CA.
type SerialAllocation struct {
	IssuerID    string    `json:"issuer_id"`
	SerialHex   string    `json:"serial_hex"`
	ProfileName string    `json:"profile_name,omitempty"`
	AllocatedAt time.Time `json:"allocated_at"`
}

// SerialStore persists allocated serial numbers per issuer CA.
// Production deployments must back this interface with a transactional database.
type SerialStore interface {
	BackendName() string
	IsDevelopmentOnly() bool
	Reserve(ctx context.Context, alloc SerialAllocation) (bool, error)
	Has(ctx context.Context, issuerID, serialHex string) (bool, error)
	List(ctx context.Context, issuerID string) ([]SerialAllocation, error)
}

type serialLedgerFile struct {
	IssuerID    string             `json:"issuer_id"`
	UpdatedAt   time.Time          `json:"updated_at"`
	Allocations []SerialAllocation `json:"allocations"`
}

// maxLedgerLineBytes bounds a single JSONL ledger record.
const maxLedgerLineBytes = 64 * 1024

// FileSerialStore is a DEVELOPMENT-ONLY persistent serial store backed by one
// append-only JSON Lines ledger per issuer (<issuer>.jsonl).
//
// Every operation holds an exclusive cross-process file lock, so concurrent
// pqc-pki processes cannot lose each other's reservations, and reservations are
// O(1) appends (no whole-ledger rewrite), so the ledger has no size ceiling.
// Production deployments should use SQLSerialStore (UNIQUE-constrained table).
type FileSerialStore struct {
	mu      sync.Mutex
	baseDir string
}

// NewFileSerialStore initializes a file-backed serial ledger inside baseDir.
func NewFileSerialStore(baseDir string) (*FileSerialStore, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, pkierrors.Wrap("new_serial_store", pkierrors.ErrInvalidInput, "serial store base directory must not be empty")
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, pkierrors.Wrap("new_serial_store", err, "failed to resolve serial store directory")
	}
	if err := filesystem.EnsureDir(absBase, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}
	return &FileSerialStore{baseDir: absBase}, nil
}

// BackendName returns "file".
func (s *FileSerialStore) BackendName() string { return "file" }

// IsDevelopmentOnly returns true because FileSerialStore is intended for development only.
func (s *FileSerialStore) IsDevelopmentOnly() bool { return true }

// Reserve atomically checks and persists alloc for alloc.IssuerID, returning false if duplicate.
func (s *FileSerialStore) Reserve(ctx context.Context, alloc SerialAllocation) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := filesystem.ValidateIdentifier(alloc.IssuerID); err != nil {
		return false, err
	}
	if strings.TrimSpace(alloc.SerialHex) == "" {
		return false, pkierrors.Wrap("reserve_serial", pkierrors.ErrInvalidSerial, "serial_hex must not be empty")
	}
	alloc.SerialHex = strings.ToLower(strings.TrimSpace(alloc.SerialHex))
	alloc.AllocatedAt = alloc.AllocatedAt.UTC()
	if alloc.AllocatedAt.IsZero() {
		alloc.AllocatedAt = time.Now().UTC()
	}

	var reserved bool
	err := s.withLedger(ctx, alloc.IssuerID, func(path string) error {
		found, err := scanLedger(path, alloc.IssuerID, func(existing SerialAllocation) bool {
			return strings.EqualFold(existing.SerialHex, alloc.SerialHex)
		})
		if err != nil || found {
			return err
		}
		line, err := json.Marshal(alloc)
		if err != nil {
			return pkierrors.Wrap("reserve_serial", err, "failed to marshal serial allocation")
		}
		if err := appendLedgerLine(path, append(line, '\n')); err != nil {
			return pkierrors.Wrap("reserve_serial", err, "failed to persist serial allocation")
		}
		reserved = true
		return nil
	})
	return reserved, err
}

// Has reports whether serialHex has already been issued by issuerID.
func (s *FileSerialStore) Has(ctx context.Context, issuerID, serialHex string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := filesystem.ValidateIdentifier(issuerID); err != nil {
		return false, err
	}
	var found bool
	err := s.withLedger(ctx, issuerID, func(path string) error {
		var scanErr error
		found, scanErr = scanLedger(path, issuerID, func(existing SerialAllocation) bool {
			return strings.EqualFold(existing.SerialHex, serialHex)
		})
		return scanErr
	})
	return found, err
}

// List returns all recorded allocations for issuerID.
func (s *FileSerialStore) List(ctx context.Context, issuerID string) ([]SerialAllocation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := filesystem.ValidateIdentifier(issuerID); err != nil {
		return nil, err
	}
	var out []SerialAllocation
	err := s.withLedger(ctx, issuerID, func(path string) error {
		_, scanErr := scanLedger(path, issuerID, func(existing SerialAllocation) bool {
			out = append(out, existing)
			return false
		})
		return scanErr
	})
	return out, err
}

// withLedger runs fn with the issuer's ledger path while holding both the
// in-process mutex and the cross-process file lock, migrating a legacy
// whole-file JSON ledger to JSON Lines on first use.
func (s *FileSerialStore) withLedger(ctx context.Context, issuerID string, fn func(path string) error) error {
	path, err := filesystem.ResolveSafePath(s.baseDir, issuerID+".jsonl")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	lock, err := filesystem.LockPath(ctx, path, 0)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	if err := s.migrateLegacyLedgerLocked(issuerID, path); err != nil {
		return err
	}
	return fn(path)
}

func (s *FileSerialStore) migrateLegacyLedgerLocked(issuerID, jsonlPath string) error {
	legacyPath, err := filesystem.ResolveSafePath(s.baseDir, issuerID+".json")
	if err != nil {
		return err
	}
	data, err := filesystem.ReadRegularFile(legacyPath, 1<<30)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return pkierrors.Wrap("load_serial_ledger", err, "failed to read legacy serial ledger")
	}
	var ledger serialLedgerFile
	if err := json.Unmarshal(data, &ledger); err != nil {
		return pkierrors.Wrap("load_serial_ledger", errors.Join(pkierrors.ErrInvalidSerial, err), "corrupted legacy serial ledger JSON")
	}
	if ledger.IssuerID != "" && ledger.IssuerID != issuerID {
		return pkierrors.Wrap("load_serial_ledger", pkierrors.ErrInvalidSerial, "serial ledger issuer mismatch")
	}
	var buf strings.Builder
	for _, alloc := range ledger.Allocations {
		if alloc.IssuerID == "" {
			alloc.IssuerID = issuerID
		}
		line, err := json.Marshal(alloc)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if buf.Len() > 0 {
		if err := appendLedgerLine(jsonlPath, []byte(buf.String())); err != nil {
			return pkierrors.Wrap("migrate_serial_ledger", err, "failed to write migrated serial ledger")
		}
	}
	return os.Rename(legacyPath, legacyPath+".migrated")
}

// scanLedger streams path line by line (constant memory) and calls visit for
// each allocation, stopping early (and returning true) when visit returns true.
func scanLedger(path, issuerID string, visit func(SerialAllocation) bool) (bool, error) {
	f, _, err := filesystem.OpenRegularFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, pkierrors.Wrap("load_serial_ledger", err, "failed to open serial ledger")
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 4096), maxLedgerLineBytes)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := scanner.Bytes()
		if len(raw) == 0 {
			continue
		}
		var alloc SerialAllocation
		if err := json.Unmarshal(raw, &alloc); err != nil {
			return false, pkierrors.Wrap("load_serial_ledger", errors.Join(pkierrors.ErrInvalidSerial, err), fmt.Sprintf("corrupted serial ledger line %d", lineNo))
		}
		if alloc.IssuerID != issuerID {
			return false, pkierrors.Wrap("load_serial_ledger", pkierrors.ErrInvalidSerial, fmt.Sprintf("serial ledger issuer mismatch on line %d", lineNo))
		}
		if visit(alloc) {
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, pkierrors.Wrap("load_serial_ledger", err, "failed to scan serial ledger")
	}
	return false, nil
}

func appendLedgerLine(path string, data []byte) error {
	f, err := filesystem.OpenAppendPrivate(path)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// SerialNumberManager is the single canonical RFC 5280 serial number allocator
// shared by Root CA and Intermediate CA issuance workflows.
type SerialNumberManager struct {
	mu      sync.Mutex
	store   SerialStore
	auditor audit.Logger
}

// NewSerialNumberManager constructs a SerialNumberManager backed by store and auditor.
func NewSerialNumberManager(store SerialStore, auditor audit.Logger) (*SerialNumberManager, error) {
	if store == nil {
		return nil, pkierrors.Wrap("new_serial_manager", pkierrors.ErrInvalidInput, "serial store must not be nil")
	}
	if auditor == nil {
		auditor = audit.NopLogger{}
	}
	return &SerialNumberManager{
		store:   store,
		auditor: auditor,
	}, nil
}

// Allocate generates a cryptographically random, positive, RFC 5280-compliant
// unique serial number for issuerID and persists it atomically.
func (m *SerialNumberManager) Allocate(ctx context.Context, issuerID, profileName string) (*big.Int, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := filesystem.ValidateIdentifier(issuerID); err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for attempt := 0; attempt < maxSerialRetries; attempt++ {
		serial, err := generateRandomPositiveSerial()
		if err != nil {
			_ = m.auditSerial(ctx, issuerID, "", profileName, audit.OutcomeFailure, err)
			return nil, err
		}
		if err := ValidateSerialRFC5280(serial); err != nil {
			continue
		}
		serialHex := FormatSerialHex(serial)
		reserved, err := m.store.Reserve(ctx, SerialAllocation{
			IssuerID:    issuerID,
			SerialHex:   serialHex,
			ProfileName: profileName,
			AllocatedAt: time.Now().UTC(),
		})
		if err != nil {
			_ = m.auditSerial(ctx, issuerID, serialHex, profileName, audit.OutcomeFailure, err)
			return nil, err
		}
		if reserved {
			if err := m.auditSerial(ctx, issuerID, serialHex, profileName, audit.OutcomeSuccess, nil); err != nil {
				return nil, err
			}
			return serial, nil
		}
	}

	err := pkierrors.Wrap("allocate_serial", pkierrors.ErrSerialCollision, fmt.Sprintf("exceeded %d collision retries for issuer %q", maxSerialRetries, issuerID))
	_ = m.auditSerial(ctx, issuerID, "", profileName, audit.OutcomeFailure, err)
	return nil, err
}

// ValidateSerialRFC5280 verifies that serial is strictly positive and fits
// within RFC 5280 Section 4.1.2.2's 20-octet ASN.1 INTEGER value limit.
func ValidateSerialRFC5280(serial *big.Int) error {
	if serial == nil || serial.Sign() <= 0 {
		return pkierrors.Wrap("validate_serial", pkierrors.ErrInvalidSerial, "certificate serial number must be strictly positive")
	}
	raw := serial.Bytes()
	if len(raw) > 20 || (len(raw) == 20 && raw[0]&0x80 != 0) {
		return pkierrors.Wrap("validate_serial", pkierrors.ErrInvalidSerial, "certificate serial number exceeds 20 ASN.1 octets")
	}
	return nil
}

// FormatSerialHex formats a serial number as lowercase hexadecimal.
func FormatSerialHex(serial *big.Int) string {
	if serial == nil {
		return ""
	}
	return fmt.Sprintf("%x", serial)
}

func generateRandomPositiveSerial() (*big.Int, error) {
	buf := make([]byte, serialRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, pkierrors.Wrap("generate_serial", err, "failed to read cryptographic randomness")
	}
	buf[0] &= 0x7f // Clear sign bit so DER encoding never exceeds 16 octets.
	serial := new(big.Int).SetBytes(buf)
	if serial.Sign() <= 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

func (m *SerialNumberManager) auditSerial(ctx context.Context, issuerID, serialHex, profileName string, outcome string, err error) error {
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	meta := map[string]string{}
	if serialHex != "" {
		meta["serial_number"] = serialHex
	}
	if profileName != "" {
		meta["profile"] = profileName
	}
	ev := audit.NewEvent(
		"serial.allocate",
		"serial-manager",
		"ca",
		"serial",
		issuerID,
		m.store.BackendName(),
		"",
		outcome,
		reason,
		meta,
	)
	return m.auditor.Log(ctx, ev)
}

// IsAllocated reports whether serialHex was allocated for issuerID. Revocation
// uses it to refuse revoking serials this CA never issued.
func (m *SerialNumberManager) IsAllocated(ctx context.Context, issuerID, serialHex string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return m.store.Has(ctx, issuerID, strings.ToLower(serialHex))
}

// Store exposes the underlying SerialStore.
func (m *SerialNumberManager) Store() SerialStore { return m.store }
