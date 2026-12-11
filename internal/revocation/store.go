// Package revocation implements certificate revocation for the PQC-PKI:
// a revocation store, ML-DSA-signed X.509 CRLs (RFC 5280), an RFC 6960 OCSP
// responder and client, and relying-party revocation checkers.
package revocation

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

// Reason is an RFC 5280 §5.3.1 CRLReason code.
type Reason int

// Supported revocation reasons. certificateHold (6) and removeFromCRL (8) are
// deliberately unsupported: revocation in this PKI is permanent.
const (
	ReasonUnspecified          Reason = 0
	ReasonKeyCompromise        Reason = 1
	ReasonCACompromise         Reason = 2
	ReasonAffiliationChanged   Reason = 3
	ReasonSuperseded           Reason = 4
	ReasonCessationOfOperation Reason = 5
	ReasonPrivilegeWithdrawn   Reason = 9
	ReasonAACompromise         Reason = 10
)

var reasonNames = map[Reason]string{
	ReasonUnspecified:          "unspecified",
	ReasonKeyCompromise:        "keyCompromise",
	ReasonCACompromise:         "cACompromise",
	ReasonAffiliationChanged:   "affiliationChanged",
	ReasonSuperseded:           "superseded",
	ReasonCessationOfOperation: "cessationOfOperation",
	ReasonPrivilegeWithdrawn:   "privilegeWithdrawn",
	ReasonAACompromise:         "aACompromise",
}

func (r Reason) String() string {
	if n, ok := reasonNames[r]; ok {
		return n
	}
	return fmt.Sprintf("reason(%d)", int(r))
}

// SupportedReasons returns canonical RFC 5280 reason names supported by this PKI
// ordered deterministically by CRLReason code.
func SupportedReasons() []string {
	codes := make([]int, 0, len(reasonNames))
	for r := range reasonNames {
		codes = append(codes, int(r))
	}
	sort.Ints(codes)
	out := make([]string, 0, len(codes))
	for _, c := range codes {
		out = append(out, reasonNames[Reason(c)])
	}
	return out
}

// ParseReason accepts RFC 5280 names (case-insensitive) or numeric codes.
func ParseReason(raw string) (Reason, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ReasonUnspecified, nil
	}
	if n, err := strconv.Atoi(trimmed); err == nil {
		if _, ok := reasonNames[Reason(n)]; ok {
			return Reason(n), nil
		}
	}
	for r, name := range reasonNames {
		if strings.EqualFold(name, trimmed) {
			return r, nil
		}
	}
	return 0, pkierrors.Wrap("parse_reason", pkierrors.ErrInvalidInput, fmt.Sprintf("unsupported revocation reason %q (certificateHold/removeFromCRL are not supported)", raw))
}

// Entry is a persisted revocation.
type Entry struct {
	IssuerID  string    `json:"issuer_id"`
	SerialHex string    `json:"serial_hex"`
	RevokedAt time.Time `json:"revoked_at"`
	Reason    Reason    `json:"reason"`
	RevokedBy string    `json:"revoked_by,omitempty"`
}

// Serial returns the entry's serial number.
func (e Entry) Serial() (*big.Int, error) {
	n, ok := new(big.Int).SetString(e.SerialHex, 16)
	if !ok || n.Sign() <= 0 {
		return nil, pkierrors.Wrap("revocation_entry", pkierrors.ErrInvalidSerial, "invalid serial in revocation entry")
	}
	return n, nil
}

// Store persists revocations and CRL numbers per issuer.
type Store interface {
	BackendName() string
	// Revoke records e; it returns ErrAlreadyRevoked if the serial is already revoked.
	Revoke(ctx context.Context, e Entry) error
	// Get returns the entry for serialHex or (nil, nil) when not revoked.
	Get(ctx context.Context, issuerID, serialHex string) (*Entry, error)
	List(ctx context.Context, issuerID string) ([]Entry, error)
	// NextCRLNumber atomically allocates the next monotonically increasing CRL number.
	NextCRLNumber(ctx context.Context, issuerID string) (*big.Int, error)
}

// NormalizeSerialHex lower-cases and strips leading zeros/colons.
func NormalizeSerialHex(raw string) (string, error) {
	s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""))
	n, ok := new(big.Int).SetString(s, 16)
	if !ok || n.Sign() <= 0 {
		return "", pkierrors.Wrap("normalize_serial", pkierrors.ErrInvalidSerial, fmt.Sprintf("invalid hexadecimal serial %q", raw))
	}
	return fmt.Sprintf("%x", n), nil
}

// FileStore is the development revocation store: one append-only JSONL file
// and one CRL-number file per issuer, guarded by cross-process locks.
type FileStore struct {
	mu  sync.Mutex
	dir string
}

// NewFileStore stores revocation data in dir.
func NewFileStore(dir string) (*FileStore, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := filesystem.EnsureDir(abs, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}
	return &FileStore{dir: abs}, nil
}

// BackendName returns "file".
func (s *FileStore) BackendName() string { return "file" }

func (s *FileStore) paths(issuerID string) (string, string, error) {
	if err := filesystem.ValidateIdentifier(issuerID); err != nil {
		return "", "", err
	}
	list, err := filesystem.ResolveSafePath(s.dir, issuerID+".revocations.jsonl")
	if err != nil {
		return "", "", err
	}
	num, err := filesystem.ResolveSafePath(s.dir, issuerID+".crlnumber")
	if err != nil {
		return "", "", err
	}
	return list, num, nil
}

func (s *FileStore) withLock(ctx context.Context, path string, fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := filesystem.LockPath(ctx, path, 0)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	return fn()
}

func scanEntries(path string, visit func(Entry) bool) error {
	f, _, err := filesystem.OpenRegularFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 4096), 64*1024)
	line := 0
	for scanner.Scan() {
		line++
		if len(scanner.Bytes()) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			return pkierrors.Wrap("revocation_store", pkierrors.ErrInvalidInput, fmt.Sprintf("corrupted revocation ledger line %d", line))
		}
		if visit(e) {
			return nil
		}
	}
	return scanner.Err()
}

// Revoke implements Store.
func (s *FileStore) Revoke(ctx context.Context, e Entry) error {
	serial, err := NormalizeSerialHex(e.SerialHex)
	if err != nil {
		return err
	}
	e.SerialHex = serial
	e.RevokedAt = e.RevokedAt.UTC().Truncate(time.Second)
	listPath, _, err := s.paths(e.IssuerID)
	if err != nil {
		return err
	}
	return s.withLock(ctx, listPath, func() error {
		exists := false
		if err := scanEntries(listPath, func(x Entry) bool { exists = x.SerialHex == serial; return exists }); err != nil {
			return err
		}
		if exists {
			return pkierrors.Wrap("revoke", pkierrors.ErrAlreadyRevoked, serial)
		}
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		f, err := filesystem.OpenAppendPrivate(listPath)
		if err != nil {
			return err
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	})
}

// Get implements Store.
func (s *FileStore) Get(ctx context.Context, issuerID, serialHex string) (*Entry, error) {
	serial, err := NormalizeSerialHex(serialHex)
	if err != nil {
		return nil, err
	}
	listPath, _, err := s.paths(issuerID)
	if err != nil {
		return nil, err
	}
	var found *Entry
	err = s.withLock(ctx, listPath, func() error {
		return scanEntries(listPath, func(x Entry) bool {
			if x.SerialHex == serial {
				e := x
				found = &e
				return true
			}
			return false
		})
	})
	return found, err
}

// List implements Store.
func (s *FileStore) List(ctx context.Context, issuerID string) ([]Entry, error) {
	listPath, _, err := s.paths(issuerID)
	if err != nil {
		return nil, err
	}
	var out []Entry
	err = s.withLock(ctx, listPath, func() error {
		return scanEntries(listPath, func(x Entry) bool { out = append(out, x); return false })
	})
	return out, err
}

// NextCRLNumber implements Store.
func (s *FileStore) NextCRLNumber(ctx context.Context, issuerID string) (*big.Int, error) {
	_, numPath, err := s.paths(issuerID)
	if err != nil {
		return nil, err
	}
	var next *big.Int
	err = s.withLock(ctx, numPath, func() error {
		current := big.NewInt(0)
		data, err := filesystem.ReadRegularFile(numPath, 128)
		switch {
		case err == nil:
			if _, ok := current.SetString(strings.TrimSpace(string(data)), 10); !ok {
				return pkierrors.Wrap("crl_number", pkierrors.ErrInvalidInput, "corrupted CRL number file")
			}
		case errors.Is(err, os.ErrNotExist):
		default:
			return err
		}
		next = new(big.Int).Add(current, big.NewInt(1))
		return filesystem.WriteFileAtomic(numPath, []byte(next.String()+"\n"), filesystem.PublicFilePerm, true)
	})
	return next, err
}
