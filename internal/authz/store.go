package authz

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

// Files inside the access directory.
const (
	PolicyFilename     = "policy.json"
	usedNoncesFilename = "used-approvals.jsonl"
)

// FileNonceStore records consumed nonces in an append-only JSONL file under a
// cross-process lock. Entries older than their expiry plus a grace period can
// never be replayed (the approval itself would be expired), so the file only
// needs to be scanned, never compacted, for correctness.
type FileNonceStore struct {
	path string
}

// NewFileNonceStore stores consumed nonces in dir.
func NewFileNonceStore(dir string) (*FileNonceStore, error) {
	if err := filesystem.EnsureDir(dir, filesystem.PrivateDirPerm, true); err != nil {
		return nil, err
	}
	path, err := filesystem.ResolveSafePath(dir, usedNoncesFilename)
	if err != nil {
		return nil, err
	}
	return &FileNonceStore{path: path}, nil
}

// Consume implements NonceStore.
func (s *FileNonceStore) Consume(ctx context.Context, entries []UsedNonce) error {
	lock, err := filesystem.LockPath(ctx, s.path, 0)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	want := map[string]bool{}
	for _, e := range entries {
		if want[e.Nonce] {
			return ErrReplay
		}
		want[e.Nonce] = true
	}
	f, _, err := filesystem.OpenRegularFile(s.path)
	switch {
	case err == nil:
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 4096), 64*1024)
		for scanner.Scan() {
			var used UsedNonce
			if json.Unmarshal(scanner.Bytes(), &used) == nil && want[used.Nonce] {
				_ = f.Close()
				return ErrReplay
			}
		}
		scanErr := scanner.Err()
		_ = f.Close()
		if scanErr != nil {
			return scanErr
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return err
	}

	var buf strings.Builder
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	out, err := filesystem.OpenAppendPrivate(s.path)
	if err != nil {
		return err
	}
	if _, err := out.WriteString(buf.String()); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// LoadPolicyFile reads and validates the policy at path. The file must be a
// regular, non-symlink file that is not group- or world-writable.
func LoadPolicyFile(path string) (*Policy, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, pkierrors.Wrap("load_policy", pkierrors.ErrPathTraversal, "access policy must be a regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, pkierrors.Wrap("load_policy", pkierrors.ErrInsecurePermissions, fmt.Sprintf("access policy mode %04o must not be group/world writable", info.Mode().Perm()))
	}
	data, err := filesystem.ReadRegularFile(path, filesystem.MaxKeyFileBytes)
	if err != nil {
		return nil, err
	}
	return ParsePolicy(data)
}

// PolicyPath returns <accessDir>/policy.json.
func PolicyPath(accessDir string) string { return filepath.Join(accessDir, PolicyFilename) }

// WritePolicyFile atomically writes p to path (owner read/write only).
func WritePolicyFile(path string, p *Policy, overwrite bool) error {
	if err := p.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := filesystem.EnsureDir(filepath.Dir(path), filesystem.PrivateDirPerm, true); err != nil {
		return err
	}
	return filesystem.WriteFileAtomic(path, append(data, '\n'), filesystem.PrivateFilePerm, overwrite)
}

// OpenGate loads <accessDir>/policy.json and returns an enforcing Authorizer,
// or (nil, nil) when no policy is installed.
func OpenGate(accessDir string) (*Authorizer, error) {
	path := PolicyPath(accessDir)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	policy, err := LoadPolicyFile(path)
	if err != nil {
		return nil, err
	}
	nonces, err := NewFileNonceStore(accessDir)
	if err != nil {
		return nil, err
	}
	return NewAuthorizer(policy, nonces)
}

// ApprovalTTL parses a CLI ttl string, defaulting to 30 minutes.
func ApprovalTTL(raw string) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return 30 * time.Minute, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 || d > MaxApprovalTTLLimit {
		return 0, pkierrors.Wrap("approval_ttl", pkierrors.ErrInvalidInput, "ttl must be a positive duration of at most 168h")
	}
	return d, nil
}

// OpenGateWithNonces is OpenGate with an explicit nonce store (e.g. the shared
// SQL ledger, so replay protection spans every CA host).
func OpenGateWithNonces(accessDir string, nonces NonceStore) (*Authorizer, error) {
	path := PolicyPath(accessDir)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	policy, err := LoadPolicyFile(path)
	if err != nil {
		return nil, err
	}
	if nonces == nil {
		if nonces, err = NewFileNonceStore(accessDir); err != nil {
			return nil, err
		}
	}
	return NewAuthorizer(policy, nonces)
}
