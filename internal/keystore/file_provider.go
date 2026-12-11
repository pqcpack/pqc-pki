package keystore

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

const (
	dirPrivate  = "private"
	dirPublic   = "public"
	dirMetadata = "metadata"
)

// FileKeyProvider is a DEVELOPMENT-ONLY file-backed KeyProvider.
//
// WARNING: Private keys are stored as unencrypted PKCS#8 PEM files protected
// only by OS filesystem permissions (0600). Do NOT use this provider for
// production CA or endpoint private keys; use an HSM-backed KeyProvider instead.
type FileKeyProvider struct {
	mu          sync.RWMutex
	baseDir     string
	privateDir  string
	publicDir   string
	metadataDir string
}

// NewFileKeyProvider initializes a development-only file-backed KeyProvider rooted at baseDir.
func NewFileKeyProvider(baseDir string) (*FileKeyProvider, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, pkierrors.Wrap("new_file_provider", pkierrors.ErrInvalidInput, "key store directory must not be empty")
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, pkierrors.Wrap("new_file_provider", err, "failed to resolve base directory")
	}

	if err := filesystem.EnsureDir(absBase, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}

	privDir, err := filesystem.ResolveSafePath(absBase, dirPrivate)
	if err != nil {
		return nil, err
	}
	pubDir, err := filesystem.ResolveSafePath(absBase, dirPublic)
	if err != nil {
		return nil, err
	}
	metaDir, err := filesystem.ResolveSafePath(absBase, dirMetadata)
	if err != nil {
		return nil, err
	}

	if err := filesystem.EnsureDir(privDir, filesystem.PrivateDirPerm, true); err != nil {
		return nil, err
	}
	if err := filesystem.EnsureDir(pubDir, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}
	if err := filesystem.EnsureDir(metaDir, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}

	return &FileKeyProvider{
		baseDir:     absBase,
		privateDir:  privDir,
		publicDir:   pubDir,
		metadataDir: metaDir,
	}, nil
}

// BackendName returns BackendFile ("file").
func (p *FileKeyProvider) BackendName() string {
	return BackendFile
}

// IsDevelopmentOnly returns true because FileKeyProvider stores unencrypted PKCS#8 PEM files.
func (p *FileKeyProvider) IsDevelopmentOnly() bool {
	return true
}

// Generate creates a new ML-DSA key pair and writes its PKCS#8 private key,
// PKIX public key, and metadata atomically without overwriting existing keys.
func (p *FileKeyProvider) Generate(ctx context.Context, req KeyGenerationRequest) (KeyReference, crypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return KeyReference{}, nil, err
	}
	if err := filesystem.ValidateIdentifier(req.KeyID); err != nil {
		return KeyReference{}, nil, err
	}
	if !req.Algorithm.IsValid() {
		return KeyReference{}, nil, pkierrors.Wrap("generate", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("unsupported algorithm %q", req.Algorithm))
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	unlock, err := p.lockStore(ctx)
	if err != nil {
		return KeyReference{}, nil, err
	}
	defer unlock()

	return p.generateLocked(req)
}

// lockStore takes the cross-process key-store lock that serializes key
// creation and rotation metadata updates between separate pqc-pki processes.
func (p *FileKeyProvider) lockStore(ctx context.Context) (func(), error) {
	lock, err := filesystem.LockPath(ctx, filepath.Join(p.baseDir, "keystore"), 0)
	if err != nil {
		return nil, err
	}
	return func() { _ = lock.Unlock() }, nil
}

func (p *FileKeyProvider) generateLocked(req KeyGenerationRequest) (KeyReference, crypto.PublicKey, error) {
	if err := filesystem.CheckPrivateDirPermissions(p.privateDir); err != nil {
		return KeyReference{}, nil, err
	}

	privPath, pubPath, metaPath, err := p.pathsForID(req.KeyID)
	if err != nil {
		return KeyReference{}, nil, err
	}

	for _, path := range []string{privPath, pubPath, metaPath} {
		if _, statErr := os.Lstat(path); statErr == nil {
			return KeyReference{}, nil, pkierrors.Wrap("generate", pkierrors.ErrKeyAlreadyExists, fmt.Sprintf("key %q already exists", req.KeyID))
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return KeyReference{}, nil, pkierrors.Wrap("generate", statErr, "failed to check existing key artifact")
		}
	}

	generated, err := pqcmldsa.GenerateKey(req.Algorithm)
	if err != nil {
		return KeyReference{}, nil, err
	}

	privPEM, err := pqcmldsa.MarshalPrivateKeyPKCS8PEM(generated.PrivateKey)
	if err != nil {
		return KeyReference{}, nil, err
	}
	pubPEM, err := pqcmldsa.MarshalPublicKeyPKIXPEM(generated.PublicKey)
	if err != nil {
		return KeyReference{}, nil, err
	}

	meta := KeyMetadata{
		KeyID:                req.KeyID,
		Algorithm:            generated.Algorithm,
		KeyType:              "private",
		Role:                 req.Role,
		CreatedAt:            time.Now().UTC(),
		PublicKeyFingerprint: generated.PublicKeyFingerprint,
		StorageBackend:       BackendFile,
		StorageSecurityLevel: SecurityLevelDevUnencryptedPKCS8,
		Exportable:           true,
		Status:               KeyStatusActive,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return KeyReference{}, nil, pkierrors.Wrap("generate", err, "failed to marshal key metadata")
	}
	metaBytes = append(metaBytes, '\n')

	if err := writeNewFile(privPath, privPEM, filesystem.PrivateFilePerm); err != nil {
		return KeyReference{}, nil, mapCreateErr("write_private_key", req.KeyID, err)
	}
	if err := writeNewFile(pubPath, pubPEM, filesystem.PublicFilePerm); err != nil {
		_ = os.Remove(privPath)
		return KeyReference{}, nil, mapCreateErr("write_public_key", req.KeyID, err)
	}
	if err := writeNewFile(metaPath, metaBytes, filesystem.PublicFilePerm); err != nil {
		_ = os.Remove(pubPath)
		_ = os.Remove(privPath)
		return KeyReference{}, nil, mapCreateErr("write_metadata", req.KeyID, err)
	}

	ref := KeyReference{
		KeyID:   req.KeyID,
		Role:    req.Role,
		Backend: BackendFile,
		Handle:  privPath,
	}
	return ref, generated.PublicKey, nil
}

// GetSigner loads and validates the active private key as a crypto.Signer.
func (p *FileKeyProvider) GetSigner(ctx context.Context, ref KeyReference) (crypto.Signer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.validateRef(ref); err != nil {
		return nil, err
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	if err := filesystem.CheckPrivateDirPermissions(p.privateDir); err != nil {
		return nil, err
	}

	privPath, pubPath, metaPath, err := p.pathsForID(ref.KeyID)
	if err != nil {
		return nil, err
	}

	meta, err := p.loadMetadataFromPath(metaPath, ref.KeyID)
	if err != nil {
		return nil, err
	}
	if meta.Status != KeyStatusActive {
		return nil, pkierrors.Wrap("get_signer", pkierrors.ErrKeyNotActive, fmt.Sprintf("key %q has status %q", ref.KeyID, meta.Status))
	}

	if err := filesystem.CheckPrivateFilePermissions(privPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, pkierrors.Wrap("get_signer", pkierrors.ErrKeyNotFound, fmt.Sprintf("private key %q not found", ref.KeyID))
		}
		return nil, err
	}

	privBytes, err := filesystem.ReadRegularFile(privPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		return nil, mapReadErr("read_private_key", ref.KeyID, err)
	}
	priv, err := pqcmldsa.ParsePrivateKeyPKCS8PEM(privBytes)
	if err != nil {
		return nil, err
	}

	pubBytes, err := filesystem.ReadRegularFile(pubPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		return nil, mapReadErr("read_public_key", ref.KeyID, err)
	}
	pub, err := pqcmldsa.ParsePublicKeyPKIXPEM(pubBytes)
	if err != nil {
		return nil, err
	}

	if err := pqcmldsa.VerifyKeyPairMatch(priv, pub); err != nil {
		return nil, err
	}
	if err := verifyMetadataConsistency(meta, pub); err != nil {
		return nil, err
	}

	return priv, nil
}

// GetPublicKey loads and validates the public key associated with ref.
func (p *FileKeyProvider) GetPublicKey(ctx context.Context, ref KeyReference) (crypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.validateRef(ref); err != nil {
		return nil, err
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	_, pubPath, metaPath, err := p.pathsForID(ref.KeyID)
	if err != nil {
		return nil, err
	}

	meta, err := p.loadMetadataFromPath(metaPath, ref.KeyID)
	if err != nil {
		return nil, err
	}
	pubBytes, err := filesystem.ReadRegularFile(pubPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		return nil, mapReadErr("read_public_key", ref.KeyID, err)
	}
	pub, err := pqcmldsa.ParsePublicKeyPKIXPEM(pubBytes)
	if err != nil {
		return nil, err
	}
	if err := verifyMetadataConsistency(meta, pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// GetMetadata loads and validates the metadata record associated with ref.
func (p *FileKeyProvider) GetMetadata(ctx context.Context, ref KeyReference) (KeyMetadata, error) {
	if err := ctx.Err(); err != nil {
		return KeyMetadata{}, err
	}
	if err := p.validateRef(ref); err != nil {
		return KeyMetadata{}, err
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	_, _, metaPath, err := p.pathsForID(ref.KeyID)
	if err != nil {
		return KeyMetadata{}, err
	}
	return p.loadMetadataFromPath(metaPath, ref.KeyID)
}

// Rotate creates a new active key pair under newReq.KeyID (auto-generated if empty)
// and marks the existing active key as rotated without destroying historical key files.
func (p *FileKeyProvider) Rotate(ctx context.Context, oldRef KeyReference, newReq KeyGenerationRequest) (KeyReference, crypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return KeyReference{}, nil, err
	}
	if err := p.validateRef(oldRef); err != nil {
		return KeyReference{}, nil, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	unlock, err := p.lockStore(ctx)
	if err != nil {
		return KeyReference{}, nil, err
	}
	defer unlock()

	_, oldPubPath, oldMetaPath, err := p.pathsForID(oldRef.KeyID)
	if err != nil {
		return KeyReference{}, nil, err
	}
	oldMeta, err := p.loadMetadataFromPath(oldMetaPath, oldRef.KeyID)
	if err != nil {
		return KeyReference{}, nil, err
	}
	if oldMeta.Status != KeyStatusActive {
		return KeyReference{}, nil, pkierrors.Wrap("rotate", pkierrors.ErrKeyNotActive, fmt.Sprintf("cannot rotate key %q with status %q", oldRef.KeyID, oldMeta.Status))
	}

	oldPubBytes, err := filesystem.ReadRegularFile(oldPubPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		return KeyReference{}, nil, mapReadErr("rotate_read_old_public", oldRef.KeyID, err)
	}
	oldPub, err := pqcmldsa.ParsePublicKeyPKIXPEM(oldPubBytes)
	if err != nil {
		return KeyReference{}, nil, err
	}
	if err := verifyMetadataConsistency(oldMeta, oldPub); err != nil {
		return KeyReference{}, nil, err
	}

	if newReq.KeyID == "" {
		newReq.KeyID = generateRotatedKeyID(oldRef.KeyID)
	}
	if newReq.KeyID == oldRef.KeyID {
		return KeyReference{}, nil, pkierrors.Wrap("rotate", pkierrors.ErrInvalidKeyID, "rotation target key ID must differ from existing key ID")
	}
	if err := filesystem.ValidateIdentifier(newReq.KeyID); err != nil {
		return KeyReference{}, nil, err
	}
	if newReq.Algorithm == "" {
		newReq.Algorithm = oldMeta.Algorithm
	}
	if newReq.Role == "" {
		newReq.Role = oldMeta.Role
	}

	newRef, newPub, err := p.generateLocked(newReq)
	if err != nil {
		return KeyReference{}, nil, err
	}

	now := time.Now().UTC()
	oldMeta.Status = KeyStatusRotated
	oldMeta.RotatedAt = &now
	oldMeta.SupersededBy = newRef.KeyID

	updatedMetaBytes, err := json.MarshalIndent(oldMeta, "", "  ")
	if err != nil {
		p.rollbackNewKeyLocked(newRef.KeyID)
		return KeyReference{}, nil, pkierrors.Wrap("rotate", err, "failed to marshal updated metadata")
	}
	updatedMetaBytes = append(updatedMetaBytes, '\n')

	if err := filesystem.WriteFileAtomic(oldMetaPath, updatedMetaBytes, filesystem.PublicFilePerm, true); err != nil {
		p.rollbackNewKeyLocked(newRef.KeyID)
		return KeyReference{}, nil, pkierrors.Wrap("rotate", err, "failed to update old key metadata")
	}

	return newRef, newPub, nil
}

// List returns metadata for all keys managed in this directory sorted by CreatedAt then KeyID.
func (p *FileKeyProvider) List(ctx context.Context) ([]KeyMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	entries, err := os.ReadDir(p.metadataDir)
	if err != nil {
		return nil, pkierrors.Wrap("list_keys", err, "failed to read metadata directory")
	}

	var out []KeyMetadata
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		keyID := strings.TrimSuffix(entry.Name(), ".json")
		if err := filesystem.ValidateIdentifier(keyID); err != nil {
			return nil, err
		}
		metaPath, err := filesystem.ResolveSafePath(p.metadataDir, entry.Name())
		if err != nil {
			return nil, err
		}
		meta, err := p.loadMetadataFromPath(metaPath, keyID)
		if err != nil {
			return nil, err
		}
		out = append(out, meta)
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].KeyID < out[j].KeyID
	})
	return out, nil
}

// DevOnlyExportPrivateKeyPKCS8PEM reads the unencrypted PKCS#8 private key PEM file.
//
// DEVELOPMENT ONLY: This method intentionally exists ONLY on FileKeyProvider and
// is NOT part of the production KeyProvider interface.
func (p *FileKeyProvider) DevOnlyExportPrivateKeyPKCS8PEM(ctx context.Context, keyID string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := filesystem.ValidateIdentifier(keyID); err != nil {
		return nil, err
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	if err := filesystem.CheckPrivateDirPermissions(p.privateDir); err != nil {
		return nil, err
	}
	privPath, _, _, err := p.pathsForID(keyID)
	if err != nil {
		return nil, err
	}
	if err := filesystem.CheckPrivateFilePermissions(privPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, pkierrors.Wrap("dev_export_private_key", pkierrors.ErrKeyNotFound, fmt.Sprintf("private key %q not found", keyID))
		}
		return nil, err
	}
	data, err := filesystem.ReadRegularFile(privPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		return nil, mapReadErr("dev_export_private_key", keyID, err)
	}
	if _, err := pqcmldsa.ParsePrivateKeyPKCS8PEM(data); err != nil {
		return nil, err
	}
	return data, nil
}

func (p *FileKeyProvider) validateRef(ref KeyReference) error {
	if err := filesystem.ValidateIdentifier(ref.KeyID); err != nil {
		return err
	}
	if ref.Backend != "" && ref.Backend != BackendFile {
		return pkierrors.Wrap("validate_ref", pkierrors.ErrInvalidInput, fmt.Sprintf("reference backend %q does not match %q", ref.Backend, BackendFile))
	}
	return nil
}

func (p *FileKeyProvider) pathsForID(keyID string) (privPath, pubPath, metaPath string, err error) {
	privPath, err = filesystem.ResolveSafePath(p.privateDir, keyID+".key.pem")
	if err != nil {
		return "", "", "", err
	}
	pubPath, err = filesystem.ResolveSafePath(p.publicDir, keyID+".pub.pem")
	if err != nil {
		return "", "", "", err
	}
	metaPath, err = filesystem.ResolveSafePath(p.metadataDir, keyID+".json")
	if err != nil {
		return "", "", "", err
	}
	return privPath, pubPath, metaPath, nil
}

func (p *FileKeyProvider) loadMetadataFromPath(metaPath, expectedID string) (KeyMetadata, error) {
	return readKeyMetadataFile(metaPath, expectedID, BackendFile)
}

func (p *FileKeyProvider) rollbackNewKeyLocked(keyID string) {
	privPath, pubPath, metaPath, err := p.pathsForID(keyID)
	if err != nil {
		return
	}
	_ = os.Remove(metaPath)
	_ = os.Remove(pubPath)
	_ = os.Remove(privPath)
}

func verifyMetadataConsistency(meta KeyMetadata, pub crypto.PublicKey) error {
	pubAlg, err := pqcmldsa.AlgorithmFromPublicKey(pub)
	if err != nil {
		return err
	}
	if meta.Algorithm != pubAlg {
		return pkierrors.Wrap("verify_metadata", pkierrors.ErrCorruptedKey, fmt.Sprintf("metadata algorithm %q disagrees with public key %q", meta.Algorithm, pubAlg))
	}
	fp, err := pqcmldsa.PublicKeyFingerprintSHA256(pub)
	if err != nil {
		return err
	}
	if meta.PublicKeyFingerprint != fp {
		return pkierrors.Wrap("verify_metadata", pkierrors.ErrCorruptedKey, "metadata public key fingerprint does not match public key")
	}
	return nil
}

func writeNewFile(path string, data []byte, perm os.FileMode) error {
	return filesystem.WriteFileAtomic(path, data, perm, false)
}

func mapCreateErr(op, keyID string, err error) error {
	if errors.Is(err, os.ErrExist) {
		return pkierrors.Wrap(op, pkierrors.ErrKeyAlreadyExists, fmt.Sprintf("key %q already exists", keyID))
	}
	return pkierrors.Wrap(op, err, fmt.Sprintf("failed writing artifact for key %q", keyID))
}

func mapReadErr(op, keyID string, err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return pkierrors.Wrap(op, pkierrors.ErrKeyNotFound, fmt.Sprintf("key %q not found", keyID))
	}
	return pkierrors.Wrap(op, err, fmt.Sprintf("failed reading artifact for key %q", keyID))
}

func generateRotatedKeyID(oldID string) string {
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	ts := time.Now().UTC().Format("20060102T150405Z")
	candidate := fmt.Sprintf("%s-rot-%s-%s", oldID, ts, hex.EncodeToString(suffix[:]))
	if len(candidate) > 128 {
		maxPrefix := 128 - len("-rot-") - len(ts) - 1 - hex.EncodedLen(len(suffix))
		if maxPrefix < 1 {
			maxPrefix = 1
		}
		candidate = fmt.Sprintf("%s-rot-%s-%s", oldID[:maxPrefix], ts, hex.EncodeToString(suffix[:]))
	}
	return candidate
}
