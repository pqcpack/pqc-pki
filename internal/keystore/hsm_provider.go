package keystore

import (
	"context"
	"crypto"
	stdmldsa "crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/pkcs11"
)

// HSMOptions configures the PKCS#11 HSM key provider.
type HSMOptions struct {
	// ModulePath is the vendor PKCS#11 v3.2 library (must support CKM_ML_DSA).
	ModulePath string
	// TokenLabel selects the token (preferred); SlotID is used when it is empty.
	TokenLabel string
	SlotID     int
	// PIN is the CKU_USER PIN; it is zeroed after login.
	PIN []byte
}

// hsmToken is the subset of *pkcs11.Module the provider uses (mockable in tests).
type hsmToken interface {
	Info() pkcs11.TokenInfo
	Close() error
	GenerateMLDSAKeyPair(paramSet uint, label string, id []byte) (pkcs11.ObjectHandle, pkcs11.ObjectHandle, error)
	FindObject(class uint, id []byte) (pkcs11.ObjectHandle, error)
	Attribute(h pkcs11.ObjectHandle, attr uint) ([]byte, error)
	Sign(key pkcs11.ObjectHandle, context, msg []byte, maxSigLen int) ([]byte, error)
	Destroy(h pkcs11.ObjectHandle) error
}

// HSMKeyProvider is the production KeyProvider: ML-DSA private keys are
// generated inside a PKCS#11 v3.2 token as CKA_SENSITIVE, non-extractable
// objects and are only ever used through C_Sign. Non-secret metadata and the
// public key are mirrored on disk and bound to the token object by CKA_ID and
// public key fingerprint.
type HSMKeyProvider struct {
	mu          sync.RWMutex
	token       hsmToken
	baseDir     string
	publicDir   string
	metadataDir string
}

// NewHSMKeyProvider opens the PKCS#11 module, verifies ML-DSA mechanism
// support, and stores metadata under baseDir. It never falls back to software keys.
func NewHSMKeyProvider(baseDir string, opts HSMOptions) (*HSMKeyProvider, error) {
	if strings.TrimSpace(opts.ModulePath) == "" {
		zeroBytes(opts.PIN)
		return nil, pkierrors.Wrap("open_hsm_provider", pkierrors.ErrHSMUnavailable, "PKCS#11 module path is not configured")
	}
	if opts.TokenLabel == "" && opts.SlotID < 0 {
		zeroBytes(opts.PIN)
		return nil, pkierrors.Wrap("open_hsm_provider", pkierrors.ErrHSMUnavailable, "PKCS#11 token label or slot id is not configured")
	}
	mod, err := pkcs11.Open(pkcs11.Config{
		ModulePath: opts.ModulePath,
		TokenLabel: opts.TokenLabel,
		SlotID:     opts.SlotID,
		PIN:        opts.PIN,
	})
	if err != nil {
		return nil, pkierrors.Wrap("open_hsm_provider", errors.Join(pkierrors.ErrHSMUnavailable, err), "failed to open PKCS#11 token")
	}
	mechs, err := mod.Mechanisms()
	if err != nil {
		_ = mod.Close()
		return nil, pkierrors.Wrap("open_hsm_provider", errors.Join(pkierrors.ErrHSMUnavailable, err), "failed to list token mechanisms")
	}
	if !slices.Contains(mechs, pkcs11.CKM_ML_DSA_KEY_PAIR_GEN) || !slices.Contains(mechs, pkcs11.CKM_ML_DSA) {
		_ = mod.Close()
		return nil, pkierrors.Wrap("open_hsm_provider", pkierrors.ErrHSMUnavailable, "token does not support CKM_ML_DSA_KEY_PAIR_GEN and CKM_ML_DSA (PKCS#11 v3.2 ML-DSA required)")
	}
	p, err := newHSMKeyProviderWithToken(baseDir, mod)
	if err != nil {
		_ = mod.Close()
		return nil, err
	}
	return p, nil
}

func newHSMKeyProviderWithToken(baseDir string, token hsmToken) (*HSMKeyProvider, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, pkierrors.Wrap("open_hsm_provider", pkierrors.ErrInvalidInput, "key metadata directory must not be empty")
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, pkierrors.Wrap("open_hsm_provider", err, "failed to resolve base directory")
	}
	if err := filesystem.EnsureDir(absBase, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}
	pubDir, err := filesystem.ResolveSafePath(absBase, dirPublic)
	if err != nil {
		return nil, err
	}
	metaDir, err := filesystem.ResolveSafePath(absBase, "hsm-metadata")
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{pubDir, metaDir} {
		if err := filesystem.EnsureDir(dir, filesystem.PublicDirPerm, false); err != nil {
			return nil, err
		}
	}
	return &HSMKeyProvider{token: token, baseDir: absBase, publicDir: pubDir, metadataDir: metaDir}, nil
}

// BackendName returns BackendHSM.
func (p *HSMKeyProvider) BackendName() string { return BackendHSM }

// IsDevelopmentOnly returns false: keys never leave the token.
func (p *HSMKeyProvider) IsDevelopmentOnly() bool { return false }

// TokenInfo returns non-secret details of the backing token.
func (p *HSMKeyProvider) TokenInfo() pkcs11.TokenInfo { return p.token.Info() }

// Close releases the PKCS#11 sessions (logging the token out).
func (p *HSMKeyProvider) Close() error { return p.token.Close() }

func paramSetFor(alg pqcmldsa.Algorithm) (uint, stdmldsa.Parameters, error) {
	params, err := alg.Parameters()
	if err != nil {
		return 0, stdmldsa.Parameters{}, err
	}
	switch alg {
	case pqcmldsa.MLDSA44:
		return pkcs11.CKP_ML_DSA_44, params, nil
	case pqcmldsa.MLDSA65:
		return pkcs11.CKP_ML_DSA_65, params, nil
	case pqcmldsa.MLDSA87:
		return pkcs11.CKP_ML_DSA_87, params, nil
	}
	return 0, stdmldsa.Parameters{}, pkierrors.Wrap("hsm_param_set", pkierrors.ErrInvalidAlgorithm, string(alg))
}

// Generate creates a new non-extractable ML-DSA key pair inside the token.
func (p *HSMKeyProvider) Generate(ctx context.Context, req KeyGenerationRequest) (KeyReference, crypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return KeyReference{}, nil, err
	}
	if err := filesystem.ValidateIdentifier(req.KeyID); err != nil {
		return KeyReference{}, nil, err
	}
	if !req.Algorithm.IsValid() {
		return KeyReference{}, nil, pkierrors.Wrap("hsm_generate", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("unsupported algorithm %q", req.Algorithm))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	lock, err := filesystem.LockPath(ctx, filepath.Join(p.baseDir, "keystore"), 0)
	if err != nil {
		return KeyReference{}, nil, err
	}
	defer lock.Unlock()
	return p.generateLocked(req)
}

func (p *HSMKeyProvider) generateLocked(req KeyGenerationRequest) (KeyReference, crypto.PublicKey, error) {
	pubPath, metaPath, err := p.pathsForID(req.KeyID)
	if err != nil {
		return KeyReference{}, nil, err
	}
	for _, path := range []string{pubPath, metaPath} {
		if _, statErr := os.Lstat(path); statErr == nil {
			return KeyReference{}, nil, pkierrors.Wrap("hsm_generate", pkierrors.ErrKeyAlreadyExists, fmt.Sprintf("key %q already exists", req.KeyID))
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return KeyReference{}, nil, pkierrors.Wrap("hsm_generate", statErr, "failed to check existing key artifact")
		}
	}

	paramSet, params, err := paramSetFor(req.Algorithm)
	if err != nil {
		return KeyReference{}, nil, err
	}
	objID := make([]byte, 16)
	if _, err := rand.Read(objID); err != nil {
		return KeyReference{}, nil, pkierrors.Wrap("hsm_generate", err, "failed to generate object id")
	}

	pubH, privH, err := p.token.GenerateMLDSAKeyPair(paramSet, req.KeyID, objID)
	if err != nil {
		return KeyReference{}, nil, pkierrors.Wrap("hsm_generate", errors.Join(pkierrors.ErrHSMUnavailable, err), "C_GenerateKeyPair failed")
	}
	destroy := func() {
		_ = p.token.Destroy(privH)
		_ = p.token.Destroy(pubH)
	}

	pub, err := p.readPublicKey(pubH, params)
	if err != nil {
		destroy()
		return KeyReference{}, nil, err
	}
	if err := p.checkPrivateKeyProtection(privH, true); err != nil {
		destroy()
		return KeyReference{}, nil, err
	}
	// Pairwise consistency test: the new private key must sign verifiably.
	signer := &hsmSigner{token: p.token, key: privH, pub: pub, sigLen: params.SignatureSize()}
	if _, err := signer.SignMessage(nil, []byte("pqcpki-hsm-pairwise-consistency"), crypto.Hash(0)); err != nil {
		destroy()
		return KeyReference{}, nil, pkierrors.Wrap("hsm_generate", errors.Join(pkierrors.ErrKeyMismatch, err), "HSM key pair failed pairwise consistency test")
	}

	fp, err := pqcmldsa.PublicKeyFingerprintSHA256(pub)
	if err != nil {
		destroy()
		return KeyReference{}, nil, err
	}
	pubPEM, err := pqcmldsa.MarshalPublicKeyPKIXPEM(pub)
	if err != nil {
		destroy()
		return KeyReference{}, nil, err
	}
	info := p.token.Info()
	meta := KeyMetadata{
		KeyID:                req.KeyID,
		Algorithm:            req.Algorithm,
		KeyType:              "pkcs11-ml-dsa",
		Role:                 req.Role,
		CreatedAt:            time.Now().UTC(),
		PublicKeyFingerprint: fp,
		StorageBackend:       BackendHSM,
		StorageSecurityLevel: SecurityLevelHSMNonExportable,
		Exportable:           false,
		Status:               KeyStatusActive,
		HSMObjectID:          hex.EncodeToString(objID),
		HSMTokenLabel:        info.Label,
		HSMTokenSerial:       info.SerialNumber,
	}
	metaBytes, err := marshalKeyMetadata(meta)
	if err != nil {
		destroy()
		return KeyReference{}, nil, err
	}
	if err := filesystem.WriteFileAtomic(pubPath, pubPEM, filesystem.PublicFilePerm, false); err != nil {
		destroy()
		return KeyReference{}, nil, mapCreateErr("write_public_key", req.KeyID, err)
	}
	if err := filesystem.WriteFileAtomic(metaPath, metaBytes, filesystem.PublicFilePerm, false); err != nil {
		_ = os.Remove(pubPath)
		destroy()
		return KeyReference{}, nil, mapCreateErr("write_metadata", req.KeyID, err)
	}
	return p.refFor(meta), pub, nil
}

func (p *HSMKeyProvider) refFor(meta KeyMetadata) KeyReference {
	return KeyReference{
		KeyID:   meta.KeyID,
		Role:    meta.Role,
		Backend: BackendHSM,
		Handle:  fmt.Sprintf("pkcs11:token=%s;id=%%%s;object=%s", meta.HSMTokenLabel, strings.Join(splitHexPairs(meta.HSMObjectID), "%"), meta.KeyID),
	}
}

func splitHexPairs(h string) []string {
	var out []string
	for i := 0; i+1 < len(h); i += 2 {
		out = append(out, h[i:i+2])
	}
	return out
}

// readPublicKey reads CKA_VALUE (and CKA_PARAMETER_SET when available) of a
// token public key object and returns it as a native *mldsa.PublicKey.
func (p *HSMKeyProvider) readPublicKey(pubH pkcs11.ObjectHandle, params stdmldsa.Parameters) (*stdmldsa.PublicKey, error) {
	if ps, err := p.token.Attribute(pubH, pkcs11.CKA_PARAMETER_SET); err == nil {
		got, decErr := decodeULong(ps)
		want, _, _ := paramSetFor(mustAlgorithm(params))
		if decErr != nil || got != want {
			return nil, pkierrors.Wrap("hsm_public_key", pkierrors.ErrInvalidAlgorithm, "token public key parameter set does not match requested ML-DSA parameters")
		}
	}
	value, err := p.token.Attribute(pubH, pkcs11.CKA_VALUE)
	if err != nil {
		return nil, pkierrors.Wrap("hsm_public_key", errors.Join(pkierrors.ErrHSMUnavailable, err), "failed to read public key CKA_VALUE")
	}
	pub, err := stdmldsa.NewPublicKey(params, value)
	if err != nil {
		return nil, pkierrors.Wrap("hsm_public_key", errors.Join(pkierrors.ErrCorruptedKey, err), "token returned an invalid ML-DSA public key encoding")
	}
	return pub, nil
}

func mustAlgorithm(params stdmldsa.Parameters) pqcmldsa.Algorithm {
	alg, _ := pqcmldsa.AlgorithmFromParameters(params)
	return alg
}

// checkPrivateKeyProtection refuses keys that could ever have left the token.
func (p *HSMKeyProvider) checkPrivateKeyProtection(privH pkcs11.ObjectHandle, requireLocal bool) error {
	keyType, err := p.token.Attribute(privH, pkcs11.CKA_KEY_TYPE)
	if err != nil {
		return pkierrors.Wrap("hsm_key_protection", errors.Join(pkierrors.ErrHSMUnavailable, err), "failed to read CKA_KEY_TYPE")
	}
	if kt, err := decodeULong(keyType); err != nil || kt != pkcs11.CKK_ML_DSA {
		return pkierrors.Wrap("hsm_key_protection", pkierrors.ErrInvalidAlgorithm, "token private key is not CKK_ML_DSA")
	}
	checks := []struct {
		attr uint
		want bool
		name string
	}{
		{pkcs11.CKA_SENSITIVE, true, "CKA_SENSITIVE"},
		{pkcs11.CKA_EXTRACTABLE, false, "CKA_EXTRACTABLE"},
		{pkcs11.CKA_ALWAYS_SENSITIVE, true, "CKA_ALWAYS_SENSITIVE"},
		{pkcs11.CKA_NEVER_EXTRACTABLE, true, "CKA_NEVER_EXTRACTABLE"},
		{pkcs11.CKA_SIGN, true, "CKA_SIGN"},
	}
	if requireLocal {
		checks = append(checks, struct {
			attr uint
			want bool
			name string
		}{pkcs11.CKA_LOCAL, true, "CKA_LOCAL"})
	}
	for _, c := range checks {
		raw, err := p.token.Attribute(privH, c.attr)
		if err != nil {
			return pkierrors.Wrap("hsm_key_protection", errors.Join(pkierrors.ErrHSMUnavailable, err), "failed to read "+c.name)
		}
		if len(raw) != 1 || (raw[0] != 0) != c.want {
			return pkierrors.Wrap("hsm_key_protection", pkierrors.ErrPolicyViolation, fmt.Sprintf("token private key violates %s=%t requirement", c.name, c.want))
		}
	}
	return nil
}

func decodeULong(b []byte) (uint, error) {
	if len(b) != 8 && len(b) != 4 {
		return 0, fmt.Errorf("unexpected CK_ULONG length %d", len(b))
	}
	var v uint64
	// PKCS#11 attribute values use host byte order; this binding targets
	// little-endian hosts (amd64/arm64).
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return uint(v), nil
}

// GetSigner returns an opaque signer for an active token key after re-binding
// the token's public key to the recorded fingerprint and re-checking that the
// private key is still sensitive and non-extractable.
func (p *HSMKeyProvider) GetSigner(ctx context.Context, ref KeyReference) (crypto.Signer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	meta, objID, params, err := p.loadForUse(ref)
	if err != nil {
		return nil, err
	}
	if meta.Status != KeyStatusActive {
		return nil, pkierrors.Wrap("hsm_get_signer", pkierrors.ErrKeyNotActive, fmt.Sprintf("key %q has status %q", ref.KeyID, meta.Status))
	}
	privH, err := p.token.FindObject(pkcs11.CKO_PRIVATE_KEY, objID)
	if err != nil {
		return nil, p.mapFindErr(ref.KeyID, "private", err)
	}
	pub, err := p.tokenPublicKey(ref.KeyID, objID, params, meta)
	if err != nil {
		return nil, err
	}
	if err := p.checkPrivateKeyProtection(privH, false); err != nil {
		return nil, err
	}
	return &hsmSigner{token: p.token, key: privH, pub: pub, sigLen: params.SignatureSize()}, nil
}

func (p *HSMKeyProvider) tokenPublicKey(keyID string, objID []byte, params stdmldsa.Parameters, meta KeyMetadata) (*stdmldsa.PublicKey, error) {
	pubH, err := p.token.FindObject(pkcs11.CKO_PUBLIC_KEY, objID)
	if err != nil {
		return nil, p.mapFindErr(keyID, "public", err)
	}
	pub, err := p.readPublicKey(pubH, params)
	if err != nil {
		return nil, err
	}
	if err := verifyMetadataConsistency(meta, pub); err != nil {
		return nil, err
	}
	return pub, nil
}

func (p *HSMKeyProvider) mapFindErr(keyID, which string, err error) error {
	if errors.Is(err, pkcs11.ErrObjectNotFound) {
		return pkierrors.Wrap("hsm_find", pkierrors.ErrKeyNotFound, fmt.Sprintf("%s key object for %q not found on token", which, keyID))
	}
	return pkierrors.Wrap("hsm_find", errors.Join(pkierrors.ErrHSMUnavailable, err), fmt.Sprintf("failed to locate %s key object for %q", which, keyID))
}

func (p *HSMKeyProvider) loadForUse(ref KeyReference) (KeyMetadata, []byte, stdmldsa.Parameters, error) {
	if err := p.validateRef(ref); err != nil {
		return KeyMetadata{}, nil, stdmldsa.Parameters{}, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	_, metaPath, err := p.pathsForID(ref.KeyID)
	if err != nil {
		return KeyMetadata{}, nil, stdmldsa.Parameters{}, err
	}
	meta, err := readKeyMetadataFile(metaPath, ref.KeyID, BackendHSM)
	if err != nil {
		return KeyMetadata{}, nil, stdmldsa.Parameters{}, err
	}
	objID, err := hex.DecodeString(meta.HSMObjectID)
	if err != nil || len(objID) == 0 {
		return KeyMetadata{}, nil, stdmldsa.Parameters{}, pkierrors.Wrap("hsm_metadata", pkierrors.ErrCorruptedKey, "metadata has an invalid HSM object id")
	}
	params, err := meta.Algorithm.Parameters()
	if err != nil {
		return KeyMetadata{}, nil, stdmldsa.Parameters{}, err
	}
	return meta, objID, params, nil
}

// GetPublicKey returns the token's public key after checking it against metadata.
func (p *HSMKeyProvider) GetPublicKey(ctx context.Context, ref KeyReference) (crypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	meta, objID, params, err := p.loadForUse(ref)
	if err != nil {
		return nil, err
	}
	return p.tokenPublicKey(ref.KeyID, objID, params, meta)
}

// GetMetadata returns the stored non-secret metadata for ref.
func (p *HSMKeyProvider) GetMetadata(ctx context.Context, ref KeyReference) (KeyMetadata, error) {
	if err := ctx.Err(); err != nil {
		return KeyMetadata{}, err
	}
	meta, _, _, err := p.loadForUse(ref)
	return meta, err
}

// Rotate generates a replacement token key and marks the old key rotated.
// The superseded private key stays on the token so historical signatures and
// certificates remain verifiable; destroy it only under the key ceremony SOP.
func (p *HSMKeyProvider) Rotate(ctx context.Context, oldRef KeyReference, newReq KeyGenerationRequest) (KeyReference, crypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return KeyReference{}, nil, err
	}
	if err := p.validateRef(oldRef); err != nil {
		return KeyReference{}, nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	lock, err := filesystem.LockPath(ctx, filepath.Join(p.baseDir, "keystore"), 0)
	if err != nil {
		return KeyReference{}, nil, err
	}
	defer lock.Unlock()

	_, oldMetaPath, err := p.pathsForID(oldRef.KeyID)
	if err != nil {
		return KeyReference{}, nil, err
	}
	oldMeta, err := readKeyMetadataFile(oldMetaPath, oldRef.KeyID, BackendHSM)
	if err != nil {
		return KeyReference{}, nil, err
	}
	if oldMeta.Status != KeyStatusActive {
		return KeyReference{}, nil, pkierrors.Wrap("hsm_rotate", pkierrors.ErrKeyNotActive, fmt.Sprintf("cannot rotate key %q with status %q", oldRef.KeyID, oldMeta.Status))
	}
	if newReq.KeyID == "" {
		newReq.KeyID = generateRotatedKeyID(oldRef.KeyID)
	}
	if newReq.KeyID == oldRef.KeyID {
		return KeyReference{}, nil, pkierrors.Wrap("hsm_rotate", pkierrors.ErrInvalidKeyID, "rotation target key ID must differ from existing key ID")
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
	data, err := marshalKeyMetadata(oldMeta)
	if err != nil {
		return KeyReference{}, nil, err
	}
	if err := filesystem.WriteFileAtomic(oldMetaPath, data, filesystem.PublicFilePerm, true); err != nil {
		return KeyReference{}, nil, pkierrors.Wrap("hsm_rotate", err, "failed to update old key metadata")
	}
	return newRef, newPub, nil
}

// List returns metadata for all HSM-backed keys, oldest first.
func (p *HSMKeyProvider) List(ctx context.Context) ([]KeyMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	entries, err := os.ReadDir(p.metadataDir)
	if err != nil {
		return nil, pkierrors.Wrap("hsm_list", err, "failed to read metadata directory")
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
		_, metaPath, err := p.pathsForID(keyID)
		if err != nil {
			return nil, err
		}
		meta, err := readKeyMetadataFile(metaPath, keyID, BackendHSM)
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

func (p *HSMKeyProvider) validateRef(ref KeyReference) error {
	if err := filesystem.ValidateIdentifier(ref.KeyID); err != nil {
		return err
	}
	if ref.Backend != "" && ref.Backend != BackendHSM {
		return pkierrors.Wrap("validate_ref", pkierrors.ErrInvalidInput, fmt.Sprintf("reference backend %q does not match %q", ref.Backend, BackendHSM))
	}
	return nil
}

func (p *HSMKeyProvider) pathsForID(keyID string) (pubPath, metaPath string, err error) {
	pubPath, err = filesystem.ResolveSafePath(p.publicDir, keyID+".pub.pem")
	if err != nil {
		return "", "", err
	}
	metaPath, err = filesystem.ResolveSafePath(p.metadataDir, keyID+".json")
	if err != nil {
		return "", "", err
	}
	return pubPath, metaPath, nil
}

// hsmSigner signs inside the token. It implements crypto.MessageSigner so
// crypto/x509 passes the full TBS message (pure ML-DSA, no pre-hash).
type hsmSigner struct {
	token  hsmToken
	key    pkcs11.ObjectHandle
	pub    *stdmldsa.PublicKey
	sigLen int
}

func (s *hsmSigner) Public() crypto.PublicKey { return s.pub }

// Sign treats digest as the full message; only crypto.Hash(0) is accepted.
func (s *hsmSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.SignMessage(r, digest, opts)
}

// SignMessage signs message with pure ML-DSA, honoring a FIPS 204 context
// string passed as *mldsa.Options, and verifies the result before returning it.
func (s *hsmSigner) SignMessage(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	var contextStr string
	switch o := opts.(type) {
	case nil:
	case *stdmldsa.Options:
		if o != nil {
			contextStr = o.Context
		}
	default:
		if opts.HashFunc() != 0 {
			return nil, pkierrors.Wrap("hsm_sign", pkierrors.ErrUnsupportedOperation, "pre-hashed HashML-DSA is not supported; use pure ML-DSA (crypto.Hash(0))")
		}
	}
	if len(contextStr) > 255 {
		return nil, pkierrors.Wrap("hsm_sign", pkierrors.ErrInvalidInput, "ML-DSA context string exceeds 255 bytes")
	}
	sig, err := s.token.Sign(s.key, []byte(contextStr), message, s.sigLen)
	if err != nil {
		return nil, pkierrors.Wrap("hsm_sign", errors.Join(pkierrors.ErrHSMUnavailable, err), "C_Sign failed")
	}
	var verifyOpts *stdmldsa.Options
	if contextStr != "" {
		verifyOpts = &stdmldsa.Options{Context: contextStr}
	}
	if err := stdmldsa.Verify(s.pub, message, sig, verifyOpts); err != nil {
		return nil, pkierrors.Wrap("hsm_sign", errors.Join(pkierrors.ErrSignatureInvalid, err), "token produced a signature that does not verify")
	}
	return sig, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
