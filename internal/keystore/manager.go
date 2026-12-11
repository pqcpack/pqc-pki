package keystore

import (
	"context"
	"crypto"
	"fmt"
	"sync/atomic"
	"time"

	"pqcpki/internal/audit"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
)

var defaultVerificationProbe = []byte("IntelliDiode-PQC-PKI-Key-Verification-Probe-v1")

// GeneratedKeyResult contains non-secret key generation outputs returned by KeyManager.
type GeneratedKeyResult struct {
	Reference    KeyReference       `json:"reference"`
	PublicKey    crypto.PublicKey   `json:"-"`
	PublicKeyPEM []byte             `json:"-"`
	Algorithm    pqcmldsa.Algorithm `json:"algorithm"`
	Metadata     KeyMetadata        `json:"metadata"`
}

// KeyInspection presents public key details and metadata without private key bytes.
type KeyInspection struct {
	Reference       KeyReference `json:"reference"`
	Metadata        KeyMetadata  `json:"metadata"`
	PublicKeyPEM    string       `json:"public_key_pem"`
	DevelopmentOnly bool         `json:"development_only"`
}

// KeyVerificationResult summarizes cryptographic validation of a stored key pair.
type KeyVerificationResult struct {
	KeyID                string             `json:"key_id"`
	Algorithm            pqcmldsa.Algorithm `json:"algorithm"`
	PublicKeyFingerprint string             `json:"public_key_fingerprint"`
	StorageBackend       string             `json:"storage_backend"`
	DevelopmentOnly      bool               `json:"development_only"`
	KeyPairMatched       bool               `json:"key_pair_matched"`
	SignatureVerified    bool               `json:"signature_verified"`
	TamperRejected       bool               `json:"tamper_rejected"`
	VerifiedAt           time.Time          `json:"verified_at"`
}

// KeyManager is the single canonical key management service shared by Root CA,
// Intermediate CA, Leaf endpoints, and CLI tooling.
type KeyManager struct {
	provider         KeyProvider
	auditor          audit.Logger
	operationTimeout atomic.Int64 // stored in nanoseconds for race-free concurrent reads/updates
}

// SetOperationTimeout configures a bounded per-operation timeout (useful for
// external HSM/KMS providers) when callers pass a context without a shorter deadline.
func (m *KeyManager) SetOperationTimeout(timeout time.Duration) {
	if m != nil && timeout >= 0 {
		m.operationTimeout.Store(int64(timeout))
	}
}

func (m *KeyManager) applyTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if m == nil {
		return ctx, func() {}
	}
	timeout := time.Duration(m.operationTimeout.Load())
	if timeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

// NewKeyManager constructs the canonical KeyManager backed by provider and auditor.
func NewKeyManager(provider KeyProvider, auditor audit.Logger) (*KeyManager, error) {
	if provider == nil {
		return nil, pkierrors.Wrap("new_key_manager", pkierrors.ErrInvalidInput, "key provider must not be nil")
	}
	if auditor == nil {
		auditor = audit.NopLogger{}
	}
	return &KeyManager{
		provider: provider,
		auditor:  auditor,
	}, nil
}

// ProviderBackend returns the active storage backend name.
func (m *KeyManager) ProviderBackend() string {
	return m.provider.BackendName()
}

// IsDevelopmentOnly reports whether the configured KeyProvider is development-only.
func (m *KeyManager) IsDevelopmentOnly() bool {
	return m.provider.IsDevelopmentOnly()
}

// ReferenceFor constructs a KeyReference bound to the manager's backend.
func (m *KeyManager) ReferenceFor(keyID string) KeyReference {
	return KeyReference{
		KeyID:   keyID,
		Backend: m.provider.BackendName(),
	}
}

// GenerateKey generates a new independent ML-DSA key pair through the configured KeyProvider.
func (m *KeyManager) GenerateKey(ctx context.Context, req KeyGenerationRequest) (*GeneratedKeyResult, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	if req.Algorithm == "" {
		req.Algorithm = pqcmldsa.DefaultAlgorithm
	}

	ref, pub, err := m.provider.Generate(ctx, req)
	if err != nil {
		_ = m.recordAudit(ctx, "key.generate", KeyReference{KeyID: req.KeyID, Role: req.Role}, req.Algorithm, audit.OutcomeFailure, err, nil)
		return nil, err
	}

	res, err := m.buildGeneratedResult(ctx, ref, pub)
	if err != nil {
		_ = m.recordAudit(ctx, "key.generate", ref, req.Algorithm, audit.OutcomeFailure, err, nil)
		return nil, err
	}

	if err := m.recordAudit(ctx, "key.generate", ref, res.Algorithm, audit.OutcomeSuccess, nil, map[string]string{
		"public_key_fingerprint": res.Metadata.PublicKeyFingerprint,
		"storage_security_level": res.Metadata.StorageSecurityLevel,
	}); err != nil {
		return nil, err
	}
	return res, nil
}

// GetSigner returns an opaque crypto.Signer for an active key after verifying
// that the signer's public key is the one recorded in the key's metadata.
//
// Providers already check the private/public pairing they store (the file
// provider parses both halves; the PKCS#11 provider reads the token's public
// object), so the manager only re-binds the signer to the metadata fingerprint
// instead of re-reading and re-parsing the public key a second time.
func (m *KeyManager) GetSigner(ctx context.Context, ref KeyReference) (crypto.Signer, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	meta, err := m.provider.GetMetadata(ctx, ref)
	if err != nil {
		_ = m.recordAudit(ctx, "key.signer_access", ref, "", audit.OutcomeFailure, err, nil)
		return nil, err
	}
	if meta.Status != KeyStatusActive {
		err := pkierrors.Wrap("get_signer", pkierrors.ErrKeyNotActive, fmt.Sprintf("key %q has status %q", ref.KeyID, meta.Status))
		_ = m.recordAudit(ctx, "key.signer_access", ref, meta.Algorithm, audit.OutcomeDenied, err, nil)
		return nil, err
	}

	signer, err := m.provider.GetSigner(ctx, ref)
	if err != nil {
		_ = m.recordAudit(ctx, "key.signer_access", ref, meta.Algorithm, audit.OutcomeFailure, err, nil)
		return nil, err
	}
	fp, err := pqcmldsa.PublicKeyFingerprintSHA256(signer.Public())
	if err == nil && fp != meta.PublicKeyFingerprint {
		err = pkierrors.Wrap("get_signer", pkierrors.ErrKeyMismatch, "signer public key does not match key metadata fingerprint")
	}
	if err != nil {
		_ = m.recordAudit(ctx, "key.signer_access", ref, meta.Algorithm, audit.OutcomeFailure, err, nil)
		return nil, err
	}

	if err := m.recordAudit(ctx, "key.signer_access", ref, meta.Algorithm, audit.OutcomeSuccess, nil, map[string]string{
		"public_key_fingerprint": meta.PublicKeyFingerprint,
	}); err != nil {
		return nil, err
	}
	return signer, nil
}

// LookupMetadata returns a key's non-secret metadata without emitting an audit
// event. It is intended for existence/precondition checks (for example "does a
// Root key already exist?") where a not-found result is expected and benign.
func (m *KeyManager) LookupMetadata(ctx context.Context, ref KeyReference) (KeyMetadata, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	return m.provider.GetMetadata(ctx, ref)
}

// DevOnlyExportPrivateKeyPEM exports an unencrypted PKCS#8 private key, but
// only from the development FileKeyProvider, and always records an audit
// event (success or refusal). HSM-backed keys are never exportable.
func (m *KeyManager) DevOnlyExportPrivateKeyPEM(ctx context.Context, ref KeyReference) ([]byte, error) {
	fileProv, ok := m.provider.(*FileKeyProvider)
	if !ok {
		err := pkierrors.Wrap("dev_export_private_key", pkierrors.ErrUnsupportedOperation, "private key export is forbidden by non-file/HSM key provider")
		_ = m.recordAudit(ctx, "key.export_private", ref, "", audit.OutcomeDenied, err, nil)
		return nil, err
	}
	data, err := fileProv.DevOnlyExportPrivateKeyPKCS8PEM(ctx, ref.KeyID)
	if err != nil {
		_ = m.recordAudit(ctx, "key.export_private", ref, "", audit.OutcomeFailure, err, nil)
		return nil, err
	}
	if err := m.recordAudit(ctx, "key.export_private", ref, "", audit.OutcomeSuccess, nil, map[string]string{
		"warning": "development-only unencrypted private key export",
	}); err != nil {
		return nil, err
	}
	return data, nil
}

// GetPublicKey retrieves and validates the public key for ref.
func (m *KeyManager) GetPublicKey(ctx context.Context, ref KeyReference) (crypto.PublicKey, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	return m.provider.GetPublicKey(ctx, ref)
}

func (m *KeyManager) loadPublicKeyPEM(ctx context.Context, action string, ref KeyReference) (KeyMetadata, []byte, error) {
	meta, err := m.provider.GetMetadata(ctx, ref)
	if err != nil {
		_ = m.recordAudit(ctx, action, ref, "", audit.OutcomeFailure, err, nil)
		return KeyMetadata{}, nil, err
	}
	pub, err := m.provider.GetPublicKey(ctx, ref)
	if err != nil {
		_ = m.recordAudit(ctx, action, ref, meta.Algorithm, audit.OutcomeFailure, err, nil)
		return KeyMetadata{}, nil, err
	}
	pubPEM, err := pqcmldsa.MarshalPublicKeyPKIXPEM(pub)
	if err != nil {
		_ = m.recordAudit(ctx, action, ref, meta.Algorithm, audit.OutcomeFailure, err, nil)
		return KeyMetadata{}, nil, err
	}
	return meta, pubPEM, nil
}

// InspectKey returns public metadata and PKIX PEM for ref without exposing private keys.
func (m *KeyManager) InspectKey(ctx context.Context, ref KeyReference) (*KeyInspection, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	meta, pubPEM, err := m.loadPublicKeyPEM(ctx, "key.inspect", ref)
	if err != nil {
		return nil, err
	}

	normalizedRef := KeyReference{
		KeyID:   meta.KeyID,
		Role:    meta.Role,
		Backend: m.provider.BackendName(),
		Handle:  ref.Handle,
	}
	if err := m.recordAudit(ctx, "key.inspect", normalizedRef, meta.Algorithm, audit.OutcomeSuccess, nil, map[string]string{
		"status": string(meta.Status),
	}); err != nil {
		return nil, err
	}

	return &KeyInspection{
		Reference:       normalizedRef,
		Metadata:        meta,
		PublicKeyPEM:    string(pubPEM),
		DevelopmentOnly: m.provider.IsDevelopmentOnly(),
	}, nil
}

// ExportPublicKeyPEM exports the PKIX PUBLIC KEY PEM and associated metadata.
func (m *KeyManager) ExportPublicKeyPEM(ctx context.Context, ref KeyReference) ([]byte, KeyMetadata, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	meta, pubPEM, err := m.loadPublicKeyPEM(ctx, "key.export_public", ref)
	if err != nil {
		return nil, KeyMetadata{}, err
	}

	if err := m.recordAudit(ctx, "key.export_public", ref, meta.Algorithm, audit.OutcomeSuccess, nil, map[string]string{
		"public_key_fingerprint": meta.PublicKeyFingerprint,
	}); err != nil {
		return nil, KeyMetadata{}, err
	}
	return pubPEM, meta, nil
}

// Sign signs raw message bytes using the opaque crypto.Signer for ref.
func (m *KeyManager) Sign(ctx context.Context, ref KeyReference, message []byte) ([]byte, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	signer, err := m.GetSigner(ctx, ref)
	if err != nil {
		return nil, err
	}
	alg, err := pqcmldsa.AlgorithmFromSigner(signer)
	if err != nil {
		_ = m.recordAudit(ctx, "key.sign", ref, "", audit.OutcomeFailure, err, nil)
		return nil, err
	}
	sig, err := pqcmldsa.SignMessage(signer, message, nil)
	if err != nil {
		_ = m.recordAudit(ctx, "key.sign", ref, alg, audit.OutcomeFailure, err, nil)
		return nil, err
	}
	if err := m.recordAudit(ctx, "key.sign", ref, alg, audit.OutcomeSuccess, nil, nil); err != nil {
		return nil, err
	}
	return sig, nil
}

// Verify verifies signature over message against the public key of ref.
func (m *KeyManager) Verify(ctx context.Context, ref KeyReference, message, signature []byte) error {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	pub, err := m.provider.GetPublicKey(ctx, ref)
	if err != nil {
		_ = m.recordAudit(ctx, "key.verify_signature", ref, "", audit.OutcomeFailure, err, nil)
		return err
	}
	alg, err := pqcmldsa.AlgorithmFromPublicKey(pub)
	if err != nil {
		_ = m.recordAudit(ctx, "key.verify_signature", ref, "", audit.OutcomeFailure, err, nil)
		return err
	}
	if err := pqcmldsa.VerifySignature(pub, message, signature, nil); err != nil {
		_ = m.recordAudit(ctx, "key.verify_signature", ref, alg, audit.OutcomeFailure, err, nil)
		return err
	}
	return m.recordAudit(ctx, "key.verify_signature", ref, alg, audit.OutcomeSuccess, nil, nil)
}

// VerifyKey performs a complete end-to-end cryptographic validation of ref:
// metadata integrity, private/public key matching, signature creation,
// signature verification, and tampered-message rejection.
func (m *KeyManager) VerifyKey(ctx context.Context, ref KeyReference, testMessage []byte) (*KeyVerificationResult, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	probe := testMessage
	if len(probe) == 0 {
		probe = defaultVerificationProbe
	}

	meta, err := m.provider.GetMetadata(ctx, ref)
	if err != nil {
		_ = m.recordAudit(ctx, "key.verify", ref, "", audit.OutcomeFailure, err, nil)
		return nil, err
	}
	signer, err := m.GetSigner(ctx, ref)
	if err != nil {
		_ = m.recordAudit(ctx, "key.verify", ref, meta.Algorithm, audit.OutcomeFailure, err, nil)
		return nil, err
	}
	pub := signer.Public()

	sig, err := pqcmldsa.SignMessage(signer, probe, nil)
	if err != nil {
		_ = m.recordAudit(ctx, "key.verify", ref, meta.Algorithm, audit.OutcomeFailure, err, nil)
		return nil, err
	}
	if err := pqcmldsa.VerifySignature(pub, probe, sig, nil); err != nil {
		_ = m.recordAudit(ctx, "key.verify", ref, meta.Algorithm, audit.OutcomeFailure, err, nil)
		return nil, err
	}

	tampered := make([]byte, len(probe))
	copy(tampered, probe)
	tampered[0] ^= 0xff
	if err := pqcmldsa.VerifySignature(pub, tampered, sig, nil); err == nil {
		unexpected := pkierrors.Wrap("verify_key", pkierrors.ErrSignatureInvalid, "tampered message unexpectedly verified")
		_ = m.recordAudit(ctx, "key.verify", ref, meta.Algorithm, audit.OutcomeFailure, unexpected, nil)
		return nil, unexpected
	}

	res := &KeyVerificationResult{
		KeyID:                meta.KeyID,
		Algorithm:            meta.Algorithm,
		PublicKeyFingerprint: meta.PublicKeyFingerprint,
		StorageBackend:       m.provider.BackendName(),
		DevelopmentOnly:      m.provider.IsDevelopmentOnly(),
		KeyPairMatched:       true,
		SignatureVerified:    true,
		TamperRejected:       true,
		VerifiedAt:           time.Now().UTC(),
	}

	if err := m.recordAudit(ctx, "key.verify", ref, meta.Algorithm, audit.OutcomeSuccess, nil, map[string]string{
		"public_key_fingerprint": meta.PublicKeyFingerprint,
	}); err != nil {
		return nil, err
	}
	return res, nil
}

// RotateKey explicitly rotates an active key to a new key ID without destroying historical keys.
func (m *KeyManager) RotateKey(ctx context.Context, oldRef KeyReference, newReq KeyGenerationRequest) (*GeneratedKeyResult, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	newRef, newPub, err := m.provider.Rotate(ctx, oldRef, newReq)
	if err != nil {
		_ = m.recordAudit(ctx, "key.rotate", oldRef, newReq.Algorithm, audit.OutcomeFailure, err, map[string]string{
			"target_key_id": newReq.KeyID,
		})
		return nil, err
	}

	res, err := m.buildGeneratedResult(ctx, newRef, newPub)
	if err != nil {
		_ = m.recordAudit(ctx, "key.rotate", newRef, newReq.Algorithm, audit.OutcomeFailure, err, nil)
		return nil, err
	}

	if err := m.recordAudit(ctx, "key.rotate", oldRef, res.Algorithm, audit.OutcomeSuccess, nil, map[string]string{
		"new_key_id":             newRef.KeyID,
		"public_key_fingerprint": res.Metadata.PublicKeyFingerprint,
	}); err != nil {
		return nil, err
	}
	return res, nil
}

// ListKeys returns non-secret metadata for all managed keys.
func (m *KeyManager) ListKeys(ctx context.Context) ([]KeyMetadata, error) {
	ctx, cancel := m.applyTimeout(ctx)
	defer cancel()
	return m.provider.List(ctx)
}

func (m *KeyManager) buildGeneratedResult(ctx context.Context, ref KeyReference, pub crypto.PublicKey) (*GeneratedKeyResult, error) {
	alg, err := pqcmldsa.AlgorithmFromPublicKey(pub)
	if err != nil {
		return nil, err
	}
	pubPEM, err := pqcmldsa.MarshalPublicKeyPKIXPEM(pub)
	if err != nil {
		return nil, err
	}
	meta, err := m.provider.GetMetadata(ctx, ref)
	if err != nil {
		return nil, err
	}
	fp, err := pqcmldsa.PublicKeyFingerprintSHA256(pub)
	if err != nil {
		return nil, err
	}
	if meta.PublicKeyFingerprint != fp {
		return nil, pkierrors.Wrap("build_generated_result", pkierrors.ErrCorruptedKey, "provider metadata fingerprint disagrees with generated public key")
	}
	return &GeneratedKeyResult{
		Reference:    ref,
		PublicKey:    pub,
		PublicKeyPEM: pubPEM,
		Algorithm:    alg,
		Metadata:     meta,
	}, nil
}

func (m *KeyManager) recordAudit(ctx context.Context, action string, ref KeyReference, alg pqcmldsa.Algorithm, outcome string, err error, extra map[string]string) error {
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	role := ref.Role
	if role == "" {
		role = "key-management"
	}
	event := audit.NewEvent(
		action,
		"key-manager",
		role,
		"key",
		ref.KeyID,
		m.provider.BackendName(),
		string(alg),
		outcome,
		reason,
		extra,
	)
	return m.auditor.Log(ctx, event)
}
