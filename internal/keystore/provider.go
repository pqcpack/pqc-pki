// Package keystore provides the canonical KeyProvider abstraction,
// KeyMetadata schema, development-only FileKeyProvider, and KeyManager
// reused across Root CA, Intermediate CA, and Leaf endpoints.
package keystore

import (
	"context"
	"crypto"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
)

// Backend identifiers and storage security classifications.
const (
	BackendFile = "file"
	BackendHSM  = "hsm"

	SecurityLevelDevUnencryptedPKCS8 = "development-only-unencrypted-pkcs8"
	SecurityLevelHSMNonExportable    = "hsm-non-exportable"
)

// KeyStatus represents the lifecycle state of a managed key.
type KeyStatus string

const (
	KeyStatusActive  KeyStatus = "active"
	KeyStatusRotated KeyStatus = "rotated"
	KeyStatusRevoked KeyStatus = "revoked"
)

// KeyReference identifies a key within a KeyProvider without exposing private material.
type KeyReference struct {
	KeyID   string `json:"key_id"`
	Role    string `json:"role,omitempty"`
	Backend string `json:"backend,omitempty"`
	Handle  string `json:"handle,omitempty"`
}

// KeyGenerationRequest specifies parameters for generating a new ML-DSA key pair.
type KeyGenerationRequest struct {
	KeyID     string             `json:"key_id"`
	Algorithm pqcmldsa.Algorithm `json:"algorithm"`
	Role      string             `json:"role,omitempty"`
}

// KeyMetadata is the canonical non-secret metadata record for a managed key.
type KeyMetadata struct {
	KeyID                string             `json:"key_id"`
	Algorithm            pqcmldsa.Algorithm `json:"algorithm"`
	KeyType              string             `json:"key_type"`
	Role                 string             `json:"role,omitempty"`
	CreatedAt            time.Time          `json:"created_at"`
	RotatedAt            *time.Time         `json:"rotated_at,omitempty"`
	SupersededBy         string             `json:"superseded_by,omitempty"`
	PublicKeyFingerprint string             `json:"public_key_fingerprint"`
	StorageBackend       string             `json:"storage_backend"`
	StorageSecurityLevel string             `json:"storage_security_level"`
	Exportable           bool               `json:"exportable"`
	Status               KeyStatus          `json:"status"`
	// HSM-only bindings between this record and the token objects.
	HSMObjectID    string `json:"hsm_object_id,omitempty"`
	HSMTokenLabel  string `json:"hsm_token_label,omitempty"`
	HSMTokenSerial string `json:"hsm_token_serial,omitempty"`
}

// KeyProvider abstracts key generation, public key retrieval, and opaque
// signing for both development software storage and production HSM backends.
//
// By design, KeyProvider never exposes a universal ExportPrivateKey method so
// hardware-backed private keys remain non-exportable inside the HSM boundary.
type KeyProvider interface {
	BackendName() string
	IsDevelopmentOnly() bool

	Generate(
		ctx context.Context,
		req KeyGenerationRequest,
	) (KeyReference, crypto.PublicKey, error)

	GetSigner(
		ctx context.Context,
		ref KeyReference,
	) (crypto.Signer, error)

	GetPublicKey(
		ctx context.Context,
		ref KeyReference,
	) (crypto.PublicKey, error)

	GetMetadata(
		ctx context.Context,
		ref KeyReference,
	) (KeyMetadata, error)

	Rotate(
		ctx context.Context,
		ref KeyReference,
		req KeyGenerationRequest,
	) (KeyReference, crypto.PublicKey, error)

	List(ctx context.Context) ([]KeyMetadata, error)
}
