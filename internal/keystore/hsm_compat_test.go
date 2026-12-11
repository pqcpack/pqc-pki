package keystore_test

import (
	"context"
	"crypto"
	stdmldsa "crypto/mldsa"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"pqcpki/internal/audit"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
)

func TestOpenKeyProviderHSMFailsClosedWithoutFallback(t *testing.T) {
	dir := t.TempDir()
	_, err := keystore.OpenKeyProvider(keystore.ProviderOptions{
		Backend: keystore.BackendHSM,
		BaseDir: dir,
	})
	if !errors.Is(err, pkierrors.ErrHSMUnavailable) {
		t.Fatalf("expected ErrHSMUnavailable when HSM backend requested without configured HSM, got %v", err)
	}
}

type mockHSMEntry struct {
	privateKey *stdmldsa.PrivateKey
	meta       keystore.KeyMetadata
}

type mockHSMProvider struct {
	mu               sync.RWMutex
	useMessageSigner bool
	keys             map[string]*mockHSMEntry
}

func newMockHSMProvider(useMessageSigner bool) *mockHSMProvider {
	return &mockHSMProvider{
		useMessageSigner: useMessageSigner,
		keys:             make(map[string]*mockHSMEntry),
	}
}

func (h *mockHSMProvider) BackendName() string     { return keystore.BackendHSM }
func (h *mockHSMProvider) IsDevelopmentOnly() bool { return false }

func (h *mockHSMProvider) Generate(ctx context.Context, req keystore.KeyGenerationRequest) (keystore.KeyReference, crypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return keystore.KeyReference{}, nil, err
	}
	pair, err := pqcmldsa.GenerateKey(req.Algorithm)
	if err != nil {
		return keystore.KeyReference{}, nil, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.keys[req.KeyID]; exists {
		return keystore.KeyReference{}, nil, pkierrors.ErrKeyAlreadyExists
	}
	h.keys[req.KeyID] = &mockHSMEntry{
		privateKey: pair.PrivateKey,
		meta: keystore.KeyMetadata{
			KeyID:                req.KeyID,
			Algorithm:            pair.Algorithm,
			KeyType:              "hsm-non-exportable",
			Role:                 req.Role,
			CreatedAt:            time.Now().UTC(),
			PublicKeyFingerprint: pair.PublicKeyFingerprint,
			StorageBackend:       keystore.BackendHSM,
			StorageSecurityLevel: keystore.SecurityLevelHSMNonExportable,
			Exportable:           false,
			Status:               keystore.KeyStatusActive,
		},
	}
	return keystore.KeyReference{
		KeyID:   req.KeyID,
		Role:    req.Role,
		Backend: keystore.BackendHSM,
		Handle:  "pkcs11:object=" + req.KeyID,
	}, pair.PublicKey, nil
}

func (h *mockHSMProvider) GetSigner(ctx context.Context, ref keystore.KeyReference) (crypto.Signer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h.mu.RLock()
	entry, ok := h.keys[ref.KeyID]
	h.mu.RUnlock()
	if !ok {
		return nil, pkierrors.ErrKeyNotFound
	}
	if entry.meta.Status != keystore.KeyStatusActive {
		return nil, pkierrors.ErrKeyNotActive
	}
	if h.useMessageSigner {
		return &hsmMessageSigner{priv: entry.privateKey}, nil
	}
	return &hsmZeroHashSignerOnly{priv: entry.privateKey}, nil
}

func (h *mockHSMProvider) GetPublicKey(ctx context.Context, ref keystore.KeyReference) (crypto.PublicKey, error) {
	h.mu.RLock()
	entry, ok := h.keys[ref.KeyID]
	h.mu.RUnlock()
	if !ok {
		return nil, pkierrors.ErrKeyNotFound
	}
	return entry.privateKey.PublicKey(), nil
}

func (h *mockHSMProvider) GetMetadata(ctx context.Context, ref keystore.KeyReference) (keystore.KeyMetadata, error) {
	h.mu.RLock()
	entry, ok := h.keys[ref.KeyID]
	h.mu.RUnlock()
	if !ok {
		return keystore.KeyMetadata{}, pkierrors.ErrKeyNotFound
	}
	return entry.meta, nil
}

func (h *mockHSMProvider) Rotate(ctx context.Context, oldRef keystore.KeyReference, req keystore.KeyGenerationRequest) (keystore.KeyReference, crypto.PublicKey, error) {
	h.mu.Lock()
	entry, ok := h.keys[oldRef.KeyID]
	if !ok {
		h.mu.Unlock()
		return keystore.KeyReference{}, nil, pkierrors.ErrKeyNotFound
	}
	if req.Algorithm == "" {
		req.Algorithm = entry.meta.Algorithm
	}
	h.mu.Unlock()

	newRef, newPub, err := h.Generate(ctx, req)
	if err != nil {
		return keystore.KeyReference{}, nil, err
	}
	h.mu.Lock()
	now := time.Now().UTC()
	entry.meta.Status = keystore.KeyStatusRotated
	entry.meta.RotatedAt = &now
	entry.meta.SupersededBy = newRef.KeyID
	h.mu.Unlock()
	return newRef, newPub, nil
}

func (h *mockHSMProvider) List(ctx context.Context) ([]keystore.KeyMetadata, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]keystore.KeyMetadata, 0, len(h.keys))
	for _, e := range h.keys {
		out = append(out, e.meta)
	}
	return out, nil
}

type hsmMessageSigner struct {
	priv *stdmldsa.PrivateKey
}

func (s *hsmMessageSigner) Public() crypto.PublicKey { return s.priv.Public() }
func (s *hsmMessageSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("pre-hashed Sign disabled; use SignMessage")
}
func (s *hsmMessageSigner) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, fmt.Errorf("unexpected non-zero hash func %v", opts.HashFunc())
	}
	return s.priv.Sign(rand, msg, opts)
}

type hsmZeroHashSignerOnly struct {
	priv *stdmldsa.PrivateKey
}

func (s *hsmZeroHashSignerOnly) Public() crypto.PublicKey { return s.priv.Public() }
func (s *hsmZeroHashSignerOnly) Sign(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, fmt.Errorf("HSM ML-DSA requires zero-hash raw message signing, got %v", opts.HashFunc())
	}
	return s.priv.Sign(rand, msg, opts)
}

func TestKeyManagerWithNonExportableHSMSigners(t *testing.T) {
	for _, tc := range []struct {
		name             string
		useMessageSigner bool
	}{
		{name: "MessageSigner", useMessageSigner: true},
		{name: "ZeroHashSignerOnly", useMessageSigner: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			hsm := newMockHSMProvider(tc.useMessageSigner)
			km, err := keystore.NewKeyManager(hsm, &audit.MemoryLogger{})
			if err != nil {
				t.Fatalf("NewKeyManager failed: %v", err)
			}
			if km.IsDevelopmentOnly() {
				t.Fatalf("expected non-development HSM provider")
			}

			res, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
				KeyID:     "hsm-root-key",
				Algorithm: pqcmldsa.MLDSA87,
				Role:      "root",
			})
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			if res.Metadata.Exportable {
				t.Fatalf("expected HSM key metadata Exportable=false")
			}

			verifyRes, err := km.VerifyKey(ctx, res.Reference, []byte("hsm-raw-message"))
			if err != nil {
				t.Fatalf("VerifyKey failed: %v", err)
			}
			if !verifyRes.SignatureVerified || !verifyRes.TamperRejected {
				t.Fatalf("unexpected verification result: %+v", verifyRes)
			}

			// Verify KeyProvider itself has no private-key export capability and
			// signer returned is opaque (not *stdmldsa.PrivateKey).
			signer, err := km.GetSigner(ctx, res.Reference)
			if err != nil {
				t.Fatalf("GetSigner failed: %v", err)
			}
			if _, exposed := signer.(*stdmldsa.PrivateKey); exposed {
				t.Fatalf("HSM signer must remain opaque and never expose *mldsa.PrivateKey")
			}
		})
	}
}

type slowHSMProvider struct {
	*mockHSMProvider
	delay time.Duration
}

func (s *slowHSMProvider) Generate(ctx context.Context, req keystore.KeyGenerationRequest) (keystore.KeyReference, crypto.PublicKey, error) {
	select {
	case <-time.After(s.delay):
		return s.mockHSMProvider.Generate(ctx, req)
	case <-ctx.Done():
		return keystore.KeyReference{}, nil, ctx.Err()
	}
}

func TestKeyManagerOperationTimeoutCancelsSlowHSM(t *testing.T) {
	slow := &slowHSMProvider{
		mockHSMProvider: newMockHSMProvider(true),
		delay:           200 * time.Millisecond,
	}
	km, err := keystore.NewKeyManager(slow, &audit.MemoryLogger{})
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	km.SetOperationTimeout(15 * time.Millisecond)

	_, err = km.GenerateKey(context.Background(), keystore.KeyGenerationRequest{
		KeyID:     "slow-hsm-key",
		Algorithm: pqcmldsa.MLDSA65,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from HSM operation timeout, got %v", err)
	}
}
