package keystore_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"pqcpki/internal/audit"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
)

func newTestKeyManager(t *testing.T) (*keystore.KeyManager, *keystore.FileKeyProvider, *audit.MemoryLogger, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	provider, err := keystore.NewFileKeyProvider(dir)
	if err != nil {
		t.Fatalf("NewFileKeyProvider failed: %v", err)
	}
	auditor := &audit.MemoryLogger{}
	km, err := keystore.NewKeyManager(provider, auditor)
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	return km, provider, auditor, dir
}

func TestKeyManagerLifecycleAllAlgorithms(t *testing.T) {
	ctx := context.Background()
	km, provider, auditor, dir := newTestKeyManager(t)

	if !km.IsDevelopmentOnly() || km.ProviderBackend() != keystore.BackendFile {
		t.Fatalf("expected development-only file backend")
	}

	for _, alg := range pqcmldsa.SupportedAlgorithms() {
		keyID := "test-" + string(alg)
		res, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
			KeyID:     keyID,
			Algorithm: alg,
			Role:      "key-management",
		})
		if err != nil {
			t.Fatalf("GenerateKey(%s) failed: %v", alg, err)
		}
		if res.Algorithm != alg || res.Metadata.Algorithm != alg {
			t.Fatalf("algorithm mismatch: got %s/%s, want %s", res.Algorithm, res.Metadata.Algorithm, alg)
		}
		if res.Metadata.Status != keystore.KeyStatusActive {
			t.Fatalf("expected status active, got %s", res.Metadata.Status)
		}
		if res.Metadata.StorageSecurityLevel != keystore.SecurityLevelDevUnencryptedPKCS8 {
			t.Fatalf("expected explicit dev security level, got %s", res.Metadata.StorageSecurityLevel)
		}

		// Reload through a fresh FileKeyProvider instance (simulating process restart).
		reloadedProvider, err := keystore.NewFileKeyProvider(dir)
		if err != nil {
			t.Fatalf("reloaded NewFileKeyProvider failed: %v", err)
		}
		reloadedKM, err := keystore.NewKeyManager(reloadedProvider, auditor)
		if err != nil {
			t.Fatalf("reloaded NewKeyManager failed: %v", err)
		}

		ref := reloadedKM.ReferenceFor(keyID)
		verifyRes, err := reloadedKM.VerifyKey(ctx, ref, []byte("milestone-1-probe"))
		if err != nil {
			t.Fatalf("VerifyKey(%s) failed: %v", keyID, err)
		}
		if !verifyRes.KeyPairMatched || !verifyRes.SignatureVerified || !verifyRes.TamperRejected {
			t.Fatalf("unexpected verification result: %+v", verifyRes)
		}

		pubPEM, meta, err := reloadedKM.ExportPublicKeyPEM(ctx, ref)
		if err != nil {
			t.Fatalf("ExportPublicKeyPEM(%s) failed: %v", keyID, err)
		}
		if meta.PublicKeyFingerprint != res.Metadata.PublicKeyFingerprint {
			t.Fatalf("fingerprint mismatch on reload")
		}
		if _, err := pqcmldsa.ParsePublicKeyPKIXPEM(pubPEM); err != nil {
			t.Fatalf("exported public key PEM invalid: %v", err)
		}

		// Confirm dev-only export helper returns valid PKCS#8 matching signer.
		privPEM, err := provider.DevOnlyExportPrivateKeyPKCS8PEM(ctx, keyID)
		if err != nil {
			t.Fatalf("DevOnlyExportPrivateKeyPKCS8PEM failed: %v", err)
		}
		parsedPriv, err := pqcmldsa.ParsePrivateKeyPKCS8PEM(privPEM)
		if err != nil {
			t.Fatalf("ParsePrivateKeyPKCS8PEM failed: %v", err)
		}
		pub, err := reloadedKM.GetPublicKey(ctx, ref)
		if err != nil {
			t.Fatalf("GetPublicKey failed: %v", err)
		}
		if err := pqcmldsa.VerifyKeyPairMatch(parsedPriv, pub); err != nil {
			t.Fatalf("exported private key does not match public key: %v", err)
		}
	}

	if len(auditor.Events()) == 0 {
		t.Fatalf("expected non-empty audit log events")
	}
}

func TestDuplicateKeyIDAndPathTraversalRejected(t *testing.T) {
	ctx := context.Background()
	km, _, _, _ := newTestKeyManager(t)

	if _, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "root-ca-key",
		Algorithm: pqcmldsa.MLDSA65,
	}); err != nil {
		t.Fatalf("initial GenerateKey failed: %v", err)
	}

	if _, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "root-ca-key",
		Algorithm: pqcmldsa.MLDSA65,
	}); !errors.Is(err, pkierrors.ErrKeyAlreadyExists) {
		t.Fatalf("expected ErrKeyAlreadyExists for duplicate key ID, got %v", err)
	}

	traversalIDs := []string{
		"../escape",
		`..\escape`,
		"sub/key",
		".hidden",
		"..",
		"",
	}
	for _, badID := range traversalIDs {
		if _, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
			KeyID:     badID,
			Algorithm: pqcmldsa.MLDSA65,
		}); err == nil {
			t.Fatalf("expected error for unsafe key ID %q", badID)
		}
	}
}

func TestCorruptedKeyFilesMismatchAndPermissionsRejected(t *testing.T) {
	ctx := context.Background()
	km, _, _, dir := newTestKeyManager(t)

	keyID := "corrupt-test"
	if _, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     keyID,
		Algorithm: pqcmldsa.MLDSA65,
	}); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	ref := km.ReferenceFor(keyID)

	privPath := filepath.Join(dir, "private", keyID+".key.pem")
	pubPath := filepath.Join(dir, "public", keyID+".pub.pem")
	metaPath := filepath.Join(dir, "metadata", keyID+".json")

	origPriv, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read orig priv failed: %v", err)
	}
	origPub, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read orig pub failed: %v", err)
	}

	// 1. Corrupted PEM in private key file.
	if err := os.WriteFile(privPath, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatalf("write corrupt priv failed: %v", err)
	}
	if _, err := km.GetSigner(ctx, ref); !errors.Is(err, pkierrors.ErrInvalidPEM) {
		t.Fatalf("expected ErrInvalidPEM for corrupted private PEM, got %v", err)
	}

	// 2. Non-ML-DSA ECDSA PKCS#8 private key planted in private key file.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey failed: %v", err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey failed: %v", err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	if err := os.WriteFile(privPath, ecPEM, 0o600); err != nil {
		t.Fatalf("write ecdsa priv failed: %v", err)
	}
	if _, err := km.GetSigner(ctx, ref); !errors.Is(err, pkierrors.ErrCorruptedKey) {
		t.Fatalf("expected ErrCorruptedKey for non-ML-DSA key file, got %v", err)
	}

	// 3. Mismatched ML-DSA private key planted in private key file.
	otherPair, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey(other) failed: %v", err)
	}
	otherPrivPEM, err := pqcmldsa.MarshalPrivateKeyPKCS8PEM(otherPair.PrivateKey)
	if err != nil {
		t.Fatalf("MarshalPrivateKeyPKCS8PEM failed: %v", err)
	}
	if err := os.WriteFile(privPath, otherPrivPEM, 0o600); err != nil {
		t.Fatalf("write mismatched priv failed: %v", err)
	}
	if _, err := km.GetSigner(ctx, ref); !errors.Is(err, pkierrors.ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch when private key differs from public key, got %v", err)
	}

	// Restore valid private key.
	if err := os.WriteFile(privPath, origPriv, 0o600); err != nil {
		t.Fatalf("restore orig priv failed: %v", err)
	}

	// 4. Corrupted public key PEM file.
	if err := os.WriteFile(pubPath, []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), 0o644); err != nil {
		t.Fatalf("write corrupt pub failed: %v", err)
	}
	if _, err := km.GetPublicKey(ctx, ref); !errors.Is(err, pkierrors.ErrCorruptedKey) {
		t.Fatalf("expected ErrCorruptedKey for corrupted public key, got %v", err)
	}
	if err := os.WriteFile(pubPath, origPub, 0o644); err != nil {
		t.Fatalf("restore orig pub failed: %v", err)
	}

	// 5. Incorrect file and directory permissions rejected on POSIX.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(privPath, 0o644); err != nil {
			t.Fatalf("chmod privPath failed: %v", err)
		}
		if _, err := km.GetSigner(ctx, ref); !errors.Is(err, pkierrors.ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions for 0644 private key, got %v", err)
		}
		if err := os.Chmod(privPath, 0o600); err != nil {
			t.Fatalf("restore chmod privPath failed: %v", err)
		}

		privDir := filepath.Join(dir, "private")
		if err := os.Chmod(privDir, 0o755); err != nil {
			t.Fatalf("chmod privDir failed: %v", err)
		}
		if _, err := km.GetSigner(ctx, ref); !errors.Is(err, pkierrors.ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions for 0755 private dir, got %v", err)
		}
		if err := os.Chmod(privDir, 0o700); err != nil {
			t.Fatalf("restore chmod privDir failed: %v", err)
		}
	}

	// 6. Corrupted metadata JSON rejected.
	if err := os.WriteFile(metaPath, []byte("{bad json"), 0o644); err != nil {
		t.Fatalf("write corrupt meta failed: %v", err)
	}
	if _, err := km.InspectKey(ctx, ref); !errors.Is(err, pkierrors.ErrCorruptedKey) {
		t.Fatalf("expected ErrCorruptedKey for invalid metadata JSON, got %v", err)
	}

	// 7. Symlink planted at private key path rejected.
	if err := os.Remove(privPath); err != nil {
		t.Fatalf("remove privPath failed: %v", err)
	}
	decoy := filepath.Join(t.TempDir(), "decoy.key.pem")
	if err := os.WriteFile(decoy, origPriv, 0o600); err != nil {
		t.Fatalf("write decoy failed: %v", err)
	}
	if err := os.Symlink(decoy, privPath); err == nil {
		if _, err := km.GetSigner(ctx, ref); !errors.Is(err, pkierrors.ErrPathTraversal) {
			t.Fatalf("expected ErrPathTraversal for symlinked private key, got %v", err)
		}
	}
}

func TestExplicitKeyRotationPreservesHistoricalVerifyAndBlocksRotatedSigning(t *testing.T) {
	ctx := context.Background()
	km, _, _, _ := newTestKeyManager(t)

	oldRes, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "service-key-v1",
		Algorithm: pqcmldsa.MLDSA44,
		Role:      "leaf",
	})
	if err != nil {
		t.Fatalf("GenerateKey v1 failed: %v", err)
	}

	msg := []byte("signed-before-rotation")
	oldSig, err := km.Sign(ctx, oldRes.Reference, msg)
	if err != nil {
		t.Fatalf("Sign v1 failed: %v", err)
	}

	// Rotate to v2 with ML-DSA-65.
	newRes, err := km.RotateKey(ctx, oldRes.Reference, keystore.KeyGenerationRequest{
		KeyID:     "service-key-v2",
		Algorithm: pqcmldsa.MLDSA65,
	})
	if err != nil {
		t.Fatalf("RotateKey failed: %v", err)
	}
	if newRes.Metadata.KeyID != "service-key-v2" || newRes.Algorithm != pqcmldsa.MLDSA65 {
		t.Fatalf("unexpected rotated key result: %+v", newRes)
	}

	// Old metadata reflects rotation and successor.
	oldInsp, err := km.InspectKey(ctx, oldRes.Reference)
	if err != nil {
		t.Fatalf("InspectKey v1 failed: %v", err)
	}
	if oldInsp.Metadata.Status != keystore.KeyStatusRotated || oldInsp.Metadata.SupersededBy != "service-key-v2" {
		t.Fatalf("unexpected rotated metadata: %+v", oldInsp.Metadata)
	}

	// Old key cannot be used for new signing.
	if _, err := km.Sign(ctx, oldRes.Reference, msg); !errors.Is(err, pkierrors.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive signing with rotated key, got %v", err)
	}

	// Historical signatures still verify using the preserved old public key.
	if err := km.Verify(ctx, oldRes.Reference, msg, oldSig); err != nil {
		t.Fatalf("historical signature verification failed after rotation: %v", err)
	}

	// New key signs and verifies cleanly.
	if _, err := km.VerifyKey(ctx, newRes.Reference, nil); err != nil {
		t.Fatalf("VerifyKey on new rotated key failed: %v", err)
	}

	keys, err := km.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys in list, got %d", len(keys))
	}
}

func TestKeyManagerConcurrencySafety(t *testing.T) {
	ctx := context.Background()
	km, _, _, _ := newTestKeyManager(t)

	const workers = 8
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			km.SetOperationTimeout(time.Duration(i+5) * time.Second)
			id := fmt.Sprintf("concurrent-key-%d", i)
			res, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
				KeyID:     id,
				Algorithm: pqcmldsa.MLDSA65,
			})
			if err != nil {
				t.Errorf("concurrent GenerateKey(%s) failed: %v", id, err)
				return
			}
			if _, err := km.VerifyKey(ctx, res.Reference, nil); err != nil {
				t.Errorf("concurrent VerifyKey(%s) failed: %v", id, err)
			}
		}()
	}
	wg.Wait()
}
