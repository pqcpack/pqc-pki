package tests

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"pqcpki/internal/audit"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/keystore"
)

func TestMilestone1AcceptanceEndToEnd(t *testing.T) {
	ctx := context.Background()
	rootDir := t.TempDir()
	keyDir := filepath.Join(rootDir, "keys")
	auditPath := filepath.Join(rootDir, "audit", "audit.jsonl")

	provider, err := keystore.OpenKeyProvider(keystore.ProviderOptions{
		Backend: keystore.BackendFile,
		BaseDir: keyDir,
	})
	if err != nil {
		t.Fatalf("OpenKeyProvider failed: %v", err)
	}
	auditLogger, err := audit.NewFileLogger(auditPath)
	if err != nil {
		t.Fatalf("NewFileLogger failed: %v", err)
	}
	km, err := keystore.NewKeyManager(provider, auditLogger)
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}

	// Acceptance step 1: Generate ML-DSA-65 key pair and persist via development file backend.
	genRes, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "root-ca-key",
		Algorithm: pqcmldsa.MLDSA65,
		Role:      "root",
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	// Verify expected on-disk layout and restricted permissions.
	privPath := filepath.Join(keyDir, "private", "root-ca-key.key.pem")
	pubPath := filepath.Join(keyDir, "public", "root-ca-key.pub.pem")
	metaPath := filepath.Join(keyDir, "metadata", "root-ca-key.json")
	for _, p := range []string{privPath, pubPath, metaPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected artifact %s: %v", p, err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := filesystem.CheckPrivateFilePermissions(privPath); err != nil {
			t.Fatalf("private key permissions invalid: %v", err)
		}
	}

	// Acceptance step 2: Reload from disk with a new KeyManager instance.
	reloadedProvider, err := keystore.OpenKeyProvider(keystore.ProviderOptions{
		Backend: keystore.BackendFile,
		BaseDir: keyDir,
	})
	if err != nil {
		t.Fatalf("reloaded OpenKeyProvider failed: %v", err)
	}
	reloadedKM, err := keystore.NewKeyManager(reloadedProvider, auditLogger)
	if err != nil {
		t.Fatalf("reloaded NewKeyManager failed: %v", err)
	}

	ref := reloadedKM.ReferenceFor("root-ca-key")
	exportedPEM, meta, err := reloadedKM.ExportPublicKeyPEM(ctx, ref)
	if err != nil {
		t.Fatalf("ExportPublicKeyPEM failed: %v", err)
	}
	if meta.PublicKeyFingerprint != genRes.Metadata.PublicKeyFingerprint {
		t.Fatalf("fingerprint changed across reload")
	}

	exportedPub, err := pqcmldsa.ParsePublicKeyPKIXPEM(exportedPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPKIXPEM failed: %v", err)
	}

	// Acceptance step 3: Sign with reloaded signer and verify with exported public key.
	payload := []byte("IntelliDiode PQC-PKI Milestone 1 Integration Payload")
	sig, err := reloadedKM.Sign(ctx, ref, payload)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if err := pqcmldsa.VerifySignature(exportedPub, payload, sig, nil); err != nil {
		t.Fatalf("VerifySignature failed: %v", err)
	}

	tampered := append([]byte(nil), payload...)
	tampered[0] ^= 0xff
	if err := pqcmldsa.VerifySignature(exportedPub, tampered, sig, nil); !errors.Is(err, pkierrors.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid for tampered payload, got %v", err)
	}

	// Acceptance step 4: Verify audit trail integrity and absence of private key material.
	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log failed: %v", err)
	}
	if strings.Contains(string(rawAudit), "BEGIN PRIVATE KEY") {
		t.Fatalf("audit log contains private key material")
	}
	lines := strings.Split(strings.TrimSpace(string(rawAudit)), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected at least 3 audit events, got %d", len(lines))
	}
	for i, line := range lines {
		var ev audit.AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid audit JSON on line %d: %v", i+1, err)
		}
		if ev.EventID == "" || ev.Timestamp.IsZero() {
			t.Fatalf("audit event %d missing required fields: %+v", i+1, ev)
		}
	}
}
