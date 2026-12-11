package root_test

import (
	"context"
	"crypto"
	stdmldsa "crypto/mldsa"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"pqcpki/internal/audit"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/keystore"
)

func TestRootCAManagerInitInspectExportVerifyReload(t *testing.T) {
	ctx := context.Background()
	rootDir := filepath.Join(t.TempDir(), "root")
	auditor := &audit.MemoryLogger{}

	mgr, err := root.OpenManager(rootDir, keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("OpenManager failed: %v", err)
	}

	issued, err := mgr.Init(ctx, root.InitRequest{
		Subject: certificate.SubjectConfig{
			CommonName:   "IntelliDiode Root CA",
			Organization: "IntelliDiode",
			Country:      "IN",
		},
		Algorithm:    pqcmldsa.MLDSA65,
		Validity:     certificate.DefaultRootValidity,
		MaxPathLen:   1,
		AuthorizedBy: "root-ceremony-admin",
	})
	if err != nil {
		t.Fatalf("Root Init failed: %v", err)
	}

	// Verify expected Milestone 2 storage layout and restricted private key permissions.
	privPath := filepath.Join(rootDir, "private", "root-ca.key.pem")
	pubPath := filepath.Join(rootDir, "public", "root-ca.pub.pem")
	certPath := filepath.Join(rootDir, "certificates", "root-ca.crt.pem")
	keyMetaPath := filepath.Join(rootDir, "metadata", "root-ca.json")
	recordPath := filepath.Join(rootDir, "certificates", "root-ca.record.json")
	for _, p := range []string{privPath, pubPath, certPath, keyMetaPath, recordPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected artifact %s: %v", p, err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := filesystem.CheckPrivateFilePermissions(privPath); err != nil {
			t.Fatalf("Root private key permissions invalid: %v", err)
		}
	}
	if issued.Record.BackupMetadata == nil || !issued.Record.BackupMetadata.RequiresOfflineKeyBackup {
		t.Fatalf("expected BackupMetadata indicating offline key backup requirement")
	}

	// Duplicate Root CA initialization must be rejected.
	if _, err := mgr.Init(ctx, root.InitRequest{
		Subject:      certificate.SubjectConfig{CommonName: "Duplicate Root"},
		Algorithm:    pqcmldsa.MLDSA65,
		AuthorizedBy: "admin",
	}); !errors.Is(err, pkierrors.ErrCertificateAlreadyExists) {
		t.Fatalf("expected ErrCertificateAlreadyExists on duplicate Root init, got %v", err)
	}

	// Reload from disk using a fresh Manager instance.
	reloaded, err := root.OpenManager(rootDir, keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("reloaded OpenManager failed: %v", err)
	}

	insp, err := reloaded.Inspect(ctx)
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if !insp.Certificate.IsCA || !insp.Certificate.BasicConstraintsValid || insp.Certificate.MaxPathLen != 1 {
		t.Fatalf("unexpected BasicConstraints: IsCA=%t Valid=%t MaxPathLen=%d", insp.Certificate.IsCA, insp.Certificate.BasicConstraintsValid, insp.Certificate.MaxPathLen)
	}

	vRes, err := reloaded.Verify(ctx, nil, nil)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !vRes.SelfSignatureValid || !vRes.ExpectedKeyMatched || vRes.TrustAnchorInstalled {
		t.Fatalf("unexpected verify result: %+v", vRes)
	}

	exportedPEM, rec, err := reloaded.ExportCertificatePEM(ctx)
	if err != nil {
		t.Fatalf("ExportCertificatePEM failed: %v", err)
	}
	exportedCert, err := certificate.ParseCertificatePEM(exportedPEM)
	if err != nil {
		t.Fatalf("ParseCertificatePEM failed: %v", err)
	}
	if rec.SerialNumber != certificate.FormatSerialHex(exportedCert.SerialNumber) {
		t.Fatalf("record serial disagrees with exported cert")
	}

	// Explicit trust anchor installation enables trust verification.
	pool, err := reloaded.Verifier().InstallTrustAnchorPool(ctx, exportedCert)
	if err != nil {
		t.Fatalf("InstallTrustAnchorPool failed: %v", err)
	}
	vTrusted, err := reloaded.Verify(ctx, nil, pool)
	if err != nil || !vTrusted.TrustAnchorInstalled {
		t.Fatalf("expected TrustAnchorInstalled=true, got %+v err=%v", vTrusted, err)
	}

	// Verify corrupted certificate PEM on disk fails cleanly.
	if err := os.WriteFile(certPath, []byte("corrupted-cert"), 0o644); err != nil {
		t.Fatalf("write corrupted cert failed: %v", err)
	}
	if _, err := reloaded.Verify(ctx, nil, nil); !errors.Is(err, pkierrors.ErrInvalidPEM) {
		t.Fatalf("expected ErrInvalidPEM for corrupted cert file, got %v", err)
	}
}

func TestRootCAManagerHSMFailClosedAndInsecurePermissions(t *testing.T) {
	ctx := context.Background()
	rootDir := filepath.Join(t.TempDir(), "root-hsm")

	if _, err := root.OpenManager(rootDir, keystore.BackendHSM, nil); !errors.Is(err, pkierrors.ErrHSMUnavailable) {
		t.Fatalf("expected ErrHSMUnavailable when HSM requested without configuration, got %v", err)
	}

	// Test Root private key permission protection.
	fileRoot := filepath.Join(t.TempDir(), "root-perm")
	mgr, err := root.OpenManager(fileRoot, keystore.BackendFile, nil)
	if err != nil {
		t.Fatalf("OpenManager failed: %v", err)
	}
	if _, err := mgr.Init(ctx, root.InitRequest{
		Subject:      certificate.SubjectConfig{CommonName: "IntelliDiode Root CA"},
		Algorithm:    pqcmldsa.MLDSA65,
		AuthorizedBy: "admin",
	}); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		privPath := filepath.Join(fileRoot, "private", "root-ca.key.pem")
		if err := os.Chmod(privPath, 0o644); err != nil {
			t.Fatalf("chmod failed: %v", err)
		}
		if _, err := mgr.Verify(ctx, nil, nil); !errors.Is(err, pkierrors.ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions on permissive Root private key, got %v", err)
		}
	}
}

type nonExportableRootHSM struct {
	mu        sync.Mutex
	msgSigner bool
	keys      map[string]*stdmldsa.PrivateKey
	meta      map[string]keystore.KeyMetadata
}

func newNonExportableRootHSM(msgSigner bool) *nonExportableRootHSM {
	return &nonExportableRootHSM{
		msgSigner: msgSigner,
		keys:      make(map[string]*stdmldsa.PrivateKey),
		meta:      make(map[string]keystore.KeyMetadata),
	}
}

func (h *nonExportableRootHSM) BackendName() string     { return keystore.BackendHSM }
func (h *nonExportableRootHSM) IsDevelopmentOnly() bool { return false }

func (h *nonExportableRootHSM) Generate(_ context.Context, req keystore.KeyGenerationRequest) (keystore.KeyReference, crypto.PublicKey, error) {
	pair, err := pqcmldsa.GenerateKey(req.Algorithm)
	if err != nil {
		return keystore.KeyReference{}, nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.keys[req.KeyID]; exists {
		return keystore.KeyReference{}, nil, pkierrors.ErrKeyAlreadyExists
	}
	h.keys[req.KeyID] = pair.PrivateKey
	h.meta[req.KeyID] = keystore.KeyMetadata{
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
	}
	return keystore.KeyReference{KeyID: req.KeyID, Role: req.Role, Backend: keystore.BackendHSM}, pair.PublicKey, nil
}

func (h *nonExportableRootHSM) GetSigner(_ context.Context, ref keystore.KeyReference) (crypto.Signer, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	priv, ok := h.keys[ref.KeyID]
	if !ok {
		return nil, pkierrors.ErrKeyNotFound
	}
	if h.msgSigner {
		return &rootHSMMessageSigner{priv: priv}, nil
	}
	return &rootHSMZeroHashSigner{priv: priv}, nil
}

func (h *nonExportableRootHSM) GetPublicKey(_ context.Context, ref keystore.KeyReference) (crypto.PublicKey, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	priv, ok := h.keys[ref.KeyID]
	if !ok {
		return nil, pkierrors.ErrKeyNotFound
	}
	return priv.PublicKey(), nil
}

func (h *nonExportableRootHSM) GetMetadata(_ context.Context, ref keystore.KeyReference) (keystore.KeyMetadata, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	m, ok := h.meta[ref.KeyID]
	if !ok {
		return keystore.KeyMetadata{}, pkierrors.ErrKeyNotFound
	}
	return m, nil
}

func (h *nonExportableRootHSM) Rotate(context.Context, keystore.KeyReference, keystore.KeyGenerationRequest) (keystore.KeyReference, crypto.PublicKey, error) {
	return keystore.KeyReference{}, nil, pkierrors.ErrUnsupportedOperation
}

func (h *nonExportableRootHSM) List(context.Context) ([]keystore.KeyMetadata, error) { return nil, nil }

type rootHSMMessageSigner struct{ priv *stdmldsa.PrivateKey }

func (s *rootHSMMessageSigner) Public() crypto.PublicKey { return s.priv.Public() }
func (s *rootHSMMessageSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("Sign unused when MessageSigner implemented")
}
func (s *rootHSMMessageSigner) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.priv.Sign(rand, msg, opts)
}

type rootHSMZeroHashSigner struct{ priv *stdmldsa.PrivateKey }

func (s *rootHSMZeroHashSigner) Public() crypto.PublicKey { return s.priv.Public() }
func (s *rootHSMZeroHashSigner) Sign(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("HSM ML-DSA requires zero-hash raw message")
	}
	return s.priv.Sign(rand, msg, opts)
}

func TestRootCAWithNonExportableHSMSignerModes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		msgSigner bool
	}{
		{name: "MessageSigner", msgSigner: true},
		{name: "ZeroHashSignerOnly", msgSigner: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			auditor := &audit.MemoryLogger{}
			hsm := newNonExportableRootHSM(tc.msgSigner)
			km, err := keystore.NewKeyManager(hsm, auditor)
			if err != nil {
				t.Fatalf("NewKeyManager failed: %v", err)
			}
			mgr, err := root.NewManager(t.TempDir(), km, nil, auditor)
			if err != nil {
				t.Fatalf("NewManager failed: %v", err)
			}
			issued, err := mgr.Init(ctx, root.InitRequest{
				Subject:      certificate.SubjectConfig{CommonName: "IntelliDiode HSM Root CA", Organization: "IntelliDiode"},
				Algorithm:    pqcmldsa.MLDSA65,
				Validity:     certificate.DefaultRootValidity,
				MaxPathLen:   1,
				AuthorizedBy: "hsm-ceremony",
			})
			if err != nil {
				t.Fatalf("Root Init with HSM failed: %v", err)
			}
			if issued.Record.StorageBackend != keystore.BackendHSM {
				t.Fatalf("expected HSM backend in record, got %s", issued.Record.StorageBackend)
			}
			res, err := mgr.Verify(ctx, nil, nil)
			if err != nil || !res.SelfSignatureValid || !res.ExpectedKeyMatched {
				t.Fatalf("Root Verify with HSM failed: %+v err=%v", res, err)
			}
		})
	}
}
