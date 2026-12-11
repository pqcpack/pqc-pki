package tests

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqcpki/internal/audit"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	"pqcpki/internal/keystore"
)

func TestMilestone2AcceptanceRootCAEndToEnd(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	rootDir := filepath.Join(baseDir, "root")
	auditPath := filepath.Join(baseDir, "audit", "audit.jsonl")

	auditor, err := audit.NewFileLogger(auditPath)
	if err != nil {
		t.Fatalf("NewFileLogger failed: %v", err)
	}

	mgr, err := root.OpenManager(rootDir, keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("OpenManager failed: %v", err)
	}

	// 1. Initialize self-signed ML-DSA-65 Root CA offline.
	issued, err := mgr.Init(ctx, root.InitRequest{
		Subject: certificate.SubjectConfig{
			CommonName:   "IntelliDiode Root CA",
			Organization: "IntelliDiode",
			Country:      "IN",
		},
		Algorithm:    pqcmldsa.MLDSA65,
		Validity:     certificate.DefaultRootValidity,
		MaxPathLen:   1,
		AuthorizedBy: "ceremony-officer",
	})
	if err != nil {
		t.Fatalf("Root Init failed: %v", err)
	}
	if issued.Certificate.Subject.CommonName != "IntelliDiode Root CA" {
		t.Fatalf("unexpected CommonName: %s", issued.Certificate.Subject.CommonName)
	}

	// 2. Export Root certificate and reload in a fresh Manager.
	reloaded, err := root.OpenManager(rootDir, keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("reloaded OpenManager failed: %v", err)
	}
	certPEM, rec, err := reloaded.ExportCertificatePEM(ctx)
	if err != nil {
		t.Fatalf("ExportCertificatePEM failed: %v", err)
	}
	parsedRoot, err := certificate.ParseCertificatePEM(certPEM)
	if err != nil {
		t.Fatalf("ParseCertificatePEM failed: %v", err)
	}
	if rec.SerialNumber != certificate.FormatSerialHex(parsedRoot.SerialNumber) {
		t.Fatalf("record serial disagrees with parsed Root certificate")
	}

	// 3. Verify self-signature without trust-anchor installation yet.
	vRes, err := reloaded.Verify(ctx, certPEM, nil)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !vRes.SelfSignatureValid || vRes.TrustAnchorInstalled {
		t.Fatalf("expected valid self-signature and uninstalled trust anchor, got %+v", vRes)
	}

	// 4. Explicitly install Root CA as trust anchor and validate with common CertificateVerifier.
	trustPool, err := reloaded.Verifier().InstallTrustAnchorPool(ctx, parsedRoot)
	if err != nil {
		t.Fatalf("InstallTrustAnchorPool failed: %v", err)
	}
	vTrusted, err := reloaded.Verify(ctx, certPEM, trustPool)
	if err != nil || !vTrusted.TrustAnchorInstalled {
		t.Fatalf("expected TrustAnchorInstalled=true after explicit install, got %+v err=%v", vTrusted, err)
	}

	chainRes, err := reloaded.Verifier().VerifyChain(ctx, certificate.ChainVerificationRequest{
		Leaf:  parsedRoot,
		Roots: []*x509.Certificate{parsedRoot},
	})
	if err != nil {
		t.Fatalf("VerifyChain on explicitly trusted Root failed: %v", err)
	}
	if chainRes.SubjectKeyAlgorithm != pqcmldsa.MLDSA65 || chainRes.LeafSignatureAlgorithm != pqcmldsa.MLDSA65 {
		t.Fatalf("unexpected chain algorithms: %+v", chainRes)
	}

	// 5. Verify complete non-secret audit trail.
	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("failed to read audit log: %v", err)
	}
	if strings.Contains(string(rawAudit), "BEGIN PRIVATE KEY") {
		t.Fatalf("audit log leaked private key material")
	}
	actions := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(rawAudit)), "\n") {
		var ev audit.AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid audit JSON line: %v", err)
		}
		actions[ev.Action] = true
	}
	for _, required := range []string{"key.generate", "serial.allocate", "certificate.issue", "certificate.verify_root", "root.init", "root.export", "certificate.verify_chain"} {
		if !actions[required] {
			t.Fatalf("expected audit action %q in log", required)
		}
	}
}
