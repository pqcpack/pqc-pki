package tests

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqcpki/internal/audit"
	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	"pqcpki/internal/keystore"
)

func TestMilestone3AcceptanceRootToIntermediateEndToEnd(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	rootHostDir := filepath.Join(base, "offline-root-host")
	interHostDir := filepath.Join(base, "intermediate-host")
	transferDir := filepath.Join(base, "airgap-transfer")
	if err := os.MkdirAll(transferDir, 0o755); err != nil {
		t.Fatalf("mkdir transferDir failed: %v", err)
	}

	rootAuditPath := filepath.Join(rootHostDir, "audit.jsonl")
	interAuditPath := filepath.Join(interHostDir, "audit.jsonl")
	rootAuditor, err := audit.NewFileLogger(rootAuditPath)
	if err != nil {
		t.Fatalf("NewFileLogger(root) failed: %v", err)
	}
	interAuditor, err := audit.NewFileLogger(interAuditPath)
	if err != nil {
		t.Fatalf("NewFileLogger(inter) failed: %v", err)
	}

	// 1. Offline Root CA host initializes ML-DSA-65 Root CA.
	rootMgr, err := root.OpenManager(rootHostDir, keystore.BackendFile, rootAuditor)
	if err != nil {
		t.Fatalf("root.OpenManager failed: %v", err)
	}
	rootIssued, err := rootMgr.Init(ctx, root.InitRequest{
		Subject: certificate.SubjectConfig{
			CommonName:   "IntelliDiode Root CA",
			Organization: "IntelliDiode",
			Country:      "IN",
		},
		Algorithm:    pqcmldsa.MLDSA65,
		Validity:     certificate.DefaultRootValidity,
		MaxPathLen:   1,
		AuthorizedBy: "root-ceremony-lead",
	})
	if err != nil {
		t.Fatalf("root.Init failed: %v", err)
	}

	// 2. Separate Intermediate CA host generates its own independent key and CSR.
	interMgr, err := intermediate.OpenManager(interHostDir, keystore.BackendFile, interAuditor)
	if err != nil {
		t.Fatalf("intermediate.OpenManager failed: %v", err)
	}
	if _, err := interMgr.Init(ctx, intermediate.InitRequest{Algorithm: pqcmldsa.MLDSA65}); err != nil {
		t.Fatalf("intermediate.Init failed: %v", err)
	}
	csr, err := interMgr.CreateCSR(ctx, intermediate.CreateCSRRequest{
		Subject: certificate.SubjectConfig{
			CommonName:   "IntelliDiode Intermediate CA",
			Organization: "IntelliDiode",
		},
	})
	if err != nil {
		t.Fatalf("intermediate.CreateCSR failed: %v", err)
	}

	// Transfer ONLY CSR PEM across the air-gap.
	csrTransferPath := filepath.Join(transferDir, "intermediate-ca.csr.pem")
	if err := os.WriteFile(csrTransferPath, csr.PEM, 0o644); err != nil {
		t.Fatalf("write csr transfer failed: %v", err)
	}
	csrBytesForRoot, err := os.ReadFile(csrTransferPath)
	if err != nil {
		t.Fatalf("read csr transfer failed: %v", err)
	}

	// 3. Offline Root CA validates CSR and signs Intermediate CA certificate.
	signedInter, err := rootMgr.SignIntermediateCSR(ctx, root.SignIntermediateRequest{
		CSRPEM:       csrBytesForRoot,
		Validity:     certificate.DefaultIntermediateValidity,
		AuthorizedBy: "root-ceremony-lead",
	})
	if err != nil {
		t.Fatalf("SignIntermediateCSR failed: %v", err)
	}

	// Transfer signed public certificate + public Root cert back to Intermediate host.
	signedCertTransferPath := filepath.Join(transferDir, "intermediate-ca.crt.pem")
	if err := os.WriteFile(signedCertTransferPath, signedInter.PEM, 0o644); err != nil {
		t.Fatalf("write signed cert transfer failed: %v", err)
	}
	signedCertBytes, err := os.ReadFile(signedCertTransferPath)
	if err != nil {
		t.Fatalf("read signed cert transfer failed: %v", err)
	}

	// 4. Intermediate CA host imports and verifies its certificate against trusted Root CA.
	if _, err := interMgr.ImportCertificate(ctx, intermediate.ImportCertificateRequest{
		CertPEM:      signedCertBytes,
		RootCertPEM:  rootIssued.PEM,
		AuthorizedBy: "intermediate-operator",
	}); err != nil {
		t.Fatalf("ImportCertificate failed: %v", err)
	}

	reloadedInter, err := intermediate.OpenManager(interHostDir, keystore.BackendFile, interAuditor)
	if err != nil {
		t.Fatalf("reloaded intermediate.OpenManager failed: %v", err)
	}
	vRes, err := reloadedInter.Verify(ctx, intermediate.VerifyRequest{RootCertPEM: rootIssued.PEM})
	if err != nil {
		t.Fatalf("reloaded intermediate.Verify failed: %v", err)
	}
	if !vRes.ChainVerified || !vRes.ExpectedKeyMatched || !vRes.MaxPathLenZero || vRes.MaxPathLen != 0 {
		t.Fatalf("unexpected Intermediate verification result: %+v", vRes)
	}

	// 5. Confirm strict private key separation between hosts and zero private key leaks in audit/transfer files.
	if _, err := os.Stat(filepath.Join(rootHostDir, "private", "intermediate-ca.key.pem")); !os.IsNotExist(err) {
		t.Fatalf("Root host must never possess Intermediate private key")
	}
	if _, err := os.Stat(filepath.Join(interHostDir, "private", "root-ca.key.pem")); !os.IsNotExist(err) {
		t.Fatalf("Intermediate host must never possess Root private key")
	}
	for _, path := range []string{csrTransferPath, signedCertTransferPath, rootAuditPath, interAuditPath} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s failed: %v", path, err)
		}
		if strings.Contains(string(raw), "BEGIN PRIVATE KEY") {
			t.Fatalf("private key leaked in %s", path)
		}
	}
}
