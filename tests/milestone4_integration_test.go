package tests

import (
	"context"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqcpki/internal/audit"
	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/ca/leaf"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	"pqcpki/internal/keystore"
)

func TestMilestone4AcceptanceThreeTierPKIEndToEnd(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	rootHostDir := filepath.Join(base, "root-host")
	interHostDir := filepath.Join(base, "intermediate-host")
	leafHostDir := filepath.Join(base, "endpoint-host")
	transferDir := filepath.Join(base, "transfer")
	if err := os.MkdirAll(transferDir, 0o755); err != nil {
		t.Fatalf("mkdir transferDir failed: %v", err)
	}

	rootAudit := filepath.Join(rootHostDir, "audit.jsonl")
	interAudit := filepath.Join(interHostDir, "audit.jsonl")
	leafAudit := filepath.Join(leafHostDir, "audit.jsonl")

	rootLogger, err := audit.NewFileLogger(rootAudit)
	if err != nil {
		t.Fatalf("NewFileLogger(root) failed: %v", err)
	}
	interLogger, err := audit.NewFileLogger(interAudit)
	if err != nil {
		t.Fatalf("NewFileLogger(inter) failed: %v", err)
	}
	leafLogger, err := audit.NewFileLogger(leafAudit)
	if err != nil {
		t.Fatalf("NewFileLogger(leaf) failed: %v", err)
	}

	// 1. Offline Root CA creates ML-DSA-65 trust anchor.
	rootMgr, err := root.OpenManager(rootHostDir, keystore.BackendFile, rootLogger)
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
		AuthorizedBy: "root-ceremony-officer",
	})
	if err != nil {
		t.Fatalf("root.Init failed: %v", err)
	}

	// 2. Intermediate CA generates independent ML-DSA-65 key and CSR.
	interMgr, err := intermediate.OpenManager(interHostDir, keystore.BackendFile, interLogger)
	if err != nil {
		t.Fatalf("intermediate.OpenManager failed: %v", err)
	}
	if _, err := interMgr.Init(ctx, intermediate.InitRequest{Algorithm: pqcmldsa.MLDSA65}); err != nil {
		t.Fatalf("intermediate.Init failed: %v", err)
	}
	interCSR, err := interMgr.CreateCSR(ctx, intermediate.CreateCSRRequest{
		Subject: certificate.SubjectConfig{
			CommonName:   "IntelliDiode Intermediate CA",
			Organization: "IntelliDiode",
		},
	})
	if err != nil {
		t.Fatalf("intermediate.CreateCSR failed: %v", err)
	}

	// 3. Offline Root signs Intermediate CSR and Intermediate imports and verifies.
	interIssued, err := rootMgr.SignIntermediateCSR(ctx, root.SignIntermediateRequest{
		CSRPEM:       interCSR.PEM,
		Validity:     certificate.DefaultIntermediateValidity,
		AuthorizedBy: "root-ceremony-officer",
	})
	if err != nil {
		t.Fatalf("SignIntermediateCSR failed: %v", err)
	}
	if _, err := interMgr.ImportCertificate(ctx, intermediate.ImportCertificateRequest{
		CertPEM:      interIssued.PEM,
		RootCertPEM:  rootIssued.PEM,
		AuthorizedBy: "intermediate-operator",
	}); err != nil {
		t.Fatalf("ImportCertificate failed: %v", err)
	}
	if _, err := interMgr.Verify(ctx, intermediate.VerifyRequest{RootCertPEM: rootIssued.PEM}); err != nil {
		t.Fatalf("intermediate.Verify failed: %v", err)
	}

	// 4. Separate endpoint generates its own Leaf key and CSR.
	leafMgr, err := leaf.OpenManager(leafHostDir, keystore.BackendFile, leafLogger)
	if err != nil {
		t.Fatalf("leaf.OpenManager failed: %v", err)
	}
	leafCSR, err := leafMgr.CreateKeyAndCSR(ctx, leaf.CreateCSRRequest{
		KeyID:     "api.intellidiode.local",
		Algorithm: pqcmldsa.MLDSA65,
		Subject: certificate.SubjectConfig{
			CommonName:   "api.intellidiode.local",
			Organization: "IntelliDiode",
		},
		DNSNames:    []string{"api.intellidiode.local"},
		IPAddresses: []net.IP{net.ParseIP("192.168.1.100")},
	})
	if err != nil {
		t.Fatalf("leaf.CreateKeyAndCSR failed: %v", err)
	}

	csrPath := filepath.Join(transferDir, "api.csr.pem")
	if err := os.WriteFile(csrPath, leafCSR.CreatedCSR.PEM, 0o644); err != nil {
		t.Fatalf("write api.csr.pem failed: %v", err)
	}
	csrForCA, err := os.ReadFile(csrPath)
	if err != nil {
		t.Fatalf("read api.csr.pem failed: %v", err)
	}

	// 5. Intermediate CA validates CSR & enrollment policy and issues Leaf certificate.
	issuedLeaf, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CSRPEM:       csrForCA,
		ProfileName:  certificate.ProfileServer,
		Validity:     certificate.DefaultLeafValidity,
		Authorizer:   certificate.DefaultEnterpriseEnrollmentPolicy(),
		AuthorizedBy: "intermediate-operator",
	})
	if err != nil {
		t.Fatalf("IssueLeafFromCSR failed: %v", err)
	}

	// 6. Export Leaf + Intermediate chain bundle (api-chain.pem) and install on endpoint.
	chainPath := filepath.Join(transferDir, "api-chain.pem")
	if err := os.WriteFile(chainPath, issuedLeaf.ChainPEM, 0o644); err != nil {
		t.Fatalf("write api-chain.pem failed: %v", err)
	}

	installed, err := leafMgr.InstallCertificate(ctx, leaf.InstallCertificateRequest{
		KeyID:           "api.intellidiode.local",
		CertPEM:         issuedLeaf.Issued.PEM,
		IntermediatePEM: interIssued.PEM,
		RootPEM:         rootIssued.PEM,
		DNSName:         "api.intellidiode.local",
		KeyUsages:       []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		t.Fatalf("InstallCertificate failed: %v", err)
	}

	// 7. Complete 3-tier chain verification against explicit trusted Root anchor.
	trustPool, err := leafMgr.Verifier().InstallTrustAnchorPool(ctx, rootIssued.Certificate)
	if err != nil {
		t.Fatalf("InstallTrustAnchorPool failed: %v", err)
	}
	_ = trustPool

	signer, err := leafMgr.KeyManager().GetSigner(ctx, leafCSR.KeyReference)
	if err != nil {
		t.Fatalf("leaf GetSigner failed: %v", err)
	}
	vRes, err := leafMgr.Verifier().VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:             installed.Certificate,
		Intermediates:    []*x509.Certificate{interIssued.Certificate},
		Roots:            []*x509.Certificate{rootIssued.Certificate},
		DNSName:          "api.intellidiode.local",
		ExpectedIP:       "192.168.1.100",
		KeyUsages:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExpectedSigner:   signer,
		RequireThreeTier: true,
	})
	if err != nil {
		t.Fatalf("VerifyLeafCertificate failed: %v", err)
	}
	if !vRes.ChainVerified || !vRes.ExpectedKeyMatched || vRes.ChainLength != 3 {
		t.Fatalf("unexpected 3-tier verification result: %+v", vRes)
	}

	// 8. Confirm strict private key separation across all 3 boundaries and zero leaks.
	rootPubFP := rootIssued.Record.PublicKeyFingerprint
	interPubFP := interIssued.Record.PublicKeyFingerprint
	leafPubFP := issuedLeaf.Issued.Record.PublicKeyFingerprint
	if rootPubFP == interPubFP || interPubFP == leafPubFP || rootPubFP == leafPubFP {
		t.Fatalf("all three tiers must have distinct independent key pairs")
	}
	if _, err := os.Stat(filepath.Join(interHostDir, "private", "api.intellidiode.local.key.pem")); !os.IsNotExist(err) {
		t.Fatalf("Intermediate host must never store Leaf private key")
	}
	if _, err := os.Stat(filepath.Join(rootHostDir, "private", "intermediate-ca.key.pem")); !os.IsNotExist(err) {
		t.Fatalf("Root host must never store Intermediate private key")
	}
	if _, err := os.Stat(filepath.Join(leafHostDir, "private", "intermediate-ca.key.pem")); !os.IsNotExist(err) {
		t.Fatalf("Leaf host must never store Intermediate private key")
	}
	for _, p := range []string{csrPath, chainPath, rootAudit, interAudit, leafAudit} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s failed: %v", p, err)
		}
		if strings.Contains(string(raw), "BEGIN PRIVATE KEY") {
			t.Fatalf("private key material leaked in %s", p)
		}
	}
}
