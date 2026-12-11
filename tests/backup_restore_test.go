package tests

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"pqcpki/internal/audit"
	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/ca/leaf"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
)

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()

		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		defer out.Close()

		if _, err := io.Copy(out, in); err != nil {
			return err
		}
		return out.Sync()
	})
	if err != nil {
		t.Fatalf("copyTree(%s -> %s) failed: %v", src, dst, err)
	}
}

func TestBackupAndRestoreFullThreeTierPKI(t *testing.T) {
	ctx := context.Background()
	liveBase := t.TempDir()
	backupBase := t.TempDir()
	restoreBase := t.TempDir()

	rootDir := filepath.Join(liveBase, "root")
	interDir := filepath.Join(liveBase, "intermediate")
	leafDir := filepath.Join(liveBase, "leaf")
	auditPath := filepath.Join(liveBase, "audit", "audit.jsonl")

	auditor, err := audit.NewFileLogger(auditPath)
	if err != nil {
		t.Fatalf("NewFileLogger failed: %v", err)
	}

	// 1. Build live Root -> Intermediate -> initial Leaf certificate.
	rootMgr, err := root.OpenManager(rootDir, keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("root.OpenManager failed: %v", err)
	}
	rootIssued, err := rootMgr.Init(ctx, root.InitRequest{
		Subject:      certificate.SubjectConfig{CommonName: "IntelliDiode Root CA", Organization: "IntelliDiode"},
		Algorithm:    pqcmldsa.MLDSA65,
		Validity:     certificate.DefaultRootValidity,
		MaxPathLen:   1,
		AuthorizedBy: "ceremony-admin",
	})
	if err != nil {
		t.Fatalf("root.Init failed: %v", err)
	}

	interMgr, err := intermediate.OpenManager(interDir, keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("intermediate.OpenManager failed: %v", err)
	}
	if _, err := interMgr.Init(ctx, intermediate.InitRequest{Algorithm: pqcmldsa.MLDSA65}); err != nil {
		t.Fatalf("intermediate.Init failed: %v", err)
	}
	interCSR, err := interMgr.CreateCSR(ctx, intermediate.CreateCSRRequest{
		Subject: certificate.SubjectConfig{CommonName: "IntelliDiode Intermediate CA", Organization: "IntelliDiode"},
	})
	if err != nil {
		t.Fatalf("intermediate.CreateCSR failed: %v", err)
	}
	interIssued, err := rootMgr.SignIntermediateCSR(ctx, root.SignIntermediateRequest{
		CSRPEM:       interCSR.PEM,
		Validity:     certificate.DefaultIntermediateValidity,
		AuthorizedBy: "ceremony-admin",
	})
	if err != nil {
		t.Fatalf("SignIntermediateCSR failed: %v", err)
	}
	if _, err := interMgr.ImportCertificate(ctx, intermediate.ImportCertificateRequest{
		CertPEM:      interIssued.PEM,
		RootCertPEM:  rootIssued.PEM,
		AuthorizedBy: "inter-admin",
	}); err != nil {
		t.Fatalf("ImportCertificate failed: %v", err)
	}

	leafMgr, err := leaf.OpenManager(leafDir, keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("leaf.OpenManager failed: %v", err)
	}
	csr1, err := leafMgr.CreateKeyAndCSR(ctx, leaf.CreateCSRRequest{
		KeyID:       "api-v1.intellidiode.local",
		Algorithm:   pqcmldsa.MLDSA65,
		Subject:     certificate.SubjectConfig{CommonName: "api.intellidiode.local"},
		DNSNames:    []string{"api.intellidiode.local"},
		IPAddresses: []net.IP{net.ParseIP("192.168.1.100")},
	})
	if err != nil {
		t.Fatalf("CreateKeyAndCSR(v1) failed: %v", err)
	}
	leaf1, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CSRPEM:       csr1.CreatedCSR.PEM,
		ProfileName:  certificate.ProfileServer,
		Authorizer:   certificate.DefaultEnterpriseEnrollmentPolicy(),
		AuthorizedBy: "inter-admin",
	})
	if err != nil {
		t.Fatalf("IssueLeafFromCSR(v1) failed: %v", err)
	}

	// 2. Perform offline backup of all PKI state (keys, certs, serial ledgers, tamper-evident audit log).
	copyTree(t, liveBase, backupBase)

	// Simulate disaster: wipe live directory completely.
	if err := os.RemoveAll(liveBase); err != nil {
		t.Fatalf("RemoveAll(liveBase) failed: %v", err)
	}

	// 3. Restore from backup into clean restoreBase.
	copyTree(t, backupBase, restoreBase)

	restoredAudit := filepath.Join(restoreBase, "audit", "audit.jsonl")
	eventCount, err := audit.VerifyAuditLogFile(restoredAudit)
	if err != nil || eventCount == 0 {
		t.Fatalf("restored audit hash chain verification failed: count=%d err=%v", eventCount, err)
	}

	restoredAuditor, err := audit.NewFileLogger(restoredAudit)
	if err != nil {
		t.Fatalf("NewFileLogger(restored) failed: %v", err)
	}
	restoredRoot, err := root.OpenManager(filepath.Join(restoreBase, "root"), keystore.BackendFile, restoredAuditor)
	if err != nil {
		t.Fatalf("OpenManager(restored root) failed: %v", err)
	}
	if _, err := restoredRoot.Verify(ctx, nil, nil); err != nil {
		t.Fatalf("restored Root Verify failed: %v", err)
	}

	restoredInter, err := intermediate.OpenManager(filepath.Join(restoreBase, "intermediate"), keystore.BackendFile, restoredAuditor)
	if err != nil {
		t.Fatalf("OpenManager(restored intermediate) failed: %v", err)
	}
	if _, err := restoredInter.Verify(ctx, intermediate.VerifyRequest{RootCertPEM: rootIssued.PEM}); err != nil {
		t.Fatalf("restored Intermediate Verify failed: %v", err)
	}

	// Verify serial ledger survived restore: re-reserving leaf1's serial must collide (return false).
	restoredSerialStore, err := certificate.NewFileSerialStore(filepath.Join(restoreBase, "intermediate", "serials"))
	if err != nil {
		t.Fatalf("NewFileSerialStore(restored) failed: %v", err)
	}
	has, err := restoredSerialStore.Has(ctx, intermediate.IntermediateKeyID, leaf1.Issued.Record.SerialNumber)
	if err != nil || !has {
		t.Fatalf("expected restored serial store to contain pre-backup serial %s (has=%t err=%v)", leaf1.Issued.Record.SerialNumber, has, err)
	}

	// 4. Issue a renewal Leaf certificate from the restored Intermediate CA and verify full chain!
	restoredLeafMgr, err := leaf.OpenManager(filepath.Join(restoreBase, "leaf"), keystore.BackendFile, restoredAuditor)
	if err != nil {
		t.Fatalf("OpenManager(restored leaf) failed: %v", err)
	}
	csr2, err := restoredLeafMgr.CreateRenewalCSR(ctx, leaf.CreateCSRRequest{
		KeyID:       "api-v2.intellidiode.local",
		Algorithm:   pqcmldsa.MLDSA65,
		Subject:     certificate.SubjectConfig{CommonName: "api.intellidiode.local"},
		DNSNames:    []string{"api.intellidiode.local"},
		IPAddresses: []net.IP{net.ParseIP("192.168.1.100")},
	})
	if err != nil {
		t.Fatalf("CreateRenewalCSR failed: %v", err)
	}
	leaf2, err := restoredInter.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CSRPEM:       csr2.CreatedCSR.PEM,
		ProfileName:  certificate.ProfileServer,
		Authorizer:   certificate.DefaultEnterpriseEnrollmentPolicy(),
		AuthorizedBy: "recovery-admin",
		IsRenewal:    true,
	})
	if err != nil {
		t.Fatalf("IssueLeafFromCSR(renewal) after restore failed: %v", err)
	}
	if leaf2.Issued.Record.SerialNumber == leaf1.Issued.Record.SerialNumber {
		t.Fatalf("renewal certificate must allocate a fresh unique serial")
	}

	if _, err := restoredLeafMgr.Verifier().VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:             leaf2.Issued.Certificate,
		Intermediates:    []*x509.Certificate{interIssued.Certificate},
		Roots:            []*x509.Certificate{rootIssued.Certificate},
		DNSName:          "api.intellidiode.local",
		KeyUsages:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		RequireThreeTier: true,
	}); err != nil {
		t.Fatalf("VerifyLeafCertificate after restore failed: %v", err)
	}

	// Confirm audit log hash chain remained unbroken across the disaster recovery boundary.
	newCount, err := audit.VerifyAuditLogFile(restoredAudit)
	if err != nil || newCount <= eventCount {
		t.Fatalf("audit hash chain broken after restore: newCount=%d old=%d err=%v", newCount, eventCount, err)
	}

	// Confirm duplicate root init on restored host still fails safely.
	if _, err := restoredRoot.Init(ctx, root.InitRequest{
		Subject:      certificate.SubjectConfig{CommonName: "Dup"},
		AuthorizedBy: "admin",
	}); !errors.Is(err, pkierrors.ErrCertificateAlreadyExists) {
		t.Fatalf("expected ErrCertificateAlreadyExists on restored Root, got %v", err)
	}
}
