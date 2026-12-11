package intermediate_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"pqcpki/internal/audit"
	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
)

func setupRootAndIntermediate(t *testing.T, rootAlg, interAlg pqcmldsa.Algorithm) (*root.Manager, *intermediate.Manager, *certificate.IssuedCertificate, []byte) {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	rootDir := filepath.Join(base, "root")
	interDir := filepath.Join(base, "intermediate")
	auditor := &audit.MemoryLogger{}

	rootMgr, err := root.OpenManager(rootDir, keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("root.OpenManager failed: %v", err)
	}
	rootIssued, err := rootMgr.Init(ctx, root.InitRequest{
		Subject: certificate.SubjectConfig{
			CommonName:   "IntelliDiode Root CA",
			Organization: "IntelliDiode",
			Country:      "IN",
		},
		Algorithm:    rootAlg,
		Validity:     certificate.DefaultRootValidity,
		MaxPathLen:   1,
		AuthorizedBy: "root-admin",
	})
	if err != nil {
		t.Fatalf("root.Init failed: %v", err)
	}

	interMgr, err := intermediate.OpenManager(interDir, keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("intermediate.OpenManager failed: %v", err)
	}
	if _, err := interMgr.Init(ctx, intermediate.InitRequest{Algorithm: interAlg}); err != nil {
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

	signedInter, err := rootMgr.SignIntermediateCSR(ctx, root.SignIntermediateRequest{
		CSRPEM:       csr.PEM,
		Validity:     certificate.DefaultIntermediateValidity,
		AuthorizedBy: "root-admin",
	})
	if err != nil {
		t.Fatalf("root.SignIntermediateCSR failed: %v", err)
	}

	if _, err := interMgr.ImportCertificate(ctx, intermediate.ImportCertificateRequest{
		CertPEM:      signedInter.PEM,
		RootCertPEM:  rootIssued.PEM,
		AuthorizedBy: "inter-admin",
	}); err != nil {
		t.Fatalf("intermediate.ImportCertificate failed: %v", err)
	}

	return rootMgr, interMgr, signedInter, rootIssued.PEM
}

func TestIntermediateCALifecycleAndMixedAlgorithms(t *testing.T) {
	cases := []struct {
		name     string
		rootAlg  pqcmldsa.Algorithm
		interAlg pqcmldsa.Algorithm
	}{
		{name: "SameAlgorithm_MLDSA65", rootAlg: pqcmldsa.MLDSA65, interAlg: pqcmldsa.MLDSA65},
		{name: "MixedAlgorithm_Root65_Inter44", rootAlg: pqcmldsa.MLDSA65, interAlg: pqcmldsa.MLDSA44},
		{name: "MixedAlgorithm_Root44_Inter87", rootAlg: pqcmldsa.MLDSA44, interAlg: pqcmldsa.MLDSA87},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			rootMgr, interMgr, signedInter, rootPEM := setupRootAndIntermediate(t, tc.rootAlg, tc.interAlg)

			// Verify Root and Intermediate have independent public keys.
			rootCert, _, _, err := rootMgr.LoadCertificate(ctx)
			if err != nil {
				t.Fatalf("root.LoadCertificate failed: %v", err)
			}
			rootFP, _ := pqcmldsa.PublicKeyFingerprintSHA256(rootCert.PublicKey)
			interFP, _ := pqcmldsa.PublicKeyFingerprintSHA256(signedInter.Certificate.PublicKey)
			if rootFP == interFP {
				t.Fatalf("Root CA and Intermediate CA must never share a key pair")
			}

			insp, err := interMgr.Inspect(ctx)
			if err != nil {
				t.Fatalf("intermediate.Inspect failed: %v", err)
			}
			if insp.Record == nil || insp.Record.SubjectKeyAlgorithm != tc.interAlg || insp.Record.IssuerSignatureAlgorithm != tc.rootAlg {
				t.Fatalf("unexpected intermediate inspection record: %+v", insp.Record)
			}
			if !insp.Certificate.IsCA || !insp.Certificate.BasicConstraintsValid || insp.Certificate.MaxPathLen != 0 || !insp.Certificate.MaxPathLenZero {
				t.Fatalf("expected Intermediate BasicConstraints CA=true pathLen=0, got IsCA=%t MaxPathLen=%d Zero=%t",
					insp.Certificate.IsCA, insp.Certificate.MaxPathLen, insp.Certificate.MaxPathLenZero)
			}

			vRes, err := interMgr.Verify(ctx, intermediate.VerifyRequest{RootCertPEM: rootPEM})
			if err != nil {
				t.Fatalf("intermediate.Verify failed: %v", err)
			}
			if !vRes.ChainVerified || !vRes.ExpectedKeyMatched || vRes.SubjectKeyAlgorithm != tc.interAlg || vRes.SignatureAlgorithm != tc.rootAlg {
				t.Fatalf("unexpected verification result: %+v", vRes)
			}
		})
	}
}

func TestIntermediateNegativeValidationAndPathLenEnforcement(t *testing.T) {
	ctx := context.Background()
	rootMgr, interMgr, signedInter, rootPEM := setupRootAndIntermediate(t, pqcmldsa.MLDSA65, pqcmldsa.MLDSA65)

	rootCert, _, _, err := rootMgr.LoadCertificate(ctx)
	if err != nil {
		t.Fatalf("root.LoadCertificate failed: %v", err)
	}

	// 1. Wrong Root certificate must fail chain verification.
	otherRootMgr, err := root.OpenManager(filepath.Join(t.TempDir(), "other-root"), keystore.BackendFile, nil)
	if err != nil {
		t.Fatalf("other root.OpenManager failed: %v", err)
	}
	otherRoot, err := otherRootMgr.Init(ctx, root.InitRequest{
		Subject:      certificate.SubjectConfig{CommonName: "Rogue Root CA", Organization: "Rogue"},
		Algorithm:    pqcmldsa.MLDSA65,
		AuthorizedBy: "rogue",
	})
	if err != nil {
		t.Fatalf("otherRoot Init failed: %v", err)
	}
	if _, err := interMgr.Verify(ctx, intermediate.VerifyRequest{RootCertPEM: otherRoot.PEM}); err == nil {
		t.Fatalf("expected Intermediate verification against wrong Root to fail")
	}

	// 2. Public/private key mismatch rejected when importing cert for a different key.
	otherInterMgr, err := intermediate.OpenManager(filepath.Join(t.TempDir(), "other-inter"), keystore.BackendFile, nil)
	if err != nil {
		t.Fatalf("otherInterMgr OpenManager failed: %v", err)
	}
	if _, err := otherInterMgr.Init(ctx, intermediate.InitRequest{Algorithm: pqcmldsa.MLDSA65}); err != nil {
		t.Fatalf("otherInterMgr Init failed: %v", err)
	}
	if _, err := otherInterMgr.ImportCertificate(ctx, intermediate.ImportCertificateRequest{
		CertPEM:      signedInter.PEM,
		RootCertPEM:  rootPEM,
		AuthorizedBy: "admin",
	}); !errors.Is(err, pkierrors.ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch importing cert for wrong Intermediate key, got %v", err)
	}

	// 3. Duplicate import rejected.
	if _, err := interMgr.ImportCertificate(ctx, intermediate.ImportCertificateRequest{
		CertPEM:      signedInter.PEM,
		RootCertPEM:  rootPEM,
		AuthorizedBy: "admin",
	}); !errors.Is(err, pkierrors.ErrCertificateAlreadyExists) {
		t.Fatalf("expected ErrCertificateAlreadyExists on duplicate import, got %v", err)
	}

	// 3b. Import without the trusted Root is refused (fail closed).
	if _, err := interMgr.ImportCertificate(ctx, intermediate.ImportCertificateRequest{
		CertPEM:      signedInter.PEM,
		AuthorizedBy: "admin",
	}); !errors.Is(err, pkierrors.ErrUntrustedRoot) {
		t.Fatalf("expected ErrUntrustedRoot importing without Root certificate, got %v", err)
	}

	// 4. Path length enforcement: Intermediate (MaxPathLen=0, MaxPathLenZero=true) cannot issue subordinate CA!
	subKey, err := interMgr.KeyManager().GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "sub-ca-key",
		Algorithm: pqcmldsa.MLDSA65,
	})
	if err != nil {
		t.Fatalf("GenerateKey(sub-ca) failed: %v", err)
	}
	subProfile, err := certificate.DefaultIntermediateProfile(nil, nil, 365*24*time.Hour)
	if err != nil {
		t.Fatalf("DefaultIntermediateProfile failed: %v", err)
	}
	if _, err := interMgr.CertificateService().CreateCertificate(ctx, certificate.IssueCertificateRequest{
		CertificateID:    "sub-ca",
		IssuerID:         intermediate.IntermediateKeyID,
		Profile:          subProfile,
		Subject:          pkix.Name{CommonName: "Subordinate CA", Organization: []string{"IntelliDiode"}},
		SubjectPublicKey: subKey.PublicKey,
		IssuerKeyRef:     interMgr.KeyManager().ReferenceFor(intermediate.IntermediateKeyID),
		IssuerCert:       signedInter.Certificate,
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation when Intermediate pathLen=0 tries to sign subordinate CA, got %v", err)
	}

	// Even if a rogue subordinate CA cert were manually signed with Intermediate's signer,
	// CertificateVerifier must reject it for violating pathLen=0!
	interSigner, err := interMgr.KeyManager().GetSigner(ctx, interMgr.KeyManager().ReferenceFor(intermediate.IntermediateKeyID))
	if err != nil {
		t.Fatalf("GetSigner failed: %v", err)
	}
	rogueSubTpl := &x509.Certificate{
		Version:               3,
		SerialNumber:          big.NewInt(999),
		Subject:               pkix.Name{CommonName: "Rogue Sub CA", Organization: []string{"IntelliDiode"}},
		NotBefore:             time.Now().UTC().Add(-time.Minute),
		NotAfter:              time.Now().UTC().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          []byte{1, 2, 3, 4, 5},
	}
	rogueSubDER, err := x509.CreateCertificate(rand.Reader, rogueSubTpl, signedInter.Certificate, subKey.PublicKey, interSigner)
	if err != nil {
		t.Fatalf("raw CreateCertificate(rogue sub) failed: %v", err)
	}
	rogueSubCert, err := x509.ParseCertificate(rogueSubDER)
	if err != nil {
		t.Fatalf("ParseCertificate(rogue sub) failed: %v", err)
	}
	if _, err := interMgr.Verifier().VerifyChain(ctx, certificate.ChainVerificationRequest{
		Leaf:          rogueSubCert,
		Intermediates: []*x509.Certificate{signedInter.Certificate},
		Roots:         []*x509.Certificate{rootCert},
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation verifying subordinate CA beneath pathLen=0 Intermediate, got %v", err)
	}

	// 5. Intermediate validity exceeding Root expiration rejected by Root SignIntermediateCSR.
	csrPEM, err := interMgr.LoadCSRPEM(ctx)
	if err != nil {
		t.Fatalf("LoadCSRPEM failed: %v", err)
	}
	if _, err := rootMgr.SignIntermediateCSR(ctx, root.SignIntermediateRequest{
		CSRPEM:       csrPEM,
		Validity:     25 * 365 * 24 * time.Hour, // Exceeds 15y Root
		AuthorizedBy: "root-admin",
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation when Intermediate validity exceeds Root validity, got %v", err)
	}

	// 6. Expired Intermediate certificate rejected by VerifyIntermediateCertificate.
	rootSigner, err := rootMgr.KeyManager().GetSigner(ctx, rootMgr.KeyManager().ReferenceFor(root.RootKeyID))
	if err != nil {
		t.Fatalf("root GetSigner failed: %v", err)
	}
	interPub, err := interMgr.KeyManager().GetPublicKey(ctx, interMgr.KeyManager().ReferenceFor(intermediate.IntermediateKeyID))
	if err != nil {
		t.Fatalf("inter GetPublicKey failed: %v", err)
	}
	expiredTpl := &x509.Certificate{
		Version:               3,
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "Expired Inter", Organization: []string{"IntelliDiode"}},
		NotBefore:             time.Now().UTC().Add(-48 * time.Hour),
		NotAfter:              time.Now().UTC().Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          signedInter.Certificate.SubjectKeyId,
	}
	expiredDER, err := x509.CreateCertificate(rand.Reader, expiredTpl, rootCert, interPub, rootSigner)
	if err != nil {
		t.Fatalf("CreateCertificate(expired) failed: %v", err)
	}
	if _, err := interMgr.Verify(ctx, intermediate.VerifyRequest{
		RootCertPEM:     rootPEM,
		CertPEMOverride: certificate.EncodeCertificatePEM(expiredDER),
	}); !errors.Is(err, pkierrors.ErrInvalidCertificate) {
		t.Fatalf("expected ErrInvalidCertificate for expired Intermediate cert, got %v", err)
	}

	// 7. Invalid CA constraints (IsCA=false) rejected.
	nonCATpl := *expiredTpl
	nonCATpl.NotBefore = time.Now().UTC().Add(-time.Minute)
	nonCATpl.NotAfter = time.Now().UTC().Add(24 * time.Hour)
	nonCATpl.IsCA = false
	nonCATpl.MaxPathLenZero = false
	nonCATpl.KeyUsage = x509.KeyUsageDigitalSignature
	nonCADER, err := x509.CreateCertificate(rand.Reader, &nonCATpl, rootCert, interPub, rootSigner)
	if err != nil {
		t.Fatalf("CreateCertificate(nonCA) failed: %v", err)
	}
	if _, err := interMgr.Verify(ctx, intermediate.VerifyRequest{
		RootCertPEM:     rootPEM,
		CertPEMOverride: certificate.EncodeCertificatePEM(nonCADER),
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for non-CA Intermediate cert, got %v", err)
	}

	// 8. Invalid KeyUsage (missing CRLSign) rejected.
	badKUTpl := *expiredTpl
	badKUTpl.NotBefore = time.Now().UTC().Add(-time.Minute)
	badKUTpl.NotAfter = time.Now().UTC().Add(24 * time.Hour)
	badKUTpl.KeyUsage = x509.KeyUsageCertSign
	badKUDER, err := x509.CreateCertificate(rand.Reader, &badKUTpl, rootCert, interPub, rootSigner)
	if err != nil {
		t.Fatalf("CreateCertificate(badKU) failed: %v", err)
	}
	if _, err := interMgr.Verify(ctx, intermediate.VerifyRequest{
		RootCertPEM:     rootPEM,
		CertPEMOverride: certificate.EncodeCertificatePEM(badKUDER),
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for Intermediate missing CRLSign, got %v", err)
	}

	// 9. Verify Intermediate key is active and distinct from Root key.
	interKeyInsp, err := interMgr.KeyManager().InspectKey(ctx, interMgr.KeyManager().ReferenceFor(intermediate.IntermediateKeyID))
	if err != nil {
		t.Fatalf("InspectKey(inter) failed: %v", err)
	}
	rootKeyInsp, err := rootMgr.KeyManager().InspectKey(ctx, rootMgr.KeyManager().ReferenceFor(root.RootKeyID))
	if err != nil {
		t.Fatalf("InspectKey(root) failed: %v", err)
	}
	if interKeyInsp.Metadata.PublicKeyFingerprint == rootKeyInsp.Metadata.PublicKeyFingerprint {
		t.Fatalf("Intermediate and Root keys must never share key material")
	}
}

func TestConcurrentLeafIssuanceUniqueSerials(t *testing.T) {
	ctx := context.Background()
	_, interMgr, _, _ := setupRootAndIntermediate(t, pqcmldsa.MLDSA65, pqcmldsa.MLDSA65)

	endpointKM, err := keystore.NewKeyManager(mustNewFileProv(t), &audit.MemoryLogger{})
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	csrMgr, err := certificate.NewCSRManager(endpointKM, nil)
	if err != nil {
		t.Fatalf("NewCSRManager failed: %v", err)
	}
	policy := certificate.DefaultEnterpriseEnrollmentPolicy()

	const workers = 8
	csrs := make([][]byte, workers)
	for i := 0; i < workers; i++ {
		keyRes, err := endpointKM.GenerateKey(ctx, keystore.KeyGenerationRequest{
			KeyID:     fmt.Sprintf("worker-%d", i),
			Algorithm: pqcmldsa.MLDSA65,
		})
		if err != nil {
			t.Fatalf("GenerateKey(%d) failed: %v", i, err)
		}
		dns := fmt.Sprintf("svc-%d.intellidiode.local", i)
		created, err := csrMgr.CreateCSR(ctx, certificate.CSRCreateRequest{
			KeyRef:   keyRes.Reference,
			Role:     certificate.RoleLeaf,
			Subject:  pkix.Name{CommonName: dns},
			DNSNames: []string{dns},
		})
		if err != nil {
			t.Fatalf("CreateCSR(%d) failed: %v", i, err)
		}
		csrs[i] = created.PEM
	}

	var mu sync.Mutex
	serials := make(map[string]struct{}, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			res, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
				CertificateID: fmt.Sprintf("svc-%d", i),
				CSRPEM:        csrs[i],
				ProfileName:   certificate.ProfileServer,
				Authorizer:    policy,
				AuthorizedBy:  "concurrent-test",
			})
			if err != nil {
				t.Errorf("concurrent IssueLeafFromCSR(%d) failed: %v", i, err)
				return
			}
			mu.Lock()
			if _, dup := serials[res.Issued.Record.SerialNumber]; dup {
				t.Errorf("duplicate serial allocated during concurrent issuance: %s", res.Issued.Record.SerialNumber)
			}
			serials[res.Issued.Record.SerialNumber] = struct{}{}
			mu.Unlock()
		}()
	}
	wg.Wait()

	if len(serials) != workers {
		t.Fatalf("expected %d unique serials, got %d", workers, len(serials))
	}
}

func mustNewFileProv(t *testing.T) keystore.KeyProvider {
	t.Helper()
	prov, err := keystore.NewFileKeyProvider(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileKeyProvider failed: %v", err)
	}
	return prov
}
