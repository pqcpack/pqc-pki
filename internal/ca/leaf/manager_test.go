package leaf_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pqcpki/internal/audit"
	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/ca/leaf"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
)

func setupThreeTierManagers(t *testing.T, rootAlg, interAlg pqcmldsa.Algorithm) (
	*root.Manager,
	*intermediate.Manager,
	*leaf.Manager,
	*certificate.IssuedCertificate,
	*certificate.IssuedCertificate,
) {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	auditor := &audit.MemoryLogger{}

	rootMgr, err := root.OpenManager(filepath.Join(base, "root"), keystore.BackendFile, auditor)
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

	interMgr, err := intermediate.OpenManager(filepath.Join(base, "intermediate"), keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("intermediate.OpenManager failed: %v", err)
	}
	if _, err := interMgr.Init(ctx, intermediate.InitRequest{Algorithm: interAlg}); err != nil {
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
	interIssued, err := rootMgr.SignIntermediateCSR(ctx, root.SignIntermediateRequest{
		CSRPEM:       interCSR.PEM,
		Validity:     certificate.DefaultIntermediateValidity,
		AuthorizedBy: "root-admin",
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

	leafMgr, err := leaf.OpenManager(filepath.Join(base, "leaf"), keystore.BackendFile, auditor)
	if err != nil {
		t.Fatalf("leaf.OpenManager failed: %v", err)
	}
	return rootMgr, interMgr, leafMgr, rootIssued, interIssued
}

func TestLeafProfilesAndMixedAlgorithmMatrix(t *testing.T) {
	ctx := context.Background()
	_, interMgr, leafMgr, rootIssued, interIssued := setupThreeTierManagers(t, pqcmldsa.MLDSA65, pqcmldsa.MLDSA44)
	policy := certificate.DefaultEnterpriseEnrollmentPolicy()

	spiffeURI, _ := url.Parse("spiffe://intellidiode.local/svc/billing")
	iotURI, _ := url.Parse("urn:intellidiode:device:sensor-01")

	cases := []struct {
		name       string
		keyID      string
		alg        pqcmldsa.Algorithm
		profile    string
		dns        []string
		ips        []net.IP
		uris       []*url.URL
		verifyDNS  string
		verifyIP   string
		verifyURI  string
		verifyEKUs []x509.ExtKeyUsage
	}{
		{
			name:       "ServerProfile_MLDSA87",
			keyID:      "api.intellidiode.local",
			alg:        pqcmldsa.MLDSA87,
			profile:    certificate.ProfileServer,
			dns:        []string{"api.intellidiode.local"},
			ips:        []net.IP{net.ParseIP("192.168.1.100")},
			verifyDNS:  "api.intellidiode.local",
			verifyIP:   "192.168.1.100",
			verifyEKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		},
		{
			name:       "ClientProfile_MLDSA65",
			keyID:      "client.intellidiode.local",
			alg:        pqcmldsa.MLDSA65,
			profile:    certificate.ProfileClient,
			dns:        []string{"client.intellidiode.local"},
			uris:       []*url.URL{spiffeURI},
			verifyDNS:  "client.intellidiode.local",
			verifyURI:  spiffeURI.String(),
			verifyEKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
		{
			name:       "MTLSProfile_MLDSA44",
			keyID:      "mtls.intellidiode.local",
			alg:        pqcmldsa.MLDSA44,
			profile:    certificate.ProfileMTLS,
			dns:        []string{"mtls.intellidiode.local"},
			ips:        []net.IP{net.ParseIP("10.1.2.3")},
			uris:       []*url.URL{spiffeURI},
			verifyDNS:  "mtls.intellidiode.local",
			verifyEKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		},
		{
			name:       "IoTDeviceProfile_MLDSA44",
			keyID:      "sensor-01.intellidiode.local",
			alg:        pqcmldsa.MLDSA44,
			profile:    certificate.ProfileIoTDevice,
			dns:        []string{"sensor-01.intellidiode.local"},
			uris:       []*url.URL{iotURI},
			verifyURI:  iotURI.String(),
			verifyEKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
		{
			name:       "ApplicationIdentityProfile_MLDSA65",
			keyID:      "billing-app.intellidiode.local",
			alg:        pqcmldsa.MLDSA65,
			profile:    certificate.ProfileApplication,
			dns:        []string{"billing-app.intellidiode.local"},
			uris:       []*url.URL{spiffeURI},
			verifyURI:  spiffeURI.String(),
			verifyEKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
	}

	seenSerials := make(map[string]bool)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			created, err := leafMgr.CreateKeyAndCSR(ctx, leaf.CreateCSRRequest{
				KeyID:     tc.keyID,
				Algorithm: tc.alg,
				Subject: certificate.SubjectConfig{
					CommonName:   tc.keyID,
					Organization: "IntelliDiode",
				},
				DNSNames:    tc.dns,
				IPAddresses: tc.ips,
				URIs:        tc.uris,
			})
			if err != nil {
				t.Fatalf("CreateKeyAndCSR failed: %v", err)
			}

			issuedRes, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
				CSRPEM:       created.CreatedCSR.PEM,
				ProfileName:  tc.profile,
				Validity:     certificate.DefaultLeafValidity,
				Authorizer:   policy,
				AuthorizedBy: "ca-operator",
			})
			if err != nil {
				t.Fatalf("IssueLeafFromCSR failed: %v", err)
			}

			if seenSerials[issuedRes.Issued.Record.SerialNumber] {
				t.Fatalf("duplicate serial issued: %s", issuedRes.Issued.Record.SerialNumber)
			}
			seenSerials[issuedRes.Issued.Record.SerialNumber] = true

			if issuedRes.Issued.Record.SubjectKeyAlgorithm != tc.alg || issuedRes.Issued.Record.IssuerSignatureAlgorithm != pqcmldsa.MLDSA44 {
				t.Fatalf("unexpected mixed algorithms: %+v", issuedRes.Issued.Record)
			}

			// Verify chain bundle contains Leaf + Intermediate (excluding Root).
			chainCerts, err := certificate.ParseChainPEM(issuedRes.ChainPEM)
			if err != nil || len(chainCerts) != 2 {
				t.Fatalf("expected 2 certs in chain bundle, got %d err=%v", len(chainCerts), err)
			}

			// Install on endpoint and validate complete 3-tier chain.
			installed, err := leafMgr.InstallCertificate(ctx, leaf.InstallCertificateRequest{
				KeyID:           tc.keyID,
				CertPEM:         issuedRes.Issued.PEM,
				IntermediatePEM: interIssued.PEM,
				RootPEM:         rootIssued.PEM,
				DNSName:         tc.verifyDNS,
				KeyUsages:       tc.verifyEKUs,
			})
			if err != nil {
				t.Fatalf("InstallCertificate failed: %v", err)
			}

			signer, err := leafMgr.KeyManager().GetSigner(ctx, created.KeyReference)
			if err != nil {
				t.Fatalf("GetSigner failed: %v", err)
			}
			vRes, err := leafMgr.Verifier().VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
				Leaf:             installed.Certificate,
				Intermediates:    []*x509.Certificate{interIssued.Certificate},
				Roots:            []*x509.Certificate{rootIssued.Certificate},
				DNSName:          tc.verifyDNS,
				ExpectedIP:       tc.verifyIP,
				ExpectedURI:      tc.verifyURI,
				KeyUsages:        tc.verifyEKUs,
				ExpectedSigner:   signer,
				RequireThreeTier: true,
			})
			if err != nil {
				t.Fatalf("VerifyLeafCertificate failed: %v", err)
			}
			if !vRes.ChainVerified || vRes.IsCA || !vRes.ExpectedKeyMatched || vRes.ChainLength != 3 {
				t.Fatalf("unexpected verification result: %+v", vRes)
			}
		})
	}
}

func TestLeafValidationNegativeAndAuthorizationCases(t *testing.T) {
	ctx := context.Background()
	rootMgr, interMgr, leafMgr, rootIssued, interIssued := setupThreeTierManagers(t, pqcmldsa.MLDSA65, pqcmldsa.MLDSA65)
	policy := certificate.DefaultEnterpriseEnrollmentPolicy()

	// 1. Unauthorized DNS SAN rejected (even though CSR signature is valid).
	badDNSCSR, err := leafMgr.CreateKeyAndCSR(ctx, leaf.CreateCSRRequest{
		KeyID:     "evil.example.com",
		Algorithm: pqcmldsa.MLDSA65,
		Subject:   certificate.SubjectConfig{CommonName: "evil.example.com"},
		DNSNames:  []string{"evil.example.com"},
	})
	if err != nil {
		t.Fatalf("CreateKeyAndCSR(evil) failed: %v", err)
	}
	if _, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CSRPEM:       badDNSCSR.CreatedCSR.PEM,
		ProfileName:  certificate.ProfileServer,
		Authorizer:   policy,
		AuthorizedBy: "ca-op",
	}); !errors.Is(err, pkierrors.ErrUnauthorizedIdentity) {
		t.Fatalf("expected ErrUnauthorizedIdentity for unauthorized DNS SAN, got %v", err)
	}

	// 2. Unauthorized IP SAN rejected.
	badIPCSR, err := leafMgr.CreateKeyAndCSR(ctx, leaf.CreateCSRRequest{
		KeyID:       "public-ip",
		Algorithm:   pqcmldsa.MLDSA65,
		Subject:     certificate.SubjectConfig{CommonName: "api.intellidiode.local"},
		DNSNames:    []string{"api.intellidiode.local"},
		IPAddresses: []net.IP{net.ParseIP("8.8.8.8")},
	})
	if err != nil {
		t.Fatalf("CreateKeyAndCSR(badIP) failed: %v", err)
	}
	if _, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CSRPEM:       badIPCSR.CreatedCSR.PEM,
		ProfileName:  certificate.ProfileServer,
		Authorizer:   policy,
		AuthorizedBy: "ca-op",
	}); !errors.Is(err, pkierrors.ErrUnauthorizedIdentity) {
		t.Fatalf("expected ErrUnauthorizedIdentity for unauthorized IP SAN, got %v", err)
	}

	// 3. Missing SAN for server profile rejected.
	noSANCSR, err := leafMgr.CreateKeyAndCSR(ctx, leaf.CreateCSRRequest{
		KeyID:     "no-san-server",
		Algorithm: pqcmldsa.MLDSA65,
		Subject:   certificate.SubjectConfig{CommonName: "api.intellidiode.local"},
	})
	if err != nil {
		t.Fatalf("CreateKeyAndCSR(noSAN) failed: %v", err)
	}
	if _, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CSRPEM:       noSANCSR.CreatedCSR.PEM,
		ProfileName:  certificate.ProfileServer,
		Authorizer:   policy,
		AuthorizedBy: "ca-op",
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for server CSR missing SAN, got %v", err)
	}

	// 4. Nil authorizer rejected (fail closed).
	goodCSR, err := leafMgr.CreateKeyAndCSR(ctx, leaf.CreateCSRRequest{
		KeyID:       "api.intellidiode.local",
		Algorithm:   pqcmldsa.MLDSA65,
		Subject:     certificate.SubjectConfig{CommonName: "api.intellidiode.local"},
		DNSNames:    []string{"api.intellidiode.local"},
		IPAddresses: []net.IP{net.ParseIP("192.168.1.100")},
	})
	if err != nil {
		t.Fatalf("CreateKeyAndCSR(good) failed: %v", err)
	}
	if _, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CSRPEM:       goodCSR.CreatedCSR.PEM,
		ProfileName:  certificate.ProfileServer,
		AuthorizedBy: "ca-op",
	}); !errors.Is(err, pkierrors.ErrUnauthorizedIdentity) {
		t.Fatalf("expected ErrUnauthorizedIdentity when authorizer is nil, got %v", err)
	}

	// 5. Leaf validity exceeding Intermediate expiration rejected.
	if _, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CSRPEM:       goodCSR.CreatedCSR.PEM,
		ProfileName:  certificate.ProfileServer,
		Validity:     10 * 365 * 24 * time.Hour, // Exceeds 5y Intermediate
		Authorizer:   policy,
		AuthorizedBy: "ca-op",
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation when Leaf validity exceeds Intermediate expiry, got %v", err)
	}

	// Issue valid Leaf cert for negative verification tests below.
	validLeafRes, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CSRPEM:       goodCSR.CreatedCSR.PEM,
		ProfileName:  certificate.ProfileServer,
		Validity:     24 * time.Hour,
		Authorizer:   policy,
		AuthorizedBy: "ca-op",
	})
	if err != nil {
		t.Fatalf("IssueLeafFromCSR(valid) failed: %v", err)
	}
	leafCert := validLeafRes.Issued.Certificate
	verifier := leafMgr.Verifier()

	// 6. Expired Leaf rejected.
	if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:          leafCert,
		Intermediates: []*x509.Certificate{interIssued.Certificate},
		Roots:         []*x509.Certificate{rootIssued.Certificate},
		DNSName:       "api.intellidiode.local",
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AtTime:        leafCert.NotAfter.Add(time.Hour),
	}); !errors.Is(err, pkierrors.ErrInvalidCertificate) {
		t.Fatalf("expected ErrInvalidCertificate for expired Leaf, got %v", err)
	}

	// 7. Expired Intermediate rejected.
	if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:          leafCert,
		Intermediates: []*x509.Certificate{interIssued.Certificate},
		Roots:         []*x509.Certificate{rootIssued.Certificate},
		AtTime:        interIssued.Certificate.NotAfter.Add(time.Hour),
	}); !errors.Is(err, pkierrors.ErrInvalidCertificate) {
		t.Fatalf("expected ErrInvalidCertificate for expired Intermediate, got %v", err)
	}

	// 8. Wrong Root rejected.
	wrongRootMgr, err := root.OpenManager(filepath.Join(t.TempDir(), "wrong-root"), keystore.BackendFile, nil)
	if err != nil {
		t.Fatalf("wrongRoot OpenManager failed: %v", err)
	}
	wrongRoot, err := wrongRootMgr.Init(ctx, root.InitRequest{
		Subject:      certificate.SubjectConfig{CommonName: "Wrong Root"},
		Algorithm:    pqcmldsa.MLDSA65,
		AuthorizedBy: "admin",
	})
	if err != nil {
		t.Fatalf("wrongRoot Init failed: %v", err)
	}
	if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:          leafCert,
		Intermediates: []*x509.Certificate{interIssued.Certificate},
		Roots:         []*x509.Certificate{wrongRoot.Certificate},
	}); !errors.Is(err, pkierrors.ErrInvalidCertificate) {
		t.Fatalf("expected ErrInvalidCertificate for wrong Root, got %v", err)
	}

	// 9. Incorrect DNS name rejected.
	if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:          leafCert,
		Intermediates: []*x509.Certificate{interIssued.Certificate},
		Roots:         []*x509.Certificate{rootIssued.Certificate},
		DNSName:       "wrong.intellidiode.local",
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); !errors.Is(err, pkierrors.ErrInvalidCertificate) {
		t.Fatalf("expected ErrInvalidCertificate for wrong DNS name, got %v", err)
	}

	// 10. Wrong EKU (ServerAuth cert verified as ClientAuth) rejected.
	if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:          leafCert,
		Intermediates: []*x509.Certificate{interIssued.Certificate},
		Roots:         []*x509.Certificate{rootIssued.Certificate},
		DNSName:       "api.intellidiode.local",
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); !errors.Is(err, pkierrors.ErrInvalidCertificate) {
		t.Fatalf("expected ErrInvalidCertificate for invalid EKU, got %v", err)
	}

	// 11. Missing Intermediate rejected.
	if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:             leafCert,
		Roots:            []*x509.Certificate{rootIssued.Certificate},
		RequireThreeTier: true,
	}); !errors.Is(err, pkierrors.ErrInvalidCertificate) {
		t.Fatalf("expected ErrInvalidCertificate when Intermediate is missing, got %v", err)
	}

	// 12. Tampered Leaf certificate rejected.
	tamperedDER := append([]byte(nil), validLeafRes.Issued.DER...)
	tamperedDER[len(tamperedDER)-12] ^= 0xff
	if tamperedCert, err := x509.ParseCertificate(tamperedDER); err == nil {
		if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
			Leaf:          tamperedCert,
			Intermediates: []*x509.Certificate{interIssued.Certificate},
			Roots:         []*x509.Certificate{rootIssued.Certificate},
		}); !errors.Is(err, pkierrors.ErrInvalidCertificate) {
			t.Fatalf("expected ErrInvalidCertificate for tampered Leaf cert, got %v", err)
		}
	}

	// 13. Private/public key mismatch rejected on InstallCertificate.
	otherKeyRes, err := leafMgr.KeyManager().GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "other-endpoint-key",
		Algorithm: pqcmldsa.MLDSA65,
	})
	if err != nil {
		t.Fatalf("GenerateKey(other) failed: %v", err)
	}
	if _, err := leafMgr.InstallCertificate(ctx, leaf.InstallCertificateRequest{
		KeyID:   otherKeyRes.Reference.KeyID,
		CertPEM: validLeafRes.Issued.PEM,
	}); !errors.Is(err, pkierrors.ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch when installing cert on wrong endpoint key, got %v", err)
	}

	// 14. Leaf incorrectly marked as CA or with invalid KeyUsage rejected by VerifyLeafCertificate.
	interSigner, err := interMgr.KeyManager().GetSigner(ctx, interMgr.KeyManager().ReferenceFor(intermediate.IntermediateKeyID))
	if err != nil {
		t.Fatalf("inter GetSigner failed: %v", err)
	}
	leafPub, err := leafMgr.KeyManager().GetPublicKey(ctx, goodCSR.KeyReference)
	if err != nil {
		t.Fatalf("leaf GetPublicKey failed: %v", err)
	}
	badLeafCA := &x509.Certificate{
		Version:               3,
		SerialNumber:          big.NewInt(5001),
		Subject:               pkix.Name{CommonName: "bad-leaf-ca.intellidiode.local"},
		NotBefore:             time.Now().UTC().Add(-time.Minute),
		NotAfter:              time.Now().UTC().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"bad-leaf-ca.intellidiode.local"},
		SubjectKeyId:          []byte{5, 6, 7, 8},
	}
	badLeafCADER, err := x509.CreateCertificate(rand.Reader, badLeafCA, interIssued.Certificate, leafPub, interSigner)
	if err != nil {
		t.Fatalf("CreateCertificate(badLeafCA) failed: %v", err)
	}
	badLeafCACert, _ := x509.ParseCertificate(badLeafCADER)
	if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:          badLeafCACert,
		Intermediates: []*x509.Certificate{interIssued.Certificate},
		Roots:         []*x509.Certificate{rootIssued.Certificate},
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for Leaf marked IsCA=true, got %v", err)
	}

	badLeafKU := *badLeafCA
	badLeafKU.SerialNumber = big.NewInt(5002)
	badLeafKU.IsCA = false
	badLeafKU.KeyUsage = x509.KeyUsageKeyEncipherment // missing DigitalSignature
	badLeafKUDER, err := x509.CreateCertificate(rand.Reader, &badLeafKU, interIssued.Certificate, leafPub, interSigner)
	if err != nil {
		t.Fatalf("CreateCertificate(badLeafKU) failed: %v", err)
	}
	badLeafKUCert, _ := x509.ParseCertificate(badLeafKUDER)
	if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:          badLeafKUCert,
		Intermediates: []*x509.Certificate{interIssued.Certificate},
		Roots:         []*x509.Certificate{rootIssued.Certificate},
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for Leaf missing DigitalSignature KeyUsage, got %v", err)
	}

	// 15. Verify strict key separation across all three tiers.
	rootInsp, _ := rootMgr.KeyManager().InspectKey(ctx, rootMgr.KeyManager().ReferenceFor(root.RootKeyID))
	interInsp, _ := interMgr.KeyManager().InspectKey(ctx, interMgr.KeyManager().ReferenceFor(intermediate.IntermediateKeyID))
	leafInsp, _ := leafMgr.KeyManager().InspectKey(ctx, goodCSR.KeyReference)
	if rootInsp.Metadata.PublicKeyFingerprint == interInsp.Metadata.PublicKeyFingerprint ||
		interInsp.Metadata.PublicKeyFingerprint == leafInsp.Metadata.PublicKeyFingerprint ||
		rootInsp.Metadata.PublicKeyFingerprint == leafInsp.Metadata.PublicKeyFingerprint {
		t.Fatalf("all three tiers must maintain independent keys")
	}

	// 16. Non-IP ExpectedIP must be rejected rather than falling back to DNS matching.
	if _, err := verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
		Leaf:             leafCert,
		Intermediates:    []*x509.Certificate{interIssued.Certificate},
		Roots:            []*x509.Certificate{rootIssued.Certificate},
		ExpectedIP:       "api.intellidiode.local",
		KeyUsages:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		RequireThreeTier: true,
	}); !errors.Is(err, pkierrors.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-IP ExpectedIP, got %v", err)
	}

	// 17. InstallCertificate without RootPEM still enforces Leaf constraints & expiry,
	// and preserves SKI/AKI metadata.
	if validLeafRes.Issued.Record.SubjectKeyIdentifier == "" || validLeafRes.Issued.Record.AuthorityKeyIdentifier == "" {
		t.Fatalf("expected non-empty SKI/AKI in issued record")
	}
	badLeafCAPEM := certificate.EncodeCertificatePEM(badLeafCADER)
	if _, err := leafMgr.InstallCertificate(ctx, leaf.InstallCertificateRequest{
		KeyID:   goodCSR.KeyReference.KeyID,
		CertPEM: badLeafCAPEM,
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation installing IsCA=true cert without RootPEM, got %v", err)
	}

	// Expired cert without RootPEM rejected on InstallCertificate.
	expiredLeaf := *badLeafCA
	expiredLeaf.SerialNumber = big.NewInt(5003)
	expiredLeaf.IsCA = false
	expiredLeaf.NotBefore = time.Now().UTC().Add(-48 * time.Hour)
	expiredLeaf.NotAfter = time.Now().UTC().Add(-24 * time.Hour)
	expiredLeafDER, err := x509.CreateCertificate(rand.Reader, &expiredLeaf, interIssued.Certificate, leafPub, interSigner)
	if err != nil {
		t.Fatalf("CreateCertificate(expiredLeaf) failed: %v", err)
	}
	if _, err := leafMgr.InstallCertificate(ctx, leaf.InstallCertificateRequest{
		KeyID:   goodCSR.KeyReference.KeyID,
		CertPEM: certificate.EncodeCertificatePEM(expiredLeafDER),
	}); !errors.Is(err, pkierrors.ErrCertificateExpired) {
		t.Fatalf("expected ErrCertificateExpired installing expired cert without RootPEM, got %v", err)
	}

	// 18. CreateKeyAndCSR pre-existing CSR rejection does not orphan a newly generated key.
	isolatedLeafDir := filepath.Join(t.TempDir(), "leaf-isolated")
	isoMgr, err := leaf.OpenManager(isolatedLeafDir, keystore.BackendFile, &audit.MemoryLogger{})
	if err != nil {
		t.Fatalf("isolated leaf OpenManager failed: %v", err)
	}
	preCSRPath := filepath.Join(isolatedLeafDir, "requests", "preexisting.csr.pem")
	if err := os.WriteFile(preCSRPath, []byte("placeholder"), 0o644); err != nil {
		t.Fatalf("write preCSRPath failed: %v", err)
	}
	if _, err := isoMgr.CreateKeyAndCSR(ctx, leaf.CreateCSRRequest{
		KeyID:   "preexisting",
		Subject: certificate.SubjectConfig{CommonName: "pre.intellidiode.local"},
	}); !errors.Is(err, pkierrors.ErrCertificateAlreadyExists) {
		t.Fatalf("expected ErrCertificateAlreadyExists when CSR exists, got %v", err)
	}
	if _, err := isoMgr.KeyManager().InspectKey(ctx, isoMgr.KeyManager().ReferenceFor("preexisting")); !errors.Is(err, pkierrors.ErrKeyNotFound) {
		t.Fatalf("expected no orphaned key generated when CSR file already exists, got %v", err)
	}
}
