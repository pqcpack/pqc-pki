package certificate_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"pqcpki/internal/audit"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
)

func setupCertTestServices(t *testing.T) (*keystore.KeyManager, *certificate.CertificateService, *certificate.CertificateVerifier) {
	t.Helper()
	base := t.TempDir()
	prov, err := keystore.NewFileKeyProvider(filepath.Join(base, "keys"))
	if err != nil {
		t.Fatalf("NewFileKeyProvider failed: %v", err)
	}
	auditor := &audit.MemoryLogger{}
	km, err := keystore.NewKeyManager(prov, auditor)
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	serialStore, err := certificate.NewFileSerialStore(filepath.Join(base, "serials"))
	if err != nil {
		t.Fatalf("NewFileSerialStore failed: %v", err)
	}
	serialMgr, err := certificate.NewSerialNumberManager(serialStore, auditor)
	if err != nil {
		t.Fatalf("NewSerialNumberManager failed: %v", err)
	}
	svc, err := certificate.NewCertificateService(km, serialMgr, auditor)
	if err != nil {
		t.Fatalf("NewCertificateService failed: %v", err)
	}
	verifier := certificate.NewCertificateVerifier(auditor)
	return km, svc, verifier
}

func TestCertificateServiceAndVerifierRootAllAlgorithms(t *testing.T) {
	ctx := context.Background()
	km, svc, verifier := setupCertTestServices(t)

	for _, alg := range pqcmldsa.SupportedAlgorithms() {
		t.Run(string(alg), func(t *testing.T) {
			keyID := "root-" + string(alg)
			keyRes, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
				KeyID:     keyID,
				Algorithm: alg,
				Role:      "root",
			})
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			prof, err := certificate.DefaultRootProfile(alg, certificate.DefaultRootValidity, 1)
			if err != nil {
				t.Fatalf("DefaultRootProfile failed: %v", err)
			}
			subject, err := (certificate.SubjectConfig{
				CommonName:   "IntelliDiode Root CA " + string(alg),
				Organization: "IntelliDiode",
				Country:      "IN",
			}).ToPKIXName()
			if err != nil {
				t.Fatalf("ToPKIXName failed: %v", err)
			}

			issued, err := svc.CreateCertificate(ctx, certificate.IssueCertificateRequest{
				CertificateID:    keyID,
				IssuerID:         keyID,
				Profile:          prof,
				Subject:          subject,
				SubjectPublicKey: keyRes.PublicKey,
				SubjectKeyID:     keyID,
				IssuerKeyRef:     keyRes.Reference,
				AuthorizedBy:     "test-admin",
			})
			if err != nil {
				t.Fatalf("CreateCertificate failed: %v", err)
			}

			// Parse PEM roundtrip.
			reparsed, err := certificate.ParseCertificatePEM(issued.PEM)
			if err != nil {
				t.Fatalf("ParseCertificatePEM failed: %v", err)
			}

			signer, err := km.GetSigner(ctx, keyRes.Reference)
			if err != nil {
				t.Fatalf("GetSigner failed: %v", err)
			}

			// Self-signature valid, trust anchor NOT automatically installed.
			vRes, err := verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
				Certificate:       reparsed,
				ExpectedPublicKey: keyRes.PublicKey,
				ExpectedSigner:    signer,
			})
			if err != nil {
				t.Fatalf("VerifyRootCertificate failed: %v", err)
			}
			if !vRes.SelfSignatureValid || vRes.TrustAnchorInstalled {
				t.Fatalf("expected SelfSignatureValid=true and TrustAnchorInstalled=false before explicit install, got %+v", vRes)
			}
			if vRes.SubjectKeyAlgorithm != alg || vRes.SignatureAlgorithm != alg {
				t.Fatalf("algorithm mismatch in verification result: %+v", vRes)
			}

			// Explicit trust-anchor installation.
			pool, err := verifier.InstallTrustAnchorPool(ctx, reparsed)
			if err != nil {
				t.Fatalf("InstallTrustAnchorPool failed: %v", err)
			}
			vResTrusted, err := verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
				Certificate: reparsed,
				TrustStore:  pool,
			})
			if err != nil || !vResTrusted.TrustAnchorInstalled {
				t.Fatalf("expected TrustAnchorInstalled=true after explicit installation, got %+v err=%v", vResTrusted, err)
			}
		})
	}
}

func TestVerifyRootCertificateNegativeCases(t *testing.T) {
	ctx := context.Background()
	km, svc, verifier := setupCertTestServices(t)

	keyRes, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "root-neg",
		Algorithm: pqcmldsa.MLDSA65,
		Role:      "root",
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	prof, err := certificate.DefaultRootProfile(pqcmldsa.MLDSA65, 24*time.Hour, 1)
	if err != nil {
		t.Fatalf("DefaultRootProfile failed: %v", err)
	}
	notBefore := time.Now().UTC().Add(-1 * time.Hour)
	issued, err := svc.CreateCertificate(ctx, certificate.IssueCertificateRequest{
		CertificateID:    "root-neg",
		IssuerID:         "root-neg",
		Profile:          prof,
		Subject:          pkix.Name{CommonName: "IntelliDiode Root CA"},
		SubjectPublicKey: keyRes.PublicKey,
		IssuerKeyRef:     keyRes.Reference,
		NotBefore:        notBefore,
	})
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}

	// Expired at future check time.
	if _, err := verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
		Certificate: issued.Certificate,
		AtTime:      notBefore.Add(48 * time.Hour),
	}); !errors.Is(err, pkierrors.ErrCertificateExpired) {
		t.Fatalf("expected ErrCertificateExpired, got %v", err)
	}

	// Not yet valid before NotBefore.
	if _, err := verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
		Certificate: issued.Certificate,
		AtTime:      notBefore.Add(-1 * time.Hour),
	}); !errors.Is(err, pkierrors.ErrCertificateNotYetValid) {
		t.Fatalf("expected ErrCertificateNotYetValid, got %v", err)
	}

	// Tampered DER signature rejected.
	tamperedDER := append([]byte(nil), issued.DER...)
	tamperedDER[len(tamperedDER)-10] ^= 0xff
	tamperedCert, err := x509.ParseCertificate(tamperedDER)
	if err == nil {
		if _, err := verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
			Certificate: tamperedCert,
		}); !errors.Is(err, pkierrors.ErrSignatureInvalid) {
			t.Fatalf("expected ErrSignatureInvalid for tampered signature, got %v", err)
		}
	}

	// Wrong expected key rejected.
	otherKey, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "other-key",
		Algorithm: pqcmldsa.MLDSA65,
	})
	if err != nil {
		t.Fatalf("GenerateKey(other) failed: %v", err)
	}
	if _, err := verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
		Certificate:       issued.Certificate,
		ExpectedPublicKey: otherKey.PublicKey,
	}); !errors.Is(err, pkierrors.ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch for wrong expected public key, got %v", err)
	}

	// Non-ML-DSA ECDSA self-signed CA rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey failed: %v", err)
	}
	ecTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ECDSA Root"},
		Issuer:                pkix.Name{CommonName: "ECDSA Root"},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              time.Now().UTC().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, ecTpl, ecTpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatalf("CreateCertificate(ec) failed: %v", err)
	}
	ecCert, err := x509.ParseCertificate(ecDER)
	if err != nil {
		t.Fatalf("ParseCertificate(ec) failed: %v", err)
	}
	if _, err := verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
		Certificate: ecCert,
	}); !errors.Is(err, pkierrors.ErrInvalidCertificate) {
		t.Fatalf("expected ErrInvalidCertificate for non-ML-DSA ECDSA root cert, got %v", err)
	}

	// VerifyChain without explicit Roots rejects with ErrUntrustedRoot.
	if _, err := verifier.VerifyChain(ctx, certificate.ChainVerificationRequest{
		Leaf: issued.Certificate,
	}); !errors.Is(err, pkierrors.ErrUntrustedRoot) {
		t.Fatalf("expected ErrUntrustedRoot when no Roots supplied, got %v", err)
	}
}
