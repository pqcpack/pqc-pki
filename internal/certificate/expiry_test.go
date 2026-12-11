package certificate_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
)

func TestEvaluateCertificateExpiryAndExpiredIssuerRejection(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "api.intellidiode.local"},
		NotBefore:    now,
		NotAfter:     now.Add(90 * 24 * time.Hour),
	}

	before, err := certificate.EvaluateCertificateExpiry(cert, now.Add(-time.Hour), 15*24*time.Hour)
	if err != nil || !before.NotYetValid || before.Expired || before.NeedsRenewal {
		t.Fatalf("unexpected NotYetValid status: %+v err=%v", before, err)
	}

	healthy, err := certificate.EvaluateCertificateExpiry(cert, now.Add(10*24*time.Hour), 15*24*time.Hour)
	if err != nil || healthy.NotYetValid || healthy.Expired || healthy.NeedsRenewal {
		t.Fatalf("unexpected healthy status: %+v err=%v", healthy, err)
	}

	soon, err := certificate.EvaluateCertificateExpiry(cert, now.Add(80*24*time.Hour), 15*24*time.Hour)
	if err != nil || soon.Expired || !soon.NeedsRenewal {
		t.Fatalf("expected NeedsRenewal inside 15d window: %+v err=%v", soon, err)
	}

	expired, err := certificate.EvaluateCertificateExpiry(cert, now.Add(91*24*time.Hour), 15*24*time.Hour)
	if err != nil || !expired.Expired || !expired.NeedsRenewal {
		t.Fatalf("expected Expired status after NotAfter: %+v err=%v", expired, err)
	}

	// Attempting to issue a Leaf certificate using an already-expired Issuer CA fails closed.
	ctx := context.Background()
	km, svc, _ := setupCertTestServices(t)
	caKey, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "expired-ca",
		Algorithm: pqcmldsa.MLDSA65,
	})
	if err != nil {
		t.Fatalf("GenerateKey(ca) failed: %v", err)
	}
	caSigner, err := km.GetSigner(ctx, caKey.Reference)
	if err != nil {
		t.Fatalf("GetSigner failed: %v", err)
	}
	expiredCATpl := &x509.Certificate{
		Version:               3,
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "Expired CA", Organization: []string{"IntelliDiode"}},
		NotBefore:             time.Now().UTC().Add(-48 * time.Hour),
		NotAfter:              time.Now().UTC().Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, expiredCATpl, expiredCATpl, caKey.PublicKey, caSigner)
	if err != nil {
		t.Fatalf("CreateCertificate(expired CA) failed: %v", err)
	}
	expiredCA, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}

	leafKey, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "leaf-for-expired-ca",
		Algorithm: pqcmldsa.MLDSA65,
	})
	if err != nil {
		t.Fatalf("GenerateKey(leaf) failed: %v", err)
	}
	leafProf, err := certificate.DefaultLeafProfile(certificate.ProfileServer, nil, nil, 12*time.Hour)
	if err != nil {
		t.Fatalf("DefaultLeafProfile failed: %v", err)
	}
	if _, err := svc.CreateCertificate(ctx, certificate.IssueCertificateRequest{
		CertificateID:    "leaf-expired-ca",
		IssuerID:         "expired-ca",
		Profile:          leafProf,
		Subject:          pkix.Name{CommonName: "api.intellidiode.local"},
		SubjectPublicKey: leafKey.PublicKey,
		IssuerKeyRef:     caKey.Reference,
		IssuerCert:       expiredCA,
		DNSNames:         []string{"api.intellidiode.local"},
	}); !errors.Is(err, pkierrors.ErrCertificateExpired) {
		t.Fatalf("expected ErrCertificateExpired when issuing from expired CA, got %v", err)
	}
}
