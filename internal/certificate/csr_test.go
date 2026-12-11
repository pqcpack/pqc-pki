package certificate_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"path/filepath"
	"testing"

	"pqcpki/internal/audit"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
)

func TestCSRManagerAndValidatorAllAlgorithms(t *testing.T) {
	ctx := context.Background()
	prov, err := keystore.NewFileKeyProvider(filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatalf("NewFileKeyProvider failed: %v", err)
	}
	auditor := &audit.MemoryLogger{}
	km, err := keystore.NewKeyManager(prov, auditor)
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	csrMgr, err := certificate.NewCSRManager(km, auditor)
	if err != nil {
		t.Fatalf("NewCSRManager failed: %v", err)
	}
	csrVal := certificate.NewCSRValidator(auditor)

	interProfile, err := certificate.DefaultIntermediateProfile(nil, nil, certificate.DefaultIntermediateValidity)
	if err != nil {
		t.Fatalf("DefaultIntermediateProfile failed: %v", err)
	}

	for _, alg := range pqcmldsa.SupportedAlgorithms() {
		t.Run(string(alg), func(t *testing.T) {
			keyRes, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
				KeyID:     "inter-" + string(alg),
				Algorithm: alg,
				Role:      "intermediate",
			})
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}

			created, err := csrMgr.CreateCSR(ctx, certificate.CSRCreateRequest{
				KeyRef: keyRes.Reference,
				Role:   certificate.RoleIntermediate,
				Subject: pkix.Name{
					CommonName:   "IntelliDiode Intermediate CA",
					Organization: []string{"IntelliDiode"},
				},
			})
			if err != nil {
				t.Fatalf("CreateCSR failed: %v", err)
			}

			valRes, err := csrVal.Validate(ctx, certificate.CSRValidationRequest{
				CSRPEM:  created.PEM,
				Profile: interProfile,
			})
			if err != nil {
				t.Fatalf("CSR Validate failed: %v", err)
			}
			if valRes.SubjectKeyAlgorithm != alg || valRes.CSRSignatureAlgorithm != alg {
				t.Fatalf("unexpected CSR algorithms: %+v", valRes)
			}
		})
	}
}

func TestCSRValidatorRejectsTamperedInvalidAndUnauthorizedCSRs(t *testing.T) {
	ctx := context.Background()
	prov, err := keystore.NewFileKeyProvider(filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatalf("NewFileKeyProvider failed: %v", err)
	}
	km, err := keystore.NewKeyManager(prov, nil)
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	csrMgr, err := certificate.NewCSRManager(km, nil)
	if err != nil {
		t.Fatalf("NewCSRManager failed: %v", err)
	}
	csrVal := certificate.NewCSRValidator(nil)

	interProfile, err := certificate.DefaultIntermediateProfile(
		[]pqcmldsa.Algorithm{pqcmldsa.MLDSA65},
		[]pqcmldsa.Algorithm{pqcmldsa.MLDSA65},
		certificate.DefaultIntermediateValidity,
	)
	if err != nil {
		t.Fatalf("DefaultIntermediateProfile failed: %v", err)
	}

	key65, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "csr-key-65",
		Algorithm: pqcmldsa.MLDSA65,
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	created, err := csrMgr.CreateCSR(ctx, certificate.CSRCreateRequest{
		KeyRef: key65.Reference,
		Role:   certificate.RoleIntermediate,
		Subject: pkix.Name{
			CommonName:   "IntelliDiode Intermediate CA",
			Organization: []string{"IntelliDiode"},
		},
	})
	if err != nil {
		t.Fatalf("CreateCSR failed: %v", err)
	}

	// 1. Modified CSR signature rejected.
	tamperedDER := append([]byte(nil), created.DER...)
	tamperedDER[len(tamperedDER)-15] ^= 0xff
	tamperedPEM := certificate.EncodeCSRPEM(tamperedDER)
	if _, err := csrVal.Validate(ctx, certificate.CSRValidationRequest{
		CSRPEM:  tamperedPEM,
		Profile: interProfile,
	}); !errors.Is(err, pkierrors.ErrInvalidCSR) {
		t.Fatalf("expected ErrInvalidCSR for tampered CSR, got %v", err)
	}

	// 2. Corrupted PEM rejected.
	if _, err := csrVal.Validate(ctx, certificate.CSRValidationRequest{
		CSRPEM:  []byte("not-a-csr-pem"),
		Profile: interProfile,
	}); !errors.Is(err, pkierrors.ErrInvalidPEM) {
		t.Fatalf("expected ErrInvalidPEM for corrupted CSR PEM, got %v", err)
	}

	// 3. Non-ML-DSA ECDSA CSR rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey failed: %v", err)
	}
	ecDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "ECDSA Intermediate", Organization: []string{"Org"}},
	}, ecKey)
	if err != nil {
		t.Fatalf("CreateCertificateRequest(ec) failed: %v", err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: ecDER})
	if _, err := csrVal.Validate(ctx, certificate.CSRValidationRequest{
		CSRPEM:  ecPEM,
		Profile: interProfile,
	}); !errors.Is(err, pkierrors.ErrInvalidCSR) {
		t.Fatalf("expected ErrInvalidCSR for non-ML-DSA ECDSA CSR, got %v", err)
	}

	// 4. Disallowed ML-DSA parameter set rejected by profile policy.
	key44, err := km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     "csr-key-44",
		Algorithm: pqcmldsa.MLDSA44,
	})
	if err != nil {
		t.Fatalf("GenerateKey(44) failed: %v", err)
	}
	csr44, err := csrMgr.CreateCSR(ctx, certificate.CSRCreateRequest{
		KeyRef:  key44.Reference,
		Role:    certificate.RoleIntermediate,
		Subject: pkix.Name{CommonName: "Int 44", Organization: []string{"IntelliDiode"}},
	})
	if err != nil {
		t.Fatalf("CreateCSR(44) failed: %v", err)
	}
	if _, err := csrVal.Validate(ctx, certificate.CSRValidationRequest{
		CSRPEM:  csr44.PEM,
		Profile: interProfile, // only allows ML-DSA-65
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for disallowed ML-DSA-44 CSR, got %v", err)
	}

	// 5. CSR requesting escalated CA pathLen > 0 rejected.
	signer65, err := km.GetSigner(ctx, key65.Reference)
	if err != nil {
		t.Fatalf("GetSigner failed: %v", err)
	}
	bcVal, err := asn1.Marshal(struct {
		IsCA       bool
		MaxPathLen int
	}{IsCA: true, MaxPathLen: 3})
	if err != nil {
		t.Fatalf("marshal BasicConstraints failed: %v", err)
	}
	escalatedDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Escalated CA", Organization: []string{"IntelliDiode"}},
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
			Critical: true,
			Value:    bcVal,
		}},
	}, signer65)
	if err != nil {
		t.Fatalf("CreateCertificateRequest(escalated) failed: %v", err)
	}
	if _, err := csrVal.Validate(ctx, certificate.CSRValidationRequest{
		CSRPEM:  certificate.EncodeCSRPEM(escalatedDER),
		Profile: interProfile,
	}); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for escalated CA pathLen in CSR, got %v", err)
	}

	// 6. Unauthorized SAN extension in Intermediate CSR rejected.
	sanDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "SAN Intermediate", Organization: []string{"IntelliDiode"}},
		DNSNames: []string{"evil.example.com"},
	}, signer65)
	if err != nil {
		t.Fatalf("CreateCertificateRequest(san) failed: %v", err)
	}
	if _, err := csrVal.Validate(ctx, certificate.CSRValidationRequest{
		CSRPEM:  certificate.EncodeCSRPEM(sanDER),
		Profile: interProfile,
	}); !errors.Is(err, pkierrors.ErrUnauthorizedExtension) {
		t.Fatalf("expected ErrUnauthorizedExtension for SAN in Intermediate CSR, got %v", err)
	}
}
