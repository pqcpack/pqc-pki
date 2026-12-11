package certificate_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
)

func FuzzParseCertificatePEM(f *testing.F) {
	if pair, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA65); err == nil {
		tpl := &x509.Certificate{
			Version:               3,
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Fuzz Root"},
			NotBefore:             time.Now().UTC().Add(-time.Hour),
			NotAfter:              time.Now().UTC().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SubjectKeyId:          []byte{1, 2, 3, 4},
		}
		if der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pair.PublicKey, pair.PrivateKey); err == nil {
			f.Add(certificate.EncodeCertificatePEM(der))
		}
	}
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Add([]byte("corrupt"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		cert, err := certificate.ParseCertificatePEM(data)
		if err == nil && cert == nil {
			t.Fatalf("ParseCertificatePEM returned nil cert with nil error")
		}
	})
}

func FuzzParseChainPEM(f *testing.F) {
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Add([]byte("invalid"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		certs, err := certificate.ParseChainPEM(data)
		if err == nil && len(certs) == 0 {
			t.Fatalf("ParseChainPEM returned empty slice with nil error")
		}
	})
}

func FuzzParseCSRPEMAndValidate(f *testing.F) {
	if pair, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA44); err == nil {
		if der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "api.intellidiode.local", Organization: []string{"IntelliDiode"}},
			DNSNames: []string{"api.intellidiode.local"},
		}, pair.PrivateKey); err == nil {
			f.Add(certificate.EncodeCSRPEM(der))
		}
	}
	f.Add([]byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"))
	f.Add([]byte("garbage"))
	f.Add([]byte{})

	validator := certificate.NewCSRValidator(nil)
	profile, _ := certificate.DefaultLeafProfile(certificate.ProfileServer, nil, nil, certificate.DefaultLeafValidity)
	policy := certificate.DefaultEnterpriseEnrollmentPolicy()

	f.Fuzz(func(t *testing.T, data []byte) {
		csr, err := certificate.ParseCSRPEM(data)
		if err == nil && csr == nil {
			t.Fatalf("ParseCSRPEM returned nil csr with nil error")
		}
		_, _ = validator.Validate(context.Background(), certificate.CSRValidationRequest{
			CSRPEM:     data,
			Profile:    profile,
			Authorizer: policy,
		})
	})
}
