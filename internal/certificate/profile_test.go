package certificate_test

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
)

func TestDefaultRootProfileAndValidityParsing(t *testing.T) {
	dur15y, err := certificate.ParseValidity("15y")
	if err != nil {
		t.Fatalf("ParseValidity(15y) failed: %v", err)
	}
	if dur15y != 15*365*24*time.Hour {
		t.Fatalf("unexpected 15y duration: %v", dur15y)
	}
	dur90d, err := certificate.ParseValidity("90d")
	if err != nil || dur90d != 90*24*time.Hour {
		t.Fatalf("ParseValidity(90d) failed: %v %v", dur90d, err)
	}
	if _, err := certificate.ParseValidity("0y"); err == nil {
		t.Fatalf("expected error for zero validity")
	}

	for _, alg := range pqcmldsa.SupportedAlgorithms() {
		prof, err := certificate.DefaultRootProfile(alg, dur15y, 1)
		if err != nil {
			t.Fatalf("DefaultRootProfile(%s) failed: %v", alg, err)
		}
		if !prof.IsCA || !prof.BasicConstraintsValid || prof.MaxPathLen != 1 {
			t.Fatalf("unexpected Root CA constraints: %+v", prof)
		}
		if err := prof.ValidateCompatibility(alg, alg); err != nil {
			t.Fatalf("ValidateCompatibility(%s, %s) failed: %v", alg, alg, err)
		}
	}
}

func TestMixedAlgorithmCompatibilityMatrix(t *testing.T) {
	// Non-Root profile permitting independent Subject vs Issuer ML-DSA parameter sets.
	interProf := certificate.CertificateProfile{
		Name:                  "mixed-intermediate",
		Role:                  certificate.RoleIntermediate,
		SubjectKeyAlgorithms:  []pqcmldsa.Algorithm{pqcmldsa.MLDSA44, pqcmldsa.MLDSA65},
		PermittedIssuerAlgs:   []pqcmldsa.Algorithm{pqcmldsa.MLDSA65, pqcmldsa.MLDSA87},
		Validity:              5 * 365 * 24 * time.Hour,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	if err := interProf.ValidateCompatibility(pqcmldsa.MLDSA44, pqcmldsa.MLDSA65); err != nil {
		t.Fatalf("expected mixed ML-DSA-44 subject signed by ML-DSA-65 issuer to be permitted: %v", err)
	}
	if err := interProf.ValidateCompatibility(pqcmldsa.MLDSA87, pqcmldsa.MLDSA65); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for unpermitted subject ML-DSA-87, got %v", err)
	}
	if err := interProf.ValidateCompatibility(pqcmldsa.MLDSA44, pqcmldsa.MLDSA44); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for unpermitted issuer ML-DSA-44, got %v", err)
	}

	// Self-signed Root CA must match its single key's algorithm.
	rootProf, err := certificate.DefaultRootProfile(pqcmldsa.MLDSA65, certificate.DefaultRootValidity, 1)
	if err != nil {
		t.Fatalf("DefaultRootProfile failed: %v", err)
	}
	rootProf.SubjectKeyAlgorithms = pqcmldsa.SupportedAlgorithms()
	rootProf.PermittedIssuerAlgs = pqcmldsa.SupportedAlgorithms()
	if err := rootProf.ValidateCompatibility(pqcmldsa.MLDSA44, pqcmldsa.MLDSA65); !errors.Is(err, pkierrors.ErrPolicyViolation) {
		t.Fatalf("expected Root mismatch to fail, got %v", err)
	}
}

func TestInvalidProfilesRejected(t *testing.T) {
	badRoot := certificate.CertificateProfile{
		Name:                  "bad-root",
		Role:                  certificate.RoleRoot,
		SubjectKeyAlgorithms:  []pqcmldsa.Algorithm{pqcmldsa.MLDSA65},
		PermittedIssuerAlgs:   []pqcmldsa.Algorithm{pqcmldsa.MLDSA65},
		Validity:              24 * time.Hour,
		KeyUsage:              x509.KeyUsageCertSign, // Missing CRLSign
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
	}
	if err := badRoot.Validate(); !errors.Is(err, pkierrors.ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile when Root lacks CRLSign, got %v", err)
	}

	badRootPathZero := badRoot
	badRootPathZero.KeyUsage |= x509.KeyUsageCRLSign
	badRootPathZero.MaxPathLen = 0
	badRootPathZero.MaxPathLenZero = true
	if err := badRootPathZero.Validate(); !errors.Is(err, pkierrors.ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile when Root sets pathLen=0, got %v", err)
	}
}

func TestDefaultLeafProfiles(t *testing.T) {
	for _, name := range certificate.SupportedLeafProfiles() {
		p, err := certificate.DefaultLeafProfile(name, nil, nil, 0)
		if err != nil {
			t.Fatalf("DefaultLeafProfile(%q) failed: %v", name, err)
		}
		if p.Role != certificate.RoleLeaf || p.IsCA || !p.BasicConstraintsValid {
			t.Fatalf("unexpected Leaf constraints for %q: %+v", name, p)
		}
		want := certificate.DefaultLeafValidity
		if name == certificate.ProfileOCSPSigner {
			want = certificate.DefaultOCSPSignerValidity
		}
		if p.Validity != want || certificate.DefaultLeafValidityFor(name) != want {
			t.Fatalf("expected %v default validity for %q, got %v", want, name, p.Validity)
		}
	}

	// A key that can sign OCSP responses must do nothing else.
	ocsp, err := certificate.DefaultLeafProfile(certificate.ProfileOCSPSigner, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !ocsp.OCSPNoCheck || len(ocsp.ExtKeyUsage) != 1 || ocsp.ExtKeyUsage[0] != x509.ExtKeyUsageOCSPSigning {
		t.Fatalf("ocsp-signer profile: %+v", ocsp)
	}
	mixed := ocsp
	mixed.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning, x509.ExtKeyUsageServerAuth}
	withSAN := ocsp
	withSAN.AllowDNSNames = true
	tlsWithOCSP, _ := certificate.DefaultLeafProfile(certificate.ProfileServer, nil, nil, 0)
	tlsWithOCSP.ExtKeyUsage = append(tlsWithOCSP.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning)
	for name, p := range map[string]certificate.CertificateProfile{"mixed EKUs": mixed, "SANs": withSAN, "TLS server with OCSPSigning": tlsWithOCSP} {
		if err := p.Validate(); !errors.Is(err, pkierrors.ErrInvalidProfile) {
			t.Fatalf("%s: expected ErrInvalidProfile, got %v", name, err)
		}
	}
	if _, err := certificate.DefaultLeafProfile(certificate.ProfileOCSPSigner, nil, nil, 91*24*time.Hour); !errors.Is(err, pkierrors.ErrInvalidProfile) {
		t.Fatalf("91-day ocsp-signer profile: %v", err)
	}
	if _, err := certificate.DefaultLeafProfile("unknown-profile", nil, nil, 0); !errors.Is(err, pkierrors.ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile for unknown Leaf profile, got %v", err)
	}

	leafWithConstraints, err := certificate.DefaultLeafProfile(certificate.ProfileServer, nil, nil, 0)
	if err != nil {
		t.Fatalf("DefaultLeafProfile failed: %v", err)
	}
	leafWithConstraints.PermittedDNSDomains = []string{".intellidiode.local"}
	if err := leafWithConstraints.Validate(); !errors.Is(err, pkierrors.ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile for NameConstraints on Leaf profile, got %v", err)
	}

	interWithBadCIDR, err := certificate.DefaultIntermediateProfile(nil, nil, 0)
	if err != nil {
		t.Fatalf("DefaultIntermediateProfile failed: %v", err)
	}
	interWithBadCIDR.PermittedIPRanges = []string{"not-a-cidr"}
	if err := interWithBadCIDR.Validate(); !errors.Is(err, pkierrors.ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile for malformed CIDR in PermittedIPRanges, got %v", err)
	}
}
