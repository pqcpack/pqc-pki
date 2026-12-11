package certificate

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"pqcpki/internal/audit"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
)

// RootVerificationRequest configures Root CA self-signature and profile verification.
type RootVerificationRequest struct {
	Certificate       *x509.Certificate
	ExpectedPublicKey crypto.PublicKey
	ExpectedSigner    crypto.Signer
	TrustStore        *x509.CertPool
	AtTime            time.Time
}

// RootVerificationResult captures every Milestone 2 Root CA verification check
// while explicitly separating self-signature validity from trust-anchor installation.
type RootVerificationResult struct {
	Subject                string             `json:"subject"`
	Issuer                 string             `json:"issuer"`
	SerialNumber           string             `json:"serial_number"`
	SubjectKeyAlgorithm    pqcmldsa.Algorithm `json:"subject_key_algorithm"`
	SignatureAlgorithm     pqcmldsa.Algorithm `json:"signature_algorithm"`
	CertificateFingerprint string             `json:"certificate_fingerprint"`
	SubjectKeyIdentifier   string             `json:"subject_key_identifier"`
	IsCA                   bool               `json:"is_ca"`
	BasicConstraintsValid  bool               `json:"basic_constraints_valid"`
	HasCertSignUsage       bool               `json:"has_cert_sign_usage"`
	HasCRLSignUsage        bool               `json:"has_crl_sign_usage"`
	SelfSignatureValid     bool               `json:"self_signature_valid"`
	ValidityPeriodValid    bool               `json:"validity_period_valid"`
	ExpectedKeyMatched     bool               `json:"expected_key_matched"`
	TrustAnchorInstalled   bool               `json:"trust_anchor_installed"`
	VerifiedAt             time.Time          `json:"verified_at"`
}

// ChainVerificationRequest configures standard Go X.509 chain verification.
type ChainVerificationRequest struct {
	Leaf          *x509.Certificate
	Intermediates []*x509.Certificate
	Roots         []*x509.Certificate
	DNSName       string
	KeyUsages     []x509.ExtKeyUsage
	AtTime        time.Time
}

// ChainVerificationResult captures verified chains and algorithm details.
type ChainVerificationResult struct {
	Subject                string               `json:"subject"`
	ChainLength            int                  `json:"chain_length"`
	SubjectKeyAlgorithm    pqcmldsa.Algorithm   `json:"subject_key_algorithm"`
	LeafSignatureAlgorithm pqcmldsa.Algorithm   `json:"leaf_signature_algorithm"`
	ChainAlgorithms        []pqcmldsa.Algorithm `json:"chain_algorithms"`
	VerifiedChain          []*x509.Certificate  `json:"-"`
	VerifiedAt             time.Time            `json:"verified_at"`
}

// IntermediateVerificationRequest configures Root -> Intermediate CA validation.
type IntermediateVerificationRequest struct {
	Certificate       *x509.Certificate
	Roots             []*x509.Certificate
	ExpectedPublicKey crypto.PublicKey
	ExpectedSigner    crypto.Signer
	AtTime            time.Time
}

// IntermediateVerificationResult captures Milestone 3 Intermediate CA validation checks.
type IntermediateVerificationResult struct {
	Subject                string             `json:"subject"`
	Issuer                 string             `json:"issuer"`
	SerialNumber           string             `json:"serial_number"`
	SubjectKeyAlgorithm    pqcmldsa.Algorithm `json:"subject_key_algorithm"`
	SignatureAlgorithm     pqcmldsa.Algorithm `json:"signature_algorithm"`
	RootKeyAlgorithm       pqcmldsa.Algorithm `json:"root_key_algorithm"`
	CertificateFingerprint string             `json:"certificate_fingerprint"`
	SubjectKeyIdentifier   string             `json:"subject_key_identifier"`
	AuthorityKeyIdentifier string             `json:"authority_key_identifier"`
	IsCA                   bool               `json:"is_ca"`
	BasicConstraintsValid  bool               `json:"basic_constraints_valid"`
	MaxPathLen             int                `json:"max_path_len"`
	MaxPathLenZero         bool               `json:"max_path_len_zero"`
	HasCertSignUsage       bool               `json:"has_cert_sign_usage"`
	HasCRLSignUsage        bool               `json:"has_crl_sign_usage"`
	ExpectedKeyMatched     bool               `json:"expected_key_matched"`
	ChainVerified          bool               `json:"chain_verified"`
	VerifiedAt             time.Time          `json:"verified_at"`
}

// LeafVerificationRequest configures complete 3-tier Root -> Intermediate -> Leaf verification.
type LeafVerificationRequest struct {
	Leaf              *x509.Certificate
	Intermediates     []*x509.Certificate
	Roots             []*x509.Certificate
	DNSName           string
	ExpectedIP        string
	ExpectedURI       string
	KeyUsages         []x509.ExtKeyUsage
	ExpectedPublicKey crypto.PublicKey
	ExpectedSigner    crypto.Signer
	RequireThreeTier  bool
	AtTime            time.Time
}

// LeafVerificationResult captures Milestone 4 Leaf and complete 3-tier chain verification results.
type LeafVerificationResult struct {
	Subject                  string               `json:"subject"`
	Issuer                   string               `json:"issuer"`
	SerialNumber             string               `json:"serial_number"`
	SubjectKeyAlgorithm      pqcmldsa.Algorithm   `json:"subject_key_algorithm"`
	SignatureAlgorithm       pqcmldsa.Algorithm   `json:"signature_algorithm"`
	IntermediateKeyAlgorithm pqcmldsa.Algorithm   `json:"intermediate_key_algorithm,omitempty"`
	RootKeyAlgorithm         pqcmldsa.Algorithm   `json:"root_key_algorithm"`
	ChainLength              int                  `json:"chain_length"`
	ChainAlgorithms          []pqcmldsa.Algorithm `json:"chain_algorithms"`
	IsCA                     bool                 `json:"is_ca"`
	BasicConstraintsValid    bool                 `json:"basic_constraints_valid"`
	HasDigitalSignatureUsage bool                 `json:"has_digital_signature_usage"`
	ExpectedKeyMatched       bool                 `json:"expected_key_matched"`
	ChainVerified            bool                 `json:"chain_verified"`
	VerifiedAt               time.Time            `json:"verified_at"`
}

// CertificateVerifier is the single canonical X.509 verification engine for
// Root CA validation and multi-tier certificate chain verification.
type CertificateVerifier struct {
	auditor audit.Logger
}

// NewCertificateVerifier creates a CertificateVerifier.
func NewCertificateVerifier(auditor audit.Logger) *CertificateVerifier {
	if auditor == nil {
		auditor = audit.NopLogger{}
	}
	return &CertificateVerifier{auditor: auditor}
}

// VerifyRootCertificate validates a Root CA certificate's parsing/version,
// Subject/Issuer equality, Basic Constraints, Key Usage, ML-DSA key & signature
// algorithms, self-signature, validity window, and optional key correspondence.
//
// Important: SelfSignatureValid=true does NOT mean the certificate is trusted;
// trust requires explicit installation into a trust store.
func (v *CertificateVerifier) VerifyRootCertificate(ctx context.Context, req RootVerificationRequest) (*RootVerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cert := req.Certificate
	if cert == nil {
		err := pkierrors.Wrap("verify_root", pkierrors.ErrInvalidCertificate, "certificate must not be nil")
		_ = v.auditVerify(ctx, "certificate.verify_root", "", "", audit.OutcomeFailure, err)
		return nil, err
	}

	atTime := req.AtTime.UTC()
	if atTime.IsZero() {
		atTime = time.Now().UTC()
	}

	if err := validateCertHeader("verify_root", cert); err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}
	if len(cert.RawSubject) == 0 || !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		err := pkierrors.Wrap("verify_root", pkierrors.ErrInvalidCertificate, "Root CA subject and issuer must match")
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		err := pkierrors.Wrap("verify_root", pkierrors.ErrPolicyViolation, "Root CA certificate must have BasicConstraintsValid=true and IsCA=true")
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}
	if cert.MaxPathLen == 0 && cert.MaxPathLenZero {
		err := pkierrors.Wrap("verify_root", pkierrors.ErrPolicyViolation, "Root CA path length 0 prohibits Intermediate CA hierarchy")
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		err := pkierrors.Wrap("verify_root", pkierrors.ErrPolicyViolation, "Root CA must include KeyUsageCertSign")
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}
	if cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		err := pkierrors.Wrap("verify_root", pkierrors.ErrPolicyViolation, "Root CA must include KeyUsageCRLSign")
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}
	if len(cert.SubjectKeyId) == 0 {
		err := pkierrors.Wrap("verify_root", pkierrors.ErrPolicyViolation, "Root CA must include SubjectKeyId")
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}

	pubAlg, err := pqcmldsa.AlgorithmFromPublicKey(cert.PublicKey)
	if err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, pkierrors.Wrap("verify_root", errors.Join(pkierrors.ErrInvalidCertificate, err), "Root public key must be ML-DSA")
	}
	sigAlg, err := pqcmldsa.AlgorithmFromSignatureAlgorithm(cert.SignatureAlgorithm)
	if err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, pubAlg, audit.OutcomeFailure, err)
		return nil, pkierrors.Wrap("verify_root", errors.Join(pkierrors.ErrInvalidCertificate, err), "Root signature algorithm must be ML-DSA")
	}
	if pubAlg != sigAlg {
		err := pkierrors.Wrap("verify_root", pkierrors.ErrInvalidCertificate, fmt.Sprintf("Root self-signed public key (%s) does not match signature algorithm (%s)", pubAlg, sigAlg))
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, pubAlg, audit.OutcomeFailure, err)
		return nil, err
	}

	if err := checkValidityWindow(cert, atTime); err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, pubAlg, audit.OutcomeFailure, err)
		return nil, err
	}

	// Explicitly verify the self-signature on the parsed certificate bytes.
	if err := cert.CheckSignatureFrom(cert); err != nil {
		wrapped := pkierrors.Wrap("verify_root", errors.Join(pkierrors.ErrSignatureInvalid, err), "Root CA self-signature verification failed")
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, pubAlg, audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}

	keyMatched, err := verifyExpectedKeyCorrespondence(cert.PublicKey, req.ExpectedPublicKey, req.ExpectedSigner)
	if err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, pubAlg, audit.OutcomeFailure, err)
		return nil, err
	}

	trustInstalled := false
	if req.TrustStore != nil {
		if _, err := cert.Verify(x509.VerifyOptions{
			Roots:       req.TrustStore,
			CurrentTime: atTime,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err == nil {
			trustInstalled = true
		}
	}

	res := &RootVerificationResult{
		Subject:                cert.Subject.String(),
		Issuer:                 cert.Issuer.String(),
		SerialNumber:           FormatSerialHex(cert.SerialNumber),
		SubjectKeyAlgorithm:    pubAlg,
		SignatureAlgorithm:     sigAlg,
		CertificateFingerprint: CertificateFingerprintSHA256(cert),
		SubjectKeyIdentifier:   hex.EncodeToString(cert.SubjectKeyId),
		IsCA:                   cert.IsCA,
		BasicConstraintsValid:  cert.BasicConstraintsValid,
		HasCertSignUsage:       cert.KeyUsage&x509.KeyUsageCertSign != 0,
		HasCRLSignUsage:        cert.KeyUsage&x509.KeyUsageCRLSign != 0,
		SelfSignatureValid:     true,
		ValidityPeriodValid:    true,
		ExpectedKeyMatched:     keyMatched,
		TrustAnchorInstalled:   trustInstalled,
		VerifiedAt:             atTime,
	}

	if err := v.auditVerify(ctx, "certificate.verify_root", cert.Subject.CommonName, pubAlg, audit.OutcomeSuccess, nil); err != nil {
		return nil, err
	}
	return res, nil
}

// InstallTrustAnchorPool explicitly creates a root CertPool from validated ML-DSA Root CA certificates.
func (v *CertificateVerifier) InstallTrustAnchorPool(ctx context.Context, roots ...*x509.Certificate) (*x509.CertPool, error) {
	if len(roots) == 0 {
		return nil, pkierrors.Wrap("install_trust_anchor", pkierrors.ErrInvalidInput, "at least one Root certificate is required")
	}
	pool := x509.NewCertPool()
	for _, root := range roots {
		if _, err := v.VerifyRootCertificate(ctx, RootVerificationRequest{Certificate: root}); err != nil {
			return nil, pkierrors.Wrap("install_trust_anchor", err, "refusing to install invalid Root certificate as trust anchor")
		}
		pool.AddCert(root)
	}
	return pool, nil
}

// VerifyChain validates a certificate chain against an explicit trusted Root pool
// using Go's standard x509.Certificate.Verify engine plus ML-DSA algorithm validation.
func (v *CertificateVerifier) VerifyChain(ctx context.Context, req ChainVerificationRequest) (*ChainVerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Leaf == nil {
		err := pkierrors.Wrap("verify_chain", pkierrors.ErrInvalidCertificate, "target certificate must not be nil")
		_ = v.auditVerify(ctx, "certificate.verify_chain", "", "", audit.OutcomeFailure, err)
		return nil, err
	}
	if len(req.Roots) == 0 {
		err := pkierrors.Wrap("verify_chain", pkierrors.ErrUntrustedRoot, "explicit trusted Root certificates are required")
		_ = v.auditVerify(ctx, "certificate.verify_chain", req.Leaf.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}

	atTime := req.AtTime.UTC()
	if atTime.IsZero() {
		atTime = time.Now().UTC()
	}

	rootPool := x509.NewCertPool()
	for _, r := range req.Roots {
		if r == nil {
			return nil, pkierrors.Wrap("verify_chain", pkierrors.ErrInvalidCertificate, "nil Root certificate in Roots")
		}
		rootPool.AddCert(r)
	}

	var intermediatePool *x509.CertPool
	if len(req.Intermediates) > 0 {
		intermediatePool = x509.NewCertPool()
		for _, im := range req.Intermediates {
			if im == nil {
				return nil, pkierrors.Wrap("verify_chain", pkierrors.ErrInvalidCertificate, "nil Intermediate certificate in Intermediates")
			}
			intermediatePool.AddCert(im)
		}
	}

	keyUsages := req.KeyUsages
	if len(keyUsages) == 0 {
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}

	// crypto/x509 treats VerifyOptions.KeyUsages as "any of": a chain is
	// accepted if it permits ANY listed usage. Callers of VerifyChain list the
	// usages a certificate must ALL support (e.g. mTLS needs ServerAuth AND
	// ClientAuth), so verify once per usage and require every pass.
	opts := x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: intermediatePool,
		DNSName:       req.DNSName,
		CurrentTime:   atTime,
		KeyUsages:     []x509.ExtKeyUsage{keyUsages[0]},
	}

	chains, err := req.Leaf.Verify(opts)
	if err != nil {
		wrapped := pkierrors.Wrap("verify_chain", errors.Join(pkierrors.ErrInvalidCertificate, err), "X.509 chain verification failed")
		_ = v.auditVerify(ctx, "certificate.verify_chain", req.Leaf.Subject.CommonName, "", audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}
	for _, eku := range keyUsages[1:] {
		opts.KeyUsages = []x509.ExtKeyUsage{eku}
		if _, err := req.Leaf.Verify(opts); err != nil {
			wrapped := pkierrors.Wrap("verify_chain", errors.Join(pkierrors.ErrPolicyViolation, err), fmt.Sprintf("certificate chain does not permit required extended key usage %s", extKeyUsageName(eku)))
			_ = v.auditVerify(ctx, "certificate.verify_chain", req.Leaf.Subject.CommonName, "", audit.OutcomeFailure, wrapped)
			return nil, wrapped
		}
	}

	verifiedChain := chains[0]
	chainAlgs := make([]pqcmldsa.Algorithm, 0, len(verifiedChain))
	for _, c := range verifiedChain {
		if _, err := pqcmldsa.AlgorithmFromPublicKey(c.PublicKey); err != nil {
			wrapped := pkierrors.Wrap("verify_chain", errors.Join(pkierrors.ErrPolicyViolation, err), "non-ML-DSA public key in verified chain")
			_ = v.auditVerify(ctx, "certificate.verify_chain", req.Leaf.Subject.CommonName, "", audit.OutcomeFailure, wrapped)
			return nil, wrapped
		}
		sigAlg, err := pqcmldsa.AlgorithmFromSignatureAlgorithm(c.SignatureAlgorithm)
		if err != nil {
			wrapped := pkierrors.Wrap("verify_chain", errors.Join(pkierrors.ErrPolicyViolation, err), "non-ML-DSA signature in verified chain")
			_ = v.auditVerify(ctx, "certificate.verify_chain", req.Leaf.Subject.CommonName, "", audit.OutcomeFailure, wrapped)
			return nil, wrapped
		}
		chainAlgs = append(chainAlgs, sigAlg)
	}

	for i := 0; i < len(verifiedChain)-1; i++ {
		child := verifiedChain[i]
		parent := verifiedChain[i+1]
		if len(parent.SubjectKeyId) == 0 || len(child.AuthorityKeyId) == 0 || !bytes.Equal(child.AuthorityKeyId, parent.SubjectKeyId) {
			err := pkierrors.Wrap("verify_chain", pkierrors.ErrInvalidCertificate, "AuthorityKeyId does not match parent SubjectKeyId")
			_ = v.auditVerify(ctx, "certificate.verify_chain", req.Leaf.Subject.CommonName, "", audit.OutcomeFailure, err)
			return nil, err
		}
		if child.IsCA && parent.MaxPathLen == 0 && parent.MaxPathLenZero {
			err := pkierrors.Wrap("verify_chain", pkierrors.ErrPolicyViolation, "parent CA path length 0 prohibits subordinate CA certificate")
			_ = v.auditVerify(ctx, "certificate.verify_chain", req.Leaf.Subject.CommonName, "", audit.OutcomeFailure, err)
			return nil, err
		}
	}

	leafPubAlg, _ := pqcmldsa.AlgorithmFromPublicKey(req.Leaf.PublicKey)
	leafSigAlg, _ := pqcmldsa.AlgorithmFromSignatureAlgorithm(req.Leaf.SignatureAlgorithm)

	if err := v.auditVerify(ctx, "certificate.verify_chain", req.Leaf.Subject.CommonName, leafPubAlg, audit.OutcomeSuccess, nil); err != nil {
		return nil, err
	}

	return &ChainVerificationResult{
		Subject:                req.Leaf.Subject.String(),
		ChainLength:            len(verifiedChain),
		SubjectKeyAlgorithm:    leafPubAlg,
		LeafSignatureAlgorithm: leafSigAlg,
		ChainAlgorithms:        chainAlgs,
		VerifiedChain:          verifiedChain,
		VerifiedAt:             atTime,
	}, nil
}

// VerifyIntermediateCertificate validates an Intermediate CA certificate against
// an explicitly trusted Root CA using VerifyChain plus CA constraint, KeyUsage,
// pathLen=0, SKI/AKI, ML-DSA algorithm, and optional key-pair checks.
func (v *CertificateVerifier) VerifyIntermediateCertificate(ctx context.Context, req IntermediateVerificationRequest) (*IntermediateVerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cert := req.Certificate
	if cert == nil {
		err := pkierrors.Wrap("verify_intermediate", pkierrors.ErrInvalidCertificate, "Intermediate certificate must not be nil")
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", "", "", audit.OutcomeFailure, err)
		return nil, err
	}

	atTime := req.AtTime.UTC()
	if atTime.IsZero() {
		atTime = time.Now().UTC()
	}

	chainRes, err := v.VerifyChain(ctx, ChainVerificationRequest{
		Leaf:   cert,
		Roots:  req.Roots,
		AtTime: atTime,
	})
	if err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}
	if len(chainRes.VerifiedChain) != 2 {
		err := pkierrors.Wrap("verify_intermediate", pkierrors.ErrInvalidCertificate, fmt.Sprintf("expected Root->Intermediate chain length 2, got %d", len(chainRes.VerifiedChain)))
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}
	verifiedRoot := chainRes.VerifiedChain[1]

	if err := validateCertHeader("verify_intermediate", cert); err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		err := pkierrors.Wrap("verify_intermediate", pkierrors.ErrPolicyViolation, "Intermediate CA certificate must have BasicConstraintsValid=true and IsCA=true")
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}
	if cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		err := pkierrors.Wrap("verify_intermediate", pkierrors.ErrPolicyViolation, fmt.Sprintf("Intermediate CA must enforce pathLen=0 (got MaxPathLen=%d, MaxPathLenZero=%t)", cert.MaxPathLen, cert.MaxPathLenZero))
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		err := pkierrors.Wrap("verify_intermediate", pkierrors.ErrPolicyViolation, "Intermediate CA must include KeyUsageCertSign and KeyUsageCRLSign")
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}
	if len(cert.SubjectKeyId) == 0 || len(cert.AuthorityKeyId) == 0 || !bytes.Equal(cert.AuthorityKeyId, verifiedRoot.SubjectKeyId) {
		err := pkierrors.Wrap("verify_intermediate", pkierrors.ErrInvalidCertificate, "Intermediate CA SKI/AKI relationship with Root CA is invalid")
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}

	if _, err := v.VerifyRootCertificate(ctx, RootVerificationRequest{
		Certificate: verifiedRoot,
		AtTime:      atTime,
	}); err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}
	rootKeyAlg, err := pqcmldsa.AlgorithmFromPublicKey(verifiedRoot.PublicKey)
	if err != nil {
		return nil, err
	}
	if chainRes.LeafSignatureAlgorithm != rootKeyAlg {
		err := pkierrors.Wrap("verify_intermediate", pkierrors.ErrInvalidCertificate, fmt.Sprintf("Intermediate signature algorithm %s does not match Root key algorithm %s", chainRes.LeafSignatureAlgorithm, rootKeyAlg))
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}

	keyMatched, err := verifyExpectedKeyCorrespondence(cert.PublicKey, req.ExpectedPublicKey, req.ExpectedSigner)
	if err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}

	if err := v.auditVerify(ctx, "certificate.verify_intermediate", cert.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeSuccess, nil); err != nil {
		return nil, err
	}

	return &IntermediateVerificationResult{
		Subject:                cert.Subject.String(),
		Issuer:                 cert.Issuer.String(),
		SerialNumber:           FormatSerialHex(cert.SerialNumber),
		SubjectKeyAlgorithm:    chainRes.SubjectKeyAlgorithm,
		SignatureAlgorithm:     chainRes.LeafSignatureAlgorithm,
		RootKeyAlgorithm:       rootKeyAlg,
		CertificateFingerprint: CertificateFingerprintSHA256(cert),
		SubjectKeyIdentifier:   hex.EncodeToString(cert.SubjectKeyId),
		AuthorityKeyIdentifier: hex.EncodeToString(cert.AuthorityKeyId),
		IsCA:                   cert.IsCA,
		BasicConstraintsValid:  cert.BasicConstraintsValid,
		MaxPathLen:             cert.MaxPathLen,
		MaxPathLenZero:         cert.MaxPathLenZero,
		HasCertSignUsage:       cert.KeyUsage&x509.KeyUsageCertSign != 0,
		HasCRLSignUsage:        cert.KeyUsage&x509.KeyUsageCRLSign != 0,
		ExpectedKeyMatched:     keyMatched,
		ChainVerified:          true,
		VerifiedAt:             atTime,
	}, nil
}

// VerifyLeafCertificate verifies a complete Root -> Intermediate -> Leaf chain
// using standard Go x509.VerifyOptions plus ML-DSA, Leaf CA=FALSE, KeyUsage,
// EKU, SAN identity, and optional key-correspondence enforcement.
func (v *CertificateVerifier) VerifyLeafCertificate(ctx context.Context, req LeafVerificationRequest) (*LeafVerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	leaf := req.Leaf
	if leaf == nil {
		err := pkierrors.Wrap("verify_leaf", pkierrors.ErrInvalidCertificate, "Leaf certificate must not be nil")
		_ = v.auditVerify(ctx, "certificate.verify_leaf", "", "", audit.OutcomeFailure, err)
		return nil, err
	}

	atTime := req.AtTime.UTC()
	if atTime.IsZero() {
		atTime = time.Now().UTC()
	}

	if err := ValidateLeafConstraints(leaf); err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_leaf", leaf.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}

	chainRes, err := v.VerifyChain(ctx, ChainVerificationRequest{
		Leaf:          leaf,
		Intermediates: req.Intermediates,
		Roots:         req.Roots,
		DNSName:       req.DNSName,
		KeyUsages:     req.KeyUsages,
		AtTime:        atTime,
	})
	if err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_leaf", leaf.Subject.CommonName, "", audit.OutcomeFailure, err)
		return nil, err
	}

	if req.RequireThreeTier && len(chainRes.VerifiedChain) != 3 {
		err := pkierrors.Wrap("verify_leaf", pkierrors.ErrInvalidCertificate, fmt.Sprintf("expected 3-tier chain (Leaf -> Intermediate -> Root), got length %d", len(chainRes.VerifiedChain)))
		_ = v.auditVerify(ctx, "certificate.verify_leaf", leaf.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}

	if req.ExpectedIP != "" {
		parsedIP := net.ParseIP(strings.TrimSpace(req.ExpectedIP))
		if parsedIP == nil {
			err := pkierrors.Wrap("verify_leaf", pkierrors.ErrInvalidInput, fmt.Sprintf("invalid expected IP address %q", req.ExpectedIP))
			_ = v.auditVerify(ctx, "certificate.verify_leaf", leaf.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
			return nil, err
		}
		if err := leaf.VerifyHostname(parsedIP.String()); err != nil {
			wrapped := pkierrors.Wrap("verify_leaf", errors.Join(pkierrors.ErrInvalidCertificate, err), fmt.Sprintf("IP SAN verification failed for %s", parsedIP.String()))
			_ = v.auditVerify(ctx, "certificate.verify_leaf", leaf.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, wrapped)
			return nil, wrapped
		}
	}
	if req.ExpectedURI != "" {
		matchedURI := false
		for _, u := range leaf.URIs {
			if u != nil && u.String() == req.ExpectedURI {
				matchedURI = true
				break
			}
		}
		if !matchedURI {
			err := pkierrors.Wrap("verify_leaf", pkierrors.ErrInvalidCertificate, fmt.Sprintf("URI SAN %q not present on certificate", req.ExpectedURI))
			_ = v.auditVerify(ctx, "certificate.verify_leaf", leaf.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
			return nil, err
		}
	}

	keyMatched, err := verifyExpectedKeyCorrespondence(leaf.PublicKey, req.ExpectedPublicKey, req.ExpectedSigner)
	if err != nil {
		_ = v.auditVerify(ctx, "certificate.verify_leaf", leaf.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeFailure, err)
		return nil, err
	}

	var interKeyAlg pqcmldsa.Algorithm
	if len(chainRes.VerifiedChain) >= 3 {
		interKeyAlg, err = pqcmldsa.AlgorithmFromPublicKey(chainRes.VerifiedChain[1].PublicKey)
		if err != nil {
			return nil, err
		}
	}
	rootCert := chainRes.VerifiedChain[len(chainRes.VerifiedChain)-1]
	rootKeyAlg, err := pqcmldsa.AlgorithmFromPublicKey(rootCert.PublicKey)
	if err != nil {
		return nil, err
	}

	if err := v.auditVerify(ctx, "certificate.verify_leaf", leaf.Subject.CommonName, chainRes.SubjectKeyAlgorithm, audit.OutcomeSuccess, nil); err != nil {
		return nil, err
	}

	return &LeafVerificationResult{
		Subject:                  leaf.Subject.String(),
		Issuer:                   leaf.Issuer.String(),
		SerialNumber:             FormatSerialHex(leaf.SerialNumber),
		SubjectKeyAlgorithm:      chainRes.SubjectKeyAlgorithm,
		SignatureAlgorithm:       chainRes.LeafSignatureAlgorithm,
		IntermediateKeyAlgorithm: interKeyAlg,
		RootKeyAlgorithm:         rootKeyAlg,
		ChainLength:              chainRes.ChainLength,
		ChainAlgorithms:          chainRes.ChainAlgorithms,
		IsCA:                     leaf.IsCA,
		BasicConstraintsValid:    leaf.BasicConstraintsValid,
		HasDigitalSignatureUsage: leaf.KeyUsage&x509.KeyUsageDigitalSignature != 0,
		ExpectedKeyMatched:       keyMatched,
		ChainVerified:            true,
		VerifiedAt:               atTime,
	}, nil
}

func validateCertHeader(op string, cert *x509.Certificate) error {
	if cert == nil {
		return pkierrors.Wrap(op, pkierrors.ErrInvalidCertificate, "certificate must not be nil")
	}
	if cert.Version != 3 {
		return pkierrors.Wrap(op, pkierrors.ErrInvalidCertificate, fmt.Sprintf("expected X.509 v3 certificate, got v%d", cert.Version))
	}
	return ValidateSerialRFC5280(cert.SerialNumber)
}

// ValidateLeafConstraints enforces X.509 v3, RFC 5280 serial, non-CA Basic Constraints,
// DigitalSignature key usage, and absence of CA signing privileges on Leaf certificates.
func ValidateLeafConstraints(leaf *x509.Certificate) error {
	if err := validateCertHeader("verify_leaf", leaf); err != nil {
		return err
	}
	if !leaf.BasicConstraintsValid || leaf.IsCA {
		return pkierrors.Wrap("verify_leaf", pkierrors.ErrPolicyViolation, "Leaf certificate must have BasicConstraintsValid=true and IsCA=false")
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return pkierrors.Wrap("verify_leaf", pkierrors.ErrPolicyViolation, "Leaf certificate must include KeyUsageDigitalSignature")
	}
	if leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return pkierrors.Wrap("verify_leaf", pkierrors.ErrPolicyViolation, "Leaf certificate must not include CA key usages")
	}
	return nil
}

// ValidateCertificateValidity checks that cert is currently valid at atTime (or UTC now if zero).
func ValidateCertificateValidity(cert *x509.Certificate, atTime time.Time) error {
	if cert == nil {
		return pkierrors.Wrap("check_validity", pkierrors.ErrInvalidCertificate, "certificate must not be nil")
	}
	if atTime.IsZero() {
		atTime = time.Now().UTC()
	} else {
		atTime = atTime.UTC()
	}
	return checkValidityWindow(cert, atTime)
}

func verifyExpectedKeyCorrespondence(certPub crypto.PublicKey, expectedPub crypto.PublicKey, expectedSigner crypto.Signer) (bool, error) {
	matched := false
	if expectedPub != nil {
		wantPub, err := pqcmldsa.RequirePublicKey(expectedPub)
		if err != nil {
			return false, err
		}
		actualPub, err := pqcmldsa.RequirePublicKey(certPub)
		if err != nil {
			return false, err
		}
		if !actualPub.Equal(wantPub) {
			return false, pkierrors.Wrap("verify_key_correspondence", pkierrors.ErrKeyMismatch, "certificate public key does not match expected public key")
		}
		matched = true
	}
	if expectedSigner != nil {
		if err := pqcmldsa.VerifyKeyPairMatch(expectedSigner, certPub); err != nil {
			return false, err
		}
		matched = true
	}
	return matched, nil
}

func checkValidityWindow(cert *x509.Certificate, atTime time.Time) error {
	if !cert.NotBefore.Before(cert.NotAfter) {
		return pkierrors.Wrap("check_validity", pkierrors.ErrInvalidCertificate, "certificate NotBefore must precede NotAfter")
	}
	if atTime.Before(cert.NotBefore.UTC()) {
		return pkierrors.Wrap("check_validity", pkierrors.ErrCertificateNotYetValid, fmt.Sprintf("certificate not valid until %s", cert.NotBefore.UTC().Format(time.RFC3339)))
	}
	if atTime.After(cert.NotAfter.UTC()) {
		return pkierrors.Wrap("check_validity", pkierrors.ErrCertificateExpired, fmt.Sprintf("certificate expired at %s", cert.NotAfter.UTC().Format(time.RFC3339)))
	}
	return nil
}

func (v *CertificateVerifier) auditVerify(ctx context.Context, action, resourceID string, alg pqcmldsa.Algorithm, outcome string, err error) error {
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	ev := audit.NewEvent(
		action,
		"certificate-verifier",
		"verification",
		"certificate",
		resourceID,
		"",
		string(alg),
		outcome,
		reason,
		nil,
	)
	return v.auditor.Log(ctx, ev)
}

func extKeyUsageName(eku x509.ExtKeyUsage) string {
	if names := formatExtKeyUsageNames([]x509.ExtKeyUsage{eku}); len(names) == 1 {
		return names[0]
	}
	return fmt.Sprintf("EKU(%d)", eku)
}
