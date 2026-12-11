package certificate

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"pqcpki/internal/audit"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/keystore"
)

const pemTypeCertificate = "CERTIFICATE"

type subjectPublicKeyInfo struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// IssueCertificateRequest specifies inputs for CertificateService.CreateCertificate.
type IssueCertificateRequest struct {
	CertificateID    string
	IssuerID         string
	Profile          CertificateProfile
	Subject          pkix.Name
	SubjectPublicKey crypto.PublicKey
	SubjectKeyID     string
	IssuerKeyRef     keystore.KeyReference
	IssuerCert       *x509.Certificate
	NotBefore        time.Time
	DNSNames         []string
	IPAddresses      []net.IP
	URIs             []*url.URL
	AuthorizedBy     string
	BackupMetadata   *BackupMetadata
	// Revocation and AIA pointers embedded in the issued certificate (RFC 5280
	// CRL Distribution Points, RFC 5280/6960 Authority Information Access).
	CRLDistributionPoints []string
	OCSPServers           []string
	IssuingCertificateURL []string
	// ExtraExtensions are additional, already-validated extensions (for
	// example id-pkix-ocsp-nocheck on delegated OCSP responder certificates).
	ExtraExtensions []pkix.Extension
}

// IssuedCertificate holds the resulting X.509 certificate, PEM encoding, and canonical metadata record.
type IssuedCertificate struct {
	Certificate *x509.Certificate
	DER         []byte
	PEM         []byte
	Record      CertificateRecord
}

// CertificateService is the single canonical X.509 certificate creation engine
// shared across Root CA self-signing, Intermediate CA signing, and Leaf issuance.
type CertificateService struct {
	km      *keystore.KeyManager
	serials *SerialNumberManager
	auditor audit.Logger
}

// NewCertificateService constructs the canonical CertificateService.
func NewCertificateService(km *keystore.KeyManager, serials *SerialNumberManager, auditor audit.Logger) (*CertificateService, error) {
	if km == nil {
		return nil, pkierrors.Wrap("new_certificate_service", pkierrors.ErrInvalidInput, "key manager must not be nil")
	}
	if serials == nil {
		return nil, pkierrors.Wrap("new_certificate_service", pkierrors.ErrInvalidInput, "serial number manager must not be nil")
	}
	if auditor == nil {
		auditor = audit.NopLogger{}
	}
	return &CertificateService{
		km:      km,
		serials: serials,
		auditor: auditor,
	}, nil
}

// CreateCertificate validates policy/algorithm compatibility, allocates a persistent
// RFC 5280 serial number, signs via x509.CreateCertificate, and emits an audit event.
func (s *CertificateService) CreateCertificate(ctx context.Context, req IssueCertificateRequest) (*IssuedCertificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := filesystem.ValidateIdentifier(req.CertificateID); err != nil {
		return nil, err
	}
	if err := req.Profile.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Subject.CommonName) == "" {
		return nil, pkierrors.Wrap("create_certificate", pkierrors.ErrInvalidInput, "subject common name must not be empty")
	}

	subjectAlg, err := pqcmldsa.AlgorithmFromPublicKey(req.SubjectPublicKey)
	if err != nil {
		_ = s.auditIssue(ctx, req, "", "", audit.OutcomeFailure, err)
		return nil, err
	}

	issuerSigner, err := s.km.GetSigner(ctx, req.IssuerKeyRef)
	if err != nil {
		_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}

	issuerAlg, err := pqcmldsa.AlgorithmFromSigner(issuerSigner)
	if err != nil {
		_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}

	if err := req.Profile.ValidateCompatibility(subjectAlg, issuerAlg); err != nil {
		_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}

	x509SigAlg, err := issuerAlg.X509SignatureAlgorithm()
	if err != nil {
		_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}

	if err := validateRoleAndParent(&req, issuerSigner); err != nil {
		_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}
	if err := validateSANPolicy(req); err != nil {
		_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}

	notBefore := req.NotBefore.UTC()
	if notBefore.IsZero() {
		notBefore = time.Now().UTC()
	}
	notAfter := notBefore.Add(req.Profile.Validity).UTC()

	if req.IssuerCert != nil {
		if err := checkValidityWindow(req.IssuerCert, notBefore); err != nil {
			_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeDenied, err)
			return nil, err
		}
		if notBefore.Before(req.IssuerCert.NotBefore.UTC()) {
			err := pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, "certificate NotBefore precedes issuer NotBefore")
			_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeDenied, err)
			return nil, err
		}
		if notAfter.After(req.IssuerCert.NotAfter.UTC()) {
			err := pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, "certificate validity exceeds issuer certificate expiration")
			_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeDenied, err)
			return nil, err
		}
	}

	spkiDER, err := pqcmldsa.MarshalPublicKeyPKIXDER(req.SubjectPublicKey)
	if err != nil {
		_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}
	ski, err := computeSubjectKeyIDFromSPKI(spkiDER)
	if err != nil {
		_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}
	pubFP := pqcmldsa.FingerprintFromPKIXDER(spkiDER)

	issuerID := req.IssuerID
	if issuerID == "" {
		issuerID = req.IssuerKeyRef.KeyID
	}
	if issuerID == "" {
		issuerID = req.CertificateID
	}
	serial, err := s.serials.Allocate(ctx, issuerID, req.Profile.Name)
	if err != nil {
		_ = s.auditIssue(ctx, req, "", subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}
	serialHex := FormatSerialHex(serial)

	template := &x509.Certificate{
		Version:               3,
		SerialNumber:          serial,
		Subject:               req.Subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              req.Profile.KeyUsage,
		ExtKeyUsage:           append([]x509.ExtKeyUsage(nil), req.Profile.ExtKeyUsage...),
		BasicConstraintsValid: req.Profile.BasicConstraintsValid,
		IsCA:                  req.Profile.IsCA,
		MaxPathLen:            req.Profile.MaxPathLen,
		MaxPathLenZero:        req.Profile.MaxPathLenZero,
		SubjectKeyId:          ski,
		SignatureAlgorithm:    x509SigAlg,
		DNSNames:              append([]string(nil), req.DNSNames...),
		IPAddresses:           append([]net.IP(nil), req.IPAddresses...),
		URIs:                  append([]*url.URL(nil), req.URIs...),
		CRLDistributionPoints: append([]string(nil), req.CRLDistributionPoints...),
		OCSPServer:            append([]string(nil), req.OCSPServers...),
		IssuingCertificateURL: append([]string(nil), req.IssuingCertificateURL...),
		ExtraExtensions:       append([]pkix.Extension(nil), req.ExtraExtensions...),
	}
	if req.Profile.OCSPNoCheck {
		template.ExtraExtensions = append(template.ExtraExtensions, OCSPNoCheckExtension())
	}
	if req.Profile.Role == RoleRoot && (len(template.CRLDistributionPoints) > 0 || len(template.OCSPServer) > 0) {
		err := pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, "self-signed Root CA certificates must not carry CRL or OCSP pointers")
		_ = s.auditIssue(ctx, req, serialHex, subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}
	for _, raw := range append(append(append([]string(nil), req.CRLDistributionPoints...), req.OCSPServers...), req.IssuingCertificateURL...) {
		if err := validateRevocationURL(raw); err != nil {
			_ = s.auditIssue(ctx, req, serialHex, subjectAlg, audit.OutcomeDenied, err)
			return nil, err
		}
	}

	if err := applyNameConstraints(template, req.Profile); err != nil {
		_ = s.auditIssue(ctx, req, serialHex, subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}

	var parent *x509.Certificate
	if req.Profile.Role == RoleRoot {
		template.Issuer = req.Subject
		template.AuthorityKeyId = ski
		parent = template
	} else {
		parent = req.IssuerCert
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, req.SubjectPublicKey, issuerSigner)
	if err != nil {
		wrapped := pkierrors.Wrap("create_certificate", err, "x509.CreateCertificate failed")
		_ = s.auditIssue(ctx, req, serialHex, subjectAlg, audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}

	parsedCert, err := x509.ParseCertificate(der)
	if err != nil {
		wrapped := pkierrors.Wrap("create_certificate", errors.Join(pkierrors.ErrInvalidCertificate, err), "failed to parse generated certificate")
		_ = s.auditIssue(ctx, req, serialHex, subjectAlg, audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}

	pemBytes := EncodeCertificatePEM(der)
	keyID := req.SubjectKeyID
	if keyID == "" {
		keyID = req.IssuerKeyRef.KeyID
	}

	record := BuildCertificateRecord(
		parsedCert,
		req.CertificateID,
		req.Profile.Role,
		keyID,
		subjectAlg,
		issuerAlg,
		pubFP,
		req.Profile.Name,
		req.AuthorizedBy,
		s.km.ProviderBackend(),
		req.BackupMetadata,
	)

	if err := s.auditIssue(ctx, req, serialHex, subjectAlg, audit.OutcomeSuccess, nil); err != nil {
		return nil, err
	}

	return &IssuedCertificate{
		Certificate: parsedCert,
		DER:         der,
		PEM:         pemBytes,
		Record:      record,
	}, nil
}

func validateRoleAndParent(req *IssueCertificateRequest, issuerSigner crypto.Signer) error {
	if req.Profile.Role == RoleRoot {
		if req.IssuerCert != nil {
			return pkierrors.Wrap("create_certificate", pkierrors.ErrInvalidInput, "Root CA self-signed issuance must not specify a separate IssuerCert")
		}
		return pqcmldsa.VerifyKeyPairMatch(issuerSigner, req.SubjectPublicKey)
	}
	if req.IssuerCert == nil {
		return pkierrors.Wrap("create_certificate", pkierrors.ErrInvalidInput, "non-Root certificate issuance requires an IssuerCert")
	}
	if !req.IssuerCert.BasicConstraintsValid || !req.IssuerCert.IsCA {
		return pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, "issuer certificate is not a valid CA")
	}
	if req.IssuerCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, "issuer certificate lacks KeyUsageCertSign")
	}
	if req.Profile.IsCA {
		if req.IssuerCert.MaxPathLen == 0 && req.IssuerCert.MaxPathLenZero {
			return pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, "issuer CA path length 0 prohibits issuing subordinate CA certificates")
		}
		if req.IssuerCert.MaxPathLen > 0 && (req.Profile.MaxPathLen < 0 || req.Profile.MaxPathLen >= req.IssuerCert.MaxPathLen) {
			return pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, "requested child CA path length exceeds issuer path length constraint")
		}
	}
	return pqcmldsa.VerifyKeyPairMatch(issuerSigner, req.IssuerCert.PublicKey)
}

func validateSANPolicy(req IssueCertificateRequest) error {
	if len(req.DNSNames) > 0 && !req.Profile.AllowDNSNames {
		return pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, fmt.Sprintf("profile %q does not permit DNS SANs", req.Profile.Name))
	}
	if len(req.IPAddresses) > 0 && !req.Profile.AllowIPAddresses {
		return pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, fmt.Sprintf("profile %q does not permit IP SANs", req.Profile.Name))
	}
	if len(req.URIs) > 0 && !req.Profile.AllowURIs {
		return pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, fmt.Sprintf("profile %q does not permit URI SANs", req.Profile.Name))
	}
	if req.Profile.RequireSAN && len(req.DNSNames) == 0 && len(req.IPAddresses) == 0 && len(req.URIs) == 0 {
		return pkierrors.Wrap("create_certificate", pkierrors.ErrPolicyViolation, fmt.Sprintf("profile %q requires at least one Subject Alternative Name", req.Profile.Name))
	}
	return nil
}

func applyNameConstraints(template *x509.Certificate, profile CertificateProfile) error {
	if len(profile.PermittedDNSDomains) == 0 && len(profile.ExcludedDNSDomains) == 0 && len(profile.PermittedIPRanges) == 0 {
		return nil
	}
	template.PermittedDNSDomainsCritical = true
	template.PermittedDNSDomains = append([]string(nil), profile.PermittedDNSDomains...)
	template.ExcludedDNSDomains = append([]string(nil), profile.ExcludedDNSDomains...)
	for _, cidr := range profile.PermittedIPRanges {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return pkierrors.Wrap("apply_name_constraints", pkierrors.ErrInvalidProfile, fmt.Sprintf("invalid permitted IP CIDR %q", cidr))
		}
		template.PermittedIPRanges = append(template.PermittedIPRanges, ipNet)
	}
	return nil
}

func (s *CertificateService) auditIssue(ctx context.Context, req IssueCertificateRequest, serialHex string, subjectAlg pqcmldsa.Algorithm, outcome string, err error) error {
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	meta := map[string]string{
		"profile": req.Profile.Name,
	}
	if serialHex != "" {
		meta["serial_number"] = serialHex
	}
	if req.AuthorizedBy != "" {
		meta["authorized_by"] = req.AuthorizedBy
	}
	actor := "certificate-service"
	if req.AuthorizedBy != "" {
		actor = req.AuthorizedBy
	}
	ev := audit.NewEvent(
		"certificate.issue",
		actor,
		string(req.Profile.Role),
		"certificate",
		req.CertificateID,
		s.km.ProviderBackend(),
		string(subjectAlg),
		outcome,
		reason,
		meta,
	)
	return s.auditor.Log(ctx, ev)
}

// ComputeSubjectKeyID computes the RFC 7093 Method 1 SubjectKeyId (leftmost 160
// bits of SHA-256 of SubjectPublicKeyInfo's subjectPublicKey BIT STRING bytes).
func ComputeSubjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	spkiDER, err := pqcmldsa.MarshalPublicKeyPKIXDER(pub)
	if err != nil {
		return nil, err
	}
	return computeSubjectKeyIDFromSPKI(spkiDER)
}

func computeSubjectKeyIDFromSPKI(spkiDER []byte) ([]byte, error) {
	var spki subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(spkiDER, &spki); err != nil {
		return nil, pkierrors.Wrap("compute_ski", err, "failed to parse SPKI for SKI computation")
	}
	sum := sha256.Sum256(spki.SubjectPublicKey.Bytes)
	return sum[:20], nil
}

// EncodeCertificatePEM encodes X.509 DER bytes as a CERTIFICATE PEM block.
func EncodeCertificatePEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeCertificate,
		Bytes: der,
	})
}

// ParseCertificatePEM decodes a single CERTIFICATE PEM block and parses it as an X.509 certificate.
func ParseCertificatePEM(pemData []byte) (*x509.Certificate, error) {
	der, err := pqcmldsa.DecodeSinglePEM(pemData, pemTypeCertificate)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, pkierrors.Wrap("parse_certificate", errors.Join(pkierrors.ErrInvalidCertificate, err), "failed to parse X.509 certificate")
	}
	return cert, nil
}

// CertificateFingerprintSHA256 returns the lowercase hex SHA-256 digest of cert.Raw.
func CertificateFingerprintSHA256(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// validateRevocationURL accepts only absolute http(s) URLs (RFC 5280 §4.2.1.13
// and RFC 6960 §A.1 pointers are fetched over plain HTTP by relying parties).
func validateRevocationURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return pkierrors.Wrap("create_certificate", pkierrors.ErrInvalidInput, fmt.Sprintf("invalid CRL/OCSP/AIA URL %q (absolute http(s) URL without credentials required)", raw))
	}
	return nil
}
