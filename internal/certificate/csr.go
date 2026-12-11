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
	"pqcpki/internal/keystore"
)

const pemTypeCSR = "CERTIFICATE REQUEST"

var (
	oidExtKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
)

type basicConstraintsASN1 struct {
	IsCA       bool `asn1:"optional"`
	MaxPathLen int  `asn1:"optional,default:-1"`
}

// IdentityAuthorizer authorizes CSR subjects and identities against CA policy.
type IdentityAuthorizer interface {
	AuthorizeCSR(ctx context.Context, csr *x509.CertificateRequest, profile CertificateProfile) error
}

// CSRCreateRequest specifies inputs for CSRManager.CreateCSR.
type CSRCreateRequest struct {
	KeyRef      keystore.KeyReference
	Role        Role
	Subject     pkix.Name
	DNSNames    []string
	IPAddresses []net.IP
	URIs        []*url.URL
}

// CreatedCSR captures the resulting X.509 Certificate Signing Request and non-secret metadata.
type CreatedCSR struct {
	CSR                  *x509.CertificateRequest
	DER                  []byte
	PEM                  []byte
	Algorithm            pqcmldsa.Algorithm
	PublicKeyFingerprint string
	CSRFingerprint       string
	CreatedAt            time.Time
}

// CSRManager is the single canonical Certificate Signing Request generator
// shared by Intermediate CA and Leaf enrollment workflows.
type CSRManager struct {
	km      *keystore.KeyManager
	auditor audit.Logger
}

// NewCSRManager constructs the canonical CSRManager.
func NewCSRManager(km *keystore.KeyManager, auditor audit.Logger) (*CSRManager, error) {
	if km == nil {
		return nil, pkierrors.Wrap("new_csr_manager", pkierrors.ErrInvalidInput, "key manager must not be nil")
	}
	if auditor == nil {
		auditor = audit.NopLogger{}
	}
	return &CSRManager{km: km, auditor: auditor}, nil
}

// CreateCSR generates an ML-DSA signed X.509 Certificate Signing Request using
// an opaque crypto.Signer from KeyManager without ever exporting private keys.
func (m *CSRManager) CreateCSR(ctx context.Context, req CSRCreateRequest) (*CreatedCSR, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Subject.CommonName) == "" {
		return nil, pkierrors.Wrap("create_csr", pkierrors.ErrInvalidInput, "CSR subject common name must not be empty")
	}

	signer, err := m.km.GetSigner(ctx, req.KeyRef)
	if err != nil {
		_ = m.auditCSR(ctx, "csr.create", req.Role, req.KeyRef.KeyID, "", audit.OutcomeFailure, err)
		return nil, err
	}
	alg, err := pqcmldsa.AlgorithmFromSigner(signer)
	if err != nil {
		_ = m.auditCSR(ctx, "csr.create", req.Role, req.KeyRef.KeyID, "", audit.OutcomeFailure, err)
		return nil, err
	}
	x509SigAlg, err := alg.X509SignatureAlgorithm()
	if err != nil {
		_ = m.auditCSR(ctx, "csr.create", req.Role, req.KeyRef.KeyID, alg, audit.OutcomeFailure, err)
		return nil, err
	}

	tpl := &x509.CertificateRequest{
		Subject:            req.Subject,
		SignatureAlgorithm: x509SigAlg,
		DNSNames:           append([]string(nil), req.DNSNames...),
		IPAddresses:        append([]net.IP(nil), req.IPAddresses...),
		URIs:               append([]*url.URL(nil), req.URIs...),
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, signer)
	if err != nil {
		wrapped := pkierrors.Wrap("create_csr", err, "x509.CreateCertificateRequest failed")
		_ = m.auditCSR(ctx, "csr.create", req.Role, req.KeyRef.KeyID, alg, audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		wrapped := pkierrors.Wrap("create_csr", errors.Join(pkierrors.ErrInvalidCSR, err), "failed to parse generated CSR")
		_ = m.auditCSR(ctx, "csr.create", req.Role, req.KeyRef.KeyID, alg, audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}
	if err := csr.CheckSignature(); err != nil {
		wrapped := pkierrors.Wrap("create_csr", errors.Join(pkierrors.ErrSignatureInvalid, err), "generated CSR signature verification failed")
		_ = m.auditCSR(ctx, "csr.create", req.Role, req.KeyRef.KeyID, alg, audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}

	pubFP, err := pqcmldsa.PublicKeyFingerprintSHA256(csr.PublicKey)
	if err != nil {
		return nil, err
	}

	if err := m.auditCSR(ctx, "csr.create", req.Role, req.KeyRef.KeyID, alg, audit.OutcomeSuccess, nil); err != nil {
		return nil, err
	}

	return &CreatedCSR{
		CSR:                  csr,
		DER:                  der,
		PEM:                  EncodeCSRPEM(der),
		Algorithm:            alg,
		PublicKeyFingerprint: pubFP,
		CSRFingerprint:       CSRFingerprintSHA256(csr),
		CreatedAt:            time.Now().UTC(),
	}, nil
}

func (m *CSRManager) auditCSR(ctx context.Context, action string, role Role, keyID string, alg pqcmldsa.Algorithm, outcome string, err error) error {
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	ev := audit.NewEvent(
		action,
		"csr-manager",
		string(role),
		"csr",
		keyID,
		m.km.ProviderBackend(),
		string(alg),
		outcome,
		reason,
		nil,
	)
	return m.auditor.Log(ctx, ev)
}

// CSRValidationRequest specifies inputs for CSRValidator.Validate.
type CSRValidationRequest struct {
	CSRPEM     []byte
	CSR        *x509.CertificateRequest
	Profile    CertificateProfile
	Authorizer IdentityAuthorizer
}

// CSRValidationResult captures validated CSR attributes without trusting CSR extensions.
type CSRValidationResult struct {
	CSR                   *x509.CertificateRequest
	Subject               pkix.Name
	SubjectPublicKey      crypto.PublicKey
	SubjectKeyAlgorithm   pqcmldsa.Algorithm
	CSRSignatureAlgorithm pqcmldsa.Algorithm
	PublicKeyFingerprint  string
	CSRFingerprint        string
	RequestedExtensions   []string
	RequestedCAPrivileges bool
	ValidatedAt           time.Time
}

// CSRValidator is the single canonical CSR validation engine shared by
// Root CA Intermediate signing and Intermediate CA Leaf issuance.
type CSRValidator struct {
	auditor audit.Logger
}

// NewCSRValidator constructs the canonical CSRValidator.
func NewCSRValidator(auditor audit.Logger) *CSRValidator {
	if auditor == nil {
		auditor = audit.NopLogger{}
	}
	return &CSRValidator{auditor: auditor}
}

// Validate parses (if needed), checks signature integrity, verifies ML-DSA key
// and signature algorithm consistency, inspects requested extensions and CA
// privileges, and applies profile/identity authorization policies.
func (v *CSRValidator) Validate(ctx context.Context, req CSRValidationRequest) (*CSRValidationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := req.Profile.Validate(); err != nil {
		return nil, err
	}

	csr := req.CSR
	if csr == nil {
		if len(req.CSRPEM) == 0 {
			err := pkierrors.Wrap("validate_csr", pkierrors.ErrInvalidCSR, "empty CSR input")
			_ = v.auditValidate(ctx, req.Profile.Role, "", "", audit.OutcomeFailure, err)
			return nil, err
		}
		var err error
		csr, err = ParseCSRPEM(req.CSRPEM)
		if err != nil {
			_ = v.auditValidate(ctx, req.Profile.Role, "", "", audit.OutcomeFailure, err)
			return nil, err
		}
	}

	subjectID := csr.Subject.CommonName
	if err := csr.CheckSignature(); err != nil {
		wrapped := pkierrors.Wrap("validate_csr", errors.Join(pkierrors.ErrInvalidCSR, pkierrors.ErrSignatureInvalid, err), "CSR signature verification failed")
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, "", audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}

	subjectAlg, err := pqcmldsa.AlgorithmFromPublicKey(csr.PublicKey)
	if err != nil {
		wrapped := pkierrors.Wrap("validate_csr", errors.Join(pkierrors.ErrInvalidCSR, err), "CSR public key must be ML-DSA")
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, "", audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}

	sigAlg, err := pqcmldsa.AlgorithmFromSignatureAlgorithm(csr.SignatureAlgorithm)
	if err != nil {
		wrapped := pkierrors.Wrap("validate_csr", errors.Join(pkierrors.ErrInvalidCSR, err), "CSR signature algorithm must be ML-DSA")
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeFailure, wrapped)
		return nil, wrapped
	}

	if subjectAlg != sigAlg {
		err := pkierrors.Wrap("validate_csr", pkierrors.ErrInvalidCSR, fmt.Sprintf("CSR signature algorithm %s does not match requester public key algorithm %s", sigAlg, subjectAlg))
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}

	if !containsAlgorithm(req.Profile.SubjectKeyAlgorithms, subjectAlg) {
		err := pkierrors.Wrap("validate_csr", pkierrors.ErrPolicyViolation, fmt.Sprintf("CSR key algorithm %s is not permitted by profile %q", subjectAlg, req.Profile.Name))
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}

	if strings.TrimSpace(csr.Subject.CommonName) == "" {
		err := pkierrors.Wrap("validate_csr", pkierrors.ErrInvalidCSR, "CSR subject CommonName must not be empty")
		_ = v.auditValidate(ctx, req.Profile.Role, "", subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}
	if req.Profile.Role == RoleIntermediate && len(csr.Subject.Organization) == 0 {
		err := pkierrors.Wrap("validate_csr", pkierrors.ErrInvalidCSR, "Intermediate CA CSR must specify an Organization")
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeFailure, err)
		return nil, err
	}

	if len(csr.DNSNames) > 0 && !req.Profile.AllowDNSNames {
		err := pkierrors.Wrap("validate_csr", pkierrors.ErrUnauthorizedExtension, fmt.Sprintf("profile %q does not allow DNS SANs in CSR", req.Profile.Name))
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}
	if len(csr.IPAddresses) > 0 && !req.Profile.AllowIPAddresses {
		err := pkierrors.Wrap("validate_csr", pkierrors.ErrUnauthorizedExtension, fmt.Sprintf("profile %q does not allow IP SANs in CSR", req.Profile.Name))
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}
	if len(csr.URIs) > 0 && !req.Profile.AllowURIs {
		err := pkierrors.Wrap("validate_csr", pkierrors.ErrUnauthorizedExtension, fmt.Sprintf("profile %q does not allow URI SANs in CSR", req.Profile.Name))
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}
	if req.Profile.RequireSAN && len(csr.DNSNames) == 0 && len(csr.IPAddresses) == 0 && len(csr.URIs) == 0 {
		err := pkierrors.Wrap("validate_csr", pkierrors.ErrPolicyViolation, fmt.Sprintf("profile %q requires at least one Subject Alternative Name", req.Profile.Name))
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}

	extOIDs, requestedCA, err := validateRequestedExtensions(csr, req.Profile)
	if err != nil {
		_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeDenied, err)
		return nil, err
	}

	if req.Authorizer != nil {
		if err := req.Authorizer.AuthorizeCSR(ctx, csr, req.Profile); err != nil {
			wrapped := pkierrors.Wrap("validate_csr", errors.Join(pkierrors.ErrUnauthorizedIdentity, err), "CSR rejected by identity authorizer")
			_ = v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeDenied, wrapped)
			return nil, wrapped
		}
	}

	pubFP, err := pqcmldsa.PublicKeyFingerprintSHA256(csr.PublicKey)
	if err != nil {
		return nil, err
	}

	if err := v.auditValidate(ctx, req.Profile.Role, subjectID, subjectAlg, audit.OutcomeSuccess, nil); err != nil {
		return nil, err
	}

	return &CSRValidationResult{
		CSR:                   csr,
		Subject:               csr.Subject,
		SubjectPublicKey:      csr.PublicKey,
		SubjectKeyAlgorithm:   subjectAlg,
		CSRSignatureAlgorithm: sigAlg,
		PublicKeyFingerprint:  pubFP,
		CSRFingerprint:        CSRFingerprintSHA256(csr),
		RequestedExtensions:   extOIDs,
		RequestedCAPrivileges: requestedCA,
		ValidatedAt:           time.Now().UTC(),
	}, nil
}

func validateRequestedExtensions(csr *x509.CertificateRequest, profile CertificateProfile) ([]string, bool, error) {
	allExts := make([]pkix.Extension, 0, len(csr.Extensions)+len(csr.ExtraExtensions))
	allExts = append(allExts, csr.Extensions...)
	allExts = append(allExts, csr.ExtraExtensions...)

	var oids []string
	requestedCA := false
	for _, ext := range allExts {
		oids = append(oids, ext.Id.String())
		switch {
		case ext.Id.Equal(oidExtSubjectAltName):
			if !profile.AllowDNSNames && !profile.AllowIPAddresses && !profile.AllowURIs {
				return oids, requestedCA, pkierrors.Wrap("validate_csr_ext", pkierrors.ErrUnauthorizedExtension, fmt.Sprintf("SAN extension not permitted by profile %q", profile.Name))
			}
		case ext.Id.Equal(oidExtBasicConstraints):
			var bc basicConstraintsASN1
			rest, err := asn1.Unmarshal(ext.Value, &bc)
			if err != nil || len(rest) > 0 {
				return oids, requestedCA, pkierrors.Wrap("validate_csr_ext", pkierrors.ErrInvalidCSR, "malformed BasicConstraints extension in CSR")
			}
			if bc.IsCA {
				requestedCA = true
			}
			if !profile.IsCA && bc.IsCA {
				return oids, requestedCA, pkierrors.Wrap("validate_csr_ext", pkierrors.ErrUnauthorizedExtension, "non-CA CSR cannot request BasicConstraints CA=true")
			}
			if profile.IsCA && bc.IsCA && profile.MaxPathLenZero && bc.MaxPathLen != 0 {
				return oids, requestedCA, pkierrors.Wrap("validate_csr_ext", pkierrors.ErrPolicyViolation, fmt.Sprintf("CSR requested unauthorized CA pathLen=%d (policy enforces pathLen=0)", bc.MaxPathLen))
			}
		case ext.Id.Equal(oidExtKeyUsage):
			var kuBits asn1.BitString
			rest, err := asn1.Unmarshal(ext.Value, &kuBits)
			if err != nil || len(rest) > 0 {
				return oids, requestedCA, pkierrors.Wrap("validate_csr_ext", pkierrors.ErrInvalidCSR, "malformed KeyUsage extension in CSR")
			}
			requestedKU := parseKeyUsageBits(kuBits)
			if (requestedKU & ^profile.KeyUsage) != 0 {
				return oids, requestedCA, pkierrors.Wrap("validate_csr_ext", pkierrors.ErrUnauthorizedExtension, fmt.Sprintf("CSR requested KeyUsage flags not allowed by profile %q", profile.Name))
			}
		default:
			return oids, requestedCA, pkierrors.Wrap("validate_csr_ext", pkierrors.ErrUnauthorizedExtension, fmt.Sprintf("unsupported or unauthorized CSR extension OID %s", ext.Id.String()))
		}
	}
	return oids, requestedCA, nil
}

func parseKeyUsageBits(bs asn1.BitString) x509.KeyUsage {
	var ku x509.KeyUsage
	for i := 0; i < 9; i++ {
		if bs.At(i) != 0 {
			ku |= 1 << uint(i)
		}
	}
	return ku
}

func (v *CSRValidator) auditValidate(ctx context.Context, role Role, subjectID string, alg pqcmldsa.Algorithm, outcome string, err error) error {
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	ev := audit.NewEvent(
		"csr.validate",
		"csr-validator",
		string(role),
		"csr",
		subjectID,
		"",
		string(alg),
		outcome,
		reason,
		nil,
	)
	return v.auditor.Log(ctx, ev)
}

// EncodeCSRPEM encodes X.509 CSR DER bytes as a CERTIFICATE REQUEST PEM block.
func EncodeCSRPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeCSR,
		Bytes: der,
	})
}

// ParseCSRPEM decodes a single CERTIFICATE REQUEST PEM block and parses it.
func ParseCSRPEM(pemData []byte) (*x509.CertificateRequest, error) {
	der, err := pqcmldsa.DecodeSinglePEM(pemData, pemTypeCSR)
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, pkierrors.Wrap("parse_csr", errors.Join(pkierrors.ErrInvalidCSR, err), "failed to parse X.509 CSR")
	}
	return csr, nil
}

// CSRFingerprintSHA256 computes the lowercase hex SHA-256 digest of csr.Raw.
func CSRFingerprintSHA256(csr *x509.CertificateRequest) string {
	if csr == nil || len(csr.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(csr.Raw)
	return hex.EncodeToString(sum[:])
}

// EnrollmentPolicy is a fail-closed IdentityAuthorizer that validates requested
// Subject Alternative Names and CommonNames against approved enterprise allowlists.
type EnrollmentPolicy struct {
	AllowedDNSDomains  []string
	AllowedIPCIDRs     []string
	AllowedURIPrefixes []string
	AllowedCommonNames []string
}

// DefaultEnterpriseEnrollmentPolicy returns an explicit private-enterprise
// policy approving only *.intellidiode.local, RFC1918/loopback IPs, and
// intellidiode workload URIs; arbitrary public/unlisted SANs are rejected.
func DefaultEnterpriseEnrollmentPolicy() EnrollmentPolicy {
	return EnrollmentPolicy{
		AllowedDNSDomains:  []string{".intellidiode.local", "intellidiode.local"},
		AllowedIPCIDRs:     []string{"192.168.0.0/16", "10.0.0.0/8", "127.0.0.0/8", "::1/128"},
		AllowedURIPrefixes: []string{"spiffe://intellidiode.local/", "urn:intellidiode:"},
	}
}

// AuthorizeCSR implements IdentityAuthorizer by failing closed if any requested
// DNS, IP, URI, or CommonName falls outside approved enrollment policy rules.
//
// The CommonName is always bound to policy: it must either match an explicit
// AllowedCommonNames rule or be identical to one of the CSR's own (separately
// authorized) SAN values. A CSR with no SANs and no CN rule is rejected, so a
// requester cannot obtain e.g. CN=administrator by omitting SANs.
func (p EnrollmentPolicy) AuthorizeCSR(ctx context.Context, csr *x509.CertificateRequest, profile CertificateProfile) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if csr == nil {
		return pkierrors.Wrap("authorize_csr", pkierrors.ErrInvalidCSR, "CSR must not be nil")
	}

	for _, dns := range csr.DNSNames {
		if !matchesDNSRule(dns, p.AllowedDNSDomains) {
			return fmt.Errorf("DNS SAN %q not authorized by enrollment policy", dns)
		}
	}

	parsedCIDRs, err := parseAllowedCIDRs(p.AllowedIPCIDRs)
	if err != nil {
		return err
	}
	for _, ip := range csr.IPAddresses {
		if !ipAllowed(ip, parsedCIDRs) {
			return fmt.Errorf("IP SAN %s not authorized by enrollment policy", ip.String())
		}
	}

	for _, u := range csr.URIs {
		if u == nil || !uriAllowed(u.String(), p.AllowedURIPrefixes) {
			return fmt.Errorf("URI SAN %q not authorized by enrollment policy", u)
		}
	}

	if len(csr.EmailAddresses) > 0 {
		return fmt.Errorf("email SANs are not authorized by enrollment policy")
	}

	cn := strings.TrimSpace(csr.Subject.CommonName)
	if cn == "" {
		return fmt.Errorf("common name must not be empty")
	}
	if len(p.AllowedCommonNames) > 0 {
		if !matchesDNSRule(cn, p.AllowedCommonNames) {
			return fmt.Errorf("common name %q not permitted by enrollment policy", cn)
		}
	} else if !commonNameMatchesSAN(cn, csr) {
		return fmt.Errorf("common name %q must equal one of the CSR's authorized SAN values (or be allowed by an explicit common-name rule)", cn)
	}

	_ = profile
	return nil
}

func commonNameMatchesSAN(cn string, csr *x509.CertificateRequest) bool {
	normalized := strings.TrimSuffix(strings.ToLower(cn), ".")
	for _, dns := range csr.DNSNames {
		if strings.TrimSuffix(strings.ToLower(dns), ".") == normalized {
			return true
		}
	}
	if ip := net.ParseIP(cn); ip != nil {
		for _, sanIP := range csr.IPAddresses {
			if sanIP.Equal(ip) {
				return true
			}
		}
	}
	for _, u := range csr.URIs {
		if u != nil && u.String() == cn {
			return true
		}
	}
	return false
}

// IntermediateEnrollmentPolicy is a fail-closed IdentityAuthorizer for
// Intermediate CA CSRs presented to the Root CA. The CSR's Organization must be
// in AllowedOrganizations, its CommonName must match AllowedCommonNames when
// that list is non-empty, and Subject Alternative Names are never permitted.
type IntermediateEnrollmentPolicy struct {
	AllowedOrganizations []string
	AllowedCommonNames   []string
}

// AuthorizeCSR implements IdentityAuthorizer.
func (p IntermediateEnrollmentPolicy) AuthorizeCSR(ctx context.Context, csr *x509.CertificateRequest, profile CertificateProfile) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if csr == nil {
		return pkierrors.Wrap("authorize_intermediate_csr", pkierrors.ErrInvalidCSR, "CSR must not be nil")
	}
	if profile.Role != RoleIntermediate {
		return fmt.Errorf("intermediate enrollment policy applied to %q profile", profile.Role)
	}
	if len(p.AllowedOrganizations) == 0 {
		return fmt.Errorf("intermediate enrollment policy has no allowed organizations (fail-closed)")
	}
	if len(csr.Subject.Organization) != 1 || !containsFold(p.AllowedOrganizations, csr.Subject.Organization[0]) {
		return fmt.Errorf("intermediate CSR organization %q is not authorized", strings.Join(csr.Subject.Organization, ","))
	}
	if len(p.AllowedCommonNames) > 0 && !containsFold(p.AllowedCommonNames, csr.Subject.CommonName) {
		return fmt.Errorf("intermediate CSR common name %q is not authorized", csr.Subject.CommonName)
	}
	if len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.URIs)+len(csr.EmailAddresses) > 0 {
		return fmt.Errorf("intermediate CSR must not request Subject Alternative Names")
	}
	return nil
}

func containsFold(list []string, target string) bool {
	target = strings.TrimSpace(target)
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}

func matchesDNSRule(value string, rules []string) bool {
	if len(rules) == 0 {
		return false
	}
	normalized := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if normalized == "" || strings.Contains(normalized, "*") {
		return false
	}
	for _, rawRule := range rules {
		rule := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawRule)), ".")
		if rule == "" {
			continue
		}
		if strings.HasPrefix(rule, "*.") {
			suffix := rule[1:] // ".domain"
			if strings.HasSuffix(normalized, suffix) && len(normalized) > len(suffix) {
				return true
			}
			continue
		}
		if strings.HasPrefix(rule, ".") {
			if strings.HasSuffix(normalized, rule) && len(normalized) > len(rule) {
				return true
			}
			continue
		}
		if normalized == rule {
			return true
		}
	}
	return false
}

func parseAllowedCIDRs(cidrs []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if !strings.Contains(trimmed, "/") {
			ip := net.ParseIP(trimmed)
			if ip == nil {
				return nil, fmt.Errorf("invalid enrollment policy IP %q", raw)
			}
			maskBits := 128
			if ip.To4() != nil {
				maskBits = 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(maskBits, maskBits)})
			continue
		}
		_, ipNet, err := net.ParseCIDR(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid enrollment policy CIDR %q: %w", raw, err)
		}
		out = append(out, ipNet)
	}
	return out, nil
}

func ipAllowed(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil || len(nets) == 0 {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func uriAllowed(raw string, prefixes []string) bool {
	for _, pref := range prefixes {
		if pref != "" && strings.HasPrefix(raw, pref) {
			return true
		}
	}
	return false
}
