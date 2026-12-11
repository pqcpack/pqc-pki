// Package certificate provides the canonical CertificateProfile,
// CertificateRecord, SerialNumberManager, CertificateService, and
// CertificateVerifier shared across Root CA, Intermediate CA, and Leaf endpoints.
package certificate

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
)

// Role identifies the operational tier of a certificate in the 3-tier PKI.
type Role string

const (
	RoleRoot         Role = "root"
	RoleIntermediate Role = "intermediate"
	RoleLeaf         Role = "leaf"

	// DefaultRootValidity is the default Root CA development validity (15 years).
	DefaultRootValidity = 15 * 365 * 24 * time.Hour
	// DefaultIntermediateValidity is the default Intermediate CA development validity (5 years).
	DefaultIntermediateValidity = 5 * 365 * 24 * time.Hour
	// DefaultLeafValidity is the default Leaf certificate development validity (90 days).
	DefaultLeafValidity = 90 * 24 * time.Hour
	// DefaultRootMaxPathLen permits one Intermediate CA tier below the Root CA.
	DefaultRootMaxPathLen = 1

	// Leaf certificate profile identifiers.
	ProfileServer      = "server"
	ProfileClient      = "client"
	ProfileMTLS        = "mtls"
	ProfileIoTDevice   = "iot-device"
	ProfileApplication = "application"
	// ProfileOCSPSigner certifies an RFC 6960 §4.2.2.2 delegated OCSP
	// responder key, so the network-facing responder never holds the CA key.
	ProfileOCSPSigner = "ocsp-signer"

	// DefaultOCSPSignerValidity and MaxOCSPSignerValidity bound delegated
	// responder certificates. They carry id-pkix-ocsp-nocheck, so relying
	// parties never check their revocation; a short lifetime is the control.
	DefaultOCSPSignerValidity = 30 * 24 * time.Hour
	MaxOCSPSignerValidity     = 90 * 24 * time.Hour
)

var oidOCSPNoCheck = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}

// OCSPNoCheckExtension returns the id-pkix-ocsp-nocheck extension (RFC 6960
// §4.2.2.2.1) placed in delegated OCSP responder certificates.
func OCSPNoCheckExtension() pkix.Extension {
	return pkix.Extension{Id: oidOCSPNoCheck, Value: []byte{0x05, 0x00}}
}

// HasOCSPNoCheck reports whether cert carries id-pkix-ocsp-nocheck.
func HasOCSPNoCheck(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidOCSPNoCheck) {
			return true
		}
	}
	return false
}

// SubjectConfig defines configurable X.509 Distinguished Name attributes.
type SubjectConfig struct {
	CommonName         string `json:"common_name"`
	Organization       string `json:"organization,omitempty"`
	OrganizationalUnit string `json:"organizational_unit,omitempty"`
	Country            string `json:"country,omitempty"`
}

// ToPKIXName converts SubjectConfig into a pkix.Name after trimming whitespace.
func (s SubjectConfig) ToPKIXName() (pkix.Name, error) {
	cn := strings.TrimSpace(s.CommonName)
	if cn == "" {
		return pkix.Name{}, pkierrors.Wrap("subject_name", pkierrors.ErrInvalidInput, "common name must not be empty")
	}
	name := pkix.Name{CommonName: cn}
	if org := strings.TrimSpace(s.Organization); org != "" {
		name.Organization = []string{org}
	}
	if ou := strings.TrimSpace(s.OrganizationalUnit); ou != "" {
		name.OrganizationalUnit = []string{ou}
	}
	if country := strings.TrimSpace(s.Country); country != "" {
		if len(country) != 2 {
			return pkix.Name{}, pkierrors.Wrap("subject_name", pkierrors.ErrInvalidInput, "country must be a 2-letter ISO 3166-1 code")
		}
		name.Country = []string{strings.ToUpper(country)}
	}
	return name, nil
}

// CertificateProfile is the single canonical policy definition controlling
// certificate issuance for Root CA, Intermediate CA, and Leaf certificates.
type CertificateProfile struct {
	Name                  string               `json:"name"`
	Role                  Role                 `json:"role"`
	SubjectKeyAlgorithms  []pqcmldsa.Algorithm `json:"subject_key_algorithms"`
	PermittedIssuerAlgs   []pqcmldsa.Algorithm `json:"permitted_issuer_signature_algorithms"`
	Validity              time.Duration        `json:"validity"`
	KeyUsage              x509.KeyUsage        `json:"key_usage"`
	ExtKeyUsage           []x509.ExtKeyUsage   `json:"ext_key_usage,omitempty"`
	IsCA                  bool                 `json:"is_ca"`
	BasicConstraintsValid bool                 `json:"basic_constraints_valid"`
	MaxPathLen            int                  `json:"max_path_len"`
	MaxPathLenZero        bool                 `json:"max_path_len_zero"`
	AllowDNSNames         bool                 `json:"allow_dns_names,omitempty"`
	AllowIPAddresses      bool                 `json:"allow_ip_addresses,omitempty"`
	AllowURIs             bool                 `json:"allow_uris,omitempty"`
	RequireSAN            bool                 `json:"require_san,omitempty"`
	PermittedDNSDomains   []string             `json:"permitted_dns_domains,omitempty"`
	ExcludedDNSDomains    []string             `json:"excluded_dns_domains,omitempty"`
	PermittedIPRanges     []string             `json:"permitted_ip_ranges,omitempty"`
	// OCSPNoCheck adds id-pkix-ocsp-nocheck (delegated OCSP responders only).
	OCSPNoCheck bool `json:"ocsp_no_check,omitempty"`
}

// DefaultRootProfile constructs a configurable Root CA CertificateProfile.
func DefaultRootProfile(alg pqcmldsa.Algorithm, validity time.Duration, maxPathLen int) (CertificateProfile, error) {
	if alg == "" {
		alg = pqcmldsa.DefaultAlgorithm
	}
	if !alg.IsValid() {
		return CertificateProfile{}, pkierrors.Wrap("default_root_profile", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("unsupported Root algorithm %q", alg))
	}
	if err := checkValidityArgument("default_root_profile", validity); err != nil {
		return CertificateProfile{}, err
	}
	if validity <= 0 {
		validity = DefaultRootValidity
	}
	if maxPathLen == 0 {
		maxPathLen = DefaultRootMaxPathLen
	}
	p := CertificateProfile{
		Name:                  "root-ca",
		Role:                  RoleRoot,
		SubjectKeyAlgorithms:  []pqcmldsa.Algorithm{alg},
		PermittedIssuerAlgs:   []pqcmldsa.Algorithm{alg},
		Validity:              validity,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            maxPathLen,
		MaxPathLenZero:        false,
	}
	if err := p.Validate(); err != nil {
		return CertificateProfile{}, err
	}
	return p, nil
}

// DefaultIntermediateProfile constructs an Intermediate CA CertificateProfile
// enforcing Basic Constraints CA=TRUE, KeyUsage CertSign|CRLSign, and pathLen=0
// (MaxPathLen=0, MaxPathLenZero=true) so subordinate CAs cannot be created beneath it.
func DefaultIntermediateProfile(subjectAlgs, issuerAlgs []pqcmldsa.Algorithm, validity time.Duration) (CertificateProfile, error) {
	if len(subjectAlgs) == 0 {
		subjectAlgs = pqcmldsa.SupportedAlgorithms()
	}
	if len(issuerAlgs) == 0 {
		issuerAlgs = pqcmldsa.SupportedAlgorithms()
	}
	if err := checkValidityArgument("default_intermediate_profile", validity); err != nil {
		return CertificateProfile{}, err
	}
	if validity <= 0 {
		validity = DefaultIntermediateValidity
	}
	p := CertificateProfile{
		Name:                  "intermediate-ca",
		Role:                  RoleIntermediate,
		SubjectKeyAlgorithms:  append([]pqcmldsa.Algorithm(nil), subjectAlgs...),
		PermittedIssuerAlgs:   append([]pqcmldsa.Algorithm(nil), issuerAlgs...),
		Validity:              validity,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	if err := p.Validate(); err != nil {
		return CertificateProfile{}, err
	}
	return p, nil
}

type leafProfileSpec struct {
	extKeyUsage []x509.ExtKeyUsage
	allowDNS    bool
	allowIP     bool
	allowURI    bool
	requireSAN  bool
	ocspNoCheck bool
}

var leafProfileSpecs = map[string]leafProfileSpec{
	ProfileServer: {
		extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		allowDNS:    true,
		allowIP:     true,
		requireSAN:  true,
	},
	ProfileClient: {
		extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		allowDNS:    true,
		allowURI:    true,
		requireSAN:  false,
	},
	ProfileMTLS: {
		extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		allowDNS:    true,
		allowIP:     true,
		allowURI:    true,
		requireSAN:  true,
	},
	ProfileIoTDevice: {
		extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		allowDNS:    true,
		allowIP:     true,
		allowURI:    true,
		requireSAN:  true,
	},
	ProfileApplication: {
		extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		allowDNS:    true,
		allowURI:    true,
		requireSAN:  true,
	},
	ProfileOCSPSigner: {
		extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		ocspNoCheck: true,
	},
}

// DefaultLeafValidityFor returns the validity a Leaf profile uses when none
// is requested (30 days for ocsp-signer, otherwise DefaultLeafValidity).
func DefaultLeafValidityFor(name string) time.Duration {
	if spec, ok := leafProfileSpecs[strings.TrimSpace(strings.ToLower(name))]; ok && spec.ocspNoCheck {
		return DefaultOCSPSignerValidity
	}
	return DefaultLeafValidity
}

// SupportedLeafProfiles returns the canonical supported Leaf profile names.
func SupportedLeafProfiles() []string {
	return []string{ProfileServer, ProfileClient, ProfileMTLS, ProfileIoTDevice, ProfileApplication, ProfileOCSPSigner}
}

// DefaultLeafProfile constructs a canonical Leaf CertificateProfile from a single
// profile table while supporting independent Subject and Issuer ML-DSA algorithms.
func DefaultLeafProfile(name string, subjectAlgs, issuerAlgs []pqcmldsa.Algorithm, validity time.Duration) (CertificateProfile, error) {
	key := strings.TrimSpace(strings.ToLower(name))
	if key == "" {
		key = ProfileServer
	}
	spec, ok := leafProfileSpecs[key]
	if !ok {
		return CertificateProfile{}, pkierrors.Wrap("default_leaf_profile", pkierrors.ErrInvalidProfile, fmt.Sprintf("unsupported leaf profile %q", name))
	}
	if len(subjectAlgs) == 0 {
		subjectAlgs = pqcmldsa.SupportedAlgorithms()
	}
	if len(issuerAlgs) == 0 {
		issuerAlgs = pqcmldsa.SupportedAlgorithms()
	}
	if err := checkValidityArgument("default_leaf_profile", validity); err != nil {
		return CertificateProfile{}, err
	}
	if validity <= 0 {
		validity = DefaultLeafValidityFor(key)
	}

	p := CertificateProfile{
		Name:                  key,
		Role:                  RoleLeaf,
		SubjectKeyAlgorithms:  append([]pqcmldsa.Algorithm(nil), subjectAlgs...),
		PermittedIssuerAlgs:   append([]pqcmldsa.Algorithm(nil), issuerAlgs...),
		Validity:              validity,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           append([]x509.ExtKeyUsage(nil), spec.extKeyUsage...),
		IsCA:                  false,
		BasicConstraintsValid: true,
		MaxPathLen:            -1,
		MaxPathLenZero:        false,
		AllowDNSNames:         spec.allowDNS,
		AllowIPAddresses:      spec.allowIP,
		AllowURIs:             spec.allowURI,
		RequireSAN:            spec.requireSAN,
		OCSPNoCheck:           spec.ocspNoCheck,
	}
	if err := p.Validate(); err != nil {
		return CertificateProfile{}, err
	}
	return p, nil
}

// Validate checks internal consistency and security invariants of a CertificateProfile.
func (p CertificateProfile) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "profile name must not be empty")
	}
	switch p.Role {
	case RoleRoot, RoleIntermediate, RoleLeaf:
	default:
		return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, fmt.Sprintf("unknown role %q", p.Role))
	}
	if p.Validity <= 0 {
		return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "validity duration must be positive")
	}
	if p.Validity > MaxValidity {
		return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "validity duration exceeds MaxValidity")
	}
	if len(p.SubjectKeyAlgorithms) == 0 {
		return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "subject_key_algorithms must not be empty")
	}
	for _, alg := range p.SubjectKeyAlgorithms {
		if !alg.IsValid() {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("invalid subject key algorithm %q", alg))
		}
	}
	if len(p.PermittedIssuerAlgs) == 0 {
		return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "permitted_issuer_signature_algorithms must not be empty")
	}
	for _, alg := range p.PermittedIssuerAlgs {
		if !alg.IsValid() {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("invalid issuer signature algorithm %q", alg))
		}
	}

	if p.IsCA {
		if !p.BasicConstraintsValid {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "CA profile must set basic_constraints_valid=true")
		}
		if p.KeyUsage&x509.KeyUsageCertSign == 0 {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "CA profile must include KeyUsageCertSign")
		}
		if p.MaxPathLen < -1 {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "max_path_len must be >= -1")
		}
		if p.MaxPathLenZero && p.MaxPathLen != 0 {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "max_path_len_zero=true requires max_path_len=0")
		}
		for _, cidr := range p.PermittedIPRanges {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, fmt.Sprintf("invalid permitted IP CIDR %q", cidr))
			}
		}
		if p.Role == RoleRoot {
			if p.KeyUsage&x509.KeyUsageCRLSign == 0 {
				return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "Root CA profile must include KeyUsageCRLSign")
			}
			if p.MaxPathLen == 0 && p.MaxPathLenZero {
				return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "Root CA path length 0 prohibits Intermediate CA hierarchy")
			}
		}
		if p.Role == RoleIntermediate {
			if p.KeyUsage&x509.KeyUsageCRLSign == 0 {
				return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "Intermediate CA profile must include KeyUsageCRLSign")
			}
			if p.MaxPathLen != 0 || !p.MaxPathLenZero {
				return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "Intermediate CA profile must enforce MaxPathLen=0 and MaxPathLenZero=true")
			}
		}
	} else {
		if p.Role != RoleLeaf {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "CA roles must set is_ca=true")
		}
		if p.KeyUsage&x509.KeyUsageCertSign != 0 || p.KeyUsage&x509.KeyUsageCRLSign != 0 {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "Leaf profile must not allow CA key usages")
		}
		if p.KeyUsage == 0 {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "Leaf profile must specify KeyUsage")
		}
		if p.MaxPathLen > 0 || p.MaxPathLenZero {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "Leaf profile must not set CA path length")
		}
		if len(p.PermittedDNSDomains) > 0 || len(p.ExcludedDNSDomains) > 0 || len(p.PermittedIPRanges) > 0 {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "name constraints are only permitted on CA profiles")
		}
	}
	// A key that may sign OCSP responses must do nothing else, so a TLS key
	// compromise cannot forge revocation status (and vice versa).
	ocspSigning := false
	for _, eku := range p.ExtKeyUsage {
		if eku == x509.ExtKeyUsageOCSPSigning {
			ocspSigning = true
		}
	}
	if ocspSigning || p.OCSPNoCheck {
		if p.IsCA || len(p.ExtKeyUsage) != 1 || !ocspSigning || p.KeyUsage != x509.KeyUsageDigitalSignature {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "an OCSP signing profile must be a non-CA profile whose only usages are digitalSignature and id-kp-OCSPSigning")
		}
		if p.AllowDNSNames || p.AllowIPAddresses || p.AllowURIs || p.RequireSAN {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, "an OCSP signing profile must not carry subject alternative names")
		}
		if p.OCSPNoCheck && p.Validity > MaxOCSPSignerValidity {
			return pkierrors.Wrap("validate_profile", pkierrors.ErrInvalidProfile, fmt.Sprintf("a delegated OCSP responder certificate with id-pkix-ocsp-nocheck must be valid for at most %s", MaxOCSPSignerValidity))
		}
	}
	return nil
}

// ValidateCompatibility enforces independent Subject Public Key Algorithm and
// Issuer Certificate Signature Algorithm policies centrally.
func (p CertificateProfile) ValidateCompatibility(subjectAlg, issuerSigAlg pqcmldsa.Algorithm) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if !subjectAlg.IsValid() {
		return pkierrors.Wrap("validate_compatibility", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("invalid subject public key algorithm %q", subjectAlg))
	}
	if !issuerSigAlg.IsValid() {
		return pkierrors.Wrap("validate_compatibility", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("invalid issuer signature algorithm %q", issuerSigAlg))
	}
	if !containsAlgorithm(p.SubjectKeyAlgorithms, subjectAlg) {
		return pkierrors.Wrap("validate_compatibility", pkierrors.ErrPolicyViolation, fmt.Sprintf("subject key algorithm %q is not permitted by profile %q", subjectAlg, p.Name))
	}
	if !containsAlgorithm(p.PermittedIssuerAlgs, issuerSigAlg) {
		return pkierrors.Wrap("validate_compatibility", pkierrors.ErrPolicyViolation, fmt.Sprintf("issuer signature algorithm %q is not permitted by profile %q", issuerSigAlg, p.Name))
	}
	if p.Role == RoleRoot && subjectAlg != issuerSigAlg {
		return pkierrors.Wrap("validate_compatibility", pkierrors.ErrPolicyViolation, fmt.Sprintf("self-signed Root CA subject algorithm %q must match issuer signature algorithm %q", subjectAlg, issuerSigAlg))
	}
	return nil
}

func containsAlgorithm(list []pqcmldsa.Algorithm, target pqcmldsa.Algorithm) bool {
	for _, alg := range list {
		if alg == target {
			return true
		}
	}
	return false
}

// MaxValidity is the longest certificate validity ParseValidity accepts
// (100 years). It keeps every accepted value far below time.Duration's
// ~292-year overflow point and rejects obviously mistaken inputs.
const MaxValidity = 100 * 365 * 24 * time.Hour

// ParseValidity parses durations supporting Go durations (e.g. "720h") as well
// as day ("90d") and year ("15y") suffixes in UTC-independent form.
//
// Values must be positive and no longer than MaxValidity; out-of-range or
// overflowing inputs are rejected instead of silently wrapping.
func ParseValidity(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(strings.ToLower(raw))
	if trimmed == "" {
		return 0, pkierrors.Wrap("parse_validity", pkierrors.ErrInvalidInput, "validity must not be empty")
	}
	parseUnits := func(suffix string, unit time.Duration, label string) (time.Duration, error) {
		n, err := strconv.ParseInt(strings.TrimSuffix(trimmed, suffix), 10, 64)
		if err != nil || n <= 0 {
			return 0, pkierrors.Wrap("parse_validity", pkierrors.ErrInvalidInput, fmt.Sprintf("invalid %s validity %q", label, raw))
		}
		if n > int64(MaxValidity/unit) {
			return 0, pkierrors.Wrap("parse_validity", pkierrors.ErrInvalidInput, fmt.Sprintf("validity %q exceeds the maximum of %d years", raw, int64(MaxValidity/(365*24*time.Hour))))
		}
		return time.Duration(n) * unit, nil
	}
	if strings.HasSuffix(trimmed, "y") {
		return parseUnits("y", 365*24*time.Hour, "year")
	}
	if strings.HasSuffix(trimmed, "d") {
		return parseUnits("d", 24*time.Hour, "day")
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d <= 0 {
		return 0, pkierrors.Wrap("parse_validity", pkierrors.ErrInvalidInput, fmt.Sprintf("invalid validity duration %q", raw))
	}
	if d > MaxValidity {
		return 0, pkierrors.Wrap("parse_validity", pkierrors.ErrInvalidInput, fmt.Sprintf("validity %q exceeds the maximum of %d years", raw, int64(MaxValidity/(365*24*time.Hour))))
	}
	return d, nil
}

// checkValidityArgument rejects negative or over-long validity requests while
// letting 0 mean "use the profile default".
func checkValidityArgument(op string, validity time.Duration) error {
	if validity < 0 {
		return pkierrors.Wrap(op, pkierrors.ErrInvalidProfile, "validity must not be negative")
	}
	if validity > MaxValidity {
		return pkierrors.Wrap(op, pkierrors.ErrInvalidProfile, "validity exceeds MaxValidity")
	}
	return nil
}
