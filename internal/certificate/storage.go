package certificate

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

// SaveCertificateArtifact atomically persists a certificate PEM and its canonical
// CertificateRecord JSON inside certsDir without accidentally overwriting existing artifacts.
func SaveCertificateArtifact(
	certsDir, certFilename, recordFilename string,
	certPEM []byte,
	rec CertificateRecord,
	overwrite bool,
) error {
	certPath, err := filesystem.ResolveSafePath(certsDir, certFilename)
	if err != nil {
		return err
	}
	recordPath, err := filesystem.ResolveSafePath(certsDir, recordFilename)
	if err != nil {
		return err
	}

	if !overwrite {
		for _, path := range []string{certPath, recordPath} {
			if _, statErr := os.Lstat(path); statErr == nil {
				return pkierrors.Wrap("save_certificate_artifact", pkierrors.ErrCertificateAlreadyExists, "certificate artifact already exists")
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return pkierrors.Wrap("save_certificate_artifact", statErr, "failed to inspect existing certificate artifact")
			}
		}
	}

	recordBytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return pkierrors.Wrap("save_certificate_artifact", err, "failed to marshal certificate record")
	}
	recordBytes = append(recordBytes, '\n')

	if err := filesystem.WriteFileAtomic(certPath, certPEM, filesystem.PublicFilePerm, overwrite); err != nil {
		if errors.Is(err, os.ErrExist) {
			return pkierrors.Wrap("save_certificate_artifact", pkierrors.ErrCertificateAlreadyExists, "certificate file already exists")
		}
		return pkierrors.Wrap("save_certificate_artifact", err, "failed to persist certificate PEM")
	}
	if err := filesystem.WriteFileAtomic(recordPath, recordBytes, filesystem.PublicFilePerm, overwrite); err != nil {
		if !overwrite {
			_ = os.Remove(certPath)
		}
		if errors.Is(err, os.ErrExist) {
			return pkierrors.Wrap("save_certificate_artifact", pkierrors.ErrCertificateAlreadyExists, "certificate record already exists")
		}
		return pkierrors.Wrap("save_certificate_artifact", err, "failed to persist certificate record")
	}
	return nil
}

// LoadCertificateArtifact reads and parses a persisted certificate PEM and
// validates its CertificateRecord fingerprint consistency.
func LoadCertificateArtifact(certsDir, certFilename, recordFilename string) (*x509.Certificate, CertificateRecord, []byte, error) {
	certPath, err := filesystem.ResolveSafePath(certsDir, certFilename)
	if err != nil {
		return nil, CertificateRecord{}, nil, err
	}
	recordPath, err := filesystem.ResolveSafePath(certsDir, recordFilename)
	if err != nil {
		return nil, CertificateRecord{}, nil, err
	}

	pemBytes, err := filesystem.ReadRegularFile(certPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, CertificateRecord{}, nil, pkierrors.Wrap("load_certificate_artifact", pkierrors.ErrCertificateNotFound, "certificate file not found")
		}
		return nil, CertificateRecord{}, nil, err
	}
	cert, err := ParseCertificatePEM(pemBytes)
	if err != nil {
		return nil, CertificateRecord{}, nil, err
	}

	recordBytes, err := filesystem.ReadRegularFile(recordPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, CertificateRecord{}, nil, pkierrors.Wrap("load_certificate_artifact", pkierrors.ErrCertificateNotFound, "certificate record not found")
		}
		return nil, CertificateRecord{}, nil, err
	}
	var rec CertificateRecord
	if err := json.Unmarshal(recordBytes, &rec); err != nil {
		return nil, CertificateRecord{}, nil, pkierrors.Wrap("load_certificate_artifact", errors.Join(pkierrors.ErrInvalidCertificate, err), "corrupted certificate record JSON")
	}
	if rec.CertificateFingerprint != CertificateFingerprintSHA256(cert) {
		return nil, CertificateRecord{}, nil, pkierrors.Wrap("load_certificate_artifact", pkierrors.ErrInvalidCertificate, "certificate record fingerprint disagrees with PEM certificate")
	}
	return cert, rec, pemBytes, nil
}

// CertificateInspection captures all X.509 certificate metadata for CLI and API display
// without ever exposing private key material.
type CertificateInspection struct {
	Version                int       `json:"version"`
	SerialNumber           string    `json:"serial_number"`
	Subject                string    `json:"subject"`
	Issuer                 string    `json:"issuer"`
	PublicKeyAlgorithm     string    `json:"public_key_algorithm"`
	SignatureAlgorithm     string    `json:"signature_algorithm"`
	NotBefore              time.Time `json:"not_before"`
	NotAfter               time.Time `json:"not_after"`
	DNSNames               []string  `json:"dns_names,omitempty"`
	IPAddresses            []string  `json:"ip_addresses,omitempty"`
	URIs                   []string  `json:"uris,omitempty"`
	IsCA                   bool      `json:"is_ca"`
	BasicConstraintsValid  bool      `json:"basic_constraints_valid"`
	MaxPathLen             int       `json:"max_path_len"`
	MaxPathLenZero         bool      `json:"max_path_len_zero"`
	KeyUsage               []string  `json:"key_usage"`
	ExtKeyUsage            []string  `json:"ext_key_usage,omitempty"`
	SubjectKeyIdentifier   string    `json:"subject_key_identifier"`
	AuthorityKeyIdentifier string    `json:"authority_key_identifier,omitempty"`
	SHA256Fingerprint      string    `json:"sha256_fingerprint"`
}

// InspectCertificate formats all public X.509 fields of cert cleanly.
func InspectCertificate(cert *x509.Certificate) (CertificateInspection, error) {
	if cert == nil {
		return CertificateInspection{}, pkierrors.Wrap("inspect_certificate", pkierrors.ErrInvalidCertificate, "certificate must not be nil")
	}
	pubAlgStr := cert.PublicKeyAlgorithm.String()
	if alg, err := pqcmldsa.AlgorithmFromPublicKey(cert.PublicKey); err == nil {
		pubAlgStr = string(alg)
	}
	sigAlgStr := cert.SignatureAlgorithm.String()
	if alg, err := pqcmldsa.AlgorithmFromSignatureAlgorithm(cert.SignatureAlgorithm); err == nil {
		sigAlgStr = string(alg)
	}

	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	uris := make([]string, 0, len(cert.URIs))
	for _, u := range cert.URIs {
		if u != nil {
			uris = append(uris, u.String())
		}
	}

	return CertificateInspection{
		Version:                cert.Version,
		SerialNumber:           FormatSerialHex(cert.SerialNumber),
		Subject:                cert.Subject.String(),
		Issuer:                 cert.Issuer.String(),
		PublicKeyAlgorithm:     pubAlgStr,
		SignatureAlgorithm:     sigAlgStr,
		NotBefore:              cert.NotBefore.UTC(),
		NotAfter:               cert.NotAfter.UTC(),
		DNSNames:               append([]string(nil), cert.DNSNames...),
		IPAddresses:            ips,
		URIs:                   uris,
		IsCA:                   cert.IsCA,
		BasicConstraintsValid:  cert.BasicConstraintsValid,
		MaxPathLen:             cert.MaxPathLen,
		MaxPathLenZero:         cert.MaxPathLenZero,
		KeyUsage:               formatKeyUsageNames(cert.KeyUsage),
		ExtKeyUsage:            formatExtKeyUsageNames(cert.ExtKeyUsage),
		SubjectKeyIdentifier:   hex.EncodeToString(cert.SubjectKeyId),
		AuthorityKeyIdentifier: hex.EncodeToString(cert.AuthorityKeyId),
		SHA256Fingerprint:      CertificateFingerprintSHA256(cert),
	}, nil
}

// BuildChainPEM builds a TLS server/client chain bundle containing the Leaf
// certificate followed by Intermediate CA certificate(s) (excluding the Root CA).
func BuildChainPEM(leafPEM []byte, intermediatePEMs ...[]byte) ([]byte, error) {
	leafCert, err := ParseCertificatePEM(leafPEM)
	if err != nil {
		return nil, err
	}
	interCerts := make([]*x509.Certificate, 0, len(intermediatePEMs))
	for _, rawPEM := range intermediatePEMs {
		interCert, err := ParseCertificatePEM(rawPEM)
		if err != nil {
			return nil, err
		}
		interCerts = append(interCerts, interCert)
	}
	return BuildChainPEMFromCerts(leafCert, interCerts...)
}

// BuildChainPEMFromCerts builds a Leaf + Intermediate(s) PEM bundle from
// already-parsed certificates without re-parsing PEM inputs.
func BuildChainPEMFromCerts(leafCert *x509.Certificate, intermediateCerts ...*x509.Certificate) ([]byte, error) {
	if leafCert == nil {
		return nil, pkierrors.Wrap("build_chain", pkierrors.ErrInvalidCertificate, "leaf certificate must not be nil")
	}
	if leafCert.IsCA {
		return nil, pkierrors.Wrap("build_chain", pkierrors.ErrPolicyViolation, "chain leaf certificate must not have IsCA=true")
	}
	if len(intermediateCerts) == 0 {
		return nil, pkierrors.Wrap("build_chain", pkierrors.ErrInvalidInput, "at least one Intermediate certificate is required for chain bundle")
	}

	var buf bytes.Buffer
	buf.Write(EncodeCertificatePEM(leafCert.Raw))

	child := leafCert
	for _, interCert := range intermediateCerts {
		if interCert == nil {
			return nil, pkierrors.Wrap("build_chain", pkierrors.ErrInvalidCertificate, "intermediate certificate must not be nil")
		}
		if !interCert.BasicConstraintsValid || !interCert.IsCA {
			return nil, pkierrors.Wrap("build_chain", pkierrors.ErrPolicyViolation, "intermediate certificate in chain must have CA=true")
		}
		if !bytes.Equal(child.RawIssuer, interCert.RawSubject) {
			return nil, pkierrors.Wrap("build_chain", pkierrors.ErrInvalidCertificate, "certificate issuer does not match intermediate certificate subject")
		}
		if err := child.CheckSignatureFrom(interCert); err != nil {
			return nil, pkierrors.Wrap("build_chain", errors.Join(pkierrors.ErrSignatureInvalid, err), "leaf/intermediate signature mismatch in chain bundle")
		}
		buf.Write(EncodeCertificatePEM(interCert.Raw))
		child = interCert
	}
	return buf.Bytes(), nil
}

// ParseChainPEM decodes one or more CERTIFICATE PEM blocks in sequence.
func ParseChainPEM(chainPEM []byte) ([]*x509.Certificate, error) {
	if len(bytes.TrimSpace(chainPEM)) == 0 {
		return nil, pkierrors.Wrap("parse_chain_pem", pkierrors.ErrInvalidPEM, "empty certificate chain PEM")
	}
	var certs []*x509.Certificate
	rest := chainPEM
	for len(bytes.TrimSpace(rest)) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, pkierrors.Wrap("parse_chain_pem", pkierrors.ErrInvalidPEM, "corrupted PEM block in certificate chain")
		}
		if block.Type != pemTypeCertificate {
			return nil, pkierrors.Wrap("parse_chain_pem", pkierrors.ErrInvalidPEM, fmt.Sprintf("unexpected PEM block type %q in chain", block.Type))
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, pkierrors.Wrap("parse_chain_pem", errors.Join(pkierrors.ErrInvalidCertificate, err), "failed to parse certificate in chain")
		}
		certs = append(certs, cert)
		rest = next
	}
	return certs, nil
}

func formatKeyUsageNames(ku x509.KeyUsage) []string {
	type entry struct {
		bit  x509.KeyUsage
		name string
	}
	table := []entry{
		{x509.KeyUsageDigitalSignature, "DigitalSignature"},
		{x509.KeyUsageContentCommitment, "ContentCommitment"},
		{x509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{x509.KeyUsageDataEncipherment, "DataEncipherment"},
		{x509.KeyUsageKeyAgreement, "KeyAgreement"},
		{x509.KeyUsageCertSign, "CertSign"},
		{x509.KeyUsageCRLSign, "CRLSign"},
		{x509.KeyUsageEncipherOnly, "EncipherOnly"},
		{x509.KeyUsageDecipherOnly, "DecipherOnly"},
	}
	var out []string
	for _, e := range table {
		if ku&e.bit != 0 {
			out = append(out, e.name)
		}
	}
	return out
}

func formatExtKeyUsageNames(ekus []x509.ExtKeyUsage) []string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny:             "Any",
		x509.ExtKeyUsageServerAuth:      "ServerAuth",
		x509.ExtKeyUsageClientAuth:      "ClientAuth",
		x509.ExtKeyUsageCodeSigning:     "CodeSigning",
		x509.ExtKeyUsageEmailProtection: "EmailProtection",
		x509.ExtKeyUsageTimeStamping:    "TimeStamping",
		x509.ExtKeyUsageOCSPSigning:     "OCSPSigning",
	}
	out := make([]string, 0, len(ekus))
	for _, e := range ekus {
		if label, ok := names[e]; ok {
			out = append(out, label)
		} else {
			out = append(out, strings.TrimSpace(fmt.Sprintf("%v", e)))
		}
	}
	return out
}

// ExpiryStatus reports certificate validity and renewal-window readiness for expiry monitoring.
type ExpiryStatus struct {
	Subject      string        `json:"subject"`
	SerialNumber string        `json:"serial_number"`
	NotBefore    time.Time     `json:"not_before"`
	NotAfter     time.Time     `json:"not_after"`
	CheckedAt    time.Time     `json:"checked_at"`
	Remaining    time.Duration `json:"remaining"`
	NotYetValid  bool          `json:"not_yet_valid"`
	Expired      bool          `json:"expired"`
	NeedsRenewal bool          `json:"needs_renewal"`
}

// EvaluateCertificateExpiry inspects a certificate's UTC validity window and
// flags whether it is expired, not yet valid, or inside renewWindow.
func EvaluateCertificateExpiry(cert *x509.Certificate, atTime time.Time, renewWindow time.Duration) (ExpiryStatus, error) {
	if cert == nil {
		return ExpiryStatus{}, pkierrors.Wrap("evaluate_expiry", pkierrors.ErrInvalidCertificate, "certificate must not be nil")
	}
	if atTime.IsZero() {
		atTime = time.Now().UTC()
	} else {
		atTime = atTime.UTC()
	}
	if renewWindow < 0 {
		renewWindow = 0
	}

	nb := cert.NotBefore.UTC()
	na := cert.NotAfter.UTC()
	remaining := na.Sub(atTime)
	expired := atTime.After(na)
	notYetValid := atTime.Before(nb)
	needsRenewal := expired || (!notYetValid && remaining <= renewWindow)

	return ExpiryStatus{
		Subject:      cert.Subject.String(),
		SerialNumber: FormatSerialHex(cert.SerialNumber),
		NotBefore:    nb,
		NotAfter:     na,
		CheckedAt:    atTime,
		Remaining:    remaining,
		NotYetValid:  notYetValid,
		Expired:      expired,
		NeedsRenewal: needsRenewal,
	}, nil
}
