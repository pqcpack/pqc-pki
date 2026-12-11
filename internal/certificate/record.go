package certificate

import (
	"crypto/x509"
	"encoding/hex"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
)

// CertificateStatus tracks the lifecycle state of a recorded certificate.
type CertificateStatus string

const (
	StatusActive     CertificateStatus = "active"
	StatusExpired    CertificateStatus = "expired"
	StatusRevoked    CertificateStatus = "revoked"
	StatusSuperseded CertificateStatus = "superseded"
)

// BackupMetadata documents offline key and recovery requirements for a CA certificate.
// Note: Backing up metadata or certificates NEVER backs up private keys.
type BackupMetadata struct {
	RequiresOfflineKeyBackup     bool   `json:"requires_offline_key_backup"`
	PrivateKeyBackedUpSeparately bool   `json:"private_key_backed_up_separately"`
	PrivateKeyStorageSecurity    string `json:"private_key_storage_security"`
	RecoveryProcedureDoc         string `json:"recovery_procedure_doc"`
}

// CertificateRecord is the canonical certificate inventory and metadata structure
// shared across Root CA, Intermediate CA, and Leaf certificates.
type CertificateRecord struct {
	CertificateID            string             `json:"certificate_id"`
	Role                     Role               `json:"role"`
	SerialNumber             string             `json:"serial_number"`
	Subject                  string             `json:"subject"`
	Issuer                   string             `json:"issuer"`
	SubjectKeyAlgorithm      pqcmldsa.Algorithm `json:"algorithm"`
	IssuerSignatureAlgorithm pqcmldsa.Algorithm `json:"issuer_signature_algorithm"`
	KeyID                    string             `json:"key_id"`
	PublicKeyFingerprint     string             `json:"public_key_fingerprint"`
	CertificateFingerprint   string             `json:"certificate_fingerprint"`
	SubjectKeyIdentifier     string             `json:"subject_key_identifier"`
	AuthorityKeyIdentifier   string             `json:"authority_key_identifier,omitempty"`
	IssuedAt                 time.Time          `json:"issued_at"`
	ExpiresAt                time.Time          `json:"expires_at"`
	Status                   CertificateStatus  `json:"status"`
	CertificateProfile       string             `json:"certificate_profile"`
	AuthorizedBy             string             `json:"authorized_by,omitempty"`
	StorageBackend           string             `json:"storage_backend"`
	BackupMetadata           *BackupMetadata    `json:"backup_metadata,omitempty"`
}

// BuildCertificateRecord constructs the canonical CertificateRecord from a parsed
// X.509 certificate, eliminating duplicate record builders across CA and Leaf managers.
func BuildCertificateRecord(
	cert *x509.Certificate,
	certID string,
	role Role,
	keyID string,
	subjectAlg, issuerAlg pqcmldsa.Algorithm,
	pubFP, profileName, authorizedBy, storageBackend string,
	backup *BackupMetadata,
) CertificateRecord {
	var serialHex, subject, issuer, certFP, ski, aki string
	var issuedAt, expiresAt time.Time
	if cert != nil {
		serialHex = FormatSerialHex(cert.SerialNumber)
		subject = cert.Subject.String()
		issuer = cert.Issuer.String()
		certFP = CertificateFingerprintSHA256(cert)
		ski = hex.EncodeToString(cert.SubjectKeyId)
		aki = hex.EncodeToString(cert.AuthorityKeyId)
		issuedAt = cert.NotBefore.UTC()
		expiresAt = cert.NotAfter.UTC()
		if pubFP == "" {
			pubFP, _ = pqcmldsa.PublicKeyFingerprintSHA256(cert.PublicKey)
		}
	}
	return CertificateRecord{
		CertificateID:            certID,
		Role:                     role,
		SerialNumber:             serialHex,
		Subject:                  subject,
		Issuer:                   issuer,
		SubjectKeyAlgorithm:      subjectAlg,
		IssuerSignatureAlgorithm: issuerAlg,
		KeyID:                    keyID,
		PublicKeyFingerprint:     pubFP,
		CertificateFingerprint:   certFP,
		SubjectKeyIdentifier:     ski,
		AuthorityKeyIdentifier:   aki,
		IssuedAt:                 issuedAt,
		ExpiresAt:                expiresAt,
		Status:                   StatusActive,
		CertificateProfile:       profileName,
		AuthorizedBy:             authorizedBy,
		StorageBackend:           storageBackend,
		BackupMetadata:           backup,
	}
}
