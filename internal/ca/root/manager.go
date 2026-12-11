// Package root implements the offline Root Certificate Authority orchestrator
// built strictly on top of the canonical KeyManager, SerialNumberManager,
// CertificateService, and CertificateVerifier engines.
package root

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pqcpki/internal/audit"
	"pqcpki/internal/authz"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/keystore"
	"pqcpki/internal/revocation"
)

const (
	// RootKeyID is the canonical key identifier for the Root CA key pair.
	RootKeyID = "root-ca"
	// RootCertFilename is the canonical Root CA PEM certificate filename.
	RootCertFilename = "root-ca.crt.pem"
	// RootRecordFilename stores the canonical CertificateRecord and backup metadata.
	RootRecordFilename = "root-ca.record.json"

	dirCertificates = "certificates"
	dirSerials      = "serials"
	dirRevocation   = "revocation"
	dirCRL          = "crl"

	// DefaultRootCRLValidity is the nextUpdate window for offline Root CRLs:
	// the Root key is brought online for each CRL ceremony.
	DefaultRootCRLValidity = 90 * 24 * time.Hour
)

// InitRequest configures offline Root CA initialization.
type InitRequest struct {
	Subject      certificate.SubjectConfig
	Algorithm    pqcmldsa.Algorithm
	Validity     time.Duration
	MaxPathLen   int
	AuthorizedBy string
	// Approvals satisfy the access policy quorum for root.init when a policy is installed.
	Approvals []*authz.Approval
	// ResumeWithExistingKey completes an interrupted initialization: when the
	// Root key exists but no Root certificate was ever written, the existing
	// active key is self-signed instead of refusing with "key already exists".
	ResumeWithExistingKey bool
}

// InspectionResult summarizes Root CA public certificate, metadata, and storage posture.
type InspectionResult struct {
	Certificate     *x509.Certificate             `json:"-"`
	CertificatePEM  string                        `json:"certificate_pem"`
	Record          certificate.CertificateRecord `json:"record"`
	KeyMetadata     keystore.KeyMetadata          `json:"key_metadata"`
	DevelopmentOnly bool                          `json:"development_only"`
}

// SignIntermediateRequest configures offline Root CA signing of an Intermediate CA CSR.
type SignIntermediateRequest struct {
	CertificateID        string
	CSRPEM               []byte
	Profile              *certificate.CertificateProfile
	PermittedSubjectAlgs []pqcmldsa.Algorithm
	Validity             time.Duration
	NotBefore            time.Time
	Authorizer           certificate.IdentityAuthorizer
	AuthorizedBy         string
	Approvals            []*authz.Approval
	// Revocation pointers embedded in the Intermediate certificate.
	CRLDistributionPoints  []string
	OCSPServers            []string
	IssuingCertificateURLs []string
}

// RevokeRequest revokes a certificate (an Intermediate) issued by the Root.
type RevokeRequest struct {
	SerialHex    string
	Reason       revocation.Reason
	AuthorizedBy string
	Approvals    []*authz.Approval
}

// CRLRequest issues a Root CRL.
type CRLRequest struct {
	NextUpdate   time.Duration
	AuthorizedBy string
	Approvals    []*authz.Approval
}

// Manager orchestrates offline Root CA operations by reusing the shared PKI engines.
type Manager struct {
	rootDir      string
	certsDir     string
	km           *keystore.KeyManager
	serials      *certificate.SerialNumberManager
	certService  *certificate.CertificateService
	verifier     *certificate.CertificateVerifier
	csrValidator *certificate.CSRValidator
	auditor      audit.Logger
	gate         authz.Gate
	revocations  revocation.Store
	crlDir       string
}

// NewManager constructs a Root CA Manager using the provided shared PKI engines.
func NewManager(
	rootDir string,
	km *keystore.KeyManager,
	serialStore certificate.SerialStore,
	auditor audit.Logger,
) (*Manager, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, pkierrors.Wrap("new_root_manager", pkierrors.ErrInvalidInput, "root directory must not be empty")
	}
	if km == nil {
		return nil, pkierrors.Wrap("new_root_manager", pkierrors.ErrInvalidInput, "key manager must not be nil")
	}
	if auditor == nil {
		auditor = audit.NopLogger{}
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, pkierrors.Wrap("new_root_manager", err, "failed to resolve root directory")
	}
	if err := filesystem.EnsureDir(absRoot, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}
	certsDir, err := filesystem.ResolveSafePath(absRoot, dirCertificates)
	if err != nil {
		return nil, err
	}
	if err := filesystem.EnsureDir(certsDir, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}

	if serialStore == nil {
		serialsDir, err := filesystem.ResolveSafePath(absRoot, dirSerials)
		if err != nil {
			return nil, err
		}
		serialStore, err = certificate.NewFileSerialStore(serialsDir)
		if err != nil {
			return nil, err
		}
	}

	serialMgr, err := certificate.NewSerialNumberManager(serialStore, auditor)
	if err != nil {
		return nil, err
	}
	certSvc, err := certificate.NewCertificateService(km, serialMgr, auditor)
	if err != nil {
		return nil, err
	}
	verifier := certificate.NewCertificateVerifier(auditor)
	csrValidator := certificate.NewCSRValidator(auditor)
	revDir, err := filesystem.ResolveSafePath(absRoot, dirRevocation)
	if err != nil {
		return nil, err
	}
	revStore, err := revocation.NewFileStore(revDir)
	if err != nil {
		return nil, err
	}
	crlDir, err := filesystem.ResolveSafePath(absRoot, dirCRL)
	if err != nil {
		return nil, err
	}

	return &Manager{
		rootDir:      absRoot,
		certsDir:     certsDir,
		km:           km,
		serials:      serialMgr,
		certService:  certSvc,
		verifier:     verifier,
		csrValidator: csrValidator,
		auditor:      auditor,
		revocations:  revStore,
		crlDir:       crlDir,
	}, nil
}

// SetAccessGate enforces an access-control policy on every protected Root
// operation. With no gate the caller-asserted AuthorizedBy is trusted
// (development deployments only; production mode requires a gate).
func (m *Manager) SetAccessGate(g authz.Gate) { m.gate = g }

// HasAccessGate reports whether an access policy is enforced.
func (m *Manager) HasAccessGate() bool { return m.gate != nil }

// SetRevocationStore replaces the default file revocation store (e.g. with SQL).
func (m *Manager) SetRevocationStore(s revocation.Store) {
	if s != nil {
		m.revocations = s
	}
}

func (m *Manager) authorize(ctx context.Context, action authz.Action, auditAction, resourceID, digest string, approvals []*authz.Approval, fallback string) (string, map[string]string, error) {
	actor, decision, err := authz.Enforce(ctx, m.gate, action, digest, approvals, fallback)
	if err != nil {
		_ = m.auditor.Log(ctx, audit.NewEvent(auditAction, fallback, string(certificate.RoleRoot), "authorization", resourceID,
			m.km.ProviderBackend(), "", audit.OutcomeDenied, err.Error(), map[string]string{"subject_digest": digest, "access_action": string(action)}))
		return "", nil, err
	}
	return actor, authz.DecisionMeta(decision, digest), nil
}

func mergeMeta(dst, src map[string]string) map[string]string {
	if dst == nil {
		dst = map[string]string{}
	}
	for k, v := range src {
		if _, exists := dst[k]; !exists {
			dst[k] = v
		}
	}
	return dst
}

// InitApprovalDigest returns the approval subject digest for req.
func InitApprovalDigest(req InitRequest) (string, error) {
	name, err := req.Subject.ToPKIXName()
	if err != nil {
		return "", err
	}
	alg := req.Algorithm
	if alg == "" {
		alg = pqcmldsa.DefaultAlgorithm
	}
	return authz.RootInitDigest(name.String(), string(alg), req.Validity, req.MaxPathLen, req.ResumeWithExistingKey)
}

// SignIntermediateApprovalDigest returns the approval subject digest for req.
func SignIntermediateApprovalDigest(req SignIntermediateRequest) (string, error) {
	certID := strings.TrimSpace(req.CertificateID)
	if certID == "" {
		certID = "intermediate-ca"
	}
	return authz.IssuanceDigest(authz.ActionRootSignIntermediate, req.CSRPEM, certID, "intermediate", req.Validity, req.NotBefore,
		req.CRLDistributionPoints, req.OCSPServers, req.IssuingCertificateURLs)
}

// RevokeApprovalDigest returns the approval subject digest for req.
func RevokeApprovalDigest(req RevokeRequest) (string, error) {
	serial, err := revocation.NormalizeSerialHex(req.SerialHex)
	if err != nil {
		return "", err
	}
	return authz.RevocationDigest(authz.ActionRootRevoke, RootKeyID, serial, int(req.Reason))
}

// CRLApprovalDigest returns the approval subject digest for req.
func CRLApprovalDigest(req CRLRequest) (string, error) {
	if req.NextUpdate == 0 {
		req.NextUpdate = DefaultRootCRLValidity
	}
	return authz.CRLDigest(authz.ActionRootCRL, RootKeyID, req.NextUpdate)
}

// OpenManager wires a Root CA Manager using the requested KeyProvider backend.
// Selecting BackendHSM without a configured HSM fails closed via keystore.OpenKeyProvider.
func OpenManager(rootDir, backend string, auditor audit.Logger) (*Manager, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, pkierrors.Wrap("open_root_manager", pkierrors.ErrInvalidInput, "root directory must not be empty")
	}
	km, _, err := keystore.OpenKeyManager(rootDir, backend, auditor)
	if err != nil {
		return nil, err
	}
	return NewManager(rootDir, km, nil, auditor)
}

// IsDevelopmentOnly reports whether the Root CA key backend is development-only.
func (m *Manager) IsDevelopmentOnly() bool {
	return m.km.IsDevelopmentOnly()
}

// KeyManager exposes the underlying shared KeyManager.
func (m *Manager) KeyManager() *keystore.KeyManager {
	return m.km
}

// Verifier exposes the underlying shared CertificateVerifier.
func (m *Manager) Verifier() *certificate.CertificateVerifier {
	return m.verifier
}

// CertificateService exposes the underlying shared CertificateService.
func (m *Manager) CertificateService() *certificate.CertificateService {
	return m.certService
}

// Init generates a dedicated Root CA key pair and self-signed X.509 v3 Root certificate.
func (m *Manager) Init(ctx context.Context, req InitRequest) (*certificate.IssuedCertificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	subjectName, err := req.Subject.ToPKIXName()
	if err != nil {
		return nil, err
	}

	alg := req.Algorithm
	if alg == "" {
		alg = pqcmldsa.DefaultAlgorithm
	}
	profile, err := certificate.DefaultRootProfile(alg, req.Validity, req.MaxPathLen)
	if err != nil {
		return nil, err
	}

	certPath, recordPath, err := m.certPaths()
	if err != nil {
		return nil, err
	}
	for _, path := range []string{certPath, recordPath} {
		if _, statErr := os.Lstat(path); statErr == nil {
			return nil, pkierrors.Wrap("root_init", pkierrors.ErrCertificateAlreadyExists, "Root CA certificate already exists; refusing to replace trust anchor")
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, pkierrors.Wrap("root_init", statErr, "failed to check existing Root CA files")
		}
	}

	digest, err := InitApprovalDigest(req)
	if err != nil {
		return nil, err
	}
	actor, accessMeta, err := m.authorize(ctx, authz.ActionRootInit, "root.init", RootKeyID, digest, req.Approvals, req.AuthorizedBy)
	if err != nil {
		return nil, err
	}
	req.AuthorizedBy = actor

	rootRef := m.km.ReferenceFor(RootKeyID)
	var rootPub crypto.PublicKey
	var storageSecurity string
	existing, lookupErr := m.km.LookupMetadata(ctx, rootRef)
	switch {
	case lookupErr == nil:
		// A key without a certificate means a previous init stopped part-way.
		if !req.ResumeWithExistingKey {
			return nil, pkierrors.Wrap("root_init", pkierrors.ErrKeyAlreadyExists, "Root CA key exists but no Root certificate was written (interrupted initialization); re-run with --resume to self-sign the existing key")
		}
		if existing.Status != keystore.KeyStatusActive || existing.Role != string(certificate.RoleRoot) {
			return nil, pkierrors.Wrap("root_init", pkierrors.ErrKeyNotActive, fmt.Sprintf("existing Root key has status %q and role %q; refusing to resume", existing.Status, existing.Role))
		}
		if existing.Algorithm != alg {
			return nil, pkierrors.Wrap("root_init", pkierrors.ErrInvalidAlgorithm, fmt.Sprintf("existing Root key algorithm %s does not match requested %s", existing.Algorithm, alg))
		}
		rootPub, err = m.km.GetPublicKey(ctx, rootRef)
		if err != nil {
			return nil, err
		}
		storageSecurity = existing.StorageSecurityLevel
	case errors.Is(lookupErr, pkierrors.ErrKeyNotFound):
		keyRes, err := m.km.GenerateKey(ctx, keystore.KeyGenerationRequest{
			KeyID:     RootKeyID,
			Algorithm: alg,
			Role:      string(certificate.RoleRoot),
		})
		if err != nil {
			return nil, err
		}
		rootRef = keyRes.Reference
		rootPub = keyRes.PublicKey
		storageSecurity = keyRes.Metadata.StorageSecurityLevel
	default:
		return nil, lookupErr
	}

	backupMeta := &certificate.BackupMetadata{
		RequiresOfflineKeyBackup:     true,
		PrivateKeyBackedUpSeparately: false,
		PrivateKeyStorageSecurity:    storageSecurity,
		RecoveryProcedureDoc:         "docs/ROOT_KEY_CEREMONY.md",
	}

	issued, err := m.certService.CreateCertificate(ctx, certificate.IssueCertificateRequest{
		CertificateID:    RootKeyID,
		IssuerID:         RootKeyID,
		Profile:          profile,
		Subject:          subjectName,
		SubjectPublicKey: rootPub,
		SubjectKeyID:     RootKeyID,
		IssuerKeyRef:     rootRef,
		AuthorizedBy:     req.AuthorizedBy,
		BackupMetadata:   backupMeta,
	})
	if err != nil {
		return nil, err
	}

	// CreateCertificate already proved the signer matches rootPub (self-signed
	// issuance checks the key pair), so verify against the public key alone
	// rather than opening a second signing session.
	if _, err := m.verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
		Certificate:       issued.Certificate,
		ExpectedPublicKey: rootPub,
	}); err != nil {
		return nil, err
	}

	if err := certificate.SaveCertificateArtifact(m.certsDir, RootCertFilename, RootRecordFilename, issued.PEM, issued.Record, false); err != nil {
		return nil, err
	}

	if err := m.auditor.Log(ctx, audit.NewEvent(
		"root.init",
		req.AuthorizedBy,
		string(certificate.RoleRoot),
		"certificate",
		RootKeyID,
		m.km.ProviderBackend(),
		string(alg),
		audit.OutcomeSuccess,
		"",
		mergeMeta(map[string]string{
			"serial_number":           issued.Record.SerialNumber,
			"certificate_fingerprint": issued.Record.CertificateFingerprint,
			"public_key_fingerprint":  issued.Record.PublicKeyFingerprint,
		}, accessMeta),
	)); err != nil {
		return nil, err
	}

	return issued, nil
}

// LoadCertificate parses and returns the stored Root CA certificate and its metadata record.
func (m *Manager) LoadCertificate(ctx context.Context) (*x509.Certificate, certificate.CertificateRecord, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, certificate.CertificateRecord{}, nil, err
	}
	return certificate.LoadCertificateArtifact(m.certsDir, RootCertFilename, RootRecordFilename)
}

// SignIntermediateCSR validates an Intermediate CA CSR and signs an X.509 v3
// Intermediate CA certificate offline using the Root CA private key and policy.
func (m *Manager) SignIntermediateCSR(ctx context.Context, req SignIntermediateRequest) (*certificate.IssuedCertificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rootCert, rootRec, _, err := m.LoadCertificate(ctx)
	if err != nil {
		return nil, err
	}
	rootSigner, err := m.km.GetSigner(ctx, m.km.ReferenceFor(RootKeyID))
	if err != nil {
		return nil, err
	}
	if _, err := m.verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
		Certificate:       rootCert,
		ExpectedPublicKey: rootSigner.Public(),
		ExpectedSigner:    rootSigner,
	}); err != nil {
		return nil, err
	}

	var profile certificate.CertificateProfile
	if req.Profile != nil {
		profile = *req.Profile
		if err := profile.Validate(); err != nil {
			return nil, err
		}
	} else {
		profile, err = certificate.DefaultIntermediateProfile(
			req.PermittedSubjectAlgs,
			[]pqcmldsa.Algorithm{rootRec.SubjectKeyAlgorithm},
			req.Validity,
		)
		if err != nil {
			return nil, err
		}
	}
	if profile.Role != certificate.RoleIntermediate {
		return nil, pkierrors.Wrap("root_sign_intermediate", pkierrors.ErrInvalidProfile, "profile role must be intermediate")
	}

	authorizer := req.Authorizer
	if authorizer == nil {
		// Fail closed: without an explicit policy, only Intermediate CSRs from
		// the Root's own organization are eligible for signing.
		if len(rootCert.Subject.Organization) == 0 {
			return nil, pkierrors.Wrap("root_sign_intermediate", pkierrors.ErrUnauthorizedIdentity, "an Intermediate enrollment authorizer is required when the Root certificate has no Organization")
		}
		authorizer = certificate.IntermediateEnrollmentPolicy{AllowedOrganizations: rootCert.Subject.Organization}
	}

	validated, err := m.csrValidator.Validate(ctx, certificate.CSRValidationRequest{
		CSRPEM:     req.CSRPEM,
		Profile:    profile,
		Authorizer: authorizer,
	})
	if err != nil {
		_ = m.auditor.Log(ctx, audit.NewEvent(
			"root.sign_intermediate",
			req.AuthorizedBy,
			string(certificate.RoleRoot),
			"certificate",
			"intermediate-ca",
			m.km.ProviderBackend(),
			"",
			audit.OutcomeDenied,
			err.Error(),
			nil,
		))
		return nil, err
	}

	certID := strings.TrimSpace(req.CertificateID)
	if certID == "" {
		certID = "intermediate-ca"
	}

	digest, err := SignIntermediateApprovalDigest(req)
	if err != nil {
		return nil, err
	}
	actor, accessMeta, err := m.authorize(ctx, authz.ActionRootSignIntermediate, "root.sign_intermediate", certID, digest, req.Approvals, req.AuthorizedBy)
	if err != nil {
		return nil, err
	}
	req.AuthorizedBy = actor

	issued, err := m.certService.CreateCertificate(ctx, certificate.IssueCertificateRequest{
		CertificateID:         certID,
		CRLDistributionPoints: req.CRLDistributionPoints,
		OCSPServers:           req.OCSPServers,
		IssuingCertificateURL: req.IssuingCertificateURLs,
		IssuerID:              RootKeyID,
		Profile:               profile,
		Subject:               validated.Subject,
		SubjectPublicKey:      validated.SubjectPublicKey,
		SubjectKeyID:          certID,
		IssuerKeyRef:          m.km.ReferenceFor(RootKeyID),
		IssuerCert:            rootCert,
		NotBefore:             req.NotBefore,
		AuthorizedBy:          req.AuthorizedBy,
	})
	if err != nil {
		return nil, err
	}

	if _, err := m.verifier.VerifyIntermediateCertificate(ctx, certificate.IntermediateVerificationRequest{
		Certificate:       issued.Certificate,
		Roots:             []*x509.Certificate{rootCert},
		ExpectedPublicKey: validated.SubjectPublicKey,
		AtTime:            issued.Certificate.NotBefore.UTC(),
	}); err != nil {
		return nil, err
	}

	if err := m.auditor.Log(ctx, audit.NewEvent(
		"root.sign_intermediate",
		req.AuthorizedBy,
		string(certificate.RoleRoot),
		"certificate",
		certID,
		m.km.ProviderBackend(),
		string(validated.SubjectKeyAlgorithm),
		audit.OutcomeSuccess,
		"",
		mergeMeta(map[string]string{
			"serial_number":              issued.Record.SerialNumber,
			"issuer_signature_algorithm": string(issued.Record.IssuerSignatureAlgorithm),
			"certificate_fingerprint":    issued.Record.CertificateFingerprint,
			"csr_fingerprint":            validated.CSRFingerprint,
		}, accessMeta),
	)); err != nil {
		return nil, err
	}

	return issued, nil
}

func (m *Manager) authority() *revocation.Authority {
	return &revocation.Authority{
		IssuerID: RootKeyID,
		Role:     string(certificate.RoleRoot),
		Backend:  m.km.ProviderBackend(),
		Store:    m.revocations,
		IsIssued: func(ctx context.Context, serialHex string) (bool, error) {
			return m.serials.IsAllocated(ctx, RootKeyID, serialHex)
		},
		Auditor: m.auditor,
		CRLDir:  m.crlDir,
	}
}

// Revoke records the revocation of a certificate issued by the Root (an
// Intermediate CA). Publish a new CRL afterwards with CreateCRL.
func (m *Manager) Revoke(ctx context.Context, req RevokeRequest) (*revocation.Entry, error) {
	digest, err := RevokeApprovalDigest(req)
	if err != nil {
		return nil, err
	}
	actor, accessMeta, err := m.authorize(ctx, authz.ActionRootRevoke, "root.revoke", req.SerialHex, digest, req.Approvals, req.AuthorizedBy)
	if err != nil {
		return nil, err
	}
	return m.authority().Revoke(ctx, revocation.RevokeRequest{SerialHex: req.SerialHex, Reason: req.Reason, AuthorizedBy: actor, AuditMeta: accessMeta})
}

// ListRevocations returns all revocations recorded by the Root.
func (m *Manager) ListRevocations(ctx context.Context) ([]revocation.Entry, error) {
	return m.revocations.List(ctx, RootKeyID)
}

// CreateCRL signs a full Root CRL (default nextUpdate 90 days).
func (m *Manager) CreateCRL(ctx context.Context, req CRLRequest) (*revocation.CRL, error) {
	if req.NextUpdate == 0 {
		req.NextUpdate = DefaultRootCRLValidity
	}
	digest, err := CRLApprovalDigest(req)
	if err != nil {
		return nil, err
	}
	actor, accessMeta, err := m.authorize(ctx, authz.ActionRootCRL, "root.crl", RootKeyID, digest, req.Approvals, req.AuthorizedBy)
	if err != nil {
		return nil, err
	}
	rootCert, _, _, err := m.LoadCertificate(ctx)
	if err != nil {
		return nil, err
	}
	signer, err := m.km.GetSigner(ctx, m.km.ReferenceFor(RootKeyID))
	if err != nil {
		return nil, err
	}
	return m.authority().CreateCRL(ctx, revocation.CRLRequest{
		Signer: signer, IssuerCert: rootCert, NextUpdate: req.NextUpdate, AuthorizedBy: actor, AuditMeta: accessMeta,
	})
}

// Inspect returns the parsed Root CA certificate, record, and non-secret key metadata.
func (m *Manager) Inspect(ctx context.Context) (*InspectionResult, error) {
	cert, rec, pemBytes, err := m.LoadCertificate(ctx)
	if err != nil {
		return nil, err
	}
	insp, err := m.km.InspectKey(ctx, m.km.ReferenceFor(RootKeyID))
	if err != nil {
		return nil, err
	}
	return &InspectionResult{
		Certificate:     cert,
		CertificatePEM:  string(pemBytes),
		Record:          rec,
		KeyMetadata:     insp.Metadata,
		DevelopmentOnly: m.km.IsDevelopmentOnly(),
	}, nil
}

// Verify validates the stored Root CA certificate (or certPEMOverride if provided)
// against the stored Root key pair using the canonical CertificateVerifier.
func (m *Manager) Verify(ctx context.Context, certPEMOverride []byte, trustStore *x509.CertPool) (*certificate.RootVerificationResult, error) {
	var cert *x509.Certificate
	var err error
	if len(certPEMOverride) > 0 {
		cert, err = certificate.ParseCertificatePEM(certPEMOverride)
		if err != nil {
			return nil, err
		}
	} else {
		cert, _, _, err = m.LoadCertificate(ctx)
		if err != nil {
			return nil, err
		}
	}

	rootRef := m.km.ReferenceFor(RootKeyID)
	signer, err := m.km.GetSigner(ctx, rootRef)
	if err != nil {
		return nil, err
	}

	return m.verifier.VerifyRootCertificate(ctx, certificate.RootVerificationRequest{
		Certificate:       cert,
		ExpectedPublicKey: signer.Public(),
		ExpectedSigner:    signer,
		TrustStore:        trustStore,
	})
}

// ExportCertificatePEM validates and returns the Root CA certificate PEM bytes.
func (m *Manager) ExportCertificatePEM(ctx context.Context) ([]byte, certificate.CertificateRecord, error) {
	_, rec, pemBytes, err := m.LoadCertificate(ctx)
	if err != nil {
		return nil, certificate.CertificateRecord{}, err
	}
	if err := m.auditor.Log(ctx, audit.NewEvent(
		"root.export",
		"root-manager",
		string(certificate.RoleRoot),
		"certificate",
		RootKeyID,
		m.km.ProviderBackend(),
		string(rec.SubjectKeyAlgorithm),
		audit.OutcomeSuccess,
		"",
		map[string]string{
			"certificate_fingerprint": rec.CertificateFingerprint,
		},
	)); err != nil {
		return nil, certificate.CertificateRecord{}, err
	}
	return pemBytes, rec, nil
}

func (m *Manager) certPaths() (certPath, recordPath string, err error) {
	certPath, err = filesystem.ResolveSafePath(m.certsDir, RootCertFilename)
	if err != nil {
		return "", "", err
	}
	recordPath, err = filesystem.ResolveSafePath(m.certsDir, RootRecordFilename)
	if err != nil {
		return "", "", err
	}
	return certPath, recordPath, nil
}

// FormatSummaryLine formats a concise description for Root CA CLI reporting.
func FormatSummaryLine(rec certificate.CertificateRecord) string {
	return fmt.Sprintf("%s (%s, serial=%s)", rec.Subject, rec.SubjectKeyAlgorithm, rec.SerialNumber)
}
