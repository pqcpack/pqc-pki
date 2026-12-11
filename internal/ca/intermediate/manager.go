// Package intermediate implements the Intermediate Certificate Authority
// orchestrator built strictly on top of the canonical KeyManager, CSRManager,
// SerialNumberManager, CertificateService, and CertificateVerifier engines.
package intermediate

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
	// IntermediateKeyID is the canonical key identifier for the Intermediate CA key pair.
	IntermediateKeyID = "intermediate-ca"
	// IntermediateCSRFilename is the canonical Intermediate CA CSR PEM filename.
	IntermediateCSRFilename = "intermediate-ca.csr.pem"
	// IntermediateCertFilename is the canonical Intermediate CA certificate PEM filename.
	IntermediateCertFilename = "intermediate-ca.crt.pem"
	// IntermediateRecordFilename stores the canonical CertificateRecord for the Intermediate CA.
	IntermediateRecordFilename = "intermediate-ca.record.json"

	dirRequests     = "requests"
	dirCertificates = "certificates"
	dirIssued       = "issued"
	dirSerials      = "serials"
)

// InitRequest configures Intermediate CA independent key generation.
type InitRequest struct {
	Algorithm    pqcmldsa.Algorithm
	AuthorizedBy string
	Approvals    []*authz.Approval
}

// CreateCSRRequest configures Intermediate CA CSR generation.
type CreateCSRRequest struct {
	Subject certificate.SubjectConfig
	Force   bool
}

// ImportCertificateRequest configures importing the Root-signed Intermediate certificate.
type ImportCertificateRequest struct {
	CertPEM      []byte
	RootCertPEM  []byte
	AuthorizedBy string
}

// VerifyRequest configures Root -> Intermediate certificate chain verification.
type VerifyRequest struct {
	RootCertPEM     []byte
	Roots           []*x509.Certificate
	CertPEMOverride []byte
}

// InspectionResult summarizes Intermediate CA key, CSR, and certificate state without private keys.
type InspectionResult struct {
	KeyMetadata     keystore.KeyMetadata           `json:"key_metadata"`
	CSRPEM          string                         `json:"csr_pem,omitempty"`
	CSRSubject      string                         `json:"csr_subject,omitempty"`
	CSRAlgorithm    pqcmldsa.Algorithm             `json:"csr_algorithm,omitempty"`
	Certificate     *x509.Certificate              `json:"-"`
	CertificatePEM  string                         `json:"certificate_pem,omitempty"`
	Record          *certificate.CertificateRecord `json:"record,omitempty"`
	DevelopmentOnly bool                           `json:"development_only"`
}

// IssueLeafRequest configures Leaf CSR validation and certificate issuance by the Intermediate CA.
type IssueLeafRequest struct {
	CertificateID        string
	CSRPEM               []byte
	ProfileName          string
	Profile              *certificate.CertificateProfile
	PermittedSubjectAlgs []pqcmldsa.Algorithm
	Validity             time.Duration
	NotBefore            time.Time
	Authorizer           certificate.IdentityAuthorizer
	AuthorizedBy         string
	Approvals            []*authz.Approval
	IsRenewal            bool
	// Revocation pointers embedded in the Leaf certificate.
	CRLDistributionPoints  []string
	OCSPServers            []string
	IssuingCertificateURLs []string
}

// RevokeRequest revokes a Leaf certificate issued by this Intermediate.
type RevokeRequest struct {
	SerialHex    string
	Reason       revocation.Reason
	AuthorizedBy string
	Approvals    []*authz.Approval
}

// CRLRequest issues an Intermediate CRL.
type CRLRequest struct {
	NextUpdate   time.Duration
	AuthorizedBy string
	Approvals    []*authz.Approval
}

// DefaultIntermediateCRLValidity is the nextUpdate window for Intermediate CRLs.
const DefaultIntermediateCRLValidity = 7 * 24 * time.Hour

// IssuedLeafResult returns the issued Leaf certificate, record, and Leaf+Intermediate chain PEM.
type IssuedLeafResult struct {
	Issued   *certificate.IssuedCertificate
	ChainPEM []byte
}

// Manager orchestrates Intermediate CA key generation, CSR generation,
// certificate import, inspection, verification, and Leaf issuance using shared PKI engines.
type Manager struct {
	interDir     string
	requestsDir  string
	certsDir     string
	issuedDir    string
	km           *keystore.KeyManager
	csrManager   *certificate.CSRManager
	csrValidator *certificate.CSRValidator
	serials      *certificate.SerialNumberManager
	certService  *certificate.CertificateService
	verifier     *certificate.CertificateVerifier
	auditor      audit.Logger
	gate         authz.Gate
	revocations  revocation.Store
	crlDir       string
}

// NewManager constructs an Intermediate CA Manager using shared PKI engines.
func NewManager(
	interDir string,
	km *keystore.KeyManager,
	serialStore certificate.SerialStore,
	auditor audit.Logger,
) (*Manager, error) {
	if strings.TrimSpace(interDir) == "" {
		return nil, pkierrors.Wrap("new_intermediate_manager", pkierrors.ErrInvalidInput, "intermediate directory must not be empty")
	}
	if km == nil {
		return nil, pkierrors.Wrap("new_intermediate_manager", pkierrors.ErrInvalidInput, "key manager must not be nil")
	}
	if auditor == nil {
		auditor = audit.NopLogger{}
	}

	absDir, err := filepath.Abs(interDir)
	if err != nil {
		return nil, pkierrors.Wrap("new_intermediate_manager", err, "failed to resolve intermediate directory")
	}
	if err := filesystem.EnsureDir(absDir, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}
	requestsDir, err := filesystem.ResolveSafePath(absDir, dirRequests)
	if err != nil {
		return nil, err
	}
	if err := filesystem.EnsureDir(requestsDir, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}
	certsDir, err := filesystem.ResolveSafePath(absDir, dirCertificates)
	if err != nil {
		return nil, err
	}
	if err := filesystem.EnsureDir(certsDir, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}
	issuedDir, err := filesystem.ResolveSafePath(absDir, dirIssued)
	if err != nil {
		return nil, err
	}
	if err := filesystem.EnsureDir(issuedDir, filesystem.PublicDirPerm, false); err != nil {
		return nil, err
	}

	if serialStore == nil {
		serialsDir, err := filesystem.ResolveSafePath(absDir, dirSerials)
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
	csrMgr, err := certificate.NewCSRManager(km, auditor)
	if err != nil {
		return nil, err
	}
	csrValidator := certificate.NewCSRValidator(auditor)
	certSvc, err := certificate.NewCertificateService(km, serialMgr, auditor)
	if err != nil {
		return nil, err
	}
	verifier := certificate.NewCertificateVerifier(auditor)
	revDir, err := filesystem.ResolveSafePath(absDir, "revocation")
	if err != nil {
		return nil, err
	}
	revStore, err := revocation.NewFileStore(revDir)
	if err != nil {
		return nil, err
	}
	crlDir, err := filesystem.ResolveSafePath(absDir, "crl")
	if err != nil {
		return nil, err
	}

	return &Manager{
		interDir:     absDir,
		requestsDir:  requestsDir,
		certsDir:     certsDir,
		issuedDir:    issuedDir,
		km:           km,
		csrManager:   csrMgr,
		csrValidator: csrValidator,
		serials:      serialMgr,
		certService:  certSvc,
		verifier:     verifier,
		auditor:      auditor,
		revocations:  revStore,
		crlDir:       crlDir,
	}, nil
}

// SetAccessGate enforces an access-control policy on protected operations.
func (m *Manager) SetAccessGate(g authz.Gate) { m.gate = g }

// HasAccessGate reports whether an access policy is enforced.
func (m *Manager) HasAccessGate() bool { return m.gate != nil }

// SetRevocationStore replaces the default file revocation store.
func (m *Manager) SetRevocationStore(s revocation.Store) {
	if s != nil {
		m.revocations = s
	}
}

func (m *Manager) authorize(ctx context.Context, action authz.Action, auditAction, resourceID, digest string, approvals []*authz.Approval, fallback string) (string, map[string]string, error) {
	actor, decision, err := authz.Enforce(ctx, m.gate, action, digest, approvals, fallback)
	if err != nil {
		_ = m.auditor.Log(ctx, audit.NewEvent(auditAction, fallback, string(certificate.RoleIntermediate), "authorization", resourceID,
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

// IssueLeafApprovalDigest returns the approval subject digest for req. The
// certificate ID must be the final one (pass --id when approvals are required).
func IssueLeafApprovalDigest(req IssueLeafRequest) (string, error) {
	profile := req.ProfileName
	if req.Profile != nil {
		profile = req.Profile.Name
	}
	if strings.TrimSpace(profile) == "" {
		profile = certificate.ProfileServer
	}
	// Bind the validity that will actually be issued, not "default".
	validity := req.Validity
	if validity <= 0 {
		if req.Profile != nil {
			validity = req.Profile.Validity
		} else {
			validity = certificate.DefaultLeafValidityFor(profile)
		}
	}
	return authz.IssuanceDigest(authz.ActionIntermediateIssueLeaf, req.CSRPEM, strings.TrimSpace(req.CertificateID), strings.ToLower(strings.TrimSpace(profile)),
		validity, req.NotBefore, req.CRLDistributionPoints, req.OCSPServers, req.IssuingCertificateURLs)
}

// RevokeApprovalDigest returns the approval subject digest for req.
func RevokeApprovalDigest(req RevokeRequest) (string, error) {
	serial, err := revocation.NormalizeSerialHex(req.SerialHex)
	if err != nil {
		return "", err
	}
	return authz.RevocationDigest(authz.ActionIntermediateRevoke, IntermediateKeyID, serial, int(req.Reason))
}

// CRLApprovalDigest returns the approval subject digest for req.
func CRLApprovalDigest(req CRLRequest) (string, error) {
	if req.NextUpdate == 0 {
		req.NextUpdate = DefaultIntermediateCRLValidity
	}
	return authz.CRLDigest(authz.ActionIntermediateCRL, IntermediateKeyID, req.NextUpdate)
}

func (m *Manager) authority() *revocation.Authority {
	return &revocation.Authority{
		IssuerID: IntermediateKeyID,
		Role:     string(certificate.RoleIntermediate),
		Backend:  m.km.ProviderBackend(),
		Store:    m.revocations,
		IsIssued: m.isIssued,
		Auditor:  m.auditor,
		CRLDir:   m.crlDir,
	}
}

func (m *Manager) isIssued(ctx context.Context, serialHex string) (bool, error) {
	return m.serials.IsAllocated(ctx, IntermediateKeyID, serialHex)
}

// Revoke records the revocation of a Leaf issued by this Intermediate.
func (m *Manager) Revoke(ctx context.Context, req RevokeRequest) (*revocation.Entry, error) {
	digest, err := RevokeApprovalDigest(req)
	if err != nil {
		return nil, err
	}
	actor, accessMeta, err := m.authorize(ctx, authz.ActionIntermediateRevoke, "intermediate.revoke", req.SerialHex, digest, req.Approvals, req.AuthorizedBy)
	if err != nil {
		return nil, err
	}
	return m.authority().Revoke(ctx, revocation.RevokeRequest{SerialHex: req.SerialHex, Reason: req.Reason, AuthorizedBy: actor, AuditMeta: accessMeta})
}

// ListRevocations returns all revocations recorded by this Intermediate.
func (m *Manager) ListRevocations(ctx context.Context) ([]revocation.Entry, error) {
	return m.revocations.List(ctx, IntermediateKeyID)
}

// CreateCRL signs a full Intermediate CRL (default nextUpdate 7 days).
func (m *Manager) CreateCRL(ctx context.Context, req CRLRequest) (*revocation.CRL, error) {
	if req.NextUpdate == 0 {
		req.NextUpdate = DefaultIntermediateCRLValidity
	}
	digest, err := CRLApprovalDigest(req)
	if err != nil {
		return nil, err
	}
	actor, accessMeta, err := m.authorize(ctx, authz.ActionIntermediateCRL, "intermediate.crl", IntermediateKeyID, digest, req.Approvals, req.AuthorizedBy)
	if err != nil {
		return nil, err
	}
	interCert, _, _, err := m.LoadCertificate(ctx)
	if err != nil {
		return nil, err
	}
	signer, err := m.km.GetSigner(ctx, m.km.ReferenceFor(IntermediateKeyID))
	if err != nil {
		return nil, err
	}
	return m.authority().CreateCRL(ctx, revocation.CRLRequest{
		Signer: signer, IssuerCert: interCert, NextUpdate: req.NextUpdate, AuthorizedBy: actor, AuditMeta: accessMeta,
	})
}

// OCSPResponderOptions configures NewOCSPResponder.
type OCSPResponderOptions struct {
	// Validity is the nextUpdate window (default 1h, max 7 days).
	Validity time.Duration
	// MaxConcurrent bounds concurrent signing operations (default 8).
	MaxConcurrent int
	// DelegatedCert and DelegatedSigner select an RFC 6960 §4.2.2.2 delegated
	// responder: a certificate this CA issued with the ocsp-signer profile,
	// and its key. The Intermediate CA key is then never loaded, so the
	// network-facing responder cannot be turned into a certificate-signing
	// oracle.
	DelegatedCert   *x509.Certificate
	DelegatedSigner crypto.Signer
	// RequireDelegated refuses to sign responses with the CA key.
	RequireDelegated bool
}

// NewOCSPResponder returns an RFC 6960 responder for this Intermediate CA.
// Status comes from the revocation store and the serial ledger, so a
// responder sharing the SQL ledger sees revocations made on the CA host.
func (m *Manager) NewOCSPResponder(ctx context.Context, opts OCSPResponderOptions) (*revocation.Responder, error) {
	interCert, _, _, err := m.LoadCertificate(ctx)
	if err != nil {
		return nil, err
	}
	r := revocation.Responder{
		IssuerID:   IntermediateKeyID,
		IssuerCert: interCert,
		Store:      m.revocations,
		IsIssued:   m.isIssued,
		Validity:   opts.Validity,
	}
	switch {
	case opts.DelegatedCert != nil || opts.DelegatedSigner != nil:
		if opts.DelegatedCert == nil || opts.DelegatedSigner == nil {
			return nil, pkierrors.Wrap("ocsp_responder", pkierrors.ErrInvalidInput, "a delegated responder needs both its certificate and its key")
		}
		if !certificate.HasOCSPNoCheck(opts.DelegatedCert) {
			return nil, pkierrors.Wrap("ocsp_responder", pkierrors.ErrInvalidProfile, "the delegated responder certificate lacks id-pkix-ocsp-nocheck; issue it with the ocsp-signer profile")
		}
		serial := fmt.Sprintf("%x", opts.DelegatedCert.SerialNumber)
		issued, err := m.isIssued(ctx, serial)
		if err != nil {
			return nil, err
		}
		if !issued {
			return nil, pkierrors.Wrap("ocsp_responder", pkierrors.ErrInvalidCertificate, "the delegated responder certificate is not in this CA's serial ledger")
		}
		entry, err := m.revocations.Get(ctx, IntermediateKeyID, serial)
		if err != nil {
			return nil, err
		}
		if entry != nil {
			return nil, pkierrors.Wrap("ocsp_responder", pkierrors.ErrCertificateRevoked, "the delegated responder certificate has been revoked")
		}
		r.ResponderCert, r.Signer = opts.DelegatedCert, opts.DelegatedSigner
	case opts.RequireDelegated:
		return nil, pkierrors.Wrap("ocsp_responder", pkierrors.ErrPolicyViolation, "a delegated OCSP responder certificate is required (the Intermediate CA key is not used for OCSP)")
	default:
		signer, err := m.km.GetSigner(ctx, m.km.ReferenceFor(IntermediateKeyID))
		if err != nil {
			return nil, err
		}
		r.Signer = signer
	}
	return revocation.NewResponder(r, opts.MaxConcurrent)
}

// Auditor returns the audit logger this manager writes to.
func (m *Manager) Auditor() audit.Logger { return m.auditor }

// OpenManager wires an Intermediate CA Manager using the requested KeyProvider backend.
func OpenManager(interDir, backend string, auditor audit.Logger) (*Manager, error) {
	if strings.TrimSpace(interDir) == "" {
		return nil, pkierrors.Wrap("open_intermediate_manager", pkierrors.ErrInvalidInput, "intermediate directory must not be empty")
	}
	km, _, err := keystore.OpenKeyManager(interDir, backend, auditor)
	if err != nil {
		return nil, err
	}
	return NewManager(interDir, km, nil, auditor)
}

// IsDevelopmentOnly reports whether the configured KeyProvider is development-only.
func (m *Manager) IsDevelopmentOnly() bool { return m.km.IsDevelopmentOnly() }

// KeyManager exposes the shared KeyManager.
func (m *Manager) KeyManager() *keystore.KeyManager { return m.km }

// Verifier exposes the shared CertificateVerifier.
func (m *Manager) Verifier() *certificate.CertificateVerifier { return m.verifier }

// CertificateService exposes the shared CertificateService.
func (m *Manager) CertificateService() *certificate.CertificateService { return m.certService }

// Init generates an independent ML-DSA key pair on the Intermediate CA host.
func (m *Manager) Init(ctx context.Context, req InitRequest) (*keystore.GeneratedKeyResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	alg := req.Algorithm
	if alg == "" {
		alg = pqcmldsa.DefaultAlgorithm
	}
	fallback := strings.TrimSpace(req.AuthorizedBy)
	if fallback == "" {
		fallback = "intermediate-manager"
	}
	digest, err := InitApprovalDigest(req)
	if err != nil {
		return nil, err
	}
	actor, accessMeta, err := m.authorize(ctx, authz.ActionKeyGenerate, "intermediate.init", IntermediateKeyID, digest, req.Approvals, fallback)
	if err != nil {
		return nil, err
	}

	res, err := m.km.GenerateKey(ctx, keystore.KeyGenerationRequest{
		KeyID:     IntermediateKeyID,
		Algorithm: alg,
		Role:      string(certificate.RoleIntermediate),
	})
	if err != nil {
		return nil, err
	}

	if err := m.auditor.Log(ctx, audit.NewEvent(
		"intermediate.init",
		actor,
		string(certificate.RoleIntermediate),
		"key",
		IntermediateKeyID,
		m.km.ProviderBackend(),
		string(alg),
		audit.OutcomeSuccess,
		"",
		mergeMeta(map[string]string{
			"public_key_fingerprint": res.Metadata.PublicKeyFingerprint,
		}, accessMeta),
	)); err != nil {
		return nil, err
	}
	return res, nil
}

// InitApprovalDigest returns the key.generate approval subject for req.
func InitApprovalDigest(req InitRequest) (string, error) {
	alg := req.Algorithm
	if alg == "" {
		alg = pqcmldsa.DefaultAlgorithm
	}
	return authz.KeyDigest(authz.ActionKeyGenerate, IntermediateKeyID, string(alg), string(certificate.RoleIntermediate))
}

// CreateCSR generates and persists an ML-DSA-signed Intermediate CA CSR without
// exposing or transferring the Intermediate CA private key.
func (m *Manager) CreateCSR(ctx context.Context, req CreateCSRRequest) (*certificate.CreatedCSR, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Subject.Organization) == "" {
		return nil, pkierrors.Wrap("intermediate_create_csr", pkierrors.ErrInvalidInput, "Intermediate CA CSR organization must not be empty")
	}
	subjectName, err := req.Subject.ToPKIXName()
	if err != nil {
		return nil, err
	}

	csrPath, err := filesystem.ResolveSafePath(m.requestsDir, IntermediateCSRFilename)
	if err != nil {
		return nil, err
	}
	if !req.Force {
		if _, statErr := os.Lstat(csrPath); statErr == nil {
			return nil, pkierrors.Wrap("intermediate_create_csr", pkierrors.ErrCertificateAlreadyExists, "Intermediate CA CSR already exists; pass --force to regenerate")
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, pkierrors.Wrap("intermediate_create_csr", statErr, "failed to check existing CSR")
		}
	}

	created, err := m.csrManager.CreateCSR(ctx, certificate.CSRCreateRequest{
		KeyRef:  m.km.ReferenceFor(IntermediateKeyID),
		Role:    certificate.RoleIntermediate,
		Subject: subjectName,
	})
	if err != nil {
		return nil, err
	}

	if err := filesystem.WriteFileAtomic(csrPath, created.PEM, filesystem.PublicFilePerm, req.Force); err != nil {
		return nil, pkierrors.Wrap("intermediate_create_csr", err, "failed to persist Intermediate CA CSR")
	}

	if err := m.auditor.Log(ctx, audit.NewEvent(
		"intermediate.create_csr",
		"intermediate-manager",
		string(certificate.RoleIntermediate),
		"csr",
		IntermediateKeyID,
		m.km.ProviderBackend(),
		string(created.Algorithm),
		audit.OutcomeSuccess,
		"",
		map[string]string{
			"csr_fingerprint":        created.CSRFingerprint,
			"public_key_fingerprint": created.PublicKeyFingerprint,
		},
	)); err != nil {
		return nil, err
	}
	return created, nil
}

// ImportCertificate validates and persists a Root-signed Intermediate CA certificate,
// verifying it matches the local Intermediate key pair and CA constraints.
func (m *Manager) ImportCertificate(ctx context.Context, req ImportCertificateRequest) (*certificate.CertificateRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(req.RootCertPEM) == 0 {
		// Fail closed: without the trusted Root, the certificate's issuer
		// signature and chain cannot be checked, so refuse the import.
		return nil, pkierrors.Wrap("import_intermediate_cert", pkierrors.ErrUntrustedRoot, "the trusted Root CA certificate is required to verify the Intermediate certificate chain on import")
	}
	cert, err := certificate.ParseCertificatePEM(req.CertPEM)
	if err != nil {
		return nil, err
	}

	ref := m.km.ReferenceFor(IntermediateKeyID)
	signer, err := m.km.GetSigner(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := pqcmldsa.VerifyKeyPairMatch(signer, cert.PublicKey); err != nil {
		return nil, err
	}
	pub := signer.Public()
	pubAlg, err := pqcmldsa.AlgorithmFromPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sigAlg, err := pqcmldsa.AlgorithmFromSignatureAlgorithm(cert.SignatureAlgorithm)
	if err != nil {
		return nil, pkierrors.Wrap("import_intermediate_cert", errors.Join(pkierrors.ErrInvalidCertificate, err), "Intermediate certificate signature algorithm must be ML-DSA")
	}
	if cert.Version != 3 {
		return nil, pkierrors.Wrap("import_intermediate_cert", pkierrors.ErrInvalidCertificate, fmt.Sprintf("expected X.509 v3 certificate, got v%d", cert.Version))
	}
	if err := certificate.ValidateSerialRFC5280(cert.SerialNumber); err != nil {
		return nil, err
	}
	if !cert.BasicConstraintsValid || !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		return nil, pkierrors.Wrap("import_intermediate_cert", pkierrors.ErrPolicyViolation, "Intermediate certificate must enforce CA=TRUE and pathLen=0")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, pkierrors.Wrap("import_intermediate_cert", pkierrors.ErrPolicyViolation, "Intermediate certificate must include KeyUsageCertSign and KeyUsageCRLSign")
	}
	if len(cert.SubjectKeyId) == 0 || len(cert.AuthorityKeyId) == 0 {
		return nil, pkierrors.Wrap("import_intermediate_cert", pkierrors.ErrInvalidCertificate, "Intermediate certificate must include SubjectKeyId and AuthorityKeyId")
	}

	rootCert, err := certificate.ParseCertificatePEM(req.RootCertPEM)
	if err != nil {
		return nil, err
	}
	if _, err := m.verifier.VerifyIntermediateCertificate(ctx, certificate.IntermediateVerificationRequest{
		Certificate:       cert,
		Roots:             []*x509.Certificate{rootCert},
		ExpectedPublicKey: pub,
		ExpectedSigner:    signer,
	}); err != nil {
		return nil, err
	}

	keyMeta, err := m.km.InspectKey(ctx, ref)
	if err != nil {
		return nil, err
	}
	pubFP := keyMeta.Metadata.PublicKeyFingerprint

	rec := certificate.BuildCertificateRecord(
		cert,
		IntermediateKeyID,
		certificate.RoleIntermediate,
		IntermediateKeyID,
		pubAlg,
		sigAlg,
		pubFP,
		"intermediate-ca",
		req.AuthorizedBy,
		m.km.ProviderBackend(),
		&certificate.BackupMetadata{
			RequiresOfflineKeyBackup:     true,
			PrivateKeyBackedUpSeparately: false,
			PrivateKeyStorageSecurity:    keyMeta.Metadata.StorageSecurityLevel,
			RecoveryProcedureDoc:         "docs/ROOT_TRUST_AND_RECOVERY.md",
		},
	)

	if err := certificate.SaveCertificateArtifact(m.certsDir, IntermediateCertFilename, IntermediateRecordFilename, req.CertPEM, rec, false); err != nil {
		return nil, err
	}

	if err := m.auditor.Log(ctx, audit.NewEvent(
		"intermediate.import_certificate",
		"intermediate-manager",
		string(certificate.RoleIntermediate),
		"certificate",
		IntermediateKeyID,
		m.km.ProviderBackend(),
		string(pubAlg),
		audit.OutcomeSuccess,
		"",
		map[string]string{
			"serial_number":           rec.SerialNumber,
			"certificate_fingerprint": rec.CertificateFingerprint,
		},
	)); err != nil {
		return nil, err
	}
	return &rec, nil
}

// LoadCertificate parses and returns the imported Intermediate CA certificate and record.
func (m *Manager) LoadCertificate(ctx context.Context) (*x509.Certificate, certificate.CertificateRecord, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, certificate.CertificateRecord{}, nil, err
	}
	return certificate.LoadCertificateArtifact(m.certsDir, IntermediateCertFilename, IntermediateRecordFilename)
}

// LoadCSRPEM reads the persisted Intermediate CA CSR PEM bytes.
func (m *Manager) LoadCSRPEM(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	csrPath, err := filesystem.ResolveSafePath(m.requestsDir, IntermediateCSRFilename)
	if err != nil {
		return nil, err
	}
	data, err := filesystem.ReadRegularFile(csrPath, filesystem.MaxKeyFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, pkierrors.Wrap("load_intermediate_csr", pkierrors.ErrCSRNotFound, "Intermediate CA CSR not found")
		}
		return nil, err
	}
	return data, nil
}

// Inspect returns Intermediate CA key metadata, CSR (if generated), and certificate (if imported).
func (m *Manager) Inspect(ctx context.Context) (*InspectionResult, error) {
	insp, err := m.km.InspectKey(ctx, m.km.ReferenceFor(IntermediateKeyID))
	if err != nil {
		return nil, err
	}

	res := &InspectionResult{
		KeyMetadata:     insp.Metadata,
		DevelopmentOnly: m.km.IsDevelopmentOnly(),
	}

	if csrPEM, err := m.LoadCSRPEM(ctx); err == nil {
		if csr, parseErr := certificate.ParseCSRPEM(csrPEM); parseErr == nil {
			res.CSRPEM = string(csrPEM)
			res.CSRSubject = csr.Subject.String()
			res.CSRAlgorithm, _ = pqcmldsa.AlgorithmFromPublicKey(csr.PublicKey)
		}
	} else if !errors.Is(err, pkierrors.ErrCSRNotFound) {
		return nil, err
	}

	if cert, rec, certPEM, err := m.LoadCertificate(ctx); err == nil {
		res.Certificate = cert
		res.CertificatePEM = string(certPEM)
		res.Record = &rec
	} else if !errors.Is(err, pkierrors.ErrCertificateNotFound) {
		return nil, err
	}

	return res, nil
}

// Verify validates the Intermediate CA certificate against explicitly provided
// trusted Root certificate(s) and verifies correspondence with the local Intermediate key.
func (m *Manager) Verify(ctx context.Context, req VerifyRequest) (*certificate.IntermediateVerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	roots := append([]*x509.Certificate(nil), req.Roots...)
	if len(req.RootCertPEM) > 0 {
		rootCert, err := certificate.ParseCertificatePEM(req.RootCertPEM)
		if err != nil {
			return nil, err
		}
		roots = append(roots, rootCert)
	}

	var cert *x509.Certificate
	var err error
	if len(req.CertPEMOverride) > 0 {
		cert, err = certificate.ParseCertificatePEM(req.CertPEMOverride)
		if err != nil {
			return nil, err
		}
	} else {
		cert, _, _, err = m.LoadCertificate(ctx)
		if err != nil {
			return nil, err
		}
	}

	ref := m.km.ReferenceFor(IntermediateKeyID)
	signer, err := m.km.GetSigner(ctx, ref)
	if err != nil {
		return nil, err
	}

	return m.verifier.VerifyIntermediateCertificate(ctx, certificate.IntermediateVerificationRequest{
		Certificate:       cert,
		Roots:             roots,
		ExpectedPublicKey: signer.Public(),
		ExpectedSigner:    signer,
	})
}

// IssueLeafFromCSR validates a Leaf CSR against profile and enrollment
// authorization policy, issues a Leaf certificate using CertificateService,
// builds the Leaf+Intermediate chain bundle, and stores the Leaf CertificateRecord.
// The Leaf private key is never accessed or transferred to the Intermediate CA.
func (m *Manager) IssueLeafFromCSR(ctx context.Context, req IssueLeafRequest) (*IssuedLeafResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Authorizer == nil {
		return nil, pkierrors.Wrap("issue_leaf", pkierrors.ErrUnauthorizedIdentity, "enrollment policy authorizer is required (refusing arbitrary SAN issuance)")
	}

	interCert, interRec, _, err := m.LoadCertificate(ctx)
	if err != nil {
		return nil, err
	}

	var profile certificate.CertificateProfile
	if req.Profile != nil {
		profile = *req.Profile
		if err := profile.Validate(); err != nil {
			return nil, err
		}
	} else {
		profile, err = certificate.DefaultLeafProfile(
			req.ProfileName,
			req.PermittedSubjectAlgs,
			[]pqcmldsa.Algorithm{interRec.SubjectKeyAlgorithm},
			req.Validity,
		)
		if err != nil {
			return nil, err
		}
	}
	if profile.Role != certificate.RoleLeaf {
		return nil, pkierrors.Wrap("issue_leaf", pkierrors.ErrInvalidProfile, "Leaf issuance requires a profile with role=leaf")
	}

	validated, err := m.csrValidator.Validate(ctx, certificate.CSRValidationRequest{
		CSRPEM:     req.CSRPEM,
		Profile:    profile,
		Authorizer: req.Authorizer,
	})
	if err != nil {
		_ = m.auditor.Log(ctx, audit.NewEvent(
			"intermediate.issue_leaf",
			req.AuthorizedBy,
			string(certificate.RoleIntermediate),
			"certificate",
			req.CertificateID,
			m.km.ProviderBackend(),
			"",
			audit.OutcomeDenied,
			err.Error(),
			map[string]string{"profile": profile.Name},
		))
		return nil, err
	}

	certID := strings.TrimSpace(req.CertificateID)
	if certID == "" {
		certID = deriveLeafCertID(validated.Subject.CommonName, validated.CSRFingerprint)
	}
	if err := filesystem.ValidateIdentifier(certID); err != nil {
		return nil, err
	}

	// Refuse duplicate certificate IDs before allocating a serial number or signing.
	for _, filename := range []string{certID + ".crt.pem", certID + ".record.json"} {
		targetPath, err := filesystem.ResolveSafePath(m.issuedDir, filename)
		if err != nil {
			return nil, err
		}
		if _, statErr := os.Lstat(targetPath); statErr == nil {
			return nil, pkierrors.Wrap("issue_leaf", pkierrors.ErrCertificateAlreadyExists, fmt.Sprintf("certificate %q already exists", certID))
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, pkierrors.Wrap("issue_leaf", statErr, "failed to check existing issued certificate artifact")
		}
	}

	if m.gate != nil && strings.TrimSpace(req.CertificateID) == "" {
		return nil, pkierrors.Wrap("issue_leaf", pkierrors.ErrInvalidInput, "an explicit certificate ID is required when approvals are enforced (the ID is part of the approved subject)")
	}
	approvalReq := req
	approvalReq.CertificateID = certID
	approvalReq.ProfileName = profile.Name
	approvalReq.Profile = nil
	approvalReq.Validity = profile.Validity
	digest, err := IssueLeafApprovalDigest(approvalReq)
	if err != nil {
		return nil, err
	}
	actor, accessMeta, err := m.authorize(ctx, authz.ActionIntermediateIssueLeaf, "intermediate.issue_leaf", certID, digest, req.Approvals, req.AuthorizedBy)
	if err != nil {
		return nil, err
	}
	req.AuthorizedBy = actor

	issued, err := m.certService.CreateCertificate(ctx, certificate.IssueCertificateRequest{
		CertificateID:         certID,
		IssuerID:              IntermediateKeyID,
		Profile:               profile,
		CRLDistributionPoints: req.CRLDistributionPoints,
		OCSPServers:           req.OCSPServers,
		IssuingCertificateURL: req.IssuingCertificateURLs,
		Subject:               validated.Subject,
		SubjectPublicKey:      validated.SubjectPublicKey,
		SubjectKeyID:          certID,
		IssuerKeyRef:          m.km.ReferenceFor(IntermediateKeyID),
		IssuerCert:            interCert,
		NotBefore:             req.NotBefore,
		DNSNames:              validated.CSR.DNSNames,
		IPAddresses:           validated.CSR.IPAddresses,
		URIs:                  validated.CSR.URIs,
		AuthorizedBy:          req.AuthorizedBy,
	})
	if err != nil {
		return nil, err
	}

	chainPEM, err := certificate.BuildChainPEMFromCerts(issued.Certificate, interCert)
	if err != nil {
		return nil, err
	}

	if err := certificate.SaveCertificateArtifact(
		m.issuedDir,
		certID+".crt.pem",
		certID+".record.json",
		issued.PEM,
		issued.Record,
		false,
	); err != nil {
		return nil, err
	}

	action := "intermediate.issue_leaf"
	if req.IsRenewal {
		action = "certificate.renew"
	}
	if err := m.auditor.Log(ctx, audit.NewEvent(
		action,
		req.AuthorizedBy,
		string(certificate.RoleIntermediate),
		"certificate",
		certID,
		m.km.ProviderBackend(),
		string(validated.SubjectKeyAlgorithm),
		audit.OutcomeSuccess,
		"",
		mergeMeta(map[string]string{
			"profile":                    profile.Name,
			"serial_number":              issued.Record.SerialNumber,
			"issuer_signature_algorithm": string(issued.Record.IssuerSignatureAlgorithm),
			"certificate_fingerprint":    issued.Record.CertificateFingerprint,
			"csr_fingerprint":            validated.CSRFingerprint,
			"renewal":                    fmt.Sprintf("%t", req.IsRenewal),
		}, accessMeta),
	)); err != nil {
		return nil, err
	}

	return &IssuedLeafResult{
		Issued:   issued,
		ChainPEM: chainPEM,
	}, nil
}

func deriveLeafCertID(commonName, csrFingerprint string) string {
	prefix := filesystem.SanitizeIdentifier(commonName, "leaf", 110)
	suffix := csrFingerprint
	if len(suffix) > 8 {
		suffix = suffix[:8]
	}
	if suffix != "" {
		return prefix + "-" + suffix
	}
	return prefix
}
