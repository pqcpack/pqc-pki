// Package leaf implements the endpoint/client-side Leaf certificate manager
// (Role C). It generates private keys and CSRs strictly on the requesting
// endpoint without ever transferring private keys to any CA.
package leaf

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pqcpki/internal/audit"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/keystore"
)

const (
	dirRequests     = "requests"
	dirCertificates = "certificates"
)

// CreateCSRRequest configures client-side ML-DSA key generation and CSR creation.
type CreateCSRRequest struct {
	KeyID       string
	Algorithm   pqcmldsa.Algorithm
	Subject     certificate.SubjectConfig
	DNSNames    []string
	IPAddresses []net.IP
	URIs        []*url.URL
	Force       bool
}

// CreatedLeafCSR bundles the endpoint's KeyReference and public CSR PEM.
type CreatedLeafCSR struct {
	KeyReference keystore.KeyReference
	CreatedCSR   *certificate.CreatedCSR
	// ReusedExistingKey is true when Force regenerated the CSR for an existing
	// active endpoint key instead of generating a new key pair.
	ReusedExistingKey bool
}

// InstallCertificateRequest configures endpoint installation of an issued Leaf certificate.
type InstallCertificateRequest struct {
	KeyID           string
	CertPEM         []byte
	IntermediatePEM []byte
	RootPEM         []byte
	DNSName         string
	KeyUsages       []x509.ExtKeyUsage
}

// InstalledCertificate captures installed Leaf certificate and TLS chain bytes.
type InstalledCertificate struct {
	Certificate *x509.Certificate
	CertPEM     []byte
	ChainPEM    []byte
	Record      certificate.CertificateRecord
}

// Manager orchestrates client/server-side Leaf key generation, CSR creation,
// and certificate installation using the canonical shared engines.
type Manager struct {
	leafDir     string
	requestsDir string
	certsDir    string
	provider    keystore.KeyProvider
	km          *keystore.KeyManager
	csrManager  *certificate.CSRManager
	verifier    *certificate.CertificateVerifier
	auditor     audit.Logger
}

// NewManager constructs an endpoint Leaf Manager backed by shared PKI components.
func NewManager(leafDir string, provider keystore.KeyProvider, auditor audit.Logger) (*Manager, error) {
	if strings.TrimSpace(leafDir) == "" {
		return nil, pkierrors.Wrap("new_leaf_manager", pkierrors.ErrInvalidInput, "leaf directory must not be empty")
	}
	if provider == nil {
		return nil, pkierrors.Wrap("new_leaf_manager", pkierrors.ErrInvalidInput, "key provider must not be nil")
	}
	if auditor == nil {
		auditor = audit.NopLogger{}
	}

	absDir, err := filepath.Abs(leafDir)
	if err != nil {
		return nil, pkierrors.Wrap("new_leaf_manager", err, "failed to resolve leaf directory")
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

	km, err := keystore.NewKeyManager(provider, auditor)
	if err != nil {
		return nil, err
	}
	csrMgr, err := certificate.NewCSRManager(km, auditor)
	if err != nil {
		return nil, err
	}
	verifier := certificate.NewCertificateVerifier(auditor)

	return &Manager{
		leafDir:     absDir,
		requestsDir: requestsDir,
		certsDir:    certsDir,
		provider:    provider,
		km:          km,
		csrManager:  csrMgr,
		verifier:    verifier,
		auditor:     auditor,
	}, nil
}

// OpenManager wires a Leaf endpoint Manager using the requested KeyProvider backend.
func OpenManager(leafDir, backend string, auditor audit.Logger) (*Manager, error) {
	if strings.TrimSpace(leafDir) == "" {
		return nil, pkierrors.Wrap("open_leaf_manager", pkierrors.ErrInvalidInput, "leaf directory must not be empty")
	}
	absDir, err := filepath.Abs(leafDir)
	if err != nil {
		return nil, pkierrors.Wrap("open_leaf_manager", err, "failed to resolve leaf directory")
	}
	provider, err := keystore.OpenKeyProvider(keystore.ProviderOptions{
		Backend: backend,
		BaseDir: absDir,
	})
	if err != nil {
		return nil, err
	}
	return NewManager(absDir, provider, auditor)
}

// IsDevelopmentOnly reports whether the Leaf KeyProvider is development-only.
func (m *Manager) IsDevelopmentOnly() bool { return m.km.IsDevelopmentOnly() }

// KeyManager exposes the shared KeyManager.
func (m *Manager) KeyManager() *keystore.KeyManager { return m.km }

// Verifier exposes the shared CertificateVerifier.
func (m *Manager) Verifier() *certificate.CertificateVerifier { return m.verifier }

// CreateKeyAndCSR generates an endpoint-local ML-DSA key pair and CSR without
// ever exposing the private key outside the endpoint.
//
// When req.Force is set and an active key with req.KeyID already exists, the
// CSR is regenerated with that existing key (its algorithm is kept) and the
// result reports ReusedExistingKey=true. Without Force an existing key or CSR
// is an error.
func (m *Manager) CreateKeyAndCSR(ctx context.Context, req CreateCSRRequest) (*CreatedLeafCSR, error) {
	return m.createKeyAndCSR(ctx, req, true)
}

func (m *Manager) createKeyAndCSR(ctx context.Context, req CreateCSRRequest, allowKeyReuse bool) (*CreatedLeafCSR, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := filesystem.ValidateIdentifier(req.KeyID); err != nil {
		return nil, err
	}
	subjectName, err := req.Subject.ToPKIXName()
	if err != nil {
		return nil, err
	}

	csrPath, err := filesystem.ResolveSafePath(m.requestsDir, req.KeyID+".csr.pem")
	if err != nil {
		return nil, err
	}
	if !req.Force {
		if _, statErr := os.Lstat(csrPath); statErr == nil {
			return nil, pkierrors.Wrap("leaf_create_csr", pkierrors.ErrCertificateAlreadyExists, "Leaf CSR already exists; pass --force to regenerate")
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, pkierrors.Wrap("leaf_create_csr", statErr, "failed to inspect existing CSR")
		}
	}

	alg := req.Algorithm
	if alg == "" {
		alg = pqcmldsa.DefaultAlgorithm
	}

	keyRef := m.km.ReferenceFor(req.KeyID)
	reused := false
	existing, lookupErr := m.km.LookupMetadata(ctx, keyRef)
	switch {
	case lookupErr == nil:
		if !req.Force || !allowKeyReuse {
			return nil, pkierrors.Wrap("leaf_create_csr", pkierrors.ErrKeyAlreadyExists, fmt.Sprintf("endpoint key %q already exists; pass --force to regenerate the CSR with the existing key", req.KeyID))
		}
		if existing.Status != keystore.KeyStatusActive {
			return nil, pkierrors.Wrap("leaf_create_csr", pkierrors.ErrKeyNotActive, fmt.Sprintf("endpoint key %q has status %q", req.KeyID, existing.Status))
		}
		reused = true
	case errors.Is(lookupErr, pkierrors.ErrKeyNotFound):
		keyRes, err := m.km.GenerateKey(ctx, keystore.KeyGenerationRequest{
			KeyID:     req.KeyID,
			Algorithm: alg,
			Role:      string(certificate.RoleLeaf),
		})
		if err != nil {
			return nil, err
		}
		keyRef = keyRes.Reference
	default:
		return nil, lookupErr
	}

	created, err := m.csrManager.CreateCSR(ctx, certificate.CSRCreateRequest{
		KeyRef:      keyRef,
		Role:        certificate.RoleLeaf,
		Subject:     subjectName,
		DNSNames:    req.DNSNames,
		IPAddresses: req.IPAddresses,
		URIs:        req.URIs,
	})
	if err != nil {
		return nil, err
	}

	if err := filesystem.WriteFileAtomic(csrPath, created.PEM, filesystem.PublicFilePerm, req.Force); err != nil {
		return nil, pkierrors.Wrap("leaf_create_csr", err, "failed to persist Leaf CSR")
	}

	if err := m.auditor.Log(ctx, audit.NewEvent(
		"leaf.create_csr",
		"leaf-endpoint",
		string(certificate.RoleLeaf),
		"csr",
		req.KeyID,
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

	return &CreatedLeafCSR{
		KeyReference:      keyRef,
		CreatedCSR:        created,
		ReusedExistingKey: reused,
	}, nil
}

// InstallCertificate validates that a CA-issued Leaf certificate matches the
// endpoint's private key (and optional chain/trust anchor) and persists it locally.
func (m *Manager) InstallCertificate(ctx context.Context, req InstallCertificateRequest) (*InstalledCertificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := filesystem.ValidateIdentifier(req.KeyID); err != nil {
		return nil, err
	}
	cert, err := certificate.ParseCertificatePEM(req.CertPEM)
	if err != nil {
		return nil, err
	}
	if err := certificate.ValidateLeafConstraints(cert); err != nil {
		return nil, err
	}
	if err := certificate.ValidateCertificateValidity(cert, time.Time{}); err != nil {
		return nil, err
	}

	ref := m.km.ReferenceFor(req.KeyID)
	signer, err := m.km.GetSigner(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := pqcmldsa.VerifyKeyPairMatch(signer, cert.PublicKey); err != nil {
		return nil, err
	}

	var interCert *x509.Certificate
	var chainPEM []byte
	var chainPath string
	if len(req.IntermediatePEM) > 0 {
		interCert, err = certificate.ParseCertificatePEM(req.IntermediatePEM)
		if err != nil {
			return nil, err
		}
		chainPEM, err = certificate.BuildChainPEMFromCerts(cert, interCert)
		if err != nil {
			return nil, err
		}
		chainPath, err = filesystem.ResolveSafePath(m.certsDir, req.KeyID+"-chain.pem")
		if err != nil {
			return nil, err
		}
		if _, statErr := os.Lstat(chainPath); statErr == nil {
			return nil, pkierrors.Wrap("install_leaf_certificate", pkierrors.ErrCertificateAlreadyExists, "leaf certificate chain bundle already exists")
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, pkierrors.Wrap("install_leaf_certificate", statErr, "failed to check existing certificate chain file")
		}
	}

	if len(req.RootPEM) > 0 {
		rootCert, err := certificate.ParseCertificatePEM(req.RootPEM)
		if err != nil {
			return nil, err
		}
		var inters []*x509.Certificate
		if interCert != nil {
			inters = append(inters, interCert)
		}
		if _, err := m.verifier.VerifyLeafCertificate(ctx, certificate.LeafVerificationRequest{
			Leaf:             cert,
			Intermediates:    inters,
			Roots:            []*x509.Certificate{rootCert},
			DNSName:          req.DNSName,
			KeyUsages:        req.KeyUsages,
			ExpectedSigner:   signer,
			RequireThreeTier: len(inters) > 0,
		}); err != nil {
			return nil, err
		}
	}

	pubAlg, err := pqcmldsa.AlgorithmFromPublicKey(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	sigAlg, err := pqcmldsa.AlgorithmFromSignatureAlgorithm(cert.SignatureAlgorithm)
	if err != nil {
		return nil, err
	}
	pubFP, err := pqcmldsa.PublicKeyFingerprintSHA256(cert.PublicKey)
	if err != nil {
		return nil, err
	}

	rec := certificate.BuildCertificateRecord(
		cert,
		req.KeyID,
		certificate.RoleLeaf,
		req.KeyID,
		pubAlg,
		sigAlg,
		pubFP,
		"",
		"",
		m.km.ProviderBackend(),
		nil,
	)

	if err := certificate.SaveCertificateArtifact(m.certsDir, req.KeyID+".crt.pem", req.KeyID+".record.json", req.CertPEM, rec, false); err != nil {
		return nil, err
	}
	if len(chainPEM) > 0 {
		if err := filesystem.WriteFileAtomic(chainPath, chainPEM, filesystem.PublicFilePerm, false); err != nil {
			if certPath, pErr := filesystem.ResolveSafePath(m.certsDir, req.KeyID+".crt.pem"); pErr == nil {
				_ = os.Remove(certPath)
			}
			if recPath, pErr := filesystem.ResolveSafePath(m.certsDir, req.KeyID+".record.json"); pErr == nil {
				_ = os.Remove(recPath)
			}
			return nil, err
		}
	}

	return &InstalledCertificate{
		Certificate: cert,
		CertPEM:     req.CertPEM,
		ChainPEM:    chainPEM,
		Record:      rec,
	}, nil
}

// DevOnlyExportPrivateKeyPEM exports the endpoint's private key ONLY when backed by
// the development FileKeyProvider; HSM providers refuse export cleanly.
func (m *Manager) DevOnlyExportPrivateKeyPEM(ctx context.Context, keyID string) ([]byte, error) {
	return m.km.DevOnlyExportPrivateKeyPEM(ctx, m.km.ReferenceFor(keyID))
}

// CreateRenewalCSR generates a new independent ML-DSA key pair and renewal CSR
// under a fresh key ID (never overwriting or reusing compromised/prior keys)
// and emits a leaf.renew_csr audit event.
func (m *Manager) CreateRenewalCSR(ctx context.Context, req CreateCSRRequest) (*CreatedLeafCSR, error) {
	created, err := m.createKeyAndCSR(ctx, req, false)
	if err != nil {
		return nil, err
	}
	if err := m.auditor.Log(ctx, audit.NewEvent(
		"leaf.renew_csr",
		"leaf-endpoint",
		string(certificate.RoleLeaf),
		"csr",
		req.KeyID,
		m.km.ProviderBackend(),
		string(created.CreatedCSR.Algorithm),
		audit.OutcomeSuccess,
		"",
		map[string]string{
			"csr_fingerprint": created.CreatedCSR.CSRFingerprint,
		},
	)); err != nil {
		return nil, err
	}
	return created, nil
}
