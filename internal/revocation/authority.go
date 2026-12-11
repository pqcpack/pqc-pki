package revocation

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	"pqcpki/internal/audit"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

// MaxCRLValidity bounds nextUpdate - thisUpdate for generated CRLs.
const MaxCRLValidity = 366 * 24 * time.Hour

// Authority performs revocation and CRL issuance for one CA.
type Authority struct {
	IssuerID string
	Role     string
	Backend  string
	Store    Store
	// IsIssued reports whether this CA allocated serialHex; revocation of
	// serials the CA never issued is refused.
	IsIssued func(ctx context.Context, serialHex string) (bool, error)
	Auditor  audit.Logger
	// CRLDir receives <issuer>.crl (DER), <issuer>.crl.pem and numbered archives.
	CRLDir string
}

// RevokeRequest describes one revocation.
type RevokeRequest struct {
	SerialHex    string
	Reason       Reason
	RevokedAt    time.Time
	AuthorizedBy string
	AuditMeta    map[string]string
}

func (a *Authority) auditor() audit.Logger {
	if a.Auditor == nil {
		return audit.NopLogger{}
	}
	return a.Auditor
}

func mergeMeta(base map[string]string, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range extra {
		out[k] = v
	}
	for k, v := range base {
		out[k] = v
	}
	return out
}

// Revoke records a revocation after confirming the serial was issued by this CA.
func (a *Authority) Revoke(ctx context.Context, req RevokeRequest) (*Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	action := a.Role + ".revoke"
	serial, err := NormalizeSerialHex(req.SerialHex)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.AuthorizedBy) == "" {
		return nil, pkierrors.Wrap(action, pkierrors.ErrInvalidInput, "explicit authorization is required to revoke")
	}
	if _, ok := reasonNames[req.Reason]; !ok {
		return nil, pkierrors.Wrap(action, pkierrors.ErrInvalidInput, "unsupported revocation reason")
	}
	logOutcome := func(outcome string, cause error) error {
		reason := ""
		if cause != nil {
			reason = cause.Error()
		}
		return a.auditor().Log(ctx, audit.NewEvent(action, req.AuthorizedBy, a.Role, "certificate", serial, a.Backend, "", outcome, reason,
			mergeMeta(map[string]string{"serial_number": serial, "reason": req.Reason.String(), "issuer_id": a.IssuerID}, req.AuditMeta)))
	}
	if a.IsIssued == nil || a.Store == nil {
		return nil, pkierrors.Wrap(action, pkierrors.ErrRevocationUnavailable, "revocation store is not configured")
	}
	issued, err := a.IsIssued(ctx, serial)
	if err != nil {
		_ = logOutcome(audit.OutcomeFailure, err)
		return nil, err
	}
	if !issued {
		err := pkierrors.Wrap(action, pkierrors.ErrCertificateNotFound, fmt.Sprintf("serial %s was not issued by %s", serial, a.IssuerID))
		_ = logOutcome(audit.OutcomeDenied, err)
		return nil, err
	}
	at := req.RevokedAt
	if at.IsZero() {
		at = time.Now()
	}
	entry := Entry{IssuerID: a.IssuerID, SerialHex: serial, RevokedAt: at.UTC().Truncate(time.Second), Reason: req.Reason, RevokedBy: req.AuthorizedBy}
	if err := a.Store.Revoke(ctx, entry); err != nil {
		_ = logOutcome(audit.OutcomeFailure, err)
		return nil, err
	}
	if err := logOutcome(audit.OutcomeSuccess, nil); err != nil {
		return nil, err
	}
	return &entry, nil
}

// CRLRequest configures CRL generation.
type CRLRequest struct {
	Signer       crypto.Signer
	IssuerCert   *x509.Certificate
	NextUpdate   time.Duration
	AuthorizedBy string
	AuditMeta    map[string]string
	Now          time.Time
}

// CRL is a generated, self-verified certificate revocation list.
type CRL struct {
	DER        []byte
	PEM        []byte
	Number     *big.Int
	ThisUpdate time.Time
	NextUpdate time.Time
	Entries    int
	Path       string
}

// CreateCRL signs a complete CRL (RFC 5280 §5) containing every revocation,
// verifies it against the issuer certificate, and writes it to CRLDir.
func (a *Authority) CreateCRL(ctx context.Context, req CRLRequest) (*CRL, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	action := a.Role + ".crl"
	if strings.TrimSpace(req.AuthorizedBy) == "" {
		return nil, pkierrors.Wrap(action, pkierrors.ErrInvalidInput, "explicit authorization is required to issue a CRL")
	}
	if req.Signer == nil || req.IssuerCert == nil || a.Store == nil {
		return nil, pkierrors.Wrap(action, pkierrors.ErrInvalidInput, "signer, issuer certificate and revocation store are required")
	}
	if req.NextUpdate <= 0 || req.NextUpdate > MaxCRLValidity {
		return nil, pkierrors.Wrap(action, pkierrors.ErrInvalidInput, fmt.Sprintf("CRL next-update interval must be in (0, %s]", MaxCRLValidity))
	}
	if req.IssuerCert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, pkierrors.Wrap(action, pkierrors.ErrPolicyViolation, "issuer certificate lacks KeyUsage cRLSign")
	}
	fail := func(err error) (*CRL, error) {
		_ = a.auditor().Log(ctx, audit.NewEvent(action, req.AuthorizedBy, a.Role, "crl", a.IssuerID, a.Backend, "", audit.OutcomeFailure, err.Error(), req.AuditMeta))
		return nil, err
	}

	entries, err := a.Store.List(ctx, a.IssuerID)
	if err != nil {
		return fail(err)
	}
	number, err := a.Store.NextCRLNumber(ctx, a.IssuerID)
	if err != nil {
		return fail(err)
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	thisUpdate := now.UTC().Truncate(time.Second)
	if thisUpdate.Before(req.IssuerCert.NotBefore) || thisUpdate.After(req.IssuerCert.NotAfter) {
		return fail(pkierrors.Wrap(action, pkierrors.ErrCertificateExpired, "issuer certificate is not valid at CRL thisUpdate"))
	}
	nextUpdate := thisUpdate.Add(req.NextUpdate)
	if nextUpdate.After(req.IssuerCert.NotAfter) {
		// RFC 5280 does not forbid this, but a CRL outliving its issuer is a
		// planning error: the CA must be re-keyed before then.
		nextUpdate = req.IssuerCert.NotAfter.UTC().Truncate(time.Second)
	}
	template := &x509.RevocationList{
		Number:     number,
		ThisUpdate: thisUpdate,
		NextUpdate: nextUpdate,
	}
	for _, e := range entries {
		serial, err := e.Serial()
		if err != nil {
			return fail(err)
		}
		template.RevokedCertificateEntries = append(template.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: e.RevokedAt.UTC(),
			ReasonCode:     int(e.Reason),
		})
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, req.IssuerCert, req.Signer)
	if err != nil {
		return fail(pkierrors.Wrap(action, err, "CRL signing failed"))
	}
	parsed, err := VerifyCRL(der, req.IssuerCert, thisUpdate)
	if err != nil {
		return fail(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})

	out := &CRL{DER: der, PEM: pemBytes, Number: number, ThisUpdate: parsed.ThisUpdate, NextUpdate: parsed.NextUpdate, Entries: len(entries)}
	if a.CRLDir != "" {
		if err := filesystem.EnsureDir(a.CRLDir, filesystem.PublicDirPerm, false); err != nil {
			return fail(err)
		}
		archive, err := filesystem.ResolveSafePath(a.CRLDir, fmt.Sprintf("%s-%s.crl", a.IssuerID, number.String()))
		if err != nil {
			return fail(err)
		}
		if err := filesystem.WriteFileAtomic(archive, der, filesystem.PublicFilePerm, false); err != nil {
			return fail(err)
		}
		latest, err := filesystem.ResolveSafePath(a.CRLDir, a.IssuerID+".crl")
		if err != nil {
			return fail(err)
		}
		if err := filesystem.WriteFileAtomic(latest, der, filesystem.PublicFilePerm, true); err != nil {
			return fail(err)
		}
		latestPEM, err := filesystem.ResolveSafePath(a.CRLDir, a.IssuerID+".crl.pem")
		if err != nil {
			return fail(err)
		}
		if err := filesystem.WriteFileAtomic(latestPEM, pemBytes, filesystem.PublicFilePerm, true); err != nil {
			return fail(err)
		}
		out.Path = latest
	}
	if err := a.auditor().Log(ctx, audit.NewEvent(action, req.AuthorizedBy, a.Role, "crl", a.IssuerID, a.Backend, "", audit.OutcomeSuccess, "",
		mergeMeta(map[string]string{
			"crl_number":  number.String(),
			"entries":     fmt.Sprintf("%d", len(entries)),
			"this_update": out.ThisUpdate.Format(time.RFC3339),
			"next_update": out.NextUpdate.Format(time.RFC3339),
		}, req.AuditMeta))); err != nil {
		return nil, err
	}
	return out, nil
}
