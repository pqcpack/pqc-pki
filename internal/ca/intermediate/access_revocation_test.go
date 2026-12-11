package intermediate_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"pqcpki/internal/audit"
	"pqcpki/internal/authz"
	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
	"pqcpki/internal/revocation"
)

type operator struct {
	id     string
	signer crypto.Signer
}

func newOperator(t *testing.T, id string, roles ...string) (operator, authz.Operator) {
	t.Helper()
	kp, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := pqcmldsa.MarshalPublicKeyPKIXPEM(kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return operator{id: id, signer: kp.PrivateKey}, authz.Operator{ID: id, Roles: roles, PublicKeyPEM: string(pubPEM)}
}

func (o operator) approve(t *testing.T, action authz.Action, digest string) *authz.Approval {
	t.Helper()
	a, err := authz.SignApproval(o.id, action, digest, 10*time.Minute, o.signer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestAccessControlledLifecycle exercises dual control on the Root, single
// control on the Intermediate, revocation, CRLs and OCSP end to end.
func TestAccessControlledLifecycle(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	auditor := &audit.MemoryLogger{}

	alice, aliceOp := newOperator(t, "alice", "root-officer", "ca-operator")
	bob, bobOp := newOperator(t, "bob", "root-officer")
	mallory, malloryOp := newOperator(t, "mallory", "registration-authority")
	carol, carolOp := newOperator(t, "carol", "key-custodian")

	accessDir := filepath.Join(base, "access")
	if err := authz.WritePolicyFile(authz.PolicyPath(accessDir), authz.NewDefaultPolicy([]authz.Operator{aliceOp, bobOp, malloryOp, carolOp}), false); err != nil {
		t.Fatal(err)
	}
	gate, err := authz.OpenGate(accessDir)
	if err != nil || gate == nil {
		t.Fatalf("OpenGate: %v", err)
	}

	rootMgr, err := root.OpenManager(filepath.Join(base, "root"), keystore.BackendFile, auditor)
	if err != nil {
		t.Fatal(err)
	}
	rootMgr.SetAccessGate(gate)

	initReq := root.InitRequest{
		Subject:   certificate.SubjectConfig{CommonName: "Gated Root", Organization: "IntelliDiode"},
		Algorithm: pqcmldsa.MLDSA87,
	}
	digest, err := root.InitApprovalDigest(initReq)
	if err != nil {
		t.Fatal(err)
	}

	// A caller-asserted name is no longer sufficient once a policy exists.
	initReq.AuthorizedBy = "alice"
	if _, err := rootMgr.Init(ctx, initReq); !errors.Is(err, pkierrors.ErrAccessDenied) {
		t.Fatalf("Init without approvals: %v", err)
	}
	// One officer is below the quorum of 2.
	initReq.Approvals = []*authz.Approval{alice.approve(t, authz.ActionRootInit, digest)}
	if _, err := rootMgr.Init(ctx, initReq); !errors.Is(err, pkierrors.ErrAccessDenied) {
		t.Fatalf("Init with one approval: %v", err)
	}
	// An approval for different parameters does not count.
	otherDigest, _ := root.InitApprovalDigest(root.InitRequest{Subject: certificate.SubjectConfig{CommonName: "Evil Root"}, Algorithm: pqcmldsa.MLDSA87})
	initReq.Approvals = []*authz.Approval{alice.approve(t, authz.ActionRootInit, digest), bob.approve(t, authz.ActionRootInit, otherDigest)}
	if _, err := rootMgr.Init(ctx, initReq); !errors.Is(err, pkierrors.ErrAccessDenied) {
		t.Fatalf("Init with mismatched approval: %v", err)
	}
	// An operator without the role does not count.
	initReq.Approvals = []*authz.Approval{alice.approve(t, authz.ActionRootInit, digest), mallory.approve(t, authz.ActionRootInit, digest)}
	if _, err := rootMgr.Init(ctx, initReq); !errors.Is(err, pkierrors.ErrAccessDenied) {
		t.Fatalf("Init with unauthorized role: %v", err)
	}
	good := []*authz.Approval{alice.approve(t, authz.ActionRootInit, digest), bob.approve(t, authz.ActionRootInit, digest)}
	initReq.Approvals = good
	issuedRoot, err := rootMgr.Init(ctx, initReq)
	if err != nil {
		t.Fatalf("Init with quorum: %v", err)
	}
	if issuedRoot.Record.AuthorizedBy != "alice+bob" {
		t.Fatalf("AuthorizedBy = %q, want alice+bob", issuedRoot.Record.AuthorizedBy)
	}

	// Intermediate: CSR, then dual-controlled signing with CDP/OCSP pointers.
	interMgr, err := intermediate.OpenManager(filepath.Join(base, "intermediate"), keystore.BackendFile, auditor)
	if err != nil {
		t.Fatal(err)
	}
	interMgr.SetAccessGate(gate)
	interInit := intermediate.InitRequest{Algorithm: pqcmldsa.MLDSA65}
	if _, err := interMgr.Init(ctx, interInit); !errors.Is(err, pkierrors.ErrAccessDenied) {
		t.Fatalf("intermediate key generation without key-custodian approval: %v", err)
	}
	keyDigest, _ := intermediate.InitApprovalDigest(interInit)
	interInit.Approvals = []*authz.Approval{carol.approve(t, authz.ActionKeyGenerate, keyDigest)}
	if _, err := interMgr.Init(ctx, interInit); err != nil {
		t.Fatal(err)
	}
	csr, err := interMgr.CreateCSR(ctx, intermediate.CreateCSRRequest{Subject: certificate.SubjectConfig{CommonName: "Gated Issuing CA", Organization: "IntelliDiode"}})
	if err != nil {
		t.Fatal(err)
	}
	signReq := root.SignIntermediateRequest{
		CSRPEM:                 csr.PEM,
		CRLDistributionPoints:  []string{"http://pki.example.test/root-ca.crl"},
		IssuingCertificateURLs: []string{"http://pki.example.test/root-ca.crt"},
	}
	signDigest, err := root.SignIntermediateApprovalDigest(signReq)
	if err != nil {
		t.Fatal(err)
	}
	signReq.Approvals = []*authz.Approval{alice.approve(t, authz.ActionRootSignIntermediate, signDigest), bob.approve(t, authz.ActionRootSignIntermediate, signDigest)}
	interIssued, err := rootMgr.SignIntermediateCSR(ctx, signReq)
	if err != nil {
		t.Fatalf("SignIntermediateCSR: %v", err)
	}
	if len(interIssued.Certificate.CRLDistributionPoints) != 1 {
		t.Fatal("intermediate certificate lacks CRL distribution point")
	}
	// Replaying the same approvals is refused.
	if _, err := rootMgr.SignIntermediateCSR(ctx, signReq); !errors.Is(err, pkierrors.ErrAccessDenied) && !errors.Is(err, authz.ErrReplay) {
		t.Fatalf("approval replay: %v", err)
	}

	rootPEM, _, err := rootMgr.ExportCertificatePEM(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := interMgr.ImportCertificate(ctx, intermediate.ImportCertificateRequest{CertPEM: interIssued.PEM, RootCertPEM: rootPEM, AuthorizedBy: "alice"}); err != nil {
		t.Fatalf("ImportCertificate: %v", err)
	}

	// Leaf issuance needs a single ca-operator/RA approval bound to the CSR and ID.
	leafCSR := x509CSR(t, "svc.example.test")
	leafReq := intermediate.IssueLeafRequest{
		CertificateID: "svc",
		CSRPEM:        leafCSR,
		ProfileName:   certificate.ProfileServer,
		Authorizer:    certificate.EnrollmentPolicy{AllowedDNSDomains: []string{".example.test"}},
		OCSPServers:   []string{"http://ocsp.example.test/"},
	}
	leafDigest, err := intermediate.IssueLeafApprovalDigest(leafReq)
	if err != nil {
		t.Fatal(err)
	}
	// bob is a root officer only: denied.
	leafReq.Approvals = []*authz.Approval{bob.approve(t, authz.ActionIntermediateIssueLeaf, leafDigest)}
	if _, err := interMgr.IssueLeafFromCSR(ctx, leafReq); !errors.Is(err, pkierrors.ErrAccessDenied) {
		t.Fatalf("leaf issuance by root officer: %v", err)
	}
	leafReq.Approvals = []*authz.Approval{mallory.approve(t, authz.ActionIntermediateIssueLeaf, leafDigest)}
	leaf, err := interMgr.IssueLeafFromCSR(ctx, leafReq)
	if err != nil {
		t.Fatalf("leaf issuance by RA: %v", err)
	}

	// Revocation: RA cannot revoke; ca-operator can. Never-issued serials are refused.
	serial := leaf.Issued.Record.SerialNumber
	revReq := intermediate.RevokeRequest{SerialHex: serial, Reason: revocation.ReasonKeyCompromise}
	revDigest, _ := intermediate.RevokeApprovalDigest(revReq)
	revReq.Approvals = []*authz.Approval{mallory.approve(t, authz.ActionIntermediateRevoke, revDigest)}
	if _, err := interMgr.Revoke(ctx, revReq); !errors.Is(err, pkierrors.ErrAccessDenied) {
		t.Fatalf("revoke by RA: %v", err)
	}
	revReq.Approvals = []*authz.Approval{alice.approve(t, authz.ActionIntermediateRevoke, revDigest)}
	if _, err := interMgr.Revoke(ctx, revReq); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	bogus := intermediate.RevokeRequest{SerialHex: "1234abcd"}
	bogusDigest, _ := intermediate.RevokeApprovalDigest(bogus)
	bogus.Approvals = []*authz.Approval{alice.approve(t, authz.ActionIntermediateRevoke, bogusDigest)}
	if _, err := interMgr.Revoke(ctx, bogus); !errors.Is(err, pkierrors.ErrCertificateNotFound) {
		t.Fatalf("revoking a never-issued serial: %v", err)
	}

	crlReq := intermediate.CRLRequest{}
	crlDigest, _ := intermediate.CRLApprovalDigest(crlReq)
	crlReq.Approvals = []*authz.Approval{alice.approve(t, authz.ActionIntermediateCRL, crlDigest)}
	crl, err := interMgr.CreateCRL(ctx, crlReq)
	if err != nil {
		t.Fatalf("CreateCRL: %v", err)
	}
	interCert, _, _, err := interMgr.LoadCertificate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{leaf.Issued.Certificate, interCert}
	if _, err := revocation.CheckChain(ctx, chain, revocation.ChainOptions{CRLs: [][]byte{crl.DER}}); !errors.Is(err, pkierrors.ErrCertificateRevoked) {
		t.Fatalf("CRL check: %v", err)
	}

	responder, err := interMgr.NewOCSPResponder(ctx, intermediate.OCSPResponderOptions{Validity: time.Hour, MaxConcurrent: 4})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(responder)
	defer srv.Close()
	resp, err := revocation.QueryOCSP(ctx, srv.Client(), srv.URL, leaf.Issued.Certificate, interCert, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != revocation.CertRevoked {
		t.Fatalf("OCSP status %v, want revoked", resp.Status)
	}
	// The Intermediate itself is still good on a Root CRL.
	rootCRLReq := root.CRLRequest{}
	rootCRLDigest, _ := root.CRLApprovalDigest(rootCRLReq)
	rootCRLReq.Approvals = []*authz.Approval{bob.approve(t, authz.ActionRootCRL, rootCRLDigest)}
	rootCRL, err := rootMgr.CreateCRL(ctx, rootCRLReq)
	if err != nil {
		t.Fatalf("root CreateCRL: %v", err)
	}
	if _, err := revocation.CheckChain(ctx, []*x509.Certificate{interCert, issuedRoot.Certificate}, revocation.ChainOptions{CRLs: [][]byte{rootCRL.DER}}); err != nil {
		t.Fatalf("intermediate should be good on the root CRL: %v", err)
	}

	// Every denial was audited with the access action.
	denied := 0
	for _, e := range auditor.Events() {
		if e.Outcome == audit.OutcomeDenied && e.ResourceType == "authorization" {
			denied++
		}
	}
	if denied < 6 {
		t.Fatalf("expected denied authorization audit events, got %d", denied)
	}
}

func x509CSR(t *testing.T, dns string) []byte {
	t.Helper()
	kp, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns}}, kp.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}
