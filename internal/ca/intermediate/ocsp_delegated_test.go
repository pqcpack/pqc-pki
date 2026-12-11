package intermediate_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/revocation"
)

func namedCSR(t *testing.T, kp *pqcmldsa.GeneratedKeyPair, cn string, dns ...string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}, kp.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// TestDelegatedOCSPResponder covers RFC 6960 §4.2.2.2 delegation: the
// responder signs with its own short-lived key, never the CA key.
func TestDelegatedOCSPResponder(t *testing.T) {
	ctx := context.Background()
	_, interMgr, _, _ := setupRootAndIntermediate(t, pqcmldsa.MLDSA65, pqcmldsa.MLDSA65)
	interCert, _, _, err := interMgr.LoadCertificate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const responderCN = "IntelliDiode OCSP Responder"
	respKey, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(id string, csr []byte, profile string, validity time.Duration) (*intermediate.IssuedLeafResult, error) {
		policy := certificate.DefaultEnterpriseEnrollmentPolicy()
		if profile == certificate.ProfileOCSPSigner {
			policy.AllowedCommonNames = []string{responderCN}
		}
		return interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
			CertificateID: id, CSRPEM: csr, ProfileName: profile, Validity: validity,
			Authorizer: policy, AuthorizedBy: "ocsp-test",
		})
	}

	// The ocsp-signer profile refuses SANs and lifetimes over 90 days.
	if _, err := issue("ocsp-san", namedCSR(t, respKey, "ocsp.intellidiode.local", "ocsp.intellidiode.local"), certificate.ProfileOCSPSigner, 0); err == nil {
		t.Fatal("ocsp-signer certificate with a SAN was issued")
	}
	if _, err := issue("ocsp-long", namedCSR(t, respKey, responderCN), certificate.ProfileOCSPSigner, 365*24*time.Hour); !errors.Is(err, pkierrors.ErrInvalidProfile) {
		t.Fatalf("one-year ocsp-signer certificate: %v", err)
	}

	issuedResp, err := issue("ocsp-responder-1", namedCSR(t, respKey, responderCN), certificate.ProfileOCSPSigner, 0)
	if err != nil {
		t.Fatalf("issue ocsp-signer: %v", err)
	}
	respCert := issuedResp.Issued.Certificate
	if !certificate.HasOCSPNoCheck(respCert) || respCert.IsCA || respCert.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(respCert.ExtKeyUsage) != 1 || respCert.ExtKeyUsage[0] != x509.ExtKeyUsageOCSPSigning {
		t.Fatalf("ocsp-signer certificate has wrong extensions: ku=%v eku=%v nocheck=%v", respCert.KeyUsage, respCert.ExtKeyUsage, certificate.HasOCSPNoCheck(respCert))
	}
	if life := respCert.NotAfter.Sub(respCert.NotBefore); life > certificate.DefaultOCSPSignerValidity+time.Minute {
		t.Fatalf("default ocsp-signer lifetime %v, want %v", life, certificate.DefaultOCSPSignerValidity)
	}

	leafKey, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := issue("svc", namedCSR(t, leafKey, "svc.intellidiode.local", "svc.intellidiode.local"), certificate.ProfileServer, 0)
	if err != nil {
		t.Fatal(err)
	}

	other, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	for name, opts := range map[string]intermediate.OCSPResponderOptions{
		"production without a delegated certificate": {RequireDelegated: true},
		"certificate without its key":                {DelegatedCert: respCert},
		"key that does not match the certificate":    {DelegatedCert: respCert, DelegatedSigner: other.PrivateKey},
		"TLS server certificate as responder":        {DelegatedCert: leaf.Issued.Certificate, DelegatedSigner: leafKey.PrivateKey},
	} {
		if _, err := interMgr.NewOCSPResponder(ctx, opts); err == nil {
			t.Fatalf("%s: responder started", name)
		}
	}

	responder, err := interMgr.NewOCSPResponder(ctx, intermediate.OCSPResponderOptions{
		DelegatedCert: respCert, DelegatedSigner: respKey.PrivateKey, RequireDelegated: true, Validity: time.Hour,
	})
	if err != nil {
		t.Fatalf("delegated responder: %v", err)
	}
	srv := httptest.NewServer(responder)
	defer srv.Close()
	query := func() *revocation.Response {
		t.Helper()
		resp, err := revocation.QueryOCSP(ctx, srv.Client(), srv.URL, leaf.Issued.Certificate, interCert, time.Now())
		if err != nil {
			t.Fatalf("QueryOCSP: %v", err)
		}
		if !resp.Delegated {
			t.Fatal("response was not signed by the delegated responder")
		}
		return resp
	}
	if st := query().Status; st != revocation.CertGood {
		t.Fatalf("status %v, want good", st)
	}
	if _, err := interMgr.Revoke(ctx, intermediate.RevokeRequest{SerialHex: leaf.Issued.Record.SerialNumber, Reason: revocation.ReasonKeyCompromise, AuthorizedBy: "ocsp-test"}); err != nil {
		t.Fatal(err)
	}
	if st := query().Status; st != revocation.CertRevoked {
		t.Fatalf("status %v, want revoked", st)
	}

	// Revoking the responder certificate stops a new responder from starting.
	if _, err := interMgr.Revoke(ctx, intermediate.RevokeRequest{SerialHex: issuedResp.Issued.Record.SerialNumber, Reason: revocation.ReasonKeyCompromise, AuthorizedBy: "ocsp-test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := interMgr.NewOCSPResponder(ctx, intermediate.OCSPResponderOptions{DelegatedCert: respCert, DelegatedSigner: respKey.PrivateKey}); !errors.Is(err, pkierrors.ErrCertificateRevoked) {
		t.Fatalf("revoked responder certificate: %v", err)
	}
}

// TestDelegatedResponderLifetime checks that responses never outlive the
// delegated certificate and that an expired one stops signing.
func TestDelegatedResponderLifetime(t *testing.T) {
	ctx := context.Background()
	_, interMgr, _, _ := setupRootAndIntermediate(t, pqcmldsa.MLDSA44, pqcmldsa.MLDSA44)
	interCert, _, _, err := interMgr.LoadCertificate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy := certificate.DefaultEnterpriseEnrollmentPolicy()
	policy.AllowedCommonNames = []string{"responder"}
	respKey, err := pqcmldsa.GenerateKey(pqcmldsa.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := interMgr.IssueLeafFromCSR(ctx, intermediate.IssueLeafRequest{
		CertificateID: "responder", CSRPEM: namedCSR(t, respKey, "responder"), ProfileName: certificate.ProfileOCSPSigner,
		Validity: 48 * time.Hour, Authorizer: policy, AuthorizedBy: "ocsp-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	respCert := issued.Issued.Certificate
	store, err := revocation.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := respCert.NotAfter.Add(-time.Hour)
	base := revocation.Responder{
		IssuerID: "intermediate-ca", IssuerCert: interCert, Signer: respKey.PrivateKey, ResponderCert: respCert, Store: store,
		IsIssued: func(context.Context, string) (bool, error) { return true, nil },
		Validity: 7 * 24 * time.Hour, Now: func() time.Time { return now },
	}
	r, err := revocation.NewResponder(base, 1)
	if err != nil {
		t.Fatal(err)
	}
	reqDER, nonce, err := revocation.CreateRequest(respCert, interCert)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := revocation.ParseResponse(r.Respond(ctx, reqDER), respCert, interCert, nonce, now)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.NextUpdate.Equal(respCert.NotAfter.UTC().Truncate(time.Second)) {
		t.Fatalf("nextUpdate %v exceeds the responder certificate (%v)", resp.NextUpdate, respCert.NotAfter)
	}

	now = respCert.NotAfter.Add(time.Minute)
	if got := r.Respond(ctx, reqDER); !bytes.Equal(got, revocation.ErrorResponse(revocation.StatusTryLater)) {
		t.Fatal("expired delegated responder still signed a response")
	}
	if _, err := revocation.NewResponder(base, 1); err == nil {
		t.Fatal("responder started with an expired delegated certificate")
	}
}
