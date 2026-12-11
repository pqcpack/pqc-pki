package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"pqcpki/internal/audit"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
)

type testCA struct {
	cert   *x509.Certificate
	signer crypto.Signer
}

func newKey(t *testing.T, alg pqcmldsa.Algorithm) crypto.Signer {
	t.Helper()
	kp, err := pqcmldsa.GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	return kp.PrivateKey
}

func issue(t *testing.T, tmpl *x509.Certificate, pub crypto.PublicKey, parent *testCA, self crypto.Signer) *x509.Certificate {
	t.Helper()
	parentCert, signer := tmpl, self
	if parent != nil {
		parentCert, signer = parent.cert, parent.signer
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// buildPKI returns root -> intermediate -> leaf using mixed ML-DSA parameter sets.
func buildPKI(t *testing.T) (root, inter *testCA, leaf *x509.Certificate) {
	t.Helper()
	now := time.Now().Add(-time.Hour)
	rk := newKey(t, pqcmldsa.MLDSA87)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root", Organization: []string{"T"}},
		NotBefore: now, NotAfter: now.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	root = &testCA{cert: issue(t, rootTmpl, rk.Public(), nil, rk), signer: rk}

	ik := newKey(t, pqcmldsa.MLDSA65)
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1001), Subject: pkix.Name{CommonName: "Test Intermediate", Organization: []string{"T"}},
		NotBefore: now, NotAfter: now.Add(5 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{5, 6, 7, 8},
	}
	inter = &testCA{cert: issue(t, interTmpl, ik.Public(), root, nil), signer: ik}

	lk := newKey(t, pqcmldsa.MLDSA44)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xabcdef), Subject: pkix.Name{CommonName: "leaf.example"},
		DNSNames: []string{"leaf.example"}, NotBefore: now, NotAfter: now.Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leaf = issue(t, leafTmpl, lk.Public(), inter, nil)
	return root, inter, leaf
}

type issuedSet struct {
	mu sync.Mutex
	m  map[string]bool
}

func (s *issuedSet) has(_ context.Context, serial string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[serial], nil
}

func TestReasonParsing(t *testing.T) {
	for in, want := range map[string]Reason{"": ReasonUnspecified, "keyCompromise": ReasonKeyCompromise, "KEYCOMPROMISE": ReasonKeyCompromise, "4": ReasonSuperseded} {
		got, err := ParseReason(in)
		if err != nil || got != want {
			t.Fatalf("ParseReason(%q) = %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"certificateHold", "6", "8", "nope", "11"} {
		if _, err := ParseReason(bad); err == nil {
			t.Fatalf("ParseReason(%q) should fail", bad)
		}
	}
}

func TestRevokeCRLAndOCSP(t *testing.T) {
	ctx := context.Background()
	_, inter, leaf := buildPKI(t)
	dir := t.TempDir()
	store, err := NewFileStore(dir + "/rev")
	if err != nil {
		t.Fatal(err)
	}
	issued := &issuedSet{m: map[string]bool{"abcdef": true, "1234": true}}
	logger := &audit.MemoryLogger{}
	auth := &Authority{IssuerID: "intermediate-ca", Role: "intermediate", Backend: "file", Store: store, IsIssued: issued.has, Auditor: logger, CRLDir: dir + "/crl"}

	// Unknown serials cannot be revoked.
	if _, err := auth.Revoke(ctx, RevokeRequest{SerialHex: "999", AuthorizedBy: "op"}); !errors.Is(err, pkierrors.ErrCertificateNotFound) {
		t.Fatalf("revoking a never-issued serial: %v", err)
	}
	// Empty CRL first.
	crl1, err := auth.CreateCRL(ctx, CRLRequest{Signer: inter.signer, IssuerCert: inter.cert, NextUpdate: 24 * time.Hour, AuthorizedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if crl1.Entries != 0 || crl1.Number.Int64() != 1 {
		t.Fatalf("unexpected first CRL: %+v", crl1)
	}
	rl, err := VerifyCRL(crl1.DER, inter.cert, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCRL(leaf, rl); err != nil {
		t.Fatalf("leaf should not be on the empty CRL: %v", err)
	}

	if _, err := auth.Revoke(ctx, RevokeRequest{SerialHex: "AB:CD:EF", Reason: ReasonKeyCompromise, AuthorizedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Revoke(ctx, RevokeRequest{SerialHex: "abcdef", AuthorizedBy: "op"}); !errors.Is(err, pkierrors.ErrAlreadyRevoked) {
		t.Fatalf("double revocation: %v", err)
	}
	crl2, err := auth.CreateCRL(ctx, CRLRequest{Signer: inter.signer, IssuerCert: inter.cert, NextUpdate: 24 * time.Hour, AuthorizedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if crl2.Number.Cmp(crl1.Number) <= 0 || crl2.Entries != 1 {
		t.Fatalf("CRL number must increase and contain 1 entry: %v %d", crl2.Number, crl2.Entries)
	}
	rl2, err := VerifyCRL(crl2.DER, inter.cert, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCRL(leaf, rl2); !errors.Is(err, pkierrors.ErrCertificateRevoked) {
		t.Fatalf("leaf must be revoked on CRL 2: %v", err)
	}
	if rl2.RevokedCertificateEntries[0].ReasonCode != int(ReasonKeyCompromise) {
		t.Fatalf("reason code not preserved")
	}
	// Stale CRL and wrong issuer are rejected.
	if _, err := VerifyCRL(crl2.DER, inter.cert, time.Now().Add(48*time.Hour)); !errors.Is(err, pkierrors.ErrRevocationUnavailable) {
		t.Fatalf("stale CRL accepted: %v", err)
	}
	other, _, _ := buildPKI(t)
	if _, err := VerifyCRL(crl2.DER, other.cert, time.Now()); err == nil {
		t.Fatal("CRL verified against the wrong issuer")
	}
	tampered := bytes.Clone(crl2.DER)
	tampered[len(tampered)-10] ^= 0xff
	if _, err := VerifyCRL(tampered, inter.cert, time.Now()); err == nil {
		t.Fatal("tampered CRL accepted")
	}

	// OCSP over HTTP.
	resp, err := NewResponder(Responder{IssuerID: "intermediate-ca", IssuerCert: inter.cert, Signer: inter.signer, Store: store, IsIssued: issued.has}, 4)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(resp)
	defer srv.Close()

	got, err := QueryOCSP(ctx, srv.Client(), srv.URL, leaf, inter.cert, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != CertRevoked || got.Reason != ReasonKeyCompromise {
		t.Fatalf("OCSP status = %v reason %v", got.Status, got.Reason)
	}

	// A never-issued serial is "unknown"; an issued, unrevoked one is "good".
	for serial, want := range map[int64]CertStatus{0x1234: CertGood, 0x4242: CertUnknown} {
		c := *leaf
		c.SerialNumber = big.NewInt(serial)
		got, err := QueryOCSP(ctx, srv.Client(), srv.URL, &c, inter.cert, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != want {
			t.Fatalf("serial %x: status %v, want %v", serial, got.Status, want)
		}
	}

	// GET form (RFC 6960 Appendix A.1).
	reqDER, nonce, err := CreateRequest(leaf, inter.cert)
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.Get(srv.URL + "/" + url.PathEscape(base64.StdEncoding.EncodeToString(reqDER)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if _, err := ParseResponse(body, leaf, inter.cert, nonce, time.Now()); err != nil {
		t.Fatalf("GET response: %v", err)
	}
	// Replay protection: a response for another nonce is rejected.
	if _, err := ParseResponse(body, leaf, inter.cert, []byte{0x04, 0x01, 0x00}, time.Now()); err == nil {
		t.Fatal("nonce mismatch accepted")
	}
	// Stale responses are rejected.
	if _, err := ParseResponse(body, leaf, inter.cert, nonce, time.Now().Add(3*time.Hour)); err == nil {
		t.Fatal("stale OCSP response accepted")
	}
	// Signature tampering is detected.
	bad := bytes.Clone(body)
	bad[len(bad)-20] ^= 0x01
	if _, err := ParseResponse(bad, leaf, inter.cert, nonce, time.Now()); err == nil {
		t.Fatal("tampered OCSP response accepted")
	}
	// A different CA's key cannot vouch for this issuer.
	other2, otherInter, _ := buildPKI(t)
	_ = other2
	if _, err := ParseResponse(body, leaf, otherInter.cert, nonce, time.Now()); err == nil {
		t.Fatal("response verified against the wrong issuer")
	}

	// Requests for another issuer are refused as unauthorized.
	foreignReq, _, err := CreateRequest(leaf, otherInter.cert)
	if err != nil {
		t.Fatal(err)
	}
	if out := resp.Respond(ctx, foreignReq); !bytes.Equal(out, ErrorResponse(StatusUnauthorized)) {
		t.Fatal("foreign-issuer request should yield unauthorized")
	}
	if out := resp.Respond(ctx, []byte{0x30, 0x00}); !bytes.Equal(out, ErrorResponse(StatusMalformedRequest)) {
		t.Fatal("malformed request should yield malformedRequest")
	}

	// Chain checking: CRL source and OCSP source agree; missing sources fail closed.
	chain := []*x509.Certificate{leaf, inter.cert}
	if _, err := CheckChain(ctx, chain, ChainOptions{CRLs: [][]byte{crl2.DER}}); !errors.Is(err, pkierrors.ErrCertificateRevoked) {
		t.Fatalf("CheckChain(CRL) = %v", err)
	}
	if _, err := CheckChain(ctx, chain, ChainOptions{UseOCSP: true, OCSPURL: srv.URL, HTTPClient: srv.Client()}); !errors.Is(err, pkierrors.ErrCertificateRevoked) {
		t.Fatalf("CheckChain(OCSP) = %v", err)
	}
	if _, err := CheckChain(ctx, chain, ChainOptions{}); !errors.Is(err, pkierrors.ErrRevocationUnavailable) {
		t.Fatalf("CheckChain without sources must fail closed: %v", err)
	}

	// Every revocation and CRL produced an audit event.
	var revokes, crls int
	for _, e := range logger.Events() {
		switch e.Action {
		case "intermediate.revoke":
			revokes++
		case "intermediate.crl":
			crls++
		}
	}
	if revokes != 3 || crls != 2 {
		t.Fatalf("audit events: revokes=%d crls=%d", revokes, crls)
	}
}

func TestConcurrentRevocationsAndCRLNumbers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	numbers := make(chan int64, 64)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Separate store instances emulate separate processes.
			s, err := NewFileStore(dir)
			if err != nil {
				errs <- err
				return
			}
			if err := s.Revoke(ctx, Entry{IssuerID: "ca", SerialHex: "ff", RevokedAt: time.Now()}); err != nil && !errors.Is(err, pkierrors.ErrAlreadyRevoked) {
				errs <- err
			}
			n, err := s.NextCRLNumber(ctx, "ca")
			if err != nil {
				errs <- err
				return
			}
			numbers <- n.Int64()
		}(i)
	}
	wg.Wait()
	close(errs)
	close(numbers)
	for err := range errs {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for n := range numbers {
		if seen[n] {
			t.Fatalf("CRL number %d allocated twice", n)
		}
		seen[n] = true
	}
	s, _ := NewFileStore(dir)
	list, err := s.List(ctx, "ca")
	if err != nil || len(list) != 1 {
		t.Fatalf("expected exactly one revocation, got %d (%v)", len(list), err)
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := ParseRequest(data)
		if err == nil && len(req.CertIDs) == 0 {
			t.Fatal("accepted request without CertIDs")
		}
	})
}

func FuzzParseResponse(f *testing.F) {
	f.Add(ErrorResponse(StatusSuccessful))
	f.Add([]byte{0x30, 0x03, 0x0a, 0x01, 0x00})
	issuer := &x509.Certificate{RawSubject: []byte{0x30, 0x00}, RawSubjectPublicKeyInfo: []byte{0x30, 0x00}, SerialNumber: big.NewInt(1)}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseResponse(data, issuer, issuer, nil, time.Now())
	})
}
