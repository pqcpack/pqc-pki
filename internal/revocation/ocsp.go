package revocation

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6960 mandates SHA-1 for ResponderID KeyHash and is the default CertID hash.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
)

// OIDs used by RFC 6960 and the ML-DSA signature algorithms (RFC 9881).
var (
	oidOCSPBasic = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidOCSPNonce = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	oidSHA1      = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidMLDSA44   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// ResponseStatus is the OCSPResponseStatus enumeration.
type ResponseStatus int

// OCSP response statuses (RFC 6960 §4.2.1).
const (
	StatusSuccessful       ResponseStatus = 0
	StatusMalformedRequest ResponseStatus = 1
	StatusInternalError    ResponseStatus = 2
	StatusTryLater         ResponseStatus = 3
	StatusSigRequired      ResponseStatus = 5
	StatusUnauthorized     ResponseStatus = 6
)

// CertStatus is a per-certificate OCSP status.
type CertStatus int

// Certificate statuses.
const (
	CertGood CertStatus = iota
	CertRevoked
	CertUnknown
)

func (s CertStatus) String() string {
	switch s {
	case CertGood:
		return "good"
	case CertRevoked:
		return "revoked"
	}
	return "unknown"
}

// ---- ASN.1 structures (RFC 6960 §4.1.1 and §4.2.1) ----

type certIDASN1 struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	NameHash      []byte
	IssuerKeyHash []byte
	SerialNumber  *big.Int
}

type requestASN1 struct {
	Cert       certIDASN1
	Extensions []pkix.Extension `asn1:"explicit,tag:0,optional"`
}

type tbsRequestASN1 struct {
	Version       int           `asn1:"explicit,tag:0,default:0,optional"`
	RequestorName asn1.RawValue `asn1:"explicit,tag:1,optional"`
	RequestList   []requestASN1
	Extensions    []pkix.Extension `asn1:"explicit,tag:2,optional"`
}

type ocspRequestASN1 struct {
	TBSRequest tbsRequestASN1
	Signature  asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type responseBytesASN1 struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}

type ocspResponseASN1 struct {
	Status   asn1.Enumerated
	Response responseBytesASN1 `asn1:"explicit,tag:0,optional"`
}

type basicResponseASN1 struct {
	TBSResponseData    asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certificates       []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type revokedInfoASN1 struct {
	RevocationTime time.Time       `asn1:"generalized"`
	Reason         asn1.Enumerated `asn1:"explicit,tag:0,optional"`
}

type singleResponseASN1 struct {
	CertID           certIDASN1
	Good             asn1.Flag        `asn1:"tag:0,optional"`
	Revoked          revokedInfoASN1  `asn1:"tag:1,optional"`
	Unknown          asn1.Flag        `asn1:"tag:2,optional"`
	ThisUpdate       time.Time        `asn1:"generalized"`
	NextUpdate       time.Time        `asn1:"generalized,explicit,tag:0,optional"`
	SingleExtensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type responseDataASN1 struct {
	Raw                asn1.RawContent
	Version            int `asn1:"optional,default:0,explicit,tag:0"`
	RawResponderID     asn1.RawValue
	ProducedAt         time.Time `asn1:"generalized"`
	Responses          []singleResponseASN1
	ResponseExtensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

// ---- Public types ----

// CertID identifies a certificate in an OCSP request/response.
type CertID struct {
	HashAlgorithm crypto.Hash
	raw           certIDASN1
	SerialNumber  *big.Int
}

// Request is a parsed OCSP request.
type Request struct {
	CertIDs []CertID
	Nonce   []byte // raw extension value, echoed verbatim
}

// MaxRequestBytes bounds accepted OCSP request sizes.
const MaxRequestBytes = 16 * 1024

// maxRequestCerts bounds the number of certificates per request.
const maxRequestCerts = 16

func hashFromOID(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	switch {
	case oid.Equal(oidSHA1):
		return crypto.SHA1, true
	case oid.Equal(oidSHA256):
		return crypto.SHA256, true
	case oid.Equal(oidSHA384):
		return crypto.SHA384, true
	case oid.Equal(oidSHA512):
		return crypto.SHA512, true
	}
	return 0, false
}

func newHash(h crypto.Hash) hash.Hash {
	switch h {
	case crypto.SHA1:
		return sha1.New() //nolint:gosec
	case crypto.SHA256:
		return sha256.New()
	case crypto.SHA384:
		return sha512.New384()
	case crypto.SHA512:
		return sha512.New()
	}
	return nil
}

// ParseRequest decodes a DER OCSP request. Signed requests are accepted but
// the optional signature is ignored (this responder does not require it).
func ParseRequest(der []byte) (*Request, error) {
	if len(der) == 0 || len(der) > MaxRequestBytes {
		return nil, errors.New("ocsp: request size out of range")
	}
	var req ocspRequestASN1
	rest, err := asn1.Unmarshal(der, &req)
	if err != nil {
		return nil, fmt.Errorf("ocsp: malformed request: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("ocsp: trailing data after request")
	}
	if req.TBSRequest.Version != 0 {
		return nil, errors.New("ocsp: unsupported request version")
	}
	if n := len(req.TBSRequest.RequestList); n == 0 || n > maxRequestCerts {
		return nil, errors.New("ocsp: request must name between 1 and 16 certificates")
	}
	out := &Request{}
	for _, r := range req.TBSRequest.RequestList {
		h, ok := hashFromOID(r.Cert.HashAlgorithm.Algorithm)
		if !ok {
			return nil, errors.New("ocsp: unsupported CertID hash algorithm")
		}
		if r.Cert.SerialNumber == nil || r.Cert.SerialNumber.Sign() <= 0 {
			return nil, errors.New("ocsp: invalid serial number")
		}
		if len(r.Cert.NameHash) != h.Size() || len(r.Cert.IssuerKeyHash) != h.Size() {
			return nil, errors.New("ocsp: CertID hash length mismatch")
		}
		out.CertIDs = append(out.CertIDs, CertID{HashAlgorithm: h, raw: r.Cert, SerialNumber: r.Cert.SerialNumber})
	}
	for _, ext := range req.TBSRequest.Extensions {
		if ext.Id.Equal(oidOCSPNonce) {
			if len(ext.Value) == 0 || len(ext.Value) > 128 {
				return nil, errors.New("ocsp: invalid nonce length")
			}
			out.Nonce = append([]byte(nil), ext.Value...)
		} else if ext.Critical {
			return nil, errors.New("ocsp: unsupported critical request extension")
		}
	}
	return out, nil
}

// issuerHashes returns H(issuer subject DN) and H(issuer public key BIT STRING).
func issuerHashes(issuer *x509.Certificate, h crypto.Hash) ([]byte, []byte, error) {
	hasher := newHash(h)
	if hasher == nil {
		return nil, nil, errors.New("ocsp: unsupported hash")
	}
	hasher.Write(issuer.RawSubject)
	nameHash := hasher.Sum(nil)
	keyBits, err := subjectPublicKeyBits(issuer.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, nil, err
	}
	hasher = newHash(h)
	hasher.Write(keyBits)
	return nameHash, hasher.Sum(nil), nil
}

func subjectPublicKeyBits(spki []byte) ([]byte, error) {
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		return nil, fmt.Errorf("ocsp: invalid issuer SPKI: %w", err)
	}
	return info.PublicKey.RightAlign(), nil
}

// MatchesIssuer reports whether id names a certificate issued by issuer.
func (id CertID) MatchesIssuer(issuer *x509.Certificate) bool {
	nameHash, keyHash, err := issuerHashes(issuer, id.HashAlgorithm)
	if err != nil {
		return false
	}
	return bytes.Equal(nameHash, id.raw.NameHash) && bytes.Equal(keyHash, id.raw.IssuerKeyHash)
}

// CreateRequest builds an OCSP request for cert (issued by issuer) using
// SHA-256 CertIDs and a random nonce, returning the DER and the nonce value.
func CreateRequest(cert, issuer *x509.Certificate) ([]byte, []byte, error) {
	nameHash, keyHash, err := issuerHashes(issuer, crypto.SHA256)
	if err != nil {
		return nil, nil, err
	}
	nonceRaw := make([]byte, 16)
	if _, err := rand.Read(nonceRaw); err != nil {
		return nil, nil, err
	}
	nonceValue, err := asn1.Marshal(nonceRaw)
	if err != nil {
		return nil, nil, err
	}
	req := ocspRequestASN1{TBSRequest: tbsRequestASN1{
		RequestList: []requestASN1{{Cert: certIDASN1{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue},
			NameHash:      nameHash,
			IssuerKeyHash: keyHash,
			SerialNumber:  cert.SerialNumber,
		}}},
		Extensions: []pkix.Extension{{Id: oidOCSPNonce, Value: nonceValue}},
	}}
	der, err := asn1.Marshal(req)
	return der, nonceValue, err
}

// SingleResult is the status assigned to one requested certificate.
type SingleResult struct {
	ID         CertID
	Status     CertStatus
	RevokedAt  time.Time
	Reason     Reason
	ThisUpdate time.Time
	NextUpdate time.Time
}

// ResponseTemplate describes a signed basic OCSP response.
type ResponseTemplate struct {
	Results []SingleResult
	Nonce   []byte
	// Signer signs the response; ResponderCert is its certificate (the issuing
	// CA itself, or a delegated responder certificate issued by that CA).
	Signer        crypto.Signer
	ResponderCert *x509.Certificate
	// IncludeResponderCert embeds ResponderCert (required for delegated responders).
	IncludeResponderCert bool
	ProducedAt           time.Time
}

func signatureAlgorithmFor(pub crypto.PublicKey) (pkix.AlgorithmIdentifier, pqcmldsa.Algorithm, error) {
	alg, err := pqcmldsa.AlgorithmFromPublicKey(pub)
	if err != nil {
		return pkix.AlgorithmIdentifier{}, "", err
	}
	oid := map[pqcmldsa.Algorithm]asn1.ObjectIdentifier{
		pqcmldsa.MLDSA44: oidMLDSA44, pqcmldsa.MLDSA65: oidMLDSA65, pqcmldsa.MLDSA87: oidMLDSA87,
	}[alg]
	// RFC 9881: ML-DSA AlgorithmIdentifier parameters MUST be absent.
	return pkix.AlgorithmIdentifier{Algorithm: oid}, alg, nil
}

// CreateResponse builds and signs a successful OCSP response.
func CreateResponse(t ResponseTemplate) ([]byte, error) {
	if t.Signer == nil || t.ResponderCert == nil {
		return nil, errors.New("ocsp: signer and responder certificate are required")
	}
	if err := pqcmldsa.VerifyKeyPairMatch(t.Signer, t.ResponderCert.PublicKey); err != nil {
		return nil, fmt.Errorf("ocsp: signer does not match responder certificate: %w", err)
	}
	sigAlg, _, err := signatureAlgorithmFor(t.Signer.Public())
	if err != nil {
		return nil, err
	}
	keyBits, err := subjectPublicKeyBits(t.ResponderCert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	keyHash := sha1.Sum(keyBits) //nolint:gosec // RFC 6960 KeyHash is defined as SHA-1.
	responderID, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true,
		Bytes: mustMarshal(keyHash[:])})
	if err != nil {
		return nil, err
	}
	produced := t.ProducedAt.UTC().Truncate(time.Second)
	if produced.IsZero() {
		produced = time.Now().UTC().Truncate(time.Second)
	}
	data := responseDataASN1{
		RawResponderID: asn1.RawValue{FullBytes: responderID},
		ProducedAt:     produced,
	}
	for _, r := range t.Results {
		single := singleResponseASN1{
			CertID:     r.ID.raw,
			ThisUpdate: r.ThisUpdate.UTC().Truncate(time.Second),
			NextUpdate: r.NextUpdate.UTC().Truncate(time.Second),
		}
		switch r.Status {
		case CertGood:
			single.Good = true
		case CertRevoked:
			single.Revoked = revokedInfoASN1{RevocationTime: r.RevokedAt.UTC().Truncate(time.Second), Reason: asn1.Enumerated(r.Reason)}
		default:
			single.Unknown = true
		}
		data.Responses = append(data.Responses, single)
	}
	if len(t.Nonce) > 0 {
		data.ResponseExtensions = []pkix.Extension{{Id: oidOCSPNonce, Value: t.Nonce}}
	}
	tbs, err := asn1.Marshal(data)
	if err != nil {
		return nil, err
	}
	sig, err := pqcmldsa.SignMessage(t.Signer, tbs, nil)
	if err != nil {
		return nil, err
	}
	basic := basicResponseASN1{
		TBSResponseData:    asn1.RawValue{FullBytes: tbs},
		SignatureAlgorithm: sigAlg,
		Signature:          asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)},
	}
	if t.IncludeResponderCert {
		basic.Certificates = []asn1.RawValue{{FullBytes: t.ResponderCert.Raw}}
	}
	basicDER, err := asn1.Marshal(basic)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(ocspResponseASN1{
		Status:   asn1.Enumerated(StatusSuccessful),
		Response: responseBytesASN1{ResponseType: oidOCSPBasic, Response: basicDER},
	})
}

func mustMarshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// ErrorResponse returns an unsigned OCSP response carrying only status.
func ErrorResponse(status ResponseStatus) []byte {
	return mustMarshal(struct{ Status asn1.Enumerated }{Status: asn1.Enumerated(status)})
}

// Response is a verified OCSP response for one certificate.
type Response struct {
	Status     CertStatus
	RevokedAt  time.Time
	Reason     Reason
	ThisUpdate time.Time
	NextUpdate time.Time
	ProducedAt time.Time
	Delegated  bool
}

// ParseResponse verifies an OCSP response for cert issued by issuer: the
// signature (by issuer or a delegated OCSPSigning certificate issued by it),
// the CertID match, freshness at atTime, and — when expectedNonce is non-nil —
// the echoed nonce.
func ParseResponse(der []byte, cert, issuer *x509.Certificate, expectedNonce []byte, atTime time.Time) (*Response, error) {
	var outer ocspResponseASN1
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("ocsp: malformed response")
	}
	if ResponseStatus(outer.Status) != StatusSuccessful {
		return nil, fmt.Errorf("ocsp: responder returned status %d", int(outer.Status))
	}
	if !outer.Response.ResponseType.Equal(oidOCSPBasic) {
		return nil, errors.New("ocsp: unsupported response type")
	}
	var basic basicResponseASN1
	if rest, err := asn1.Unmarshal(outer.Response.Response, &basic); err != nil || len(rest) != 0 {
		return nil, errors.New("ocsp: malformed basic response")
	}
	var data responseDataASN1
	if rest, err := asn1.Unmarshal(basic.TBSResponseData.FullBytes, &data); err != nil || len(rest) != 0 {
		return nil, errors.New("ocsp: malformed response data")
	}

	signerCert := issuer
	delegated := false
	if len(basic.Certificates) > 0 {
		rc, err := x509.ParseCertificate(basic.Certificates[0].FullBytes)
		if err != nil {
			return nil, fmt.Errorf("ocsp: invalid responder certificate: %w", err)
		}
		if !bytes.Equal(rc.Raw, issuer.Raw) {
			if err := rc.CheckSignatureFrom(issuer); err != nil {
				return nil, fmt.Errorf("ocsp: delegated responder certificate not issued by the CA: %w", err)
			}
			hasOCSPSigning := false
			for _, eku := range rc.ExtKeyUsage {
				if eku == x509.ExtKeyUsageOCSPSigning {
					hasOCSPSigning = true
				}
			}
			if !hasOCSPSigning {
				return nil, errors.New("ocsp: delegated responder certificate lacks id-kp-OCSPSigning")
			}
			if atTime.Before(rc.NotBefore) || atTime.After(rc.NotAfter) {
				return nil, errors.New("ocsp: delegated responder certificate is not valid now")
			}
			signerCert, delegated = rc, true
		}
	}
	sigAlg, _, err := signatureAlgorithmFor(signerCert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("ocsp: responder key is not ML-DSA: %w", err)
	}
	if !basic.SignatureAlgorithm.Algorithm.Equal(sigAlg.Algorithm) || len(basic.SignatureAlgorithm.Parameters.FullBytes) != 0 {
		return nil, errors.New("ocsp: signature algorithm does not match responder key")
	}
	if err := pqcmldsa.VerifySignature(signerCert.PublicKey, basic.TBSResponseData.FullBytes, basic.Signature.RightAlign(), nil); err != nil {
		return nil, fmt.Errorf("ocsp: %w", err)
	}

	if expectedNonce != nil {
		var got []byte
		for _, ext := range data.ResponseExtensions {
			if ext.Id.Equal(oidOCSPNonce) {
				got = ext.Value
			}
		}
		if !bytes.Equal(got, expectedNonce) {
			return nil, errors.New("ocsp: nonce mismatch (possible replayed response)")
		}
	}

	for _, single := range data.Responses {
		h, ok := hashFromOID(single.CertID.HashAlgorithm.Algorithm)
		if !ok || single.CertID.SerialNumber == nil || single.CertID.SerialNumber.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		id := CertID{HashAlgorithm: h, raw: single.CertID}
		if !id.MatchesIssuer(issuer) {
			continue
		}
		const skew = 5 * time.Minute
		if single.ThisUpdate.After(atTime.Add(skew)) {
			return nil, errors.New("ocsp: response thisUpdate is in the future")
		}
		if single.NextUpdate.IsZero() || atTime.After(single.NextUpdate.Add(skew)) {
			return nil, pkierrors.Wrap("ocsp", pkierrors.ErrRevocationUnavailable, "OCSP response is stale (nextUpdate passed or absent)")
		}
		res := &Response{ThisUpdate: single.ThisUpdate, NextUpdate: single.NextUpdate, ProducedAt: data.ProducedAt, Delegated: delegated}
		switch {
		case bool(single.Good):
			res.Status = CertGood
		case !single.Revoked.RevocationTime.IsZero():
			res.Status = CertRevoked
			res.RevokedAt = single.Revoked.RevocationTime
			res.Reason = Reason(single.Revoked.Reason)
		default:
			res.Status = CertUnknown
		}
		return res, nil
	}
	return nil, errors.New("ocsp: response does not cover the requested certificate")
}
