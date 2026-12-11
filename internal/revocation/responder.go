package revocation

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
)

// Responder answers RFC 6960 OCSP requests for one issuing CA.
type Responder struct {
	IssuerID   string
	IssuerCert *x509.Certificate
	// Signer signs responses. With ResponderCert nil it must be the issuing
	// CA's key; otherwise it must match ResponderCert, a delegated
	// id-kp-OCSPSigning certificate issued by IssuerCert.
	Signer        crypto.Signer
	ResponderCert *x509.Certificate
	Store         Store
	IsIssued      func(ctx context.Context, serialHex string) (bool, error)
	// Validity is the nextUpdate window (default 1h, max 7 days).
	Validity time.Duration
	Now      func() time.Time
	ErrorLog *log.Logger

	sem chan struct{}
}

// NewResponder validates the configuration and bounds signing concurrency.
func NewResponder(r Responder, maxConcurrent int) (*Responder, error) {
	if r.IssuerCert == nil || r.Signer == nil || r.Store == nil || r.IsIssued == nil || r.IssuerID == "" {
		return nil, errors.New("ocsp responder: issuer, signer, store and issuance lookup are required")
	}
	if !r.IssuerCert.IsCA {
		return nil, errors.New("ocsp responder: issuer certificate is not a CA")
	}
	responderCert := r.ResponderCert
	if responderCert == nil {
		responderCert = r.IssuerCert
	} else {
		if err := responderCert.CheckSignatureFrom(r.IssuerCert); err != nil {
			return nil, fmt.Errorf("ocsp responder: delegated certificate not issued by the CA: %w", err)
		}
		ok := false
		for _, eku := range responderCert.ExtKeyUsage {
			ok = ok || eku == x509.ExtKeyUsageOCSPSigning
		}
		if !ok {
			return nil, errors.New("ocsp responder: delegated certificate lacks id-kp-OCSPSigning")
		}
		if responderCert.IsCA {
			return nil, errors.New("ocsp responder: delegated certificate must not be a CA certificate")
		}
		if responderCert.KeyUsage != 0 && responderCert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return nil, errors.New("ocsp responder: delegated certificate lacks digitalSignature key usage")
		}
	}
	if err := pqcmldsa.VerifyKeyPairMatch(r.Signer, responderCert.PublicKey); err != nil {
		return nil, fmt.Errorf("ocsp responder: signer does not match responder certificate: %w", err)
	}
	if r.Validity <= 0 {
		r.Validity = time.Hour
	}
	if r.Validity > 7*24*time.Hour {
		return nil, errors.New("ocsp responder: validity must be at most 7 days")
	}
	if r.Now == nil {
		r.Now = time.Now
	}
	if now := r.Now(); now.Before(responderCert.NotBefore) || now.After(responderCert.NotAfter) {
		return nil, fmt.Errorf("ocsp responder: responder certificate is not valid now (valid %s to %s)",
			responderCert.NotBefore.UTC().Format(time.RFC3339), responderCert.NotAfter.UTC().Format(time.RFC3339))
	}
	if maxConcurrent <= 0 {
		maxConcurrent = 8
	}
	r.sem = make(chan struct{}, maxConcurrent)
	out := r
	return &out, nil
}

func (r *Responder) logf(format string, args ...any) {
	if r.ErrorLog != nil {
		r.ErrorLog.Printf(format, args...)
	}
}

// Respond returns a DER OCSP response for a DER request. It never returns an
// error: failures are encoded as unsigned OCSP error statuses.
func (r *Responder) Respond(ctx context.Context, reqDER []byte) []byte {
	req, err := ParseRequest(reqDER)
	if err != nil {
		return ErrorResponse(StatusMalformedRequest)
	}
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return ErrorResponse(StatusTryLater)
	}
	now := r.Now().UTC().Truncate(time.Second)
	if now.After(r.IssuerCert.NotAfter) {
		return ErrorResponse(StatusUnauthorized)
	}
	nextUpdate := now.Add(r.Validity)
	if r.IssuerCert.NotAfter.Before(nextUpdate) {
		nextUpdate = r.IssuerCert.NotAfter
	}
	if r.ResponderCert != nil {
		// A response must not outlive the key that vouches for it.
		if now.After(r.ResponderCert.NotAfter) || now.Before(r.ResponderCert.NotBefore) {
			r.logf("ocsp: delegated responder certificate is outside its validity period; rotate it")
			return ErrorResponse(StatusTryLater)
		}
		if r.ResponderCert.NotAfter.Before(nextUpdate) {
			nextUpdate = r.ResponderCert.NotAfter
		}
	}
	var results []SingleResult
	authoritative := false
	for _, id := range req.CertIDs {
		res := SingleResult{ID: id, Status: CertUnknown, ThisUpdate: now, NextUpdate: nextUpdate}
		if id.MatchesIssuer(r.IssuerCert) {
			authoritative = true
			serial := fmt.Sprintf("%x", id.SerialNumber)
			issued, err := r.IsIssued(ctx, serial)
			if err != nil {
				r.logf("ocsp: issuance lookup failed: %v", err)
				return ErrorResponse(StatusInternalError)
			}
			if issued {
				entry, err := r.Store.Get(ctx, r.IssuerID, serial)
				if err != nil {
					r.logf("ocsp: revocation lookup failed: %v", err)
					return ErrorResponse(StatusInternalError)
				}
				if entry != nil {
					res.Status, res.RevokedAt, res.Reason = CertRevoked, entry.RevokedAt, entry.Reason
				} else {
					res.Status = CertGood
				}
			}
		}
		results = append(results, res)
	}
	if !authoritative {
		return ErrorResponse(StatusUnauthorized)
	}
	responderCert := r.IssuerCert
	if r.ResponderCert != nil {
		responderCert = r.ResponderCert
	}
	der, err := CreateResponse(ResponseTemplate{
		Results:              results,
		Nonce:                req.Nonce,
		Signer:               r.Signer,
		ResponderCert:        responderCert,
		IncludeResponderCert: r.ResponderCert != nil,
		ProducedAt:           now,
	})
	if err != nil {
		r.logf("ocsp: signing failed: %v", err)
		return ErrorResponse(StatusInternalError)
	}
	return der
}

// ServeHTTP implements RFC 6960 Appendix A (GET and POST).
func (r *Responder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var body []byte
	switch req.Method {
	case http.MethodPost:
		if ct := req.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/ocsp-request") {
			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, req.Body, MaxRequestBytes))
		if err != nil {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		body = data
	case http.MethodGet:
		raw := strings.TrimPrefix(req.URL.EscapedPath(), "/")
		if raw == "" || len(raw) > 2*MaxRequestBytes {
			http.Error(w, "missing request", http.StatusBadRequest)
			return
		}
		unescaped, err := url.PathUnescape(raw)
		if err != nil {
			http.Error(w, "bad request encoding", http.StatusBadRequest)
			return
		}
		data, err := base64.StdEncoding.DecodeString(unescaped)
		if err != nil {
			http.Error(w, "bad request encoding", http.StatusBadRequest)
			return
		}
		body = data
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resp := r.Respond(req.Context(), body)
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(resp)
}

// NewHTTPServer wraps h in an http.Server with conservative timeouts.
func NewHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}
