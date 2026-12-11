package revocation

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	pkierrors "pqcpki/internal/errors"
)

// clockSkew tolerated for thisUpdate checks.
const clockSkew = 5 * time.Minute

// MaxCRLBytes bounds fetched/loaded CRL sizes.
const MaxCRLBytes = 32 << 20

// MaxOCSPResponseBytes bounds OCSP response sizes (ML-DSA-87 signatures and
// an embedded responder certificate fit comfortably).
const MaxOCSPResponseBytes = 64 << 10

// DecodeCRL accepts DER or a single PEM "X509 CRL" block.
func DecodeCRL(data []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		block, rest := pem.Decode(trimmed)
		if block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, pkierrors.Wrap("decode_crl", pkierrors.ErrInvalidInput, "expected exactly one PEM X509 CRL block")
		}
		return block.Bytes, nil
	}
	return data, nil
}

// VerifyCRL parses der and checks issuer binding, signature and freshness at now.
func VerifyCRL(der []byte, issuer *x509.Certificate, now time.Time) (*x509.RevocationList, error) {
	if len(der) == 0 || len(der) > MaxCRLBytes {
		return nil, pkierrors.Wrap("verify_crl", pkierrors.ErrInvalidInput, "CRL size out of range")
	}
	rl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, pkierrors.Wrap("verify_crl", pkierrors.ErrInvalidInput, fmt.Sprintf("malformed CRL: %v", err))
	}
	if !bytes.Equal(rl.RawIssuer, issuer.RawSubject) {
		return nil, pkierrors.Wrap("verify_crl", pkierrors.ErrPolicyViolation, "CRL issuer does not match certificate issuer")
	}
	if len(rl.AuthorityKeyId) > 0 && len(issuer.SubjectKeyId) > 0 && !bytes.Equal(rl.AuthorityKeyId, issuer.SubjectKeyId) {
		return nil, pkierrors.Wrap("verify_crl", pkierrors.ErrPolicyViolation, "CRL authority key identifier does not match issuer")
	}
	if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, pkierrors.Wrap("verify_crl", pkierrors.ErrPolicyViolation, "issuer is not permitted to sign CRLs")
	}
	if err := rl.CheckSignatureFrom(issuer); err != nil {
		return nil, pkierrors.Wrap("verify_crl", errors.Join(pkierrors.ErrSignatureInvalid, err), "CRL signature verification failed")
	}
	if rl.ThisUpdate.After(now.Add(clockSkew)) {
		return nil, pkierrors.Wrap("verify_crl", pkierrors.ErrRevocationUnavailable, "CRL thisUpdate is in the future")
	}
	if rl.NextUpdate.IsZero() || now.After(rl.NextUpdate) {
		return nil, pkierrors.Wrap("verify_crl", pkierrors.ErrRevocationUnavailable, "CRL is stale (nextUpdate passed or absent)")
	}
	return rl, nil
}

// CheckCRL returns ErrCertificateRevoked if cert appears on rl.
func CheckCRL(cert *x509.Certificate, rl *x509.RevocationList) error {
	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber != nil && e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return pkierrors.Wrap("check_crl", pkierrors.ErrCertificateRevoked,
				fmt.Sprintf("certificate %x revoked at %s (reason %s)", cert.SerialNumber, e.RevocationTime.UTC().Format(time.RFC3339), Reason(e.ReasonCode)))
		}
	}
	return nil
}

func checkFetchURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, pkierrors.Wrap("revocation_fetch", pkierrors.ErrInvalidInput, fmt.Sprintf("unsupported revocation URL %q", raw))
	}
	return u, nil
}

func defaultClient(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not followed for revocation data")
		},
	}
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("response exceeds size limit")
	}
	return data, nil
}

// FetchCRL downloads a CRL over HTTP(S).
func FetchCRL(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	u, err := checkFetchURL(rawURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := defaultClient(client).Do(req)
	if err != nil {
		return nil, pkierrors.Wrap("fetch_crl", errors.Join(pkierrors.ErrRevocationUnavailable, err), "CRL download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, pkierrors.Wrap("fetch_crl", pkierrors.ErrRevocationUnavailable, fmt.Sprintf("CRL download returned HTTP %d", resp.StatusCode))
	}
	data, err := readLimited(resp.Body, MaxCRLBytes)
	if err != nil {
		return nil, pkierrors.Wrap("fetch_crl", errors.Join(pkierrors.ErrRevocationUnavailable, err), "CRL download failed")
	}
	return DecodeCRL(data)
}

// QueryOCSP POSTs an OCSP request for cert to rawURL and verifies the response.
func QueryOCSP(ctx context.Context, client *http.Client, rawURL string, cert, issuer *x509.Certificate, now time.Time) (*Response, error) {
	u, err := checkFetchURL(rawURL)
	if err != nil {
		return nil, err
	}
	reqDER, nonce, err := CreateRequest(cert, issuer)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(reqDER))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")
	resp, err := defaultClient(client).Do(req)
	if err != nil {
		return nil, pkierrors.Wrap("ocsp_query", errors.Join(pkierrors.ErrRevocationUnavailable, err), "OCSP request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, pkierrors.Wrap("ocsp_query", pkierrors.ErrRevocationUnavailable, fmt.Sprintf("OCSP responder returned HTTP %d", resp.StatusCode))
	}
	body, err := readLimited(resp.Body, MaxOCSPResponseBytes)
	if err != nil {
		return nil, pkierrors.Wrap("ocsp_query", errors.Join(pkierrors.ErrRevocationUnavailable, err), "OCSP response read failed")
	}
	parsed, err := ParseResponse(body, cert, issuer, nonce, now)
	if err != nil {
		return nil, pkierrors.Wrap("ocsp_query", errors.Join(pkierrors.ErrRevocationUnavailable, err), "OCSP response rejected")
	}
	return parsed, nil
}

// ChainOptions configures CheckChain.
type ChainOptions struct {
	// CRLs are pre-loaded DER CRLs; each is matched to its issuer by name.
	CRLs [][]byte
	// FetchCRLs downloads CRLs from each certificate's CRL distribution points.
	FetchCRLs bool
	// UseOCSP queries each certificate's AIA OCSP responders.
	UseOCSP bool
	// OCSPURL overrides the AIA OCSP URL for leaf certificates when set.
	OCSPURL    string
	HTTPClient *http.Client
	Now        time.Time
}

// ChainResult reports how each certificate's status was determined.
type ChainResult struct {
	Subject string `json:"subject"`
	Serial  string `json:"serial"`
	Method  string `json:"method"`
	Status  string `json:"status"`
}

// CheckChain checks every non-root certificate in chain (leaf first, each
// followed by its issuer). It fails closed: a certificate whose status cannot
// be established from at least one source is an error.
func CheckChain(ctx context.Context, chain []*x509.Certificate, opts ChainOptions) ([]ChainResult, error) {
	if len(chain) < 2 {
		return nil, pkierrors.Wrap("check_revocation", pkierrors.ErrInvalidInput, "revocation checking needs a chain of at least two certificates")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	var results []ChainResult
	for i := 0; i < len(chain)-1; i++ {
		cert, issuer := chain[i], chain[i+1]
		res := ChainResult{Subject: cert.Subject.String(), Serial: fmt.Sprintf("%x", cert.SerialNumber)}
		established := false
		var lastErr error

		crls := append([][]byte(nil), opts.CRLs...)
		if opts.FetchCRLs {
			for _, dp := range cert.CRLDistributionPoints {
				der, err := FetchCRL(ctx, opts.HTTPClient, dp)
				if err != nil {
					lastErr = err
					continue
				}
				crls = append(crls, der)
			}
		}
		for _, der := range crls {
			rl, err := x509.ParseRevocationList(der)
			if err != nil || !bytes.Equal(rl.RawIssuer, issuer.RawSubject) {
				continue
			}
			if _, err := VerifyCRL(der, issuer, now); err != nil {
				lastErr = err
				continue
			}
			if err := CheckCRL(cert, rl); err != nil {
				res.Method, res.Status = "crl", "revoked"
				return append(results, res), err
			}
			res.Method, res.Status, established = "crl", "good", true
			break
		}

		if opts.UseOCSP {
			urls := cert.OCSPServer
			if i == 0 && opts.OCSPURL != "" {
				urls = []string{opts.OCSPURL}
			}
			for _, u := range urls {
				resp, err := QueryOCSP(ctx, opts.HTTPClient, u, cert, issuer, now)
				if err != nil {
					lastErr = err
					continue
				}
				switch resp.Status {
				case CertRevoked:
					res.Method, res.Status = "ocsp", "revoked"
					return append(results, res), pkierrors.Wrap("check_revocation", pkierrors.ErrCertificateRevoked,
						fmt.Sprintf("certificate %x revoked at %s (reason %s)", cert.SerialNumber, resp.RevokedAt.Format(time.RFC3339), resp.Reason))
				case CertGood:
					if established {
						res.Method = "crl+ocsp"
					} else {
						res.Method = "ocsp"
					}
					res.Status, established = "good", true
				default:
					lastErr = pkierrors.Wrap("check_revocation", pkierrors.ErrRevocationUnavailable, "OCSP responder does not know this certificate")
				}
				if established {
					break
				}
			}
		}

		if !established {
			if lastErr == nil {
				lastErr = pkierrors.Wrap("check_revocation", pkierrors.ErrRevocationUnavailable, fmt.Sprintf("no CRL or OCSP source covers %s", res.Subject))
			}
			res.Status = "unavailable"
			return append(results, res), lastErr
		}
		results = append(results, res)
	}
	return results, nil
}
