# Interoperability Report

Audience: the PKI owner and the teams who will deploy PQC-PKI certificates in TLS services.
Date: 2026-12-11 (UTC). Raw evidence:

- Go 1.27.4, the pinned toolchain: [host, OpenSSL 3.5.5](evidence/interop-go1.27.4-host-openssl-3.5.5.md) · [Fedora 44, OpenSSL 3.5.9](evidence/interop-go1.27.4-fedora44-openssl-3.5.9.md)
- Go 1.27.2, the earlier run: [host, OpenSSL 3.5.5](evidence/interop-go1.27.2-host-openssl-3.5.5.md) · [Fedora 44, OpenSSL 3.5.9](evidence/interop-go1.27.2-fedora44-openssl-3.5.9.md)
- [evidence/e2e-production-hsm-postgres-s3.txt](evidence/e2e-production-hsm-postgres-s3.txt)

## Summary

The test chain was Root ML-DSA-87 → Intermediate ML-DSA-65 → server Leaf ML-DSA-44, plus a client Leaf ML-DSA-65.

**The TLS result depends on the endpoint's Go version, not on the PKI.**

| Go on the TLS endpoint | Result (both OpenSSL builds) |
|---|---|
| 1.27.2 | 20/20 cases as expected |
| **1.27.4** | 17 as expected; **3 fail by design in Go** (`LIMIT` below) |

Go 1.27.4 deliberately leaves ML-DSA out of the `signature_algorithms_cert` extension, "to work around non-compliant middleboxes". The source is `crypto/tls/common.go`, `isDisabledSignatureAlgorithm`, citing go.dev/issue/82536. Neither a `tls.Config` field nor a GODEBUG setting turns it back on. Go 1.27.2 does not have this code: it advertised `mldsa44/65/87` in both extensions, and that is what the earlier version of this report recorded. 1.27.3 was not tested.

Consequences:

- **What fails.** An OpenSSL 3.5 peer refuses an ML-DSA-signed chain when the Go side either:
  - is the **client** of an OpenSSL server, or
  - is an **mTLS server asking an OpenSSL client** (such as curl) for its certificate.
- **What still works:**
  - Go ↔ Go, in every direction, including mTLS;
  - OpenSSL and curl clients against a Go server (server authentication);
  - OpenSSL ↔ OpenSSL.
- **The CA is not affected.** Issuance, CRLs and OCSP do not use TLS certificate negotiation. The CA stays on Go 1.27.4 because 1.27.2 has reachable vulnerabilities: GO-2026-6859 can crash the OCSP responder, and there is GO-2026-6809 in `crypto/x509`.
- **What application teams must do.** Teams building TLS services in Go need to know which Go release they ship. Mixed Go/OpenSSL deployments in the affected directions need either:
  - a non-ML-DSA (classical or composite) fallback chain on the OpenSSL side, or
  - a Go release that advertises ML-DSA in `signature_algorithms_cert` again.

  Re-run `scripts/interop/run-interop.sh` on every Go upgrade. The script detects the advertisement and reports a deviation as soon as Go's behaviour changes.

OpenSSL independently verified the CRLs and OCSP responses produced by the PKI, including revocation and the delegated responder. The signing keys were in a PKCS#11 token.

## Software tested

| Component | Version |
|---|---|
| Go | go1.27.4 linux/amd64, the pinned toolchain. go1.27.2 was used in the earlier run. |
| OpenSSL (host) | 3.5.5 (27 Jan 2026), with curl 8.18.0 linked against it |
| OpenSSL (container) | 3.5.9 (29 Sep 2026), Fedora 44, with curl 8.18.0 linked against it |
| PKCS#11 | kryoptic 1.5.2 (software token), OpenSC pkcs11-tool 0.27.1 |

## TLS matrix (identical on OpenSSL 3.5.5 and 3.5.9)

| # | Case | Expected | Go 1.27.2 | Go 1.27.4 |
|---|---|---|---|---|
| 1 | Go server ← Go client, TLS 1.3 | handshake | PASS | PASS (`TLS_AES_128_GCM_SHA256`, X25519MLKEM768) |
| 2 | Go server ← `openssl s_client -tls1_3` | handshake, verify 0 | PASS | PASS (peer signature type mldsa44) |
| 3 | Go server ← curl | HTTPS 200 | PASS | PASS |
| 4 | Go client, wrong hostname | reject | PASS | PASS |
| 5 | Go client, unrelated Root in pool | reject | PASS | PASS |
| 6 | `openssl s_client`, unrelated Root | reject | PASS | PASS |
| 7 | Go server ← `s_client -tls1_2` | reject (ML-DSA is defined for TLS 1.3 only) | PASS | PASS |
| 8 | Go server limited to TLS 1.2 ← Go client | reject | PASS | PASS |
| 9 | `openssl s_server` ← Go client | handshake | PASS | **LIMIT**: handshake failure |
| 10 | `openssl s_server` ← `openssl s_client` | handshake | PASS | PASS |
| 11 | `openssl s_server` ← curl | HTTPS 200 | PASS | PASS |
| 12 | mTLS: Go server ← Go client with ML-DSA-65 client certificate | handshake | PASS | PASS |
| 13 | mTLS: Go server ← curl with client certificate | handshake | PASS | **LIMIT**: curl sends no certificate ("certificate required") |
| 14 | mTLS: Go server ← curl without client certificate | reject | PASS | PASS |
| 15 | mTLS: `openssl s_server -Verify` ← Go client | handshake | PASS | **LIMIT**: handshake failure |
| 16 | mTLS: `openssl s_server -Verify` ← `openssl s_client` | handshake | PASS | PASS |
| 17 | `openssl verify -purpose sslserver` on the 87→65→44 chain | OK | PASS | PASS |
| 18 | `openssl verify -purpose sslserver` on a client-only certificate | reject (EKU) | PASS | PASS |
| 19 | `pqc-pki certificate verify --eku server` | OK | PASS | PASS |
| 20 | `pqc-pki` verify of a client certificate with `--eku server` | reject | PASS | PASS |

## Revocation interop (HSM-signed, OpenSSL 3.5.9, Go 1.27.4)

| Check | Result |
|---|---|
| `openssl crl -verify` on the Intermediate CRL, signed by ML-DSA-65 in the token | `verify OK` |
| `openssl verify -crl_check_all` with the Root and Intermediate CRLs, before revocation | `OK` |
| The same after revoking the leaf | `error 23 … certificate revoked` |
| `openssl ocsp` against `pqc-pki intermediate ocsp-serve`, using a **delegated** `ocsp-signer` responder (SHA-1 CertID, nonce, responder certificate included) | `Response verify OK`, `good` |
| `openssl ocsp` after revocation | `revoked`, `Reason: keyCompromise` |
| `pqc-pki certificate verify --ocsp --crl root.crl` after revocation | rejected (fail-closed) |

## Not tested: required before relying on wider interoperability

| Area | Why it matters |
|---|---|
| Windows Schannel, macOS/iOS Security.framework, Java (JSSE), BoringSSL/Chrome, NSS/Firefox, rustls | Their ML-DSA TLS support varies by version and may be missing entirely. Every relying-party platform in scope needs its own test. |
| TLS-inspecting middleboxes, load balancers and WAFs | ML-DSA certificates are large: the server sends ≈ 11.9 KB of certificates (leaf 4,994 B + Intermediate 6,901 B DER) plus a 2,420-byte ML-DSA-44 CertificateVerify. Some devices fail on large certificate flights or on unknown signature schemes. |
| Constrained/IoT TLS stacks (mbedTLS, wolfSSL) | Memory and code-size limits; wolfSSL has ML-DSA, mbedTLS support depends on version. |
| HTTP/3 / QUIC | Larger handshakes interact with the anti-amplification limit. |
| Hardware HSMs | PKCS#11 v3.2 ML-DSA mechanisms (CKM 0x1C/0x1D) were exercised on kryoptic only. Vendor modules may differ in attribute handling and in context-string support. |

## How to reproduce

```bash
scripts/interop/run-interop.sh                                    # host toolchain
PQCPKI_CONTAINER_CACHE=/tmp/cache scripts/hsm/run-in-container.sh 'scripts/interop/run-interop.sh /tmp/interop'
PQCPKI_CONTAINER_CACHE=/tmp/cache scripts/hsm/run-in-container.sh scripts/hsm/e2e-cli.sh
go run ./scripts/interop/tlsprobe hello                           # Go ClientHello signature algorithms
```
