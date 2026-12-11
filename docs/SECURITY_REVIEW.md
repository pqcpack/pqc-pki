# Security Review — Complete Milestones 1–4 Assessment

## 1. Scope Reviewed

Complete three-tier IntelliDiode PQC-PKI codebase across Milestones 1–4 plus additional production security hardening (`KeyManager`, offline `Root CA`, `Intermediate CA`, `Leaf` endpoint enrollment, `CertificateService`, `CertificateVerifier`, `CSRManager`, `CSRValidator`, `EnrollmentPolicy`, `SerialNumberManager`, tamper-evident `AuditEvent` hash chaining, expiry monitoring, parser/CSR fuzz tests, concurrent issuance tests, backup/restore tests, and CLI).

## 2. Verified Security Controls

- **Private Key Protection & Non-Exposure**:
  - Root CA, Intermediate CA, and Leaf endpoints generate independent ML-DSA key pairs in isolated boundaries.
  - Leaf private keys remain strictly on the endpoint; CSRs and Intermediate issuance never access or transmit Leaf private keys.
  - `KeyProvider` exposes zero private-key export operations; CLI `leaf create-csr --key-out` works only on the development file backend and fails closed on `hsm` (`ErrUnsupportedOperation`).
  - `.gitignore` excludes `pki/`, `bin/`, `.env`, `*.key.pem`, `*.csr.pem`, `*.crt.pem`, `*-chain.pem`, and `*.jsonl` to prevent accidental Git commits.
  - Note: Go garbage collection does not guarantee reliable memory zeroization; production keys must reside inside an HSM (`KeyProvider`).
- **Tamper-Evident Audit Logging**:
  - `AuditEvent` (`internal/audit/audit.go`) chains `prev_hash` and `event_hash` (SHA-256) continuously across restarts (`FileLogger`), enforces `0600` file permissions, scrubs sensitive PEM markers (`RedactSensitive`), and provides `VerifyAuditLogFile` to detect deletion, reordering, or modification.
  - Covers key generation, key access (`key.signer_access`), Root init/export/signing, Intermediate init/CSR/import/issuance/verify, Leaf CSR/renewal/issuance/verify, and serial allocation.
- **Validity, Issuer Expiry & Monitoring**:
  - All timestamps are normalized to UTC; `CertificateService.CreateCertificate` checks `IssuerCert` validity window before issuance (`ErrCertificateExpired` / `ErrCertificateNotYetValid`) and prevents child expiration from exceeding issuer expiration.
  - `EvaluateCertificateExpiry` monitors `NotYetValid`, `Expired`, and configurable `NeedsRenewal` windows.
- **CSR, SAN & Chain Verification**:
  - `CSRValidator` verifies CSR signatures, ML-DSA key/signature matching, profile algorithm rules, and blocks unauthorized extensions (`BasicConstraints CA=true` on Leaf, `MaxPathLen` escalation on Intermediate, `NameConstraints`, disallowed SANs, unknown OIDs).
  - `EnrollmentPolicy` fails closed unless requested DNS, IP, and URI SANs match approved rules.
  - `CertificateVerifier` uses Go `x509.VerifyOptions` (`x509.Verify`) plus ML-DSA algorithm validation, AKI/SKI matching, `pathLen=0` enforcement, and explicit Root trust-anchor installation.
- **HSM Timeout & Fail-Closed Boundary**:
  - `KeyManager.SetOperationTimeout` enforces bounded `context.WithTimeout` deadlines on external provider operations.
  - Selecting `--backend hsm` or `PQC_PKI_BACKEND=hsm` fails closed (`ErrHSMUnavailable`) without falling back to unencrypted file storage.

## 3. Controls Added After Milestone 4 (2026-12)

- **HSM (PKCS#11 v3.2).** `internal/pkcs11` loads the vendor library with `dlopen` and generates ML-DSA keys inside the token: `CKA_SENSITIVE`, not `CKA_EXTRACTABLE`, `CKA_TOKEN`. The PIN is read only from a 0600 file. The production profile refuses file keys.
- **Access control.** ML-DSA-signed, single-use approvals bind action, subject digest, nonce and expiry. RBAC with M-of-N quorum. Policy updates need quorum and an increasing serial. `PQC_PKI_ACCESS_POLICY_SHA256` can pin the policy hash. Every denial is audited.
- **Revocation.** A persistent store (file or SQL); CRLs with monotonic numbers, self-verified before they are written; an RFC 6960 OCSP responder with request limits and a delegated `ocsp-signer` key, so the responder never holds the CA key; a fail-closed relying-party checker.
- **Ledger.** PostgreSQL serials, revocations, CRL numbers and approval nonces, consumed in SERIALIZABLE transactions. Tested with 24 concurrent processes.
- **Audit.** Records are forwarded to S3 Object Lock (COMPLIANCE) or HTTPS. Divergence and truncation are detected, the remote copy is read back, and forwarding is strict in production.
- **Supply chain.** Toolchain pinned to go1.27.4; `govulncheck` is clean on both modules.

## 4. Open Risks Preventing Production Approval

The full list, with severities, is in [PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md](PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md), Part A. In summary:

1. **No hardware HSM tested.** Only the kryoptic PKCS#11 software token has been used. There is no FIPS 140-3 validated module (A-10).
2. **No external penetration test.** The internal assessment is not independent assurance.
3. **Operator approval keys are unencrypted PKCS#8 files** (A-04). Move approval signing to smartcards.
4. **The policy pin is optional** (A-03), and **OCSP capacity can be exhausted** without a caching or rate-limiting proxy (A-05).
5. **TLS interoperability is limited.**
   - **Go 1.27.4 and OpenSSL.** Go 1.27.4, the pinned toolchain, omits ML-DSA from `signature_algorithms_cert` by design (go.dev/issue/82536), and nothing can override it. OpenSSL peers therefore refuse ML-DSA chains in two directions:
     - a Go client talking to an OpenSSL server;
     - a Go mTLS server receiving an OpenSSL client's certificate.

     Go 1.27.2 did advertise ML-DSA there. See [INTEROP_REPORT.md](INTEROP_REPORT.md) and finding A-12.
   - **Untested stacks:** Windows, macOS, Java, browsers, IoT and middleboxes.
