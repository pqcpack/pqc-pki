# Production Readiness Assessment

> **VERDICT: NOT PRODUCTION READY.**
>
> Revocation, access control, the transactional ledger, WORM audit forwarding and PKCS#11 integration are now implemented. They were verified in a lab using a PKCS#11 **software** token (kryoptic), PostgreSQL and an S3 Object Lock server. Production still requires **all** of the following:
>
> - a FIPS 140-3 validated hardware HSM with ML-DSA support;
> - a rehearsed physical Root ceremony;
> - a DR drill using that HSM's own backup procedure;
> - an independent external penetration test.
>
> None of these can be done from this repository.

Updated 2026-12-11. Status values:

- **Done (lab):** implemented and verified with the tools and evidence listed.
- **Partial:** implemented, but a named step outside the code is still needed.
- **Blocked:** cannot pass without hardware, people or a third party.

## Gate matrix (16 items)

| # | Requirement | Status | Verified | Still needed before production |
|---|---|---|---|---|
| 1 | Root CA offline security | **Partial** | The Root needs no network, SQL or remote sink. Root actions need 2-of-N signed approvals. Ceremony SOP: [ROOT_KEY_CEREMONY.md](ROOT_KEY_CEREMONY.md). | Rehearse the SOP in the real facility with the real roles. Verify physical controls. |
| 2 | HSM-backed Root key | **Blocked** | PKCS#11 v3.2 ML-DSA provider. Keys are generated in the token as `sensitive, always sensitive, never extractable, local`. The production profile refuses file keys. | Repeat with the chosen FIPS 140-3 Level 3 hardware HSM, and confirm its ML-DSA mechanism and parameter-set support. |
| 3 | Intermediate key protection | **Blocked** | As gate 2. The OCSP responder uses its own delegated key and never loads the CA key (A-02). | As gate 2. Put the responder key on a separate partition. |
| 4 | Private-key backup and recovery | **Blocked** | The DR drill passed twice, backing up and restoring the software token database ([DR_EXERCISE_REPORT.md](DR_EXERCISE_REPORT.md)). | The vendor's M-of-N backup and restore, with the real custodians. |
| 5 | Key rotation | **Partial** | Non-destructive `KeyManager.RotateKey`, gated by `key.rotate` approvals. Renewal CSRs. Responder certificates are rotated by re-issuing them. | An SOP for CA key rollover and trust-anchor cross-signing, exercised once. |
| 6 | Certificate revocation | **Done (lab)** | Persistent revocation store (file or SQL), gated by approvals. A CA refuses to revoke a serial it never issued. Revocation is permanent and audited. | A runbook to re-apply revocations from the WORM audit log after any point-in-time restore. |
| 7 | CRL and OCSP | **Done (lab)** | Complete CRLs with monotonic numbers. RFC 6960 GET/POST responder; production requires a delegated `ocsp-signer` responder. Cross-checked with OpenSSL (`crl -verify`, `crl_check_all`, `ocsp`). Fuzzed. | Publication infrastructure; a caching proxy with rate limiting (A-05); the external test. |
| 8 | Certificate renewal | **Partial** | `EvaluateCertificateExpiry`, `leaf.CreateRenewalCSR`, and `IsRenewal` issuance with its own audit action. | A renewal scheduler or ACME front end. |
| 9 | Audit integrity | **Done (lab)** | Hash-chained local log, forwarded to S3 Object Lock (COMPLIANCE) or HTTPS. Divergence and truncation are detected, and the remote copy is read back. Forwarding is strict in production. | The production bucket, its retention and SIEM alerting on `audit status` exit 4. Read A-08. |
| 10 | Identity enrollment authorization | **Partial** | A fail-closed SAN policy binds the CN to a SAN or to an explicit `--allow-cn`. Issuance needs a signed RA approval. | An identity-provider, ACME or device-attestation plug-in, if issuance is ever automated. |
| 11 | Access control | **Done (lab)** | ML-DSA-signed approvals bind action, subject digest, nonce and expiry. RBAC with M-of-N quorum. Nonces are single-use in the shared ledger. Policy updates need quorum. An optional policy hash pin. Denials are audited (exit code 3). | Operator keys on smartcards (A-04). A mandatory policy pin in production (A-03). |
| 12 | Disaster recovery | **Blocked** | Drill passed: restore to first issuance in 1.9 s (lab); revocations, consumed approvals, serials, CRL numbers and the audit trail all preserved. | Repeat with the hardware HSM, a PostgreSQL failover/PITR drill, and timings that include people. |
| 13 | HSM interoperability | **Blocked** | kryoptic 1.5.2 (PKCS#11 v3.2). Signing via the token: ML-DSA-44 2.2 ms, ML-DSA-65 3.4 ms, ML-DSA-87 4.3 ms. | At least one hardware HSM vendor; run `BenchmarkHSMSign` against it. |
| 14 | TLS interoperability | **Partial** | 20-case matrix (TLS 1.3, X25519MLKEM768) on OpenSSL 3.5.5 and 3.5.9. Go 1.27.2: 20/20. **Go 1.27.4: 17/20.** Go omits ML-DSA from `signature_algorithms_cert` (go.dev/issue/82536), so a Go client cannot use an OpenSSL server, and a Go mTLS server cannot accept an OpenSSL client certificate ([INTEROP_REPORT.md](INTEROP_REPORT.md), A-12). | A decision per application (fallback chain, or which Go release to ship). Windows, macOS, Java, browsers, IoT stacks and middleboxes are **not tested**. |
| 15 | Security testing | **Blocked** | Internal assessment: vet, staticcheck, race, 9 fuzz targets, govulncheck (clean on Go 1.27.4), adversarial tests ([PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md](PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md)). | The **external penetration test** (scope in Part B of that document) and its retest. FIPS 140-3 module confirmation (A-10). |
| 16 | Deployment hardening | **Partial** | Transactional PostgreSQL ledger, tested with 24 concurrent processes. The production profile fails closed. Toolchain pinned to go1.27.4. Secrets are read only from 0600 files. | Host, container and database-role hardening; `govulncheck` in CI; a separate schema per CA instance (A-06). |

## What changed in this round

| Area | Delivered |
|---|---|
| HSM | `internal/pkcs11` (cgo `dlopen`, PKCS#11 v3.2 ML-DSA), `--backend hsm`, an e2e script in a Fedora 44 + kryoptic container |
| Revocation | `internal/revocation`: store, CRLs, the OCSP codec, the responder (with delegation), the fail-closed chain checker |
| Access control | `internal/authz`: policy, approvals, quorum, nonce ledger; `operator` and `access` commands; the policy pin |
| Ledger and audit | `internal/sqlstore` (PostgreSQL), `deploy/pqc-pki-postgres`, `internal/audit/remote.go` (S3 Object Lock and HTTPS) |
| Logic fixes from the code review | ParseValidity overflow; per-usage EKU checks; CSR CN binding; Intermediate import requires the Root; leaf key reuse reported; locked audit appends; JSONL serial ledger |
| Procedures and evidence | [OPERATIONS.md](OPERATIONS.md), [ROOT_KEY_CEREMONY.md](ROOT_KEY_CEREMONY.md), [DR_EXERCISE_REPORT.md](DR_EXERCISE_REPORT.md), [INTEROP_REPORT.md](INTEROP_REPORT.md), [PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md](PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md), [evidence/](evidence/) |

## Exit criteria for "production ready"

All of these must be true:

1. Gates 2, 3, 4, 12 and 13 have passed on the chosen hardware HSM, with its FIPS 140-3 certificate on file.
2. The Root ceremony has been rehearsed and its signed ceremony log archived (gate 1).
3. The external penetration test is complete, with every Critical and High finding fixed and retested (gate 15).
4. Findings A-03 and A-04 are closed, or formally risk-accepted by the PKI owner.
5. Every remaining **Partial** gate has an owner and a date, accepted by the PKI owner.

## Measured baseline performance

On linux/amd64 (AMD Ryzen 7 7735HS):

| Benchmark | Result |
|---|---|
| `BenchmarkMLDSA65KeyGen` | 0.50 ms/op |
| `BenchmarkLeafIssuanceAndChainVerifyMLDSA65/IssueLeaf` (file backend, includes ledger and fsync) | 8.8 ms/op |
| `BenchmarkLeafIssuanceAndChainVerifyMLDSA65/VerifyThreeTierChain` | 0.72 ms/op |
| `BenchmarkHSMSign` (kryoptic **software** token, PKCS#11) | ML-DSA-44 2.16 ms, ML-DSA-65 3.36 ms, ML-DSA-87 4.35 ms |
