# Root CA Trust Model, Distribution, Backup & Disaster Recovery

## 1. Private Enterprise Trust vs. Public Root Programs

### Private Enterprise Trust (Scope of Milestones 1–4)
- A newly initialized IntelliDiode Root CA certificate is a **private trust anchor** only.
- **Self-signature verification (`pqc-pki root verify`) does NOT confer trust.** It proves only mathematical integrity and consistency of the self-signed certificate against its own public key.
- Trust is established exclusively when relying-party endpoints, servers, or OS/application trust stores **explicitly install** the exported Root CA certificate (`root-ca.crt.pem`).

### Public Root Program Requirements (Outside Milestones 1–4)
Public browser or operating-system trust (e.g., WebPKI / Chrome, Mozilla, Apple, Microsoft Root Programs) is **out of scope** for Milestones 1–4 and requires separate organizational, compliance, and audit controls, including:
- Formal WebTrust / ETSI EN 319 411-1 & 319 411-2 third-party audits.
- Dedicated CPS/CP governance, CAA/CT logging, ACME/OCSP/CRL high-availability infrastructure, and key ceremonies with physical witnesses.
- Algorithm acceptance by each root program (Note: client, OS and TLS middlebox ecosystems vary in ML-DSA support. Go 1.27.4 omits ML-DSA from TLS `signature_algorithms_cert` (go.dev/issue/82536), although 1.27.2 included it; see [INTEROP_REPORT.md](INTEROP_REPORT.md)).

## 2. Root Certificate Distribution & Trust-Store Installation

1. Export only the **public** Root certificate:
   ```bash
   pqc-pki root export --out root-ca.crt.pem
   ```
2. Verify the exported file's SHA-256 fingerprint out-of-band against the recorded fingerprint from `pqc-pki root inspect`.
3. Never copy or distribute `private/root-ca.key.pem`.
4. Install `root-ca.crt.pem` into explicit relying-party trust stores:
   - **Go applications**: Load `root-ca.crt.pem` into a dedicated `x509.CertPool` (or via `CertificateVerifier.InstallTrustAnchorPool`) and pass it to `x509.VerifyOptions.Roots`.
   - **Linux/Windows/Enterprise endpoints**: Distribute via configuration management / MDM into the designated enterprise trust bundle only on systems whose crypto stack supports FIPS 204 ML-DSA X.509 certificates.

## 3. Offline Root Key Ceremony & Operational Controls

- Keep the Root CA host air-gapped (no public network interfaces, no routine online issuance).
- Require explicit operator authorization (`--authorized-by`) and log all ceremony actions via `AuditEvent` records.
- Only bring the offline Root CA into service for:
  1. Initial Root CA creation (`pqc-pki root init`).
  2. Signing approved Intermediate CA CSRs (Milestone 3).
  3. Emergency Intermediate revocation / Root CRL issuance (post-Milestone 4).

## 4. Backup and Disaster Recovery Procedures

> **CRITICAL RULE:** Backing up `root-ca.record.json`, `root-ca.json`, `root-ca.crt.pem`, or `serials/root-ca.json` **NEVER backs up the Root private key**.

- **Production HSM Backup**: Root CA private keys must reside inside a FIPS-validated HSM and be backed up solely through the HSM vendor's encrypted quorum/M-of-N key-wrapping backup mechanism (smartcards / HSM backup tokens stored in geographically separated physical safes).
- **Development File Backup**: In non-production testing, `private/root-ca.key.pem` (unencrypted PKCS#8) must be backed up separately under split encrypted offline custody if test recovery is needed.
- **Database / Metadata / Serial Ledger Recovery**:
  - Back up `certificates/root-ca.crt.pem`, `certificates/root-ca.record.json`, `metadata/root-ca.json`, `serials/root-ca.json`, and `audit/audit.jsonl` together with integrity checksums.
  - During Root CA recovery, restore the HSM key handle/partition first, restore serial ledgers (`serials/`) BEFORE any future signing to prevent duplicate serial issuance, and run `pqc-pki root verify` before resuming offline signing.
- **Trust-Anchor Replacement / Key Rotation**:
  - Rotating a Root CA replaces the trust anchor across every relying party. Distribute the new Root CA certificate to all trust stores well ahead of cutover before decommissioning the old Root CA.
