# Operations Guide

Audience: engineers who deploy and run the PQC-PKI.
For Root ceremonies see [ROOT_KEY_CEREMONY.md](ROOT_KEY_CEREMONY.md).
For recovery see [DR_EXERCISE_REPORT.md](DR_EXERCISE_REPORT.md).

## 1. Binaries

| Binary | Build | Use |
|---|---|---|
| `pqc-pki` | `go build ./cmd/pqc-pki` | Standard library only. Development, and the offline Root (build with `CGO_ENABLED=1` for HSM). |
| `pqc-pki-postgres` | `cd deploy/pqc-pki-postgres && CGO_ENABLED=1 go build -o pqc-pki .` | Production online CAs: the same commands plus the pgx driver for the shared ledger. |

Build with **Go ≥ 1.27.4**. Go 1.27.2 is affected by two advisories:

- **GO-2026-6859:** a `net/http` server crash that the OCSP responder can reach.
- **GO-2026-6809:** `crypto/x509` intermediate distrust.

See [PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md](PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md) for both.

The PKCS#11 backend needs cgo. A `CGO_ENABLED=0` build fails closed when `--backend hsm` is selected.

## 2. Configuration

| Variable | Purpose |
|---|---|
| `PQC_PKI_PROFILE` | `development` (default) or `production` |
| `PQC_PKI_DATA_DIR`, `PQC_PKI_ROOT_DIR`, `PQC_PKI_INTERMEDIATE_DIR`, `PQC_PKI_LEAF_DIR`, `PQC_PKI_KEY_DIR` | Storage locations |
| `PQC_PKI_BACKEND` | `file` (development only) or `hsm` |
| `PQC_PKI_HSM_MODULE` | Vendor PKCS#11 v3.2 library. It must offer `CKM_ML_DSA_KEY_PAIR_GEN` and `CKM_ML_DSA`. |
| `PQC_PKI_HSM_TOKEN` / `PQC_PKI_HSM_SLOT` | Token label (preferred), or slot number |
| `PQC_PKI_HSM_PIN_FILE` | File holding the user PIN. It must be mode 0600 and owned by the service user. The PIN is never read from argv or the environment. |
| `PQC_PKI_ACCESS_DIR` | Access policy and the consumed-approval ledger (default `<data>/access`) |
| `PQC_PKI_ACCESS_POLICY_SHA256` | Optional pin: the policy hash from `access init`/`access show` (with or without `sha256:`). When set, a missing policy or a policy with a different hash is refused (exit 3). Set it in the service unit, outside the data directory. |
| `PQC_PKI_DB_DRIVER` / `PQC_PKI_DB_DSN_FILE` | `pgx`, and a 0600 file holding the PostgreSQL DSN |
| `PQC_PKI_AUDIT_SINK` | `https://collector/...` or `s3://bucket/prefix?endpoint=...&region=...&retention=<days>d&mode=COMPLIANCE` |
| `PQC_PKI_AUDIT_SINK_TOKEN_FILE`, `PQC_PKI_AUDIT_SINK_CA_FILE`, `PQC_PKI_AUDIT_SINK_CLIENT_CERT`, `PQC_PKI_AUDIT_SINK_CLIENT_KEY` | HTTPS sink: bearer token, private CA, mutual TLS |
| `PQC_PKI_AUDIT_S3_CREDENTIALS_FILE` | 0600 file with two lines: `access_key_id`, then `secret_access_key` |
| `PQC_PKI_AUDIT_FILE`, `PQC_PKI_ALGORITHM` | As before |

### Production profile (`PQC_PKI_PROFILE=production`)

A command refuses to run (exit code 3 or 1) unless the following hold:

- **Every command:** `--backend hsm` with a complete HSM configuration. File keys are refused.
- **Root and Intermediate commands:** an access policy is installed, so every protected action needs signed approvals.
- **Intermediate (online) commands:** the shared SQL ledger **and** a remote audit sink are configured.
  - Forwarding is *strict*: if a record cannot reach the WORM store, the command fails.
  - The record is still in the local hash-chained log and goes out on the next successful `pqc-pki audit forward`.

The offline Root is exempt from the SQL and remote-audit requirements. Carry its audit log out and forward it after each ceremony.

## 3. Access control (dual control)

### Operator keys and default quorum

Each operator holds an ML-DSA approval key, created with `pqc-pki operator keygen --id <id> --key-out ... --pub-out ...`. The private key is written with mode 0600. Keep it on encrypted removable media, never on a CA host. The key is an unencrypted PKCS#8 file, which is a known limitation (see the security review).

`access init` installs a policy that maps operators to roles. It uses these defaults:

| Action | Quorum | Eligible roles |
|---|---|---|
| `root.init`, `root.sign-intermediate`, `root.revoke` | 2 | `root-officer` |
| `root.crl` | 1 | `root-officer`, `crl-publisher` |
| `intermediate.issue-leaf` | 1 | `ca-operator`, `registration-authority` |
| `intermediate.revoke` | 1 | `ca-operator` |
| `intermediate.crl` | 1 | `ca-operator`, `crl-publisher` |
| `key.generate` | 1 | `key-custodian` |
| `key.rotate` | 2 | `key-custodian` |
| `access.policy-update` | 2 | `security-admin` |

### Approval workflow

1. Run the protected command with `--print-approval-digest` added.
2. Each approver recomputes the digest independently, then runs `pqc-pki operator approve --action <a> --digest <d> --out <file>`.
3. Run the command again with one `--approval <file>` per approver.

### What an approval binds

An approval binds:

- the action and the operator;
- the exact parameters: the CSR's DER SHA-256, certificate ID, profile, validity, notBefore, the CRL/OCSP/AIA URLs, serial and reason;
- a 128-bit nonce and an expiry of at most `max_approval_ttl` (default 1 h).

Approvals are single-use. Their nonces are consumed in the ledger, so a replayed approval is detected across hosts when the SQL ledger is used.

### Policy changes and denials

Change the policy with `pqc-pki access update --policy new.json`. It needs `access.policy-update` approvals under the *current* policy, and the new policy's serial must increase.

Exit code 3 means "access denied". Every denial is written to the audit log.

### Protecting `policy.json`

`policy.json` is not signed. Anyone who can write to the access directory can replace it with a policy that names their own keys, unless one of these holds:

- **Pin the hash.** Set `PQC_PKI_ACCESS_POLICY_SHA256` in the service definition, which is owned by root and kept outside the data directory. A swapped policy is then refused before any approval is checked. Change the pin only as part of an approved `access update`.
- **Restrict write access.** Make the access directory writable only by the account that runs `access init` and `access update`, not by the service account.

The test `TestCLIAccessPolicyPin` swaps in an attacker's policy and confirms that the pin refuses it.

## 4. Revocation

| Task | Command |
|---|---|
| Revoke a Leaf | `pqc-pki intermediate revoke --serial <hex> --reason keyCompromise --approval ...` |
| Revoke an Intermediate | `pqc-pki root revoke --serial <hex> --reason cACompromise --approval a --approval b` (ceremony) |
| Intermediate CRL | `pqc-pki intermediate crl --next-update 7d --approval ...`, then publish `intermediate/crl/intermediate-ca.crl` (DER) at the CDP URL |
| Root CRL | Run during a ceremony: `pqc-pki root crl --next-update 90d` |
| OCSP responder certificate | On the responder host: `pqc-pki leaf create-csr --id ocsp-responder --common-name "OCSP Responder" --csr-out r.csr`. On the CA: `pqc-pki leaf issue --csr r.csr --profile ocsp-signer --allow-cn "OCSP Responder" --cert-id ocsp-responder-<n> --approval ... --out r.pem` |
| OCSP | `pqc-pki intermediate ocsp-serve --responder-cert r.pem --responder-key-id ocsp-responder --listen 127.0.0.1:8080 --validity 1h`, behind a reverse proxy |
| Relying-party check | `pqc-pki certificate verify ... --crl root.crl --crl inter.crl`, or `--fetch-crl`, or `--ocsp` |

### Embedding pointers and CRL behaviour

- Embed the pointers at issuance with `--crl-url`, `--ocsp-url` and `--issuer-url` on `root sign-intermediate` and `leaf issue`.
- CRLs are always complete (there are no delta CRLs). CRL numbers come from the ledger and increase monotonically. Each CRL is verified against its issuer before it is written.
- `certificateHold` is not supported: revocation is permanent.
- A CA refuses to revoke a serial it never allocated.

### OCSP responder

- Implements RFC 6960 GET and POST.
- Accepts SHA-1, SHA-256, SHA-384 and SHA-512 CertIDs, and echoes the request nonce.
- **Delegated responder (required in production).** Responses are signed by a separate responder key, certified with the `ocsp-signer` profile (RFC 6960 §4.2.2.2). The responder process never loads the Intermediate CA key, so compromising the responder host does not let an attacker sign certificates. In production, put the responder key on its own token or partition, with its own PIN.
  - **The `ocsp-signer` profile.** The certificate has `digitalSignature` and `id-kp-OCSPSigning` only, no SANs, and `id-pkix-ocsp-nocheck`. Its validity defaults to 30 days, with a maximum of 90. Because of `nocheck`, clients never check whether the responder certificate itself is revoked, so its short life is the main control.
  - **Rotation.** Issue the next responder certificate before `Not After`, then restart `ocsp-serve` with it. The responder caps every response's `nextUpdate` at the responder certificate's expiry. Once that certificate has expired, the responder answers `tryLater`.
  - **Refusals at start.** `ocsp-serve` refuses to start if the responder certificate:
    - was not issued by this CA, or is not in its serial ledger;
    - has been revoked;
    - lacks `nocheck` or `OCSPSigning`;
    - does not match the key.
  - **Development profile.** Without `--responder-cert`, the development profile still signs with the CA key. The production profile refuses this.
- Serials this CA never issued get `unknown`. Requests about another issuer get `unauthorized`.
- Limits: 16 KiB per request, 16 CertIDs per request, and a bounded number of concurrent signing operations.
- Every response is signed individually. Size the responder using §7.

### Relying-party checker

The checker fails closed. Every certificate in the chain below the trust anchor needs a fresh, correctly signed CRL or OCSP response, or it is rejected. Schedule CRL publication well before `nextUpdate`.

## 5. Ledger (PostgreSQL)

### Schema and behaviour

- Tables `pqcpki_serials`, `pqcpki_revocations`, `pqcpki_crl_numbers` and `pqcpki_used_approvals` are created idempotently on connect.
- Primary keys enforce uniqueness, via `INSERT … ON CONFLICT DO NOTHING`.
- `CRL number` uses an atomic upsert with `RETURNING`.
- A batch of approval nonces is consumed in a single SERIALIZABLE transaction: either all of it or none.

### One namespace per CA instance

Issuer IDs are the fixed names `root-ca` and `intermediate-ca`. Two Intermediates sharing one schema would therefore share a serial and revocation namespace. Give each CA instance its own database, or put `search_path=<ca-name>` in each DSN.

### RPO and connection hardening

- Run PostgreSQL with synchronous replication and point-in-time recovery.
- Restoring an *older* ledger does damage. It re-opens approvals that were already consumed, and it can make CRL numbers go backwards. The ledger's RPO must therefore be zero; see [DR_EXERCISE_REPORT.md](DR_EXERCISE_REPORT.md).
- Connect over TLS (`sslmode=verify-full`).
- Use a least-privilege role limited to `SELECT`, `INSERT` and `UPDATE` on these four tables, plus `CREATE` for the first migration only.

## 6. Audit

### Local log

The log lives at `audit/audit.jsonl`. It is SHA-256 hash-chained and written under a cross-process lock, so concurrent processes cannot fork the chain. Check it with `pqc-pki audit verify`.

### Commands

| Command | Behaviour |
|---|---|
| `audit forward` | Resumes from a cursor bound to the hash of the last forwarded record. A rewritten or truncated local log is detected and refused. |
| `audit status` | Exits with code 4 while records are pending. Alert on it. |
| `audit verify-remote` | S3 only. Reads back every forwarded object and compares it byte for byte with the local log. |

### Sinks

- **S3 sink:**
  - Writes one object per record, named `<prefix>/<timestamp>-<event_hash>.json`.
  - Uses a conditional `If-None-Match: *` PUT, with `Content-MD5`, signed with SigV4.
  - Sets an Object Lock retention, `COMPLIANCE` by default.
  - The bucket must be created with Object Lock enabled.
- **HTTPS sink:** POSTs each record as JSON with an `Idempotency-Key: <event_hash>` header. The collector itself must store records immutably.

## 7. Capacity reference

Measured on this build, on an AMD Ryzen 7 7735HS.

| Operation | Latency |
|---|---|
| Leaf issue and chain verify (file backend, development) | ≈ 8.8 ms |
| ML-DSA sign via PKCS#11, kryoptic **software** token, including local verify | ML-DSA-44: 2.2 ms · ML-DSA-65: 3.4 ms · ML-DSA-87: 4.3 ms |

Hardware HSM latency differs by vendor. Re-run `BenchmarkHSMSign` (`internal/keystore/hsm_bench_test.go`) against your own module.

## 8. Scripts

| Script | Purpose |
|---|---|
| `scripts/hsm/run-in-container.sh` | Runs a command in the Fedora 44 + kryoptic test image. Build the image with `docker build -t pqcpki-hsmtest:local scripts/hsm`. |
| `scripts/hsm/e2e-cli.sh` | Full HSM CLI lifecycle with OpenSSL cross-checks. Set `PQCPKI_E2E_ALL_PRODUCTION=1` to also use Postgres and the WORM sink. |
| `scripts/interop/run-interop.sh` | TLS 1.3 / ML-DSA interoperability matrix |
| `scripts/dr/dr-drill.sh` | Backup → destroy → restore → continuity drill |
