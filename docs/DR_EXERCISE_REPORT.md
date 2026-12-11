# Disaster Recovery Exercise Report

Audience: the PKI owner, the security/risk reviewer and the auditor.
Exercise date: 2026-12-11 (UTC). Script: `scripts/dr/dr-drill.sh`. Raw output: [evidence/dr-drill.txt](evidence/dr-drill.txt).

## Summary

A production-profile PKI was built, backed up, completely destroyed and restored. Afterwards every continuity check passed:

- the CA keys were still usable;
- the revocations were still in force;
- approvals consumed before the disaster stayed consumed;
- no serial was reused;
- the CRL number kept increasing;
- the audit chain was intact both locally and in the WORM store.

Measured restore time to the first new issuance: **1.9 s** on the second run (the first run took 5.1 s because the binary was compiled cold). Both figures exclude people, HSM vendor steps and database failover.

The drill was run twice on 2026-12-11. The second run, recorded in the evidence file, adds the delegated OCSP responder key to the state that had to survive, and uses Go 1.27.4.

**Scope limit — read before relying on this result.** The "HSM" was the kryoptic PKCS#11 **software** token in a container, and the token backup was a copy of its encrypted SQLite database. With a hardware HSM, key backup and restore follow the vendor's M-of-N smartcard or cloning procedure, which this exercise could **not** test. Gate 4 (key backup/recovery) and gate 12 (DR) need the same drill repeated with the production HSM and with the people who will actually do it.

## Environment

| Component | Used in the drill | Production equivalent |
|---|---|---|
| Key store | kryoptic 1.5.2 PKCS#11 v3.2 software token (Fedora 44 container) | FIPS 140-3 L3 HSM with ML-DSA |
| Ledger | PostgreSQL 17 (container, loopback) | HA PostgreSQL with synchronous replica + PITR |
| WORM audit | S3-compatible server with Object Lock (COMPLIANCE, 1 day) | S3 Object Lock / equivalent, multi-year retention |
| Binary | `deploy/pqc-pki-postgres`, `PQC_PKI_PROFILE=production` | same |

## Procedure and results

| Phase | Action | Result |
|---|---|---|
| 1. Build state | Created a policy with 3 operators. Root (ML-DSA-87) and Intermediate (ML-DSA-65) keys generated in the token with dual-control approvals. Issued 3 leaves, plus an `ocsp-signer` certificate for a separate responder key in the token. Revoked #2 (keyCompromise), published the Intermediate and Root CRLs. | 70 audit records, all forwarded to WORM; CRL #1 |
| 2. Backup | `tar` of the token DB and of the CA files (certs, metadata, policy, CRLs, audit log); `pg_dump -Fc` of the ledger tables; a SHA-256 manifest. | 0.2 s (0.6 s on the first run) |
| 3. Disaster | Deleted the token, all CA files and the binary; dropped every ledger table. Then probed the token for the `root-ca` key. | Confirmed: no keys, files or ledger |
| 4. Restore | Checked the manifest, unpacked the token and files, ran `pg_restore`. | 0.1 s (0.4 s on the first run) |
| 5a. Keys | `root verify` (the restored key matches the Root certificate); `intermediate verify` | PASS |
| 5b. Revocation | The delegated OCSP responder, using the restored responder key and ledger, answered leaf #2 `revoked` and leaf #1 `good` (checked with OpenSSL `ocsp`). It never loaded the CA key. | PASS |
| 5c. Replay | Re-submitted an approval that was consumed before the disaster, with identical parameters. | Rejected: "approval replay detected (nonce already consumed)" |
| 5d. Issuance | Issued a new leaf with a new approval; OpenSSL verified it. | Serial not in the pre-disaster ledger. PASS |
| 5e. CRL | Generated a new CRL. | CRL number 1 → 2; still holds the 1 revocation |
| 5f. Audit | `audit verify`, `audit status`, `audit verify-remote` | 89 records chained; 89/89 forwarded; remote copies byte-identical |
| RTO | From the start of the restore to the first new certificate | **1.9 s** (5.1 s on the first run). Lab figure: excludes people, HSM vendor steps and DB failover |

## Findings

1. **The ledger's RPO must be zero.** Restoring a ledger older than the last issuance would:
   - re-open approval nonces consumed after the backup, so they could be replayed until they expire (≤ 1 h);
   - reset the CRL number, so relying parties that track CRL numbers could treat the new CRLs as stale;
   - forget recent revocations, which is a security failure;
   - possibly allow a serial to be reused (unlikely with 128-bit random serials, but not prevented).

   Mitigation: synchronous replication and PITR for PostgreSQL. After any restore from backup, re-apply revocations from the WORM audit log (every `*.revoke` success event names the serial) before reopening issuance. Doing this automatically is **not implemented**; it is a manual step in this report.
2. **The token PIN was inside the backup set** (`user.pin` in the token directory), purely for drill convenience. In production the PIN and HSM credentials are held by custodians and must **never** be in the same backup set as the key material.
3. The CA file backup contains no private keys; the drill asserted this with `grep -r "PRIVATE KEY"` in the e2e run. The only secrets it holds are the access policy (public keys) and the audit log. Encrypt it at rest anyway.
4. The audit log is recoverable from the WORM store even if both the CA host and its backup are lost. `audit verify-remote` makes the store the reference copy.

## Actions before production

| # | Action | Owner |
|---|---|---|
| 1 | Repeat this drill with the production HSM vendor's backup/restore (M-of-N cards) and the real custodians | PKI owner + HSM custodians |
| 2 | Run a PostgreSQL failover/PITR drill, then confirm with `audit status` / OCSP spot checks | DBA |
| 3 | Write and test a "re-apply revocations from the WORM audit log" runbook | PKI operations |
| 4 | Agree RTO/RPO targets with service owners; record measured times including people | Risk |
