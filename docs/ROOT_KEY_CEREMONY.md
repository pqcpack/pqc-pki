# Root CA Key Ceremony — Standard Operating Procedure

Audience: ceremony administrator, key custodians, witnesses and auditor.
Applies to: creating the offline Root CA, signing or revoking Intermediate CAs, and publishing the Root CRL.
Referenced by: `BackupMetadata.RecoveryProcedureDoc` in every Root certificate record.

This SOP is written for this codebase (`pqc-pki`, `PQC_PKI_PROFILE=production`, PKCS#11 v3.2 HSM). Substitute your HSM vendor's own procedures wherever this document says **[vendor]**. This document has **not** been rehearsed in a physical facility. Gate 1 in [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) stays open until a witnessed rehearsal is signed off.

## 1. Roles (minimum five people, no person holds two roles)

| Role | Count | Responsibility |
|---|---|---|
| Ceremony administrator (CA-ADM) | 1 | Runs the script below; never holds an approval key or HSM credential |
| Root officers | ≥ 2 (quorum 2) | Hold `root-officer` approval keys; approve `root.init`, `root.sign-intermediate`, `root.revoke` |
| HSM custodians | ≥ 3 (M-of-N per vendor) | Hold HSM admin/backup credentials (smartcards) **[vendor]** |
| Security admin | ≥ 2 | Hold `security-admin` keys; approve `access.policy-update` |
| Witness / auditor | 1 | Independent; records every step, signs the ceremony log |

## 2. Preconditions

- Air-gapped host: no NIC (removed or disabled in firmware), Wi-Fi/Bluetooth removed, booted from a verified, read-only OS image. Record the SHA-256 of the image.
- The HSM is FIPS 140-3 Level 3 validated with ML-DSA (CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA) enabled. Check the module's certificate number and that it is in FIPS-approved mode **[vendor]**.
- The `pqc-pki` binary was built reproducibly with `CGO_ENABLED=1` from a reviewed commit, using Go ≥ 1.27.4 (see the security advisories in [PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md](PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md)). Record the binary's SHA-256 on the ceremony log.
- Each officer generated their approval key on their own workstation (`pqc-pki operator keygen`) and brings only the **public** key plus their private key on encrypted removable media or a smartcard.
- There are two tamper-evident bags per backup set, and blank, labelled backup media.
- The room is access-controlled, video-recorded and has no personal electronics.

## 3. Environment (set on the ceremony host)

```bash
export PQC_PKI_PROFILE=production
export PQC_PKI_DATA_DIR=/ceremony/pki            # encrypted volume, later archived
export PQC_PKI_BACKEND=hsm
export PQC_PKI_HSM_MODULE=/opt/vendor/lib/libvendorpkcs11.so   # [vendor]
export PQC_PKI_HSM_TOKEN=root-ca-token
export PQC_PKI_HSM_PIN_FILE=/run/ceremony/user.pin             # tmpfs, 0600, typed by a custodian
```

The Root is offline. It needs no SQL ledger and no remote audit sink (production mode does not require them for Root commands). The audit log is exported at the end (§7).

## 4. Ceremony A — Root creation

1. **Witness** records the date, people present, host image hash, binary hash and HSM serial number.
2. **HSM custodians** initialise the token and user PIN under M-of-N **[vendor]**, then write the PIN to `$PQC_PKI_HSM_PIN_FILE` (mode 0600, tmpfs).
3. **CA-ADM** installs the access policy from the officers' public keys. Read the printed policy hash aloud; the witness records it.
   ```bash
   pqc-pki access init --operator alice=root-officer+crl-publisher:alice.pub.pem \
                       --operator bob=root-officer:bob.pub.pem \
                       --operator sam=security-admin:sam.pub.pem --operator tia=security-admin:tia.pub.pem
   pqc-pki access show
   ```
4. **CA-ADM** prints the approval digest for the exact parameters:
   ```bash
   pqc-pki root init --algorithm ML-DSA-87 --common-name "IntelliDiode Root CA G1" --org IntelliDiode \
     --country IN --validity 20y --max-path-len 1 --print-approval-digest
   ```
5. **Each root officer** independently recomputes the digest by typing the same command on the ceremony host, compares it with the projected value, and then signs it from their own media:
   ```bash
   pqc-pki operator approve --id alice --key /media/alice/alice.key.pem --action root.init \
     --digest sha256:<digest> --ttl 30m --out /ceremony/approvals/alice-root-init.json
   ```
6. **CA-ADM** runs the same command with both approvals:
   ```bash
   pqc-pki root init ...same flags... --approval /ceremony/approvals/alice-root-init.json \
                                      --approval /ceremony/approvals/bob-root-init.json
   ```
   The key is generated **inside the HSM** (`CKA_SENSITIVE=TRUE`, `CKA_EXTRACTABLE=FALSE`, checked by the provider, which refuses keys without these attributes). A pairwise sign/verify test runs before any metadata is written.
   If the run is interrupted after key generation, repeat steps 4–6 with `--resume`. It self-signs the existing key; it never creates a second key. Destroy any orphaned key objects **[vendor]** only with witness sign-off.
7. **Witness** records the Root certificate SHA-256 and the public key SHA-256 from the output, and checks them with `pqc-pki root inspect` and `openssl x509 -noout -fingerprint -sha256`.
8. **HSM key backup** under M-of-N custodian smartcards to two backup HSMs or wrapped-key media **[vendor]**. A backup is only complete when §8 (restore test) has passed on a spare HSM.
9. Publish the first Root CRL (§6) and export the audit log (§7).

## 5. Ceremony B — Sign an Intermediate CA

1. Bring in the Intermediate CSR on write-once media. Record its SHA-256.
2. Print the approval digest for the exact signing parameters, including the revocation pointers:
   ```bash
   pqc-pki root sign-intermediate --csr inter.csr.pem --validity 5y \
     --crl-url http://pki.example.internal/root-ca.crl --issuer-url http://pki.example.internal/root-ca.crt \
     --print-approval-digest
   ```
3. Two root officers approve (as in §4 step 5, with `--action root.sign-intermediate`), then CA-ADM signs with both `--approval` flags.
4. The tool enforces the following, and the witness checks the output for each:
   - the CSR's Organization is in the Root's organization (or a configured enrollment policy);
   - `pathLen=0`;
   - the CRL and AIA URLs are absolute http(s) with no credentials;
   - the issued certificate is re-verified against the Root.

## 6. Ceremony C — Revocation and Root CRL

- To revoke an Intermediate, use `pqc-pki root revoke --serial <hex> --reason cACompromise|keyCompromise|superseded|cessationOfOperation`. It needs two `root.revoke` approvals. Serials the Root never issued are refused.
- To publish a CRL, use `pqc-pki root crl --next-update 90d`. It needs one `root.crl` approval and signs inside the HSM. Copy `root/crl/root-ca.crl` to the distribution point within 24 h.
- Calendar: hold a CRL ceremony **at least 30 days before** `nextUpdate`. A stale Root CRL makes every fail-closed relying party reject the whole hierarchy.

## 7. Closing every ceremony

1. `pqc-pki audit verify`: the hash chain must verify. Record the record count and the last `event_hash`.
2. Copy `audit/audit.jsonl` to two write-once media. Within 24 h, upload it to the WORM audit store from a connected host with `PQC_PKI_AUDIT_SINK=... pqc-pki audit forward --audit-file <copy>`, then `pqc-pki audit verify-remote`.
3. Shred the PIN file (tmpfs) and log out the HSM. Put the HSM and backup media in separate safes, under dual control.
4. The witness and all participants sign the ceremony log. The log, the video and the media hashes go to the auditor.

## 8. Restore test (required after each backup)

On a spare HSM, restore the backup under M-of-N **[vendor]** and point `PQC_PKI_HSM_TOKEN` at it. Then run:

```bash
pqc-pki root verify          # Expected Key Matched: true — proves the restored key is the Root key
pqc-pki root crl --next-update 1d --approval ...   # proves signing works; keep the CRL as evidence
```

The software-token rehearsal of this exact sequence is in [DR_EXERCISE_REPORT.md](DR_EXERCISE_REPORT.md).

## 9. Compromise response

If the Root key is suspected compromised, stop all ceremonies and notify relying-party owners. Revoke every Intermediate (`cACompromise`) and publish the final CRL. Then run Ceremony A for a new Root under a new name and re-distribute trust anchors. A compromised Root cannot be "un-trusted" cryptographically, only by removing it from every trust store; keep the trust-store inventory current.
