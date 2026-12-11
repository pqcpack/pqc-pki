# PQC-PKI

Enterprise Post-Quantum Cryptography Public Key Infrastructure (PQC-PKI) written in Go `1.27+` (toolchain pinned to go1.27.4) using NIST FIPS 204 **ML-DSA** (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) via the Go standard library (`crypto/mldsa`, `crypto/x509`) with zero third-party Go dependencies in the main module (the optional PostgreSQL build in `deploy/pqc-pki-postgres` adds `pgx`).
> 
> Milestones 1–4 deliver the three-tier PKI (`Root CA → Intermediate CA → Leaf`). A later hardening round added:
>
> - PKCS#11 HSM keys;
> - CRL and OCSP (with a delegated responder);
> - signed M-of-N operator approvals;
> - a PostgreSQL ledger;
> - WORM audit forwarding;
> - a `production` profile that fails closed.
>
> These were verified in a lab with a PKCS#11 **software** token (kryoptic), PostgreSQL and an S3 Object Lock server.
>
> Production still needs a FIPS 140-3 validated hardware HSM, a rehearsed Root ceremony, an HSM-vendor DR drill and an **external penetration test**. See [docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md). The `file` key backend remains **development only**: its PKCS#8 PEM files are not encrypted.

## Capabilities Implemented Across Milestones 1–4

- **Milestone 1 — ML-DSA Key Manager** (`internal/crypto/mldsa`, `internal/keystore`):
  - Supports `ML-DSA-44`, `ML-DSA-65` (default), and `ML-DSA-87` via one central `supportedAlgorithms` registry.
  - PKCS#8 private key (`x509.MarshalPKCS8PrivateKey`) and PKIX public key (`x509.MarshalPKIXPublicKey`) PEM serialization, SPKI SHA-256 fingerprinting, raw-message signing (`crypto.MessageSigner` and zero-hash `crypto.Signer`), explicit non-destructive key rotation, and fail-closed `hsm` selection.
- **Milestone 2 — Offline Root CA** (`internal/certificate`, `internal/ca/root`):
  - Offline Root key generation and self-signed X.509 v3 Root certificate (`CA=TRUE`, `KeyUsageCertSign | KeyUsageCRLSign`, `MaxPathLen=1`, RFC 7093 SKI, configurable UTC validity defaulting to 15y).
  - Persistent RFC 5280 per-issuer `SerialNumberManager` (<= 20 DER octets, CSPRNG, collision retry, restart recovery).
  - `CertificateVerifier` keeping self-signature validation distinct from explicit trust-anchor installation.
- **Milestone 3 — Intermediate CA** (`internal/certificate/csr.go`, `internal/ca/intermediate`):
  - Independent Intermediate key generation, ML-DSA CSR creation (`CSRManager`), strict CSR signature/extension/CA-constraint validation (`CSRValidator`), offline Root CSR signing (`pqc-pki root sign-intermediate`), `MaxPathLen=0, MaxPathLenZero=true` enforcement, and mixed-algorithm support across tiers.
- **Milestone 4 — Leaf Issuance & Complete Chain Verification** (`internal/ca/leaf`, `internal/certificate`):
  - Endpoint-local key generation and CSR creation (`pqc-pki leaf create-csr`) supporting Common Name, Organization, DNS SAN, IP SAN, and URI SAN without ever transferring private keys to any CA.
  - Fail-closed `EnrollmentPolicy` (`IdentityAuthorizer`) blocking unauthorized SANs.
  - Five reusable `CertificateProfile` presets (`server`, `client`, `mtls`, `iot-device`, `application`), 90-day default validity bounded by Intermediate expiry, `CA=FALSE`, `KeyUsageDigitalSignature`, and configured EKUs.
  - Leaf + Intermediate TLS chain bundle generation (`api-chain.pem`, excluding Root CA), full `CertificateInspection`, and complete 3-tier verification via `x509.VerifyOptions`.

## Configuration Reference

Environment variables (overridden by CLI flags):

| Environment Variable | Default | Description |
| --- | --- | --- |
| `PQC_PKI_DATA_DIR` | `./pki` | Base directory for keys, Root, Intermediate, Leaf, and audit logs. |
| `PQC_PKI_KEY_DIR` | `<DataDir>/keys` | Standalone key store directory for `pqc-pki key ...`. |
| `PQC_PKI_ROOT_DIR` | `<DataDir>/root` | Offline Root CA storage directory. |
| `PQC_PKI_INTERMEDIATE_DIR` | `<DataDir>/intermediate` | Intermediate CA storage directory. |
| `PQC_PKI_LEAF_DIR` | `<DataDir>/leaf` | Leaf endpoint local storage directory. |
| `PQC_PKI_BACKEND` | `file` | Key storage backend: `file` (DEV ONLY) or `hsm` (PKCS#11 v3.2; fails closed if not configured). |
| `PQC_PKI_PROFILE` | `development` | `production` requires `hsm`, an access policy for CA commands, and, for online Intermediate commands, the SQL ledger, a remote audit sink and a delegated OCSP responder. |
| `PQC_PKI_HSM_MODULE` / `PQC_PKI_HSM_TOKEN` / `PQC_PKI_HSM_SLOT` / `PQC_PKI_HSM_PIN_FILE` | — | PKCS#11 library, token label or slot, and a 0600 PIN file. |
| `PQC_PKI_ACCESS_DIR` | `<DataDir>/access` | Access policy and the consumed-approval ledger. |
| `PQC_PKI_ACCESS_POLICY_SHA256` | — | Optional pin for the access policy hash. A swapped policy is refused. |
| `PQC_PKI_DB_DRIVER` / `PQC_PKI_DB_DSN_FILE` | — | `pgx` and a 0600 DSN file, for the shared PostgreSQL ledger (`deploy/pqc-pki-postgres` build). |
| `PQC_PKI_AUDIT_SINK` (+ `..._TOKEN_FILE`, `..._CA_FILE`, `..._CLIENT_CERT/KEY`, `PQC_PKI_AUDIT_S3_CREDENTIALS_FILE`) | — | Remote WORM audit sink: `https://...` or `s3://bucket/prefix?endpoint=..&retention=Nd&mode=COMPLIANCE`. |
| `PQC_PKI_ALGORITHM` | `ML-DSA-65` | Default ML-DSA parameter set (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`). |
| `PQC_PKI_AUDIT_FILE` | `<DataDir>/audit/audit.jsonl` | Structured JSONL `AuditEvent` sink (`0600`). |

## Complete CLI Walkthrough (Three-Tier PQC-PKI)

```bash
# Build CLI binary
go build -o bin/pqc-pki ./cmd/pqc-pki

# 1. Offline Root CA setup (Role A)
./bin/pqc-pki root init --algorithm ML-DSA-65 --common-name "IntelliDiode Root CA" --validity 15y
./bin/pqc-pki root export --out root-ca.crt.pem
./bin/pqc-pki root verify --trust-anchor root-ca.crt.pem

# 2. Intermediate CA key & CSR generation (Role B)
./bin/pqc-pki intermediate init --algorithm ML-DSA-65
./bin/pqc-pki intermediate create-csr --common-name "IntelliDiode Intermediate CA" --org "IntelliDiode" --out intermediate-ca.csr.pem

# 3. Offline Root CA signs Intermediate CSR
./bin/pqc-pki root sign-intermediate --csr intermediate-ca.csr.pem --out intermediate-ca.crt.pem --validity 5y

# 4. Intermediate CA imports and verifies its certificate
./bin/pqc-pki intermediate import-certificate --cert intermediate-ca.crt.pem --root root-ca.crt.pem
./bin/pqc-pki intermediate verify --root root-ca.crt.pem

# 5. Leaf endpoint generates its own private key and CSR (Role C)
./bin/pqc-pki leaf create-csr \
  --algorithm ML-DSA-65 \
  --dns api.intellidiode.local \
  --ip 192.168.1.100 \
  --key-out api.key.pem \
  --csr-out api.csr.pem

# 6. Intermediate CA validates CSR + enrollment policy and issues Leaf certificate
./bin/pqc-pki leaf issue --csr api.csr.pem --profile server --out api.crt.pem

# 7. Export Leaf + Intermediate chain bundle (excluding Root CA) and verify 3-tier chain
./bin/pqc-pki certificate export-chain --leaf api.crt.pem --intermediate intermediate-ca.crt.pem --out api-chain.pem
./bin/pqc-pki certificate inspect --cert api.crt.pem
./bin/pqc-pki certificate verify \
  --leaf api.crt.pem \
  --intermediate intermediate-ca.crt.pem \
  --root root-ca.crt.pem \
  --dns api.intellidiode.local \
  --ip 192.168.1.100
```

### Governed operation (approvals, revocation, OCSP, audit)

Full details are in [docs/OPERATIONS.md](docs/OPERATIONS.md).

```bash
# Operators and the access policy (dual control)
pqc-pki operator keygen --id alice --key-out alice.key.pem --pub-out alice.pub.pem
pqc-pki access init --operator "alice=root-officer+ca-operator:alice.pub.pem" --operator "bob=root-officer:bob.pub.pem" ...

# Any protected command: print the digest, have operators sign it, then run the
# *same* command with --approval (the digest binds every issuance parameter)
ISSUE="pqc-pki leaf issue --csr api.csr.pem --cert-id api --ocsp-url http://ocsp.example/ --crl-url http://pki.example/inter.crl"
$ISSUE --print-approval-digest
pqc-pki operator approve --id carol --key carol.key.pem --action intermediate.issue-leaf --digest sha256:... --out a1.json
$ISSUE --approval a1.json --out api.crt.pem

# Revocation, CRLs and a delegated OCSP responder
pqc-pki intermediate revoke --serial <hex> --reason keyCompromise --approval ...
pqc-pki intermediate crl --approval ...
pqc-pki leaf issue --csr ocsp.csr --profile ocsp-signer --allow-cn "OCSP Responder" --cert-id ocsp-1 --approval ... --out ocsp.pem
pqc-pki intermediate ocsp-serve --responder-cert ocsp.pem --responder-key-id ocsp-responder --listen 127.0.0.1:8080
pqc-pki certificate verify --leaf api.crt.pem --intermediate inter.pem --root root.pem --ocsp   # fails closed

# Audit: verify the local chain, push pending records, check for backlog, compare with WORM
pqc-pki audit verify
pqc-pki audit forward
pqc-pki audit status          # exit code 4 while records are pending
pqc-pki audit verify-remote
```

### Web GUI Control Plane

Launch the embedded local administration Web GUI to run any `pqc-pki` CLI command (guided forms, raw CLI editor, OCSP responder lifecycle, live PKI status, and structured JSON/terminal output):

```bash
# Default loopback listener (http://127.0.0.1:8090/)
./bin/pqc-pki web --dir ./pki

# Custom port or remote access with token authentication
./bin/pqc-pki web --listen 127.0.0.1:9090 --token "$PQC_PKI_WEB_TOKEN"
```

Non-loopback bindings fail closed unless `--allow-remote` is supplied alongside token authentication, and private-key PEM blocks are scrubbed before any HTTP response or execution history record is serialized.

## Build & Test Verification

```bash
gofmt -l .
go vet ./...
go test -count=1 ./...
go test -count=1 -race ./...
# HSM end-to-end (Fedora 44 + kryoptic container):
docker build -t pqcpki-hsmtest:local scripts/hsm && ./scripts/hsm/run-in-container.sh scripts/hsm/e2e-cli.sh
./scripts/interop/run-interop.sh          # TLS / OpenSSL interop matrix
```

## Known Limitations

- **Development-only file storage.** `FileKeyProvider` writes unencrypted PKCS#8 PEM files (`0600`), and `FileSerialStore` is a single-host JSONL ledger. Use `--backend hsm` and the PostgreSQL ledger for anything shared.
- **HSM testing.** Only the kryoptic PKCS#11 software token has been tested. No hardware HSM and no FIPS 140-3 validated module have been tested.
- **TLS interoperability depends on the endpoint's Go version.**
  - Go 1.27.4, the toolchain pinned for security fixes, omits ML-DSA from TLS `signature_algorithms_cert` for middlebox compatibility (go.dev/issue/82536). Nothing can override it.
  - As a result, a Go client cannot use ML-DSA chains against an OpenSSL 3.5 server, and a Go mTLS server cannot receive an OpenSSL/curl client's ML-DSA certificate.
  - Go ↔ Go and OpenSSL/curl → Go server work. With Go 1.27.2, all 20 cases passed.
  - See [docs/INTEROP_REPORT.md](docs/INTEROP_REPORT.md). Other stacks (Windows, macOS, Java, browsers, IoT, middleboxes) are untested.
- **Private enterprise trust only.** Public WebPKI admission is out of scope. The open security findings are listed in [docs/PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md](docs/PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md).

## Documentation Index

- [Architecture Documentation](docs/ARCHITECTURE.md)
- [Code Reuse Register](docs/CODE_REUSE_REGISTER.md)
- [Root Trust Model & Recovery](docs/ROOT_TRUST_AND_RECOVERY.md)
- [Security Review](docs/SECURITY_REVIEW.md)
- [Production Readiness Assessment](docs/PRODUCTION_READINESS.md)
- [Operations Guide](docs/OPERATIONS.md)
- [Root Key Ceremony SOP](docs/ROOT_KEY_CEREMONY.md)
- [Disaster Recovery Exercise Report](docs/DR_EXERCISE_REPORT.md)
- [Interoperability Report](docs/INTEROP_REPORT.md)
- [Internal Security Assessment & External Pentest Scope](docs/PENTEST_SCOPE_AND_INTERNAL_ASSESSMENT.md)
- [Milestone 1 Completion Report](docs/MILESTONE_1_REPORT.md)
- [Milestone 2 Completion Report](docs/MILESTONE_2_REPORT.md)
- [Milestone 3 Completion Report](docs/MILESTONE_3_REPORT.md)
- [Milestone 4 Final Report](docs/MILESTONE_4_REPORT.md)
