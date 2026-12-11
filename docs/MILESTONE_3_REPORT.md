# Milestone 3 Completion Report — Intermediate Certificate Authority

## 1. Milestone Scope & Status

- **Milestone**: Milestone 3 — Intermediate Certificate Authority
- **Status**: **COMPLETE** (Offline Root-to-Intermediate CSR enrollment and chain verification; stopped prior to Milestone 4 Leaf issuance)
- **Production Status**: **NOT PRODUCTION READY** (See [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md))

## 2. Implemented Deliverables

1. **Canonical CSR & Policy Engines (`internal/certificate/`)**:
   - [csr.go](file:///home/vinodb/pqcpki/internal/certificate/csr.go): Added canonical `CSRManager` (`CreateCSR` using `x509.CreateCertificateRequest` with opaque `KeyManager` signers), `CSRValidator` (`Validate` using `x509.ParseCertificateRequest` and `csr.CheckSignature()`, enforcing ML-DSA key/signature matching, profile algorithm checks, extension/CA-constraint inspection, and `IdentityAuthorizer` integration), `EncodeCSRPEM`, `ParseCSRPEM`, and `CSRFingerprintSHA256`.
   - [profile.go](file:///home/vinodb/pqcpki/internal/certificate/profile.go): Added `DefaultIntermediateProfile` enforcing `CA=TRUE`, `KeyUsageCertSign | KeyUsageCRLSign`, `MaxPathLen=0`, `MaxPathLenZero=true`, and 5-year default UTC validity while supporting independent Subject vs. Issuer ML-DSA algorithms.
   - [service.go](file:///home/vinodb/pqcpki/internal/certificate/service.go): Extended `CertificateService.CreateCertificate` parent validation to enforce `MaxPathLen=0` and child CA path-length bounds.
   - [verifier.go](file:///home/vinodb/pqcpki/internal/certificate/verifier.go): Extended `CertificateVerifier` with `VerifyIntermediateCertificate` and link-by-link AKI/SKI and `pathLen=0` checks inside `VerifyChain`.
   - [storage.go](file:///home/vinodb/pqcpki/internal/certificate/storage.go): Extracted shared `SaveCertificateArtifact` and `LoadCertificateArtifact` reused by `ca/root` and `ca/intermediate`.
2. **Offline Root CSR Signing & Intermediate CA Manager**:
   - [internal/ca/root/manager.go](file:///home/vinodb/pqcpki/internal/ca/root/manager.go): Added offline `SignIntermediateCSR` reusing `CSRValidator`, `CertificateService.CreateCertificate`, and `CertificateVerifier.VerifyIntermediateCertificate`.
   - [internal/ca/intermediate/manager.go](file:///home/vinodb/pqcpki/internal/ca/intermediate/manager.go): Added `intermediate.Manager` (`Init`, `CreateCSR`, `ImportCertificate`, `LoadCertificate`, `LoadCSRPEM`, `Inspect`, `Verify`) storing artifacts under `pki/intermediate/{private,public,requests,certificates,metadata,serials}`.
   - [internal/config/config.go](file:///home/vinodb/pqcpki/internal/config/config.go) & [internal/errors/errors.go](file:///home/vinodb/pqcpki/internal/errors/errors.go): Added `IntermediateDir` / `PQC_PKI_INTERMEDIATE_DIR` and CSR/extension/identity sentinel errors.
3. **CLI Commands**:
   - [cmd/pqc-pki/root.go](file:///home/vinodb/pqcpki/cmd/pqc-pki/root.go): Added `pqc-pki root sign-intermediate`.
   - [cmd/pqc-pki/intermediate.go](file:///home/vinodb/pqcpki/cmd/pqc-pki/intermediate.go): Added `pqc-pki intermediate init`, `create-csr`, `import-certificate`, `inspect`, and `verify`.
4. **Tests & Documentation**:
   - Added [csr_test.go](file:///home/vinodb/pqcpki/internal/certificate/csr_test.go), [internal/ca/intermediate/manager_test.go](file:///home/vinodb/pqcpki/internal/ca/intermediate/manager_test.go), [milestone3_integration_test.go](file:///home/vinodb/pqcpki/tests/milestone3_integration_test.go), and CLI workflow tests in [main_test.go](file:///home/vinodb/pqcpki/cmd/pqc-pki/main_test.go).
   - Updated [README.md](file:///home/vinodb/pqcpki/README.md), [ARCHITECTURE.md](file:///home/vinodb/pqcpki/docs/ARCHITECTURE.md), [CODE_REUSE_REGISTER.md](file:///home/vinodb/pqcpki/docs/CODE_REUSE_REGISTER.md), [SECURITY_REVIEW.md](file:///home/vinodb/pqcpki/docs/SECURITY_REVIEW.md), and [PRODUCTION_READINESS.md](file:///home/vinodb/pqcpki/docs/PRODUCTION_READINESS.md).

## 3. Mandatory Development Review Checklist

- **Code reuse audit**: Confirmed zero duplicated `KeyManager`, `CSRManager`, `CSRValidator`, `CertificateService`, `CertificateVerifier`, `SerialNumberManager`, `CertificateProfile`, `CertificateRecord`, or `AuditEvent` implementations. Extracted shared `SaveCertificateArtifact`/`LoadCertificateArtifact` and CLI helpers.
- **Error & private-key handling**: Root and Intermediate private keys remain strictly isolated on their respective boundaries, `0600` protected, never transmitted in CSRs or exposed in logs/CLI output, and `--backend hsm` fails closed.
- **Formatting, static checks, and tests**:
  - `gofmt -l .`: clean.
  - `go vet ./...`: passed.
  - `go test -count=1 ./...`: all 11 packages passed.
  - `go test -count=1 -race ./...`: all 11 packages passed with race detector enabled.

## 4. Next Step

Milestone 3 is complete and validated. Waiting for your explicit instruction before proceeding to **Milestone 4 — Leaf Certificate Issuer and Complete Chain Verification**.
