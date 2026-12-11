# Milestone 2 Completion Report — Root Certificate Authority

## 1. Milestone Scope & Status

- **Milestone**: Milestone 2 — Root Certificate Authority
- **Status**: **COMPLETE** (Offline Root CA built strictly on shared engines; stopped prior to Milestone 3 Intermediate CA)
- **Production Status**: **NOT PRODUCTION READY** (See [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md))

## 2. Implemented Deliverables

1. **Canonical Certificate & Policy Engines (`internal/certificate/`)**:
   - [profile.go](file:///home/vinodb/pqcpki/internal/certificate/profile.go): Reusable `CertificateProfile`, `SubjectConfig`, `Role`, `DefaultRootProfile` (`ML-DSA-65` default, `CA=TRUE`, `KeyUsageCertSign | KeyUsageCRLSign`, `MaxPathLen=1`, 15y default UTC validity), `ParseValidity`, and independent `ValidateCompatibility(subjectAlg, issuerSigAlg)`.
   - [record.go](file:///home/vinodb/pqcpki/internal/certificate/record.go): Reusable `CertificateRecord`, `CertificateStatus`, and `BackupMetadata`.
   - [serial.go](file:///home/vinodb/pqcpki/internal/certificate/serial.go): Reusable `SerialNumberManager` and `SerialStore` (plus development-only persistent `FileSerialStore`) allocating CSPRNG positive RFC 5280 serials (`<= 20` DER octets) atomically per issuer with collision retry, restart recovery, and audit logging.
   - [service.go](file:///home/vinodb/pqcpki/internal/certificate/service.go): Canonical `CertificateService` using `x509.CreateCertificate`, computing RFC 7093 `SubjectKeyId`, enforcing profile policies, and emitting `certificate.issue` audit records.
   - [verifier.go](file:///home/vinodb/pqcpki/internal/certificate/verifier.go): Canonical `CertificateVerifier` implementing `VerifyRootCertificate`, `InstallTrustAnchorPool`, and `VerifyChain` (`x509.VerifyOptions`) while keeping self-signature validity strictly separate from trust-anchor installation.
2. **Offline Root CA Manager (`internal/ca/root/manager.go`)**:
   - Thin offline orchestrator (`Init`, `LoadCertificate`, `Inspect`, `Verify`, `ExportCertificatePEM`) reusing `KeyManager`, `SerialNumberManager`, `CertificateService`, and `CertificateVerifier`.
   - Stores Root artifacts under `pki/root/{private,public,certificates,metadata,serials}` with restricted `0600` private keys, duplicate Root protection, operator authorization enforcement, and backup metadata.
3. **Root CLI Commands (`cmd/pqc-pki/root.go`)**:
   - `pqc-pki root init`, `pqc-pki root inspect`, `pqc-pki root verify`, `pqc-pki root export`.
4. **Trust, Backup & Governance Documentation**:
   - [ROOT_TRUST_AND_RECOVERY.md](file:///home/vinodb/pqcpki/docs/ROOT_TRUST_AND_RECOVERY.md)
   - Updated [README.md](file:///home/vinodb/pqcpki/README.md), [ARCHITECTURE.md](file:///home/vinodb/pqcpki/docs/ARCHITECTURE.md), [CODE_REUSE_REGISTER.md](file:///home/vinodb/pqcpki/docs/CODE_REUSE_REGISTER.md), [SECURITY_REVIEW.md](file:///home/vinodb/pqcpki/docs/SECURITY_REVIEW.md), and [PRODUCTION_READINESS.md](file:///home/vinodb/pqcpki/docs/PRODUCTION_READINESS.md).

## 3. Mandatory Development Review Checklist

- **Code reuse audit**: Verified zero duplicated `KeyManager`, `CertificateService`, `CertificateVerifier`, `SerialNumberManager`, `CertificateProfile`, `CertificateRecord`, or `AuditEvent` implementations; `x509.CreateCertificate` exists at a single call site (`internal/certificate/service.go`); `DecodeSinglePEM` is reused across keys and certificates.
- **Error & private-key handling**: All errors wrap sentinel errors cleanly; Root private keys remain `0600` inside `0700` dirs, are never exposed in CLI/metadata/audit logs, and `--backend hsm` fails closed.
- **Formatting, static checks, and tests**:
  - `gofmt -l .`: clean.
  - `go vet ./...`: passed.
  - `go test -count=1 ./...`: all 10 packages passed.
  - `go test -count=1 -race ./...`: all 10 packages passed with race detector enabled.

## 4. Next Step

Milestone 2 is complete and validated. Waiting for your explicit instruction to proceed with **Milestone 3 — Intermediate Certificate Authority**.
