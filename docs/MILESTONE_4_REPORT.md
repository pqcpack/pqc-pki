# Milestone 4 Final Report — Leaf Issuance & Complete Three-Tier PQC-PKI

## 1. Summary

- **Milestone**: Milestone 4 — Leaf Certificate Issuance and Complete PKI Validation
- **Status**: **COMPLETE** (All 4 development milestones implemented and verified)
- **Production Readiness**: **NOT PRODUCTION READY** (See [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md))

## 2. Implemented Deliverables

1. **Reusable Leaf Profiles & Enrollment Policy (`internal/certificate/`)**:
   - [profile.go](file:///home/vinodb/pqcpki/internal/certificate/profile.go): Added `DefaultLeafProfile` supporting `server`, `client`, `mtls`, `iot-device`, and `application` profiles via a single `CertificateProfile` struct (`CA=FALSE`, `KeyUsageDigitalSignature`, configured EKU/SAN rules, 90d default validity, mixed ML-DSA parameter support).
   - [csr.go](file:///home/vinodb/pqcpki/internal/certificate/csr.go): Added `RequireSAN` enforcement and `EnrollmentPolicy` (`IdentityAuthorizer`) rejecting unauthorized DNS, IP, and URI SANs.
   - [verifier.go](file:///home/vinodb/pqcpki/internal/certificate/verifier.go): Added `VerifyLeafCertificate` validating 3-tier chains via `x509.VerifyOptions`, `IsCA=false`, `KeyUsageDigitalSignature` (blocking CA usages), EKU, DNS/IP/URI SANs, and key-pair correspondence.
   - [storage.go](file:///home/vinodb/pqcpki/internal/certificate/storage.go): Added `InspectCertificate`, `BuildChainPEM` (Leaf + Intermediate only, excluding Root CA), and `ParseChainPEM`.
2. **Intermediate Issuance & Endpoint Leaf Manager**:
   - [internal/ca/intermediate/manager.go](file:///home/vinodb/pqcpki/internal/ca/intermediate/manager.go): Added `IssueLeafFromCSR` validating CSRs, enforcing `EnrollmentPolicy` (fail-closed if nil), bounding validity to Intermediate expiration, issuing via `CertificateService.CreateCertificate`, building `ChainPEM`, and saving canonical `CertificateRecord` metadata.
   - [internal/ca/leaf/manager.go](file:///home/vinodb/pqcpki/internal/ca/leaf/manager.go): Added endpoint-side `leaf.Manager` (`CreateKeyAndCSR`, `InstallCertificate`, `DevOnlyExportPrivateKeyPEM`).
   - [internal/config/config.go](file:///home/vinodb/pqcpki/internal/config/config.go): Added `LeafDir` (`PQC_PKI_LEAF_DIR`, `ResolveLeafDir`).
3. **CLI Commands (`cmd/pqc-pki/`)**:
   - [leaf.go](file:///home/vinodb/pqcpki/cmd/pqc-pki/leaf.go): `pqc-pki leaf create-csr` and `pqc-pki leaf issue`.
   - [certificate.go](file:///home/vinodb/pqcpki/cmd/pqc-pki/certificate.go): `pqc-pki certificate inspect`, `pqc-pki certificate verify`, and `pqc-pki certificate export-chain`.
4. **Tests & Documentation**:
   - [internal/ca/leaf/manager_test.go](file:///home/vinodb/pqcpki/internal/ca/leaf/manager_test.go): Covers all 5 profiles, mixed ML-DSA parameter matrix, unauthorized SAN rejection, expired Leaf/Intermediate, wrong Root, wrong DNS, invalid EKU, invalid KeyUsage, Leaf marked `IsCA=true`, missing Intermediate, tampered certs, duplicate serial detection, and key mismatch.
   - [tests/milestone4_integration_test.go](file:///home/vinodb/pqcpki/tests/milestone4_integration_test.go): Full end-to-end 3-tier PQC-PKI integration test across isolated Root, Intermediate, and Leaf hosts.
   - [tests/backup_restore_test.go](file:///home/vinodb/pqcpki/tests/backup_restore_test.go), [tests/benchmark_test.go](file:///home/vinodb/pqcpki/tests/benchmark_test.go), [internal/crypto/mldsa/fuzz_test.go](file:///home/vinodb/pqcpki/internal/crypto/mldsa/fuzz_test.go), [internal/certificate/fuzz_test.go](file:///home/vinodb/pqcpki/internal/certificate/fuzz_test.go), and [internal/certificate/expiry_test.go](file:///home/vinodb/pqcpki/internal/certificate/expiry_test.go): Backup/restore recovery, concurrent Leaf issuance, expiry monitoring, expired-issuer rejection, HSM timeout, tamper-evident audit hash-chain verification, 5 parser/CSR fuzz targets, and baseline benchmarks.
   - [cmd/pqc-pki/main_test.go](file:///home/vinodb/pqcpki/cmd/pqc-pki/main_test.go): Full CLI 3-tier end-to-end tests + negative tests.
   - Added [.gitignore](file:///home/vinodb/pqcpki/.gitignore) and updated [README.md](file:///home/vinodb/pqcpki/README.md), [ARCHITECTURE.md](file:///home/vinodb/pqcpki/docs/ARCHITECTURE.md), [CODE_REUSE_REGISTER.md](file:///home/vinodb/pqcpki/docs/CODE_REUSE_REGISTER.md), [SECURITY_REVIEW.md](file:///home/vinodb/pqcpki/docs/SECURITY_REVIEW.md), and [PRODUCTION_READINESS.md](file:///home/vinodb/pqcpki/docs/PRODUCTION_READINESS.md).

## 3. Verification Summary

- `gofmt -l .`: clean.
- `go vet ./...`: passed.
- `go test -count=1 ./...`: all 12 packages passed.
- `go test -count=1 -race ./...`: all 12 packages passed with race detection enabled.
- Fuzz targets (`-fuzztime=2s`): `FuzzParsePrivateKeyPKCS8PEM`, `FuzzParsePublicKeyPKIXPEM`, `FuzzParseCertificatePEM`, `FuzzParseChainPEM`, and `FuzzParseCSRPEMAndValidate` all passed.
- Baseline benchmarks (`-benchtime=200ms`): `BenchmarkMLDSA65KeyGen-16` (`504155 ns/op`), `IssueLeaf-16` (`8775964 ns/op`), `VerifyThreeTierChain-16` (`718193 ns/op`).
- Code reuse audit: zero duplicated canonical interfaces, structs, or cryptographic/X.509 primitives.
