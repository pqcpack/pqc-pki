# Code Reuse Register

This register tracks every canonical structure, interface, and shared function across **IntelliDiode PQC-PKI** to prevent role-specific duplication across Root CA, Intermediate CA, and Leaf endpoints.

Last Audited: Cross-Check Audit Pass (Logic, Deduplication, CPU, Memory, Races)

## 1. Canonical Architectural Structures & Interfaces

| Canonical Component | Package / File | Reused By |
| --- | --- | --- |
| `KeyManager` | `internal/keystore/manager.go` | CLI `key`, `ca/root`, `ca/intermediate`, `ca/leaf`, `CSRManager`, `CertificateService` |
| `KeyProvider` | `internal/keystore/provider.go` | `FileKeyProvider`, `OpenKeyProvider`, mock HSM providers |
| `KeyReference` | `internal/keystore/provider.go` | `KeyManager`, `KeyProvider`, `CSRCreateRequest`, `IssueCertificateRequest` |
| `KeyGenerationRequest` | `internal/keystore/provider.go` | `KeyManager`, `ca/root`, `ca/intermediate`, `ca/leaf` |
| `KeyMetadata` | `internal/keystore/provider.go` | `FileKeyProvider`, `KeyManager`, `ca/root`, `ca/intermediate`, CLI `key` |
| `AuditEvent` | `internal/audit/audit.go` | All managers, `CertificateService`, `CertificateVerifier`, `CSRManager`, `CSRValidator`, `SerialNumberManager` |
| `CertificateProfile` | `internal/certificate/profile.go` | `ca/root` (`DefaultRootProfile`), `ca/intermediate` (`DefaultIntermediateProfile` + `DefaultLeafProfile`), `CSRValidator`, `CertificateService` |
| `CertificateRecord` | `internal/certificate/record.go` | `ca/root`, `ca/intermediate`, `ca/leaf`, `CertificateService`, `storage.go` |
| `SerialNumberManager` & `SerialStore` | `internal/certificate/serial.go` | `ca/root`, `ca/intermediate`, `CertificateService` |
| `CSRManager` | `internal/certificate/csr.go` | `ca/intermediate`, `ca/leaf` |
| `CSRValidator` & `IdentityAuthorizer` | `internal/certificate/csr.go` | `ca/root` (`SignIntermediateCSR`), `ca/intermediate` (`IssueLeafFromCSR`) |
| `EnrollmentPolicy` | `internal/certificate/csr.go` | `ca/intermediate` (`IssueLeafFromCSR`), CLI `leaf issue` |
| `CertificateService` | `internal/certificate/service.go` | `ca/root` (self-signed & Intermediate), `ca/intermediate` (Leaf) |
| `CertificateVerifier` | `internal/certificate/verifier.go` | `ca/root`, `ca/intermediate`, `ca/leaf`, CLI `root verify`, `intermediate verify`, `certificate verify` |

## 2. Canonical Shared Functions & Primitives

- **`internal/crypto/mldsa/mldsa.go`**: `SupportedAlgorithms`, `ParseAlgorithm`, `Algorithm.Parameters`, `Algorithm.X509SignatureAlgorithm`, `AlgorithmFromParameters`, `AlgorithmFromSignatureAlgorithm`, `AlgorithmFromPublicKey`, `AlgorithmFromPrivateKey`, `AlgorithmFromSigner`, `RequirePublicKey`, `RequirePrivateKey`, `GenerateKey`, `MarshalPrivateKeyPKCS8DER/PEM`, `ParsePrivateKeyPKCS8DER/PEM`, `MarshalPublicKeyPKIXDER/PEM`, `ParsePublicKeyPKIXDER/PEM`, `DecodeSinglePEM`, `FingerprintFromPKIXDER`, `PublicKeyFingerprintSHA256`, `VerifyKeyPairMatch`, `SignMessage`, `VerifySignature`.
- **`internal/keystore/factory.go`**: `OpenKeyProvider`, `OpenKeyManager`.
- **`internal/keystore/manager.go`**: `(KeyManager).loadPublicKeyPEM` (shared by `InspectKey` and `ExportPublicKeyPEM`), race-free `atomic.Int64` `operationTimeout`.
- **`internal/certificate/record.go`**: `BuildCertificateRecord` (shared across `CertificateService.CreateCertificate`, `intermediate.Manager.ImportCertificate`, `leaf.Manager.InstallCertificate`).
- **`internal/certificate/storage.go`**: `SaveCertificateArtifact`, `LoadCertificateArtifact`, `CertificateInspection`, `InspectCertificate`, `BuildChainPEM`, `BuildChainPEMFromCerts`, `ParseChainPEM`, `ExpiryStatus`, `EvaluateCertificateExpiry`.
- **`internal/certificate/verifier.go`**: `ValidateLeafConstraints`, `ValidateCertificateValidity`, `validateCertHeader`, `verifyExpectedKeyCorrespondence`.
- **`internal/audit/audit.go`**: `AuditEvent` (with SHA-256 `PrevHash` / `EventHash` tamper-evident chaining), `NewEvent`, `JSONLineLogger`, `FileLogger`, `MemoryLogger`, `NopLogger`, `VerifyAuditLogFile` (streaming).
- **`internal/certificate/profile.go`**: `DefaultRootProfile`, `DefaultIntermediateProfile`, `SupportedLeafProfiles`, `DefaultLeafProfile` (backed by single `leafProfileSpecs` map), `ParseValidity`, `(CertificateProfile).Validate`, `(CertificateProfile).ValidateCompatibility`.
- **`internal/filesystem/fs.go`**: `ValidateIdentifier`, `SanitizeIdentifier`, `ResolveSafePath`, `EnsureDir`, `CheckPrivateDirPermissions`, `CheckPrivateFilePermissions`, `CheckPrivateOpenedFile`, `OpenRegularFile`, `ReadRegularFile`, `WriteFileAtomic`.
- **`internal/cli/`**: `registerCommonFlags`, `openAuditor`, `openKeyManagerAtDir`, `warnDevBackend`, `writeExportFile`, `writeExportFileWithPerm`, `readRegularCLIFile`, `resolveAuthorizedBy`, `parseAlgorithmList`, `stringListFlag`, `writeJSON`, `runWebCommand`.
- **`internal/web/`**: `Catalog` (derived dynamically from `pqcmldsa.SupportedAlgorithms`, `certificate.SupportedLeafProfiles`, `authz.AllActions`, `revocation.SupportedReasons`), `BuildArgs`, `ValidateInvocation`, `SplitCLIArgs`, `ScrubPrivateKeys`, `Runner`, `InspectWorkspace`, `NewServer`.

## 3. Milestone 4 Final Audit Results

- **Duplicate structures**: **0 found.** Confirmed no `LeafCertificateMetadata`, duplicate `KeyManager`, duplicate `CertificateService`, duplicate `CertificateVerifier`, duplicate `CSRManager`, or duplicate `CSRValidator`.
- **Duplicate cryptographic / X.509 calls in production code**: **0 found.**
  - `crypto/mldsa.GenerateKey` and `crypto/mldsa.Verify`: only in `internal/crypto/mldsa/mldsa.go`.
  - `x509.MarshalPKCS8PrivateKey`, `x509.ParsePKCS8PrivateKey`, `x509.MarshalPKIXPublicKey`, `x509.ParsePKIXPublicKey`: only in `internal/crypto/mldsa/mldsa.go`.
  - `x509.CreateCertificate`: only in `internal/certificate/service.go`.
  - `x509.CreateCertificateRequest` and `x509.ParseCertificateRequest`: only in `internal/certificate/csr.go`.
  - `x509.NewCertPool`: only in `internal/certificate/verifier.go`.
- **Refactorings applied in Milestone 4**:
  - Extracted `verifyExpectedKeyCorrespondence` inside `internal/certificate/verifier.go` shared across `VerifyRootCertificate`, `VerifyIntermediateCertificate`, and `VerifyLeafCertificate`.
  - Extracted `writeExportFileWithPerm` and `stringListFlag` inside `cmd/pqc-pki/main.go`.

## 4. Cross-Check Audit Consolidations & Fixes

- **Deduplication & consolidation**:
  - Added `certificate.BuildCertificateRecord` in `internal/certificate/record.go` (eliminating duplicate record construction in `CertificateService.CreateCertificate`, `intermediate.Manager.ImportCertificate`, and `leaf.Manager.InstallCertificate`).
  - Added `keystore.OpenKeyManager` in `internal/keystore/factory.go` (reused by `root.OpenManager` and `intermediate.OpenManager`).
  - Added `filesystem.SanitizeIdentifier` in `internal/filesystem/fs.go` (eliminating duplicated sanitizer logic between `intermediate.deriveLeafCertID` and CLI `sanitizeLeafKeyID`).
  - Added `certificate.BuildChainPEMFromCerts`, `certificate.ValidateLeafConstraints`, `certificate.ValidateCertificateValidity`, `certificate.validateCertHeader`, `keystore.KeyManager.loadPublicKeyPEM`, `pqcmldsa.FingerprintFromPKIXDER`, and CLI `parseAlgorithmList`.
- **Removed redundant file I/O & crypto work**:
  - Eliminated duplicate `GetPublicKey`, `InspectKey`, `LoadCertificate`, and `GetSigner` / `VerifyKeyPairMatch` calls across `KeyManager.VerifyKey`, `root.Manager.SignIntermediateCSR`, `root.Manager.Verify`, `intermediate.Manager.ImportCertificate`, `intermediate.Manager.Verify`, `intermediate.Manager.IssueLeafFromCSR`, `leaf.Manager.InstallCertificate`, and `CertificateService.CreateCertificate`.
  - Eliminated wasted double JSON marshaling in `audit.MemoryLogger.Log` and zeroed out string-allocation overhead in `pqcmldsa.DecodeSinglePEM` and `pqcmldsa.ParseAlgorithm`.
- **Fixed memory scalability, TOCTOU, race conditions, and logic bugs**:
  - Rewrote `audit.VerifyAuditLogFile` and `audit.readLastEventHash` to stream/tail-seek via `filesystem.OpenRegularFile` (eliminating the 10 MiB hard cap and whole-file memory buffering), plus `filesystem.CheckPrivateOpenedFile` in `audit.FileLogger.Log`.
  - Made `(KeyManager).operationTimeout` atomic (`atomic.Int64`) and cloned `AuditEvent.Metadata` in `(audit).sanitizeEvent` / `MemoryLogger.Events`.
  - Validated `ExpectedIP` with `net.ParseIP` in `CertificateVerifier.VerifyLeafCertificate`, rejected non-CA Name Constraints and malformed `PermittedIPRanges` in `CertificateProfile.Validate`, enforced Leaf constraints/validity unconditionally in `leaf.Manager.InstallCertificate`, prevented orphaned keys/serials on pre-existing CSRs/certIDs, and redacted wrapped underlying errors in `(pkierrors.OpError).Error`.
