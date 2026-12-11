# Milestone 1 Completion Report — ML-DSA Key Manager

## 1. Milestone Scope & Status

- **Milestone**: Milestone 1 — ML-DSA Key Manager
- **Status**: **COMPLETE** (Development File Backend; Stopped prior to Milestone 2 Root CA)
- **Production Status**: **NOT PRODUCTION READY** (See [docs/PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) and [docs/SECURITY_REVIEW.md](SECURITY_REVIEW.md))

## 2. Implemented Deliverables

1. **Canonical ML-DSA Crypto Engine** (`internal/crypto/mldsa/mldsa.go`):
   - Supports `ML-DSA-44`, `ML-DSA-65` (default), and `ML-DSA-87` through one central `supportedAlgorithms` table.
   - Key generation via Go 1.27 `crypto/mldsa.GenerateKey(params)`.
   - PKCS#8 private key serialization/parsing via `x509.MarshalPKCS8PrivateKey` and `x509.ParsePKCS8PrivateKey` with `*mldsa.PrivateKey` assertion.
   - PKIX public key serialization/parsing via `x509.MarshalPKIXPublicKey` and `x509.ParsePKIXPublicKey` with `*mldsa.PublicKey` assertion.
   - SPKI SHA-256 fingerprint calculation (`PublicKeyFingerprintSHA256`).
   - Raw-message signing (`crypto.SignMessage` supporting `crypto.MessageSigner` and zero-hash `crypto.Signer`) and verification (`mldsa.Verify`).
2. **HSM-Ready Key Management** (`internal/keystore/`):
   - Canonical `KeyProvider` interface (`provider.go`), `KeyReference`, `KeyGenerationRequest`, `KeyMetadata`, and `KeyManager` (`manager.go`).
   - Development-only `FileKeyProvider` (`file_provider.go`) writing PKCS#8 private key PEM (`0600`), PKIX public key PEM (`0644`), and metadata JSON (`0644`) atomically without accidental overwrites, plus explicit non-destructive key rotation (`RotateKey`).
   - Fail-closed provider factory (`OpenKeyProvider` in `factory.go`) refusing fallback to file storage when `hsm` is selected.
3. **Supporting Core Infrastructure**:
   - `internal/errors/errors.go`: canonical sentinel errors, `OpError`, and `RedactSensitive`.
   - `internal/filesystem/fs.go`: identifier validation, path traversal and symlink rejection, private permission enforcement, and atomic file writes.
   - `internal/audit/audit.go`: canonical `AuditEvent`, `FileLogger`, `JSONLineLogger`, `MemoryLogger`, and `NopLogger`.
   - `internal/config/config.go`: environment configuration loading (`PQC_PKI_*`).
4. **CLI Tooling** (`cmd/pqc-pki/main.go`):
   - `pqc-pki key generate`
   - `pqc-pki key inspect`
   - `pqc-pki key export-public`
   - `pqc-pki key verify`
   - `pqc-pki key rotate`
   - `pqc-pki key list`
5. **Documentation & Registers**:
   - `README.md`, `docs/ARCHITECTURE.md`, `docs/CODE_REUSE_REGISTER.md`, `docs/SECURITY_REVIEW.md`, `docs/PRODUCTION_READINESS.md`, `docs/MILESTONE_1_REPORT.md`.

## 3. Mandatory Development Review Checklist

- **Existing reusable structures & duplicate search**: Audited via codebase search; zero duplicate `KeyManager`, `KeyProvider`, `KeyMetadata`, `AuditEvent`, or cryptographic helper implementations exist.
- **Error handling review**: All errors propagate cleanly through `pkierrors.Wrap` / sentinel errors; private key PEM blocks are redacted via `pkierrors.RedactSensitive`.
- **Private-key handling review**:
  - `KeyProvider` contains no `ExportPrivateKey` method.
  - CLI and `AuditEvent` never display or log private keys.
  - `FileKeyProvider` is explicitly flagged `development-only-unencrypted-pkcs8` and emits a `stderr` warning.
  - POSIX permissions (`0700` dir, `0600` private key/audit files) and symlinks are checked on every load.
- **Formatting, static checks, and tests**:
  - `gofmt -l .`: clean (zero unformatted files).
  - `go vet ./...`: passed.
  - `go test -count=1 ./...`: all 8 packages passed.
  - `go test -count=1 -race ./...`: all 8 packages passed with race detector enabled.

## 4. Next Step

Milestone 1 is complete and verified. Waiting for explicit authorization/instruction before starting **Milestone 2 — Root CA Manager**.
