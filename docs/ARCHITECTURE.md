# IntelliDiode PQC-PKI Architecture (Complete 3-Tier PKI)

## Architectural Principles

1. **Single Reusable Cryptographic & Certificate Engine**: One `KeyManager`, `KeyProvider`, `CSRManager`, `CSRValidator`, `CertificateProfile`, `CertificateRecord`, `SerialNumberManager`, `CertificateService`, `CertificateVerifier`, `AuditEvent`, and `internal/crypto/mldsa` registry serves all three PKI tiers.
2. **Strict Role Separation & Private Key Isolation**:
   - **Role A (`internal/ca/root`)**: Air-gapped offline Root CA. Generates its own key, creates self-signed Root certificate, validates & signs Intermediate CSRs. Never receives Intermediate or Leaf private keys.
   - **Role B (`internal/ca/intermediate`)**: Separate Intermediate CA (`MaxPathLen=0, MaxPathLenZero=true`). Generates its own key, requests signature from Root CA via CSR, validates Leaf CSRs against `EnrollmentPolicy` and `CertificateProfile`, and issues Leaf certificates. Never receives Root or Leaf private keys.
   - **Role C (`internal/ca/leaf`)**: Endpoint client/server/device. Generates its own key and CSR locally and installs issued certificates. Private keys remain strictly on the endpoint.
3. **Independent Subject vs. Issuer Algorithms**: `CertificateProfile.ValidateCompatibility` validates Subject Public Key Algorithm and Issuer Signature Algorithm separately, supporting homogeneous (`ML-DSA-65` throughout) and heterogeneous (`ML-DSA-65` Root → `ML-DSA-44` Intermediate → `ML-DSA-87` Leaf) hierarchies.

## System Architecture Diagram

```mermaid
flowchart TD
    CLI["cmd/pqc-pki (key, root, intermediate, leaf, certificate)"] --> Config["internal/config"]

    CLI --> RootMgr["internal/ca/root.Manager (Role A: Offline Root)"]
    CLI --> InterMgr["internal/ca/intermediate.Manager (Role B: Intermediate CA)"]
    CLI --> LeafMgr["internal/ca/leaf.Manager (Role C: Endpoint)"]

    RootMgr --> CSRVal["internal/certificate.CSRValidator + EnrollmentPolicy"]
    InterMgr --> CSRVal
    InterMgr --> CSRMgr["internal/certificate.CSRManager"]
    LeafMgr --> CSRMgr

    RootMgr --> CertSvc["internal/certificate.CertificateService"]
    InterMgr --> CertSvc

    RootMgr --> CertVer["internal/certificate.CertificateVerifier"]
    InterMgr --> CertVer
    LeafMgr --> CertVer
    CLI --> CertVer

    CertSvc --> SerialMgr["internal/certificate.SerialNumberManager"]
    CertSvc --> KM["internal/keystore.KeyManager"]
    CSRMgr --> KM

    CertSvc --> MLDSA["internal/crypto/mldsa"]
    CertVer --> MLDSA
    CSRVal --> MLDSA
    KM --> MLDSA

    KM --> KP["internal/keystore.KeyProvider"]
    KP --> FileProv["FileKeyProvider (DEV ONLY: PKCS#8/PKIX PEM)"]
    KP -. "Production Extension" .-> HSMProv["HSMKeyProvider (PKCS#11 Non-Exportable)"]

    SerialMgr --> SerialStore["FileSerialStore (DEV ONLY)"]
    SerialMgr -. "Production Extension" .-> DBSerial["Transactional DB SerialStore"]

    KM --> Audit["internal/audit (AuditEvent)"]
    CertSvc --> Audit
    CertVer --> Audit
    CSRMgr --> Audit
    CSRVal --> Audit
    SerialMgr --> Audit
    FileProv --> FS["internal/filesystem"]
    SerialStore --> FS
```

## Final Project Structure

```text
pqcpki/
├── go.mod
├── README.md
├── cmd/
│   └── pqc-pki/
│       ├── main.go
│       ├── root.go
│       ├── intermediate.go
│       ├── leaf.go
│       ├── certificate.go
│       └── main_test.go
├── internal/
│   ├── audit/
│   │   ├── audit.go
│   │   └── audit_test.go
│   ├── ca/
│   │   ├── root/
│   │   │   ├── manager.go
│   │   │   └── manager_test.go
│   │   ├── intermediate/
│   │   │   ├── manager.go
│   │   │   └── manager_test.go
│   │   └── leaf/
│   │       ├── manager.go
│   │       └── manager_test.go
│   ├── certificate/
│   │   ├── csr.go
│   │   ├── csr_test.go
│   │   ├── profile.go
│   │   ├── profile_test.go
│   │   ├── record.go
│   │   ├── serial.go
│   │   ├── serial_test.go
│   │   ├── service.go
│   │   ├── service_verifier_test.go
│   │   ├── storage.go
│   │   └── verifier.go
│   ├── config/
│   │   ├── config.go
│   │   └── config_test.go
│   ├── crypto/
│   │   └── mldsa/
│   │       ├── mldsa.go
│   │       └── mldsa_test.go
│   ├── errors/
│   │   ├── errors.go
│   │   └── errors_test.go
│   ├── filesystem/
│   │   ├── fs.go
│   │   └── fs_test.go
│   └── keystore/
│       ├── factory.go
│       ├── file_provider.go
│       ├── hsm_compat_test.go
│       ├── manager.go
│       ├── manager_test.go
│       └── provider.go
├── tests/
│   ├── milestone1_integration_test.go
│   ├── milestone2_integration_test.go
│   ├── milestone3_integration_test.go
│   └── milestone4_integration_test.go
└── docs/
    ├── ARCHITECTURE.md
    ├── CODE_REUSE_REGISTER.md
    ├── MILESTONE_1_REPORT.md
    ├── MILESTONE_2_REPORT.md
    ├── MILESTONE_3_REPORT.md
    ├── MILESTONE_4_REPORT.md
    ├── PRODUCTION_READINESS.md
    ├── ROOT_TRUST_AND_RECOVERY.md
    └── SECURITY_REVIEW.md
```
