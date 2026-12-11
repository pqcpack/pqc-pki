// Package config loads runtime configuration from environment variables
// and CLI overrides for IntelliDiode PQC-PKI.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	pqcmldsa "pqcpki/internal/crypto/mldsa"
	"pqcpki/internal/keystore"
)

const (
	EnvDataDir         = "PQC_PKI_DATA_DIR"
	EnvKeyDir          = "PQC_PKI_KEY_DIR"
	EnvRootDir         = "PQC_PKI_ROOT_DIR"
	EnvIntermediateDir = "PQC_PKI_INTERMEDIATE_DIR"
	EnvLeafDir         = "PQC_PKI_LEAF_DIR"
	EnvBackend         = "PQC_PKI_BACKEND"
	EnvAlgorithm       = "PQC_PKI_ALGORITHM"
	EnvAuditFile       = "PQC_PKI_AUDIT_FILE"

	// Operational profile: "development" (default) or "production".
	EnvProfile = "PQC_PKI_PROFILE"
	// Access-control policy directory (policy.json + used-approvals.jsonl).
	EnvAccessDir = "PQC_PKI_ACCESS_DIR"
	// Optional pin of the expected access-policy hash (set in root-owned
	// deployment configuration, not in the CA's writable data directory).
	EnvAccessPolicyPin = "PQC_PKI_ACCESS_POLICY_SHA256"

	// PKCS#11 HSM configuration (backend=hsm).
	EnvHSMModule  = "PQC_PKI_HSM_MODULE"
	EnvHSMToken   = "PQC_PKI_HSM_TOKEN"
	EnvHSMSlot    = "PQC_PKI_HSM_SLOT"
	EnvHSMPINFile = "PQC_PKI_HSM_PIN_FILE"

	// Shared SQL ledger (serials, revocations, approval nonces).
	EnvDBDriver  = "PQC_PKI_DB_DRIVER"
	EnvDBDSNFile = "PQC_PKI_DB_DSN_FILE"

	// Remote write-once audit sink, e.g. https://collector/ingest or s3://bucket/prefix.
	EnvAuditSink = "PQC_PKI_AUDIT_SINK"

	ProfileDevelopment = "development"
	ProfileProduction  = "production"

	DefaultDataDir = "./pki"
)

// Config defines common runtime settings shared across CLI commands and modules.
type Config struct {
	DataDir         string
	KeyDir          string
	RootDir         string
	IntermediateDir string
	LeafDir         string
	Backend         string
	Algorithm       pqcmldsa.Algorithm
	AuditFile       string

	Profile    string
	AccessDir  string
	PolicyPin  string
	HSMModule  string
	HSMToken   string
	HSMSlot    int
	HSMPINFile string
	DBDriver   string
	DBDSNFile  string
	AuditSink  string
}

// IsProduction reports whether the production profile is active.
func (c Config) IsProduction() bool { return c.Profile == ProfileProduction }

// ResolveAccessDir returns the access-policy directory.
func (c Config) ResolveAccessDir(override, dataDirOverride string) string {
	return resolveSubDir(override, dataDirOverride, "access", c.AccessDir)
}

// LoadFromEnv loads configuration defaults from environment variables.
func LoadFromEnv() (Config, error) {
	dataDir := strings.TrimSpace(os.Getenv(EnvDataDir))
	if dataDir == "" {
		dataDir = DefaultDataDir
	}

	keyDir := strings.TrimSpace(os.Getenv(EnvKeyDir))
	if keyDir == "" {
		keyDir = filepath.Join(dataDir, "keys")
	}

	rootDir := strings.TrimSpace(os.Getenv(EnvRootDir))
	if rootDir == "" {
		rootDir = filepath.Join(dataDir, "root")
	}

	intermediateDir := strings.TrimSpace(os.Getenv(EnvIntermediateDir))
	if intermediateDir == "" {
		intermediateDir = filepath.Join(dataDir, "intermediate")
	}

	leafDir := strings.TrimSpace(os.Getenv(EnvLeafDir))
	if leafDir == "" {
		leafDir = filepath.Join(dataDir, "leaf")
	}

	backend := strings.TrimSpace(strings.ToLower(os.Getenv(EnvBackend)))
	if backend == "" {
		backend = keystore.BackendFile
	}

	alg := pqcmldsa.DefaultAlgorithm
	if rawAlg := strings.TrimSpace(os.Getenv(EnvAlgorithm)); rawAlg != "" {
		parsed, err := pqcmldsa.ParseAlgorithm(rawAlg)
		if err != nil {
			return Config{}, err
		}
		alg = parsed
	}

	auditFile := strings.TrimSpace(os.Getenv(EnvAuditFile))
	if auditFile == "" {
		auditFile = filepath.Join(dataDir, "audit", "audit.jsonl")
	}

	profile := strings.ToLower(strings.TrimSpace(os.Getenv(EnvProfile)))
	switch profile {
	case "":
		profile = ProfileDevelopment
	case ProfileDevelopment, ProfileProduction:
	default:
		return Config{}, fmt.Errorf("%s must be %q or %q", EnvProfile, ProfileDevelopment, ProfileProduction)
	}
	accessDir := strings.TrimSpace(os.Getenv(EnvAccessDir))
	if accessDir == "" {
		accessDir = filepath.Join(dataDir, "access")
	}
	hsmSlot := -1
	if raw := strings.TrimSpace(os.Getenv(EnvHSMSlot)); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return Config{}, fmt.Errorf("%s must be a non-negative integer", EnvHSMSlot)
		}
		hsmSlot = n
	}

	return Config{
		Profile:         profile,
		AccessDir:       accessDir,
		PolicyPin:       normalizePolicyPin(os.Getenv(EnvAccessPolicyPin)),
		HSMModule:       strings.TrimSpace(os.Getenv(EnvHSMModule)),
		HSMToken:        strings.TrimSpace(os.Getenv(EnvHSMToken)),
		HSMSlot:         hsmSlot,
		HSMPINFile:      strings.TrimSpace(os.Getenv(EnvHSMPINFile)),
		DBDriver:        strings.TrimSpace(os.Getenv(EnvDBDriver)),
		DBDSNFile:       strings.TrimSpace(os.Getenv(EnvDBDSNFile)),
		AuditSink:       strings.TrimSpace(os.Getenv(EnvAuditSink)),
		DataDir:         dataDir,
		KeyDir:          keyDir,
		RootDir:         rootDir,
		IntermediateDir: intermediateDir,
		LeafDir:         leafDir,
		Backend:         backend,
		Algorithm:       alg,
		AuditFile:       auditFile,
	}, nil
}

// ResolveKeyDir returns the explicit KeyDir or derives <DataDir>/keys when DataDir changed.
func (c Config) ResolveKeyDir(keyDirOverride, dataDirOverride string) string {
	return resolveSubDir(keyDirOverride, dataDirOverride, "keys", c.KeyDir)
}

// ResolveRootDir returns the explicit RootDir or derives <DataDir>/root when DataDir changed.
func (c Config) ResolveRootDir(rootDirOverride, dataDirOverride string) string {
	return resolveSubDir(rootDirOverride, dataDirOverride, "root", c.RootDir)
}

// ResolveIntermediateDir returns the explicit IntermediateDir or derives <DataDir>/intermediate.
func (c Config) ResolveIntermediateDir(interDirOverride, dataDirOverride string) string {
	return resolveSubDir(interDirOverride, dataDirOverride, "intermediate", c.IntermediateDir)
}

// ResolveLeafDir returns the explicit LeafDir or derives <DataDir>/leaf.
func (c Config) ResolveLeafDir(leafDirOverride, dataDirOverride string) string {
	return resolveSubDir(leafDirOverride, dataDirOverride, "leaf", c.LeafDir)
}

func resolveSubDir(explicitOverride, dataDirOverride, subDir, fallback string) string {
	if strings.TrimSpace(explicitOverride) != "" {
		return explicitOverride
	}
	if strings.TrimSpace(dataDirOverride) != "" {
		return filepath.Join(dataDirOverride, subDir)
	}
	return fallback
}

// ResolveAuditFile returns the audit log path derived from overrides or config.
func (c Config) ResolveAuditFile(auditOverride, dataDirOverride string) string {
	if strings.TrimSpace(auditOverride) != "" {
		return auditOverride
	}
	if strings.TrimSpace(dataDirOverride) != "" {
		return filepath.Join(dataDirOverride, "audit", "audit.jsonl")
	}
	return c.AuditFile
}

// normalizePolicyPin accepts the access-policy hash with or without the
// "sha256:" prefix that `access init`/`access show` print, in any case.
func normalizePolicyPin(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return ""
	}
	return "sha256:" + strings.TrimPrefix(v, "sha256:")
}
