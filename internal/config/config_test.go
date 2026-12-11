package config_test

import (
	"path/filepath"
	"testing"

	"pqcpki/internal/config"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	"pqcpki/internal/keystore"
)

func TestLoadFromEnvDefaultsAndOverrides(t *testing.T) {
	t.Setenv(config.EnvDataDir, "")
	t.Setenv(config.EnvKeyDir, "")
	t.Setenv(config.EnvBackend, "")
	t.Setenv(config.EnvAlgorithm, "")
	t.Setenv(config.EnvAuditFile, "")

	cfg, err := config.LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv defaults failed: %v", err)
	}
	if cfg.DataDir != config.DefaultDataDir {
		t.Fatalf("expected default DataDir %q, got %q", config.DefaultDataDir, cfg.DataDir)
	}
	if cfg.Backend != keystore.BackendFile {
		t.Fatalf("expected default Backend %q, got %q", keystore.BackendFile, cfg.Backend)
	}
	if cfg.Algorithm != pqcmldsa.DefaultAlgorithm {
		t.Fatalf("expected default Algorithm %q, got %q", pqcmldsa.DefaultAlgorithm, cfg.Algorithm)
	}

	customBase := filepath.Join(t.TempDir(), "pki-custom")
	t.Setenv(config.EnvDataDir, customBase)
	t.Setenv(config.EnvBackend, "HSM")
	t.Setenv(config.EnvAlgorithm, "ml-dsa-87")

	cfg, err = config.LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv overrides failed: %v", err)
	}
	if cfg.KeyDir != filepath.Join(customBase, "keys") {
		t.Fatalf("unexpected derived KeyDir: %s", cfg.KeyDir)
	}
	if cfg.AuditFile != filepath.Join(customBase, "audit", "audit.jsonl") {
		t.Fatalf("unexpected derived AuditFile: %s", cfg.AuditFile)
	}
	if cfg.Backend != keystore.BackendHSM {
		t.Fatalf("expected normalized Backend %q, got %q", keystore.BackendHSM, cfg.Backend)
	}
	if cfg.Algorithm != pqcmldsa.MLDSA87 {
		t.Fatalf("expected ML-DSA-87, got %q", cfg.Algorithm)
	}

	if got := cfg.ResolveKeyDir("", "/var/lib/pqcpki"); got != "/var/lib/pqcpki/keys" {
		t.Fatalf("ResolveKeyDir mismatch: %q", got)
	}
	if got := cfg.ResolveKeyDir("/explicit/keys", "/var/lib/pqcpki"); got != "/explicit/keys" {
		t.Fatalf("ResolveKeyDir explicit override mismatch: %q", got)
	}
	if got := cfg.ResolveRootDir("", "/var/lib/pqcpki"); got != "/var/lib/pqcpki/root" {
		t.Fatalf("ResolveRootDir mismatch: %q", got)
	}
	if got := cfg.ResolveIntermediateDir("", "/var/lib/pqcpki"); got != "/var/lib/pqcpki/intermediate" {
		t.Fatalf("ResolveIntermediateDir mismatch: %q", got)
	}
	if got := cfg.ResolveLeafDir("", "/var/lib/pqcpki"); got != "/var/lib/pqcpki/leaf" {
		t.Fatalf("ResolveLeafDir mismatch: %q", got)
	}

	t.Setenv(config.EnvAlgorithm, "UNKNOWN-ALG")
	if _, err := config.LoadFromEnv(); err == nil {
		t.Fatalf("expected error for invalid PQC_PKI_ALGORITHM")
	}
}
