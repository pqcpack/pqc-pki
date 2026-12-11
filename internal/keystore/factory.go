package keystore

import (
	"fmt"
	"path/filepath"
	"strings"

	"pqcpki/internal/audit"
	pkierrors "pqcpki/internal/errors"
)

// ProviderOptions configures instantiation of a KeyProvider backend.
type ProviderOptions struct {
	Backend string
	BaseDir string
	// HSM configures the PKCS#11 backend; required when Backend is BackendHSM.
	HSM *HSMOptions
}

// OpenKeyProvider instantiates the requested KeyProvider.
//
// Security requirement: Selecting BackendHSM fails closed when no HSM provider
// is configured and never automatically falls back to unencrypted file storage.
func OpenKeyProvider(opts ProviderOptions) (KeyProvider, error) {
	backend := strings.TrimSpace(strings.ToLower(opts.Backend))
	if backend == "" {
		backend = BackendFile
	}
	switch backend {
	case BackendFile:
		return NewFileKeyProvider(opts.BaseDir)
	case BackendHSM:
		if opts.HSM == nil || strings.TrimSpace(opts.HSM.ModulePath) == "" {
			return nil, pkierrors.Wrap(
				"open_key_provider",
				pkierrors.ErrHSMUnavailable,
				"HSM PKCS#11 provider is not configured; refusing to fall back to development file storage",
			)
		}
		return NewHSMKeyProvider(opts.BaseDir, *opts.HSM)
	default:
		return nil, pkierrors.Wrap("open_key_provider", pkierrors.ErrInvalidInput, fmt.Sprintf("unknown key provider backend %q", opts.Backend))
	}
}

// OpenKeyManager resolves baseDir, opens the requested KeyProvider (failing
// closed for unconfigured HSM backends), and returns both the KeyManager and
// underlying KeyProvider for reuse across Root CA, Intermediate CA, Leaf, and CLI.
func OpenKeyManager(baseDir, backend string, auditor audit.Logger) (*KeyManager, KeyProvider, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, nil, pkierrors.Wrap("open_key_manager", pkierrors.ErrInvalidInput, "storage directory must not be empty")
	}
	absDir, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, nil, pkierrors.Wrap("open_key_manager", err, "failed to resolve storage directory")
	}
	provider, err := OpenKeyProvider(ProviderOptions{
		Backend: backend,
		BaseDir: absDir,
	})
	if err != nil {
		return nil, nil, err
	}
	km, err := NewKeyManager(provider, auditor)
	if err != nil {
		return nil, nil, err
	}
	return km, provider, nil
}
