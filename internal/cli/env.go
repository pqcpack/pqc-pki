package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"pqcpki/internal/audit"
	"pqcpki/internal/authz"
	"pqcpki/internal/config"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/keystore"
	"pqcpki/internal/revocation"
	"pqcpki/internal/sqlstore"
)

// Resources (PKCS#11 sessions, SQL pools) opened by a command are closed when
// Run returns. CLI commands run one at a time per process.
var (
	closersMu sync.Mutex
	closers   []io.Closer
)

func registerCloser(c io.Closer) {
	closersMu.Lock()
	closers = append(closers, c)
	closersMu.Unlock()
}

func runClosers() {
	closersMu.Lock()
	list := closers
	closers = nil
	closersMu.Unlock()
	for i := len(list) - 1; i >= 0; i-- {
		_ = list[i].Close()
	}
}

// hsmOptionsFromConfig builds PKCS#11 options. The PIN is read from a private
// file (never from argv or the environment).
func hsmOptionsFromConfig(cfg config.Config) (*keystore.HSMOptions, error) {
	if cfg.HSMModule == "" {
		return nil, pkierrors.Wrap("hsm_config", pkierrors.ErrHSMUnavailable, fmt.Sprintf("%s is not set", config.EnvHSMModule))
	}
	if cfg.HSMToken == "" && cfg.HSMSlot < 0 {
		return nil, pkierrors.Wrap("hsm_config", pkierrors.ErrHSMUnavailable, fmt.Sprintf("set %s (preferred) or %s", config.EnvHSMToken, config.EnvHSMSlot))
	}
	if cfg.HSMPINFile == "" {
		return nil, pkierrors.Wrap("hsm_config", pkierrors.ErrHSMUnavailable, fmt.Sprintf("%s is not set", config.EnvHSMPINFile))
	}
	if err := filesystem.CheckPrivateFilePermissions(cfg.HSMPINFile); err != nil {
		return nil, err
	}
	pin, err := filesystem.ReadRegularFile(cfg.HSMPINFile, 256)
	if err != nil {
		return nil, err
	}
	end := len(pin)
	for end > 0 && (pin[end-1] == '\n' || pin[end-1] == '\r') {
		end--
	}
	out := make([]byte, end)
	copy(out, pin[:end])
	for i := range pin {
		pin[i] = 0
	}
	return &keystore.HSMOptions{ModulePath: cfg.HSMModule, TokenLabel: cfg.HSMToken, SlotID: cfg.HSMSlot, PIN: out}, nil
}

func openProvider(backend, baseDir string, cfg config.Config) (keystore.KeyProvider, error) {
	opts := keystore.ProviderOptions{Backend: backend, BaseDir: baseDir}
	if strings.EqualFold(backend, keystore.BackendHSM) {
		hsm, err := hsmOptionsFromConfig(cfg)
		if err != nil {
			return nil, err
		}
		opts.HSM = hsm
	}
	if cfg.IsProduction() && !strings.EqualFold(backend, keystore.BackendHSM) {
		return nil, pkierrors.Wrap("production_profile", pkierrors.ErrHSMUnavailable, "the production profile requires --backend hsm (file keys are development-only)")
	}
	provider, err := keystore.OpenKeyProvider(opts)
	if err != nil {
		return nil, err
	}
	if c, ok := provider.(io.Closer); ok {
		registerCloser(c)
	}
	return provider, nil
}

var (
	ledgerMu    sync.Mutex
	ledgerCache *sqlstore.DB
)

// openLedger opens the shared SQL ledger when configured (nil otherwise).
func openLedger(ctx context.Context, cfg config.Config) (*sqlstore.DB, error) {
	if cfg.DBDriver == "" {
		return nil, nil
	}
	ledgerMu.Lock()
	defer ledgerMu.Unlock()
	if ledgerCache != nil {
		return ledgerCache, nil
	}
	if cfg.DBDSNFile == "" {
		return nil, pkierrors.Wrap("open_ledger", pkierrors.ErrInvalidInput, fmt.Sprintf("%s requires %s", config.EnvDBDriver, config.EnvDBDSNFile))
	}
	dsn, err := sqlstore.ReadDSNFile(cfg.DBDSNFile)
	if err != nil {
		return nil, err
	}
	db, err := sqlstore.Open(ctx, cfg.DBDriver, dsn)
	if err != nil {
		return nil, err
	}
	ledgerCache = db
	registerCloser(closerFunc(func() error {
		ledgerMu.Lock()
		ledgerCache = nil
		ledgerMu.Unlock()
		return db.Close()
	}))
	return db, nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// sinkOptionsFromEnv reads audit-sink secrets/TLS file paths.
func sinkOptionsFromEnv() audit.SinkOptions {
	return audit.SinkOptions{
		BearerTokenFile:   strings.TrimSpace(os.Getenv("PQC_PKI_AUDIT_SINK_TOKEN_FILE")),
		CAFile:            strings.TrimSpace(os.Getenv("PQC_PKI_AUDIT_SINK_CA_FILE")),
		ClientCertFile:    strings.TrimSpace(os.Getenv("PQC_PKI_AUDIT_SINK_CLIENT_CERT")),
		ClientKeyFile:     strings.TrimSpace(os.Getenv("PQC_PKI_AUDIT_SINK_CLIENT_KEY")),
		S3CredentialsFile: strings.TrimSpace(os.Getenv("PQC_PKI_AUDIT_S3_CREDENTIALS_FILE")),
	}
}

// openForwarder returns the forwarder for the local audit log (nil when no sink).
func openForwarder(local *audit.FileLogger, cfg config.Config) (*audit.Forwarder, error) {
	if cfg.AuditSink == "" {
		return nil, nil
	}
	sink, err := audit.ParseSink(cfg.AuditSink, sinkOptionsFromEnv())
	if err != nil {
		return nil, err
	}
	return &audit.Forwarder{Local: local, Sink: sink}, nil
}

// approvalFlags are shared by every access-controlled command.
type approvalFlags struct {
	files       stringListFlag
	printDigest bool
}

func registerApprovalFlags(fs *flag.FlagSet) *approvalFlags {
	af := &approvalFlags{}
	fs.Var(&af.files, "approval", "Signed operator approval JSON file (repeatable; required when an access policy is installed)")
	fs.BoolVar(&af.printDigest, "print-approval-digest", false, "Print the approval subject digest for these exact parameters and exit")
	return af
}

func (af *approvalFlags) load() ([]*authz.Approval, error) {
	var out []*authz.Approval
	for _, p := range af.files {
		data, err := readRegularCLIFile(p)
		if err != nil {
			return nil, fmt.Errorf("failed to read --approval %q: %w", p, err)
		}
		a, err := authz.ParseApproval(data)
		if err != nil {
			return nil, fmt.Errorf("invalid --approval %q: %w", p, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// emitDigest prints the digest for --print-approval-digest.
func emitDigest(stdout io.Writer, action authz.Action, digest string) int {
	fmt.Fprintf(stdout, "action=%s\ndigest=%s\n", action, digest)
	return 0
}

// gatedCA is implemented by the Root and Intermediate managers.
type gatedCA interface {
	SetAccessGate(authz.Gate)
	HasAccessGate() bool
	SetRevocationStore(revocation.Store)
}

// govern attaches the access policy and the shared ledger's revocation store,
// and enforces the production profile.
func govern(ctx context.Context, mgr gatedCA, cf *commonFlags, cfg config.Config, online bool, ledger *sqlstore.DB) error {
	var nonces authz.NonceStore
	if ledger != nil {
		nonces = ledger.NonceStore()
		mgr.SetRevocationStore(ledger.RevocationStore())
	}
	gate, err := openGate(cfg, cf, nonces)
	if err != nil {
		return err
	}
	if gate != nil {
		mgr.SetAccessGate(gate)
	}
	if !cfg.IsProduction() {
		return nil
	}
	var missing []string
	if gate == nil {
		missing = append(missing, "an access policy (pqc-pki access init)")
	}
	if online && ledger == nil {
		missing = append(missing, fmt.Sprintf("a shared SQL ledger (%s/%s)", config.EnvDBDriver, config.EnvDBDSNFile))
	}
	if online && cfg.AuditSink == "" {
		missing = append(missing, fmt.Sprintf("a remote write-once audit sink (%s)", config.EnvAuditSink))
	}
	if len(missing) > 0 {
		return pkierrors.Wrap("production_profile", pkierrors.ErrAccessDenied, "production profile requires "+strings.Join(missing, ", "))
	}
	_ = ctx
	return nil
}

func errorExit(stderr io.Writer, err error) int {
	var redacted string
	if err != nil {
		redacted = pkierrors.RedactSensitive(err.Error())
	}
	fmt.Fprintf(stderr, "error: %s\n", redacted)
	if errors.Is(err, pkierrors.ErrAccessDenied) {
		return 3
	}
	return 1
}

// openGate loads the access policy and, when PQC_PKI_ACCESS_POLICY_SHA256 is
// set, refuses a policy whose hash differs from the pin. A pin that is set
// while no policy is installed is also an error (fail closed).
func openGate(cfg config.Config, cf *commonFlags, nonces authz.NonceStore) (*authz.Authorizer, error) {
	gate, err := authz.OpenGateWithNonces(cfg.ResolveAccessDir(cf.accessDir, cf.dataDir), nonces)
	if err != nil {
		return nil, err
	}
	if cfg.PolicyPin == "" {
		return gate, nil
	}
	if gate == nil {
		return nil, pkierrors.Wrap("access_policy_pin", pkierrors.ErrAccessDenied, fmt.Sprintf("%s is set but no access policy is installed", config.EnvAccessPolicyPin))
	}
	if got := gate.Policy().Hash(); got != cfg.PolicyPin {
		return nil, pkierrors.Wrap("access_policy_pin", pkierrors.ErrAccessDenied,
			fmt.Sprintf("installed access policy hash %s does not match %s", got, config.EnvAccessPolicyPin))
	}
	return gate, nil
}
