// Package cli implements the pqc-pki command-line interface. It lives in an
// importable package so that alternative binaries (for example a production
// build that links a PostgreSQL database/sql driver) can reuse every command
// while the default cmd/pqc-pki binary stays standard-library only.
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"pqcpki/internal/audit"
	"pqcpki/internal/authz"
	"pqcpki/internal/config"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/keystore"
)

// Run executes the CLI with args (excluding the program name) and returns the
// process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr)
}

func run(args []string, stdout, stderr io.Writer) int {
	defer runClosers()
	return dispatch(args, stdout, stderr)
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printRootUsage(stdout)
		return 0
	}

	switch args[0] {
	case "key":
		return runKeyCommand(args[1:], stdout, stderr)
	case "root":
		return runRootCommand(args[1:], stdout, stderr)
	case "intermediate":
		return runIntermediateCommand(args[1:], stdout, stderr)
	case "leaf":
		return runLeafCommand(args[1:], stdout, stderr)
	case "certificate":
		return runCertificateCommand(args[1:], stdout, stderr)
	case "operator":
		return runOperatorCommand(args[1:], stdout, stderr)
	case "access":
		return runAccessCommand(args[1:], stdout, stderr)
	case "audit":
		return runAuditCommand(args[1:], stdout, stderr)
	case "web", "ui":
		return runWebCommand(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", args[0])
		printRootUsage(stderr)
		return 2
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, "IntelliDiode PQC-PKI CLI (Milestones 1-4: Full Three-Tier PQC-PKI)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  pqc-pki key <subcommand> [flags]")
	fmt.Fprintln(w, "  pqc-pki root <subcommand> [flags]")
	fmt.Fprintln(w, "  pqc-pki intermediate <subcommand> [flags]")
	fmt.Fprintln(w, "  pqc-pki leaf <subcommand> [flags]")
	fmt.Fprintln(w, "  pqc-pki certificate <subcommand> [flags]")
	fmt.Fprintln(w, "  pqc-pki operator <keygen|approve> [flags]")
	fmt.Fprintln(w, "  pqc-pki access <init|show|update|digest> [flags]")
	fmt.Fprintln(w, "  pqc-pki audit <verify|forward|status|verify-remote> [flags]")
	fmt.Fprintln(w, "  pqc-pki web [--listen 127.0.0.1:8090] [--dir ./pki] [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Key Subcommands:")
	fmt.Fprintln(w, "  generate       Generate a new ML-DSA key pair")
	fmt.Fprintln(w, "  inspect        Inspect key metadata and public key without exposing private keys")
	fmt.Fprintln(w, "  export-public  Export PKIX public key PEM")
	fmt.Fprintln(w, "  verify         Verify key pair integrity, signing, and tamper rejection")
	fmt.Fprintln(w, "  rotate         Rotate an active key to a new key ID")
	fmt.Fprintln(w, "  list           List managed key metadata records")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Root CA Subcommands:")
	fmt.Fprintln(w, "  init               Generate Root CA key and self-signed X.509 v3 certificate")
	fmt.Fprintln(w, "  sign-intermediate  Validate and sign an Intermediate CA CSR offline")
	fmt.Fprintln(w, "  inspect            Inspect Root CA certificate and metadata")
	fmt.Fprintln(w, "  verify             Validate Root CA self-signature, constraints, and key correspondence")
	fmt.Fprintln(w, "  export             Export Root CA certificate PEM")
	fmt.Fprintln(w, "  revoke             Revoke an Intermediate CA certificate issued by the Root")
	fmt.Fprintln(w, "  crl                Sign and publish the Root CRL")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Intermediate CA Subcommands:")
	fmt.Fprintln(w, "  init                Generate an independent Intermediate CA ML-DSA key pair")
	fmt.Fprintln(w, "  create-csr          Generate an ML-DSA-signed Intermediate CA CSR")
	fmt.Fprintln(w, "  import-certificate  Validate and install the Root-signed Intermediate certificate")
	fmt.Fprintln(w, "  inspect             Inspect Intermediate CA key, CSR, and certificate")
	fmt.Fprintln(w, "  verify              Validate Root -> Intermediate chain against an explicit Root certificate")
	fmt.Fprintln(w, "  revoke              Revoke a Leaf certificate issued by this Intermediate")
	fmt.Fprintln(w, "  crl                 Sign and publish the Intermediate CRL")
	fmt.Fprintln(w, "  ocsp-serve          Run the RFC 6960 OCSP responder (signs with the Intermediate key)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Leaf Subcommands:")
	fmt.Fprintln(w, "  create-csr  Generate endpoint-local Leaf ML-DSA key pair and CSR")
	fmt.Fprintln(w, "  issue       Validate Leaf CSR and issue Leaf certificate via Intermediate CA")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Certificate Subcommands:")
	fmt.Fprintln(w, "  inspect       Inspect X.509 certificate details without private keys")
	fmt.Fprintln(w, "  verify        Verify complete Root -> Intermediate -> Leaf certificate chain")
	fmt.Fprintln(w, "  export-chain  Build Leaf + Intermediate certificate chain bundle PEM")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Environment: PQC_PKI_PROFILE=production enforces HSM keys, an access policy, a shared")
	fmt.Fprintln(w, "SQL ledger and a remote audit sink for online CAs. See docs/OPERATIONS.md.")
}

func runKeyCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printRootUsage(stdout)
		return 0
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid configuration: %v\n", err)
		return 1
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "generate":
		return cmdKeyGenerate(subArgs, cfg, stdout, stderr)
	case "inspect":
		return cmdKeyInspect(subArgs, cfg, stdout, stderr)
	case "export-public":
		return cmdKeyExportPublic(subArgs, cfg, stdout, stderr)
	case "verify":
		return cmdKeyVerify(subArgs, cfg, stdout, stderr)
	case "rotate":
		return cmdKeyRotate(subArgs, cfg, stdout, stderr)
	case "list":
		return cmdKeyList(subArgs, cfg, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown key subcommand %q\n\n", subcmd)
		printRootUsage(stderr)
		return 2
	}
}

type commonFlags struct {
	dataDir   string
	keyDir    string
	backend   string
	auditFile string
	accessDir string
	jsonOut   bool
}

func registerCommonFlags(fs *flag.FlagSet, cfg config.Config) *commonFlags {
	cf := &commonFlags{}
	fs.StringVar(&cf.dataDir, "dir", "", fmt.Sprintf("Base PKI data directory (default %q or %s)", cfg.DataDir, config.EnvDataDir))
	fs.StringVar(&cf.keyDir, "key-dir", "", fmt.Sprintf("Key storage directory override (default %q or %s)", cfg.KeyDir, config.EnvKeyDir))
	fs.StringVar(&cf.backend, "backend", cfg.Backend, "Key storage backend (file|hsm; file is DEVELOPMENT ONLY)")
	fs.StringVar(&cf.auditFile, "audit-file", "", fmt.Sprintf("Audit JSONL output path (default %q or %s)", cfg.AuditFile, config.EnvAuditFile))
	fs.StringVar(&cf.accessDir, "access-dir", "", fmt.Sprintf("Access-control policy directory (default %q or %s)", cfg.AccessDir, config.EnvAccessDir))
	fs.BoolVar(&cf.jsonOut, "json", false, "Format command output as JSON")
	return cf
}

func openAuditor(cf *commonFlags, cfg config.Config) (audit.Logger, error) {
	auditPath := cfg.ResolveAuditFile(cf.auditFile, cf.dataDir)
	if strings.TrimSpace(auditPath) == "" {
		return audit.NopLogger{}, nil
	}
	auditDir := filepath.Dir(auditPath)
	if err := filesystem.EnsureDir(auditDir, filesystem.PrivateDirPerm, false); err != nil {
		return nil, err
	}
	local, err := audit.NewFileLogger(auditPath)
	if err != nil {
		return nil, err
	}
	fwd, err := openForwarder(local, cfg)
	if err != nil {
		return nil, err
	}
	if fwd == nil {
		return local, nil
	}
	return &audit.ForwardingLogger{
		Forwarder: fwd,
		Strict:    cfg.IsProduction(),
		OnError: func(err error) {
			fmt.Fprintf(os.Stderr, "WARNING: audit forwarding to %s failed (record kept locally; run 'pqc-pki audit forward'): %v\n", fwd.Sink.Name(), err)
		},
	}, nil
}

func warnDevBackend(stderr io.Writer, isDevOnly bool) {
	if isDevOnly {
		fmt.Fprintln(stderr, "WARNING: Using DEVELOPMENT-ONLY file key backend (PKCS#8 PEM is NOT encrypted). Use an HSM backend for production.")
	}
}

func openKeyManager(cf *commonFlags, cfg config.Config, stderr io.Writer) (*keystore.KeyManager, error) {
	resolvedKeyDir := cfg.ResolveKeyDir(cf.keyDir, cf.dataDir)
	km, _, err := openKeyManagerAtDir(resolvedKeyDir, cf, cfg, stderr)
	return km, err
}

func openKeyManagerAtDir(baseDir string, cf *commonFlags, cfg config.Config, stderr io.Writer) (*keystore.KeyManager, audit.Logger, error) {
	provider, err := openProvider(cf.backend, baseDir, cfg)
	if err != nil {
		return nil, nil, err
	}

	warnDevBackend(stderr, provider.IsDevelopmentOnly())

	auditor, err := openAuditor(cf, cfg)
	if err != nil {
		return nil, nil, err
	}

	km, err := keystore.NewKeyManager(provider, auditor)
	if err != nil {
		return nil, nil, err
	}
	return km, auditor, nil
}

func cmdKeyGenerate(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("key generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)
	var id, algRaw, role string
	fs.StringVar(&id, "id", "", "Unique key identifier (required)")
	fs.StringVar(&algRaw, "algorithm", string(cfg.Algorithm), "ML-DSA algorithm (ML-DSA-44|ML-DSA-65|ML-DSA-87)")
	fs.StringVar(&role, "role", "", "Optional intended role tag (e.g., root, intermediate, leaf)")
	af := registerApprovalFlags(fs)

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(id) == "" {
		fmt.Fprintln(stderr, "error: --id is required")
		return 2
	}
	alg, err := pqcmldsa.ParseAlgorithm(algRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	digest, err := authz.KeyDigest(authz.ActionKeyGenerate, id, string(alg), role)
	if err != nil {
		return errorExit(stderr, err)
	}
	if af.printDigest {
		return emitDigest(stdout, authz.ActionKeyGenerate, digest)
	}
	if err := enforceKeyAction(cf, cfg, af, authz.ActionKeyGenerate, digest); err != nil {
		return errorExit(stderr, err)
	}

	km, err := openKeyManager(cf, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	res, err := km.GenerateKey(context.Background(), keystore.KeyGenerationRequest{
		KeyID:     id,
		Algorithm: alg,
		Role:      role,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, res)
	}

	fmt.Fprintf(stdout, "Generated ML-DSA Key Pair\n")
	fmt.Fprintf(stdout, "  Key ID:                %s\n", res.Metadata.KeyID)
	fmt.Fprintf(stdout, "  Algorithm:             %s\n", res.Metadata.Algorithm)
	fmt.Fprintf(stdout, "  Fingerprint (SHA-256): %s\n", res.Metadata.PublicKeyFingerprint)
	fmt.Fprintf(stdout, "  Storage Backend:       %s (%s)\n", res.Metadata.StorageBackend, res.Metadata.StorageSecurityLevel)
	fmt.Fprintf(stdout, "  Status:                %s\n", res.Metadata.Status)
	fmt.Fprintf(stdout, "  Created At (UTC):      %s\n", res.Metadata.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"))
	return 0
}

func cmdKeyInspect(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("key inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)
	var id string
	fs.StringVar(&id, "id", "", "Key identifier (required)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(id) == "" {
		fmt.Fprintln(stderr, "error: --id is required")
		return 2
	}

	km, err := openKeyManager(cf, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	insp, err := km.InspectKey(context.Background(), km.ReferenceFor(id))
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, insp)
	}

	fmt.Fprintf(stdout, "Key Inspection\n")
	fmt.Fprintf(stdout, "  Key ID:                %s\n", insp.Metadata.KeyID)
	fmt.Fprintf(stdout, "  Algorithm:             %s\n", insp.Metadata.Algorithm)
	fmt.Fprintf(stdout, "  Status:                %s\n", insp.Metadata.Status)
	fmt.Fprintf(stdout, "  Fingerprint (SHA-256): %s\n", insp.Metadata.PublicKeyFingerprint)
	fmt.Fprintf(stdout, "  Storage Backend:       %s (%s)\n", insp.Metadata.StorageBackend, insp.Metadata.StorageSecurityLevel)
	fmt.Fprintf(stdout, "  Development Only:      %t\n", insp.DevelopmentOnly)
	fmt.Fprintf(stdout, "  Created At (UTC):      %s\n", insp.Metadata.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"))
	if insp.Metadata.SupersededBy != "" {
		fmt.Fprintf(stdout, "  Superseded By:         %s\n", insp.Metadata.SupersededBy)
	}
	fmt.Fprintf(stdout, "\n%s", insp.PublicKeyPEM)
	return 0
}

func cmdKeyExportPublic(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("key export-public", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)
	var id, outPath string
	var force bool
	fs.StringVar(&id, "id", "", "Key identifier (required)")
	fs.StringVar(&outPath, "out", "", "Optional output file path for PKIX public key PEM")
	fs.BoolVar(&force, "force", false, "Overwrite --out target if it already exists")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(id) == "" {
		fmt.Fprintln(stderr, "error: --id is required")
		return 2
	}

	km, err := openKeyManager(cf, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	pubPEM, meta, err := km.ExportPublicKeyPEM(context.Background(), km.ReferenceFor(id))
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if strings.TrimSpace(outPath) != "" {
		safeOut, err := writeExportFile(outPath, pubPEM, force)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to write public key: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Exported public key for %s (%s) to %s\n", meta.KeyID, meta.Algorithm, safeOut)
		return 0
	}

	_, _ = stdout.Write(pubPEM)
	return 0
}

func writeExportFile(outPath string, data []byte, force bool) (string, error) {
	return writeExportFileWithPerm(outPath, data, filesystem.PublicFilePerm, force)
}

func writeExportFileWithPerm(outPath string, data []byte, perm os.FileMode, force bool) (string, error) {
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return "", fmt.Errorf("invalid output path: %w", err)
	}
	safeOut, err := filesystem.ResolveSafePath(filepath.Dir(absOut), filepath.Base(absOut))
	if err != nil {
		return "", err
	}
	if err := filesystem.EnsureDir(filepath.Dir(safeOut), filesystem.PublicDirPerm, false); err != nil {
		return "", err
	}
	if err := filesystem.WriteFileAtomic(safeOut, data, perm, force); err != nil {
		return "", err
	}
	return safeOut, nil
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

func resolveAuthorizedBy(explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	if envUser := strings.TrimSpace(os.Getenv("USER")); envUser != "" {
		return envUser
	}
	return "local-operator"
}

func parseAlgorithmList(raw string) ([]pqcmldsa.Algorithm, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []pqcmldsa.Algorithm
	for _, item := range strings.Split(raw, ",") {
		alg, err := pqcmldsa.ParseAlgorithm(item)
		if err != nil {
			return nil, err
		}
		out = append(out, alg)
	}
	return out, nil
}

func readRegularCLIFile(path string) ([]byte, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("invalid file path: %w", err)
	}
	safePath, err := filesystem.ResolveSafePath(filepath.Dir(absPath), filepath.Base(absPath))
	if err != nil {
		return nil, err
	}
	return filesystem.ReadRegularFile(safePath, filesystem.MaxKeyFileBytes)
}

func cmdKeyVerify(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("key verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)
	var id, message string
	fs.StringVar(&id, "id", "", "Key identifier (required)")
	fs.StringVar(&message, "message", "", "Optional test message to sign and verify")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(id) == "" {
		fmt.Fprintln(stderr, "error: --id is required")
		return 2
	}

	km, err := openKeyManager(cf, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	var probe []byte
	if message != "" {
		probe = []byte(message)
	}
	res, err := km.VerifyKey(context.Background(), km.ReferenceFor(id), probe)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, res)
	}

	fmt.Fprintf(stdout, "Key Verification PASSED\n")
	fmt.Fprintf(stdout, "  Key ID:                %s\n", res.KeyID)
	fmt.Fprintf(stdout, "  Algorithm:             %s\n", res.Algorithm)
	fmt.Fprintf(stdout, "  Fingerprint (SHA-256): %s\n", res.PublicKeyFingerprint)
	fmt.Fprintf(stdout, "  Key Pair Matched:      %t\n", res.KeyPairMatched)
	fmt.Fprintf(stdout, "  Signature Verified:    %t\n", res.SignatureVerified)
	fmt.Fprintf(stdout, "  Tamper Rejected:       %t\n", res.TamperRejected)
	return 0
}

func cmdKeyRotate(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("key rotate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)
	var id, newID, algRaw, role string
	fs.StringVar(&id, "id", "", "Existing active key identifier (required)")
	fs.StringVar(&newID, "new-id", "", "New replacement key identifier (optional; auto-generated if omitted)")
	fs.StringVar(&algRaw, "algorithm", "", "Optional ML-DSA algorithm for replacement key (defaults to existing key algorithm)")
	fs.StringVar(&role, "role", "", "Optional role tag for replacement key")
	af := registerApprovalFlags(fs)

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(id) == "" {
		fmt.Fprintln(stderr, "error: --id is required")
		return 2
	}

	var alg pqcmldsa.Algorithm
	if strings.TrimSpace(algRaw) != "" {
		parsed, err := pqcmldsa.ParseAlgorithm(algRaw)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		alg = parsed
	}
	digest, err := authz.KeyDigest(authz.ActionKeyRotate, id+"->"+newID, string(alg), role)
	if err != nil {
		return errorExit(stderr, err)
	}
	if af.printDigest {
		return emitDigest(stdout, authz.ActionKeyRotate, digest)
	}
	if err := enforceKeyAction(cf, cfg, af, authz.ActionKeyRotate, digest); err != nil {
		return errorExit(stderr, err)
	}

	km, err := openKeyManager(cf, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	res, err := km.RotateKey(context.Background(), km.ReferenceFor(id), keystore.KeyGenerationRequest{
		KeyID:     newID,
		Algorithm: alg,
		Role:      role,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, res)
	}

	fmt.Fprintf(stdout, "Key Rotation Completed\n")
	fmt.Fprintf(stdout, "  Superseded Key ID:     %s (status: rotated)\n", id)
	fmt.Fprintf(stdout, "  New Active Key ID:     %s\n", res.Metadata.KeyID)
	fmt.Fprintf(stdout, "  Algorithm:             %s\n", res.Metadata.Algorithm)
	fmt.Fprintf(stdout, "  Fingerprint (SHA-256): %s\n", res.Metadata.PublicKeyFingerprint)
	return 0
}

func cmdKeyList(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("key list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)

	if err := fs.Parse(args); err != nil {
		return 2
	}

	km, err := openKeyManager(cf, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	keys, err := km.ListKeys(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, keys)
	}

	if len(keys) == 0 {
		fmt.Fprintln(stdout, "No managed keys found.")
		return 0
	}
	for _, k := range keys {
		fmt.Fprintf(stdout, "%-24s  %-9s  %-8s  %s\n", k.KeyID, k.Algorithm, k.Status, k.PublicKeyFingerprint)
	}
	return 0
}

func writeJSON(stdout, stderr io.Writer, value any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		fmt.Fprintf(stderr, "error: failed to encode JSON output: %v\n", err)
		return 1
	}
	return 0
}

// enforceKeyAction applies the access policy to generic key commands. The
// gate decision is recorded in the audit log by the KeyManager's own events
// plus an explicit authorization event here.
func enforceKeyAction(cf *commonFlags, cfg config.Config, af *approvalFlags, action authz.Action, digest string) error {
	ctx := context.Background()
	ledger, err := openLedger(ctx, cfg)
	if err != nil {
		return err
	}
	var nonces authz.NonceStore
	if ledger != nil {
		nonces = ledger.NonceStore()
	}
	gate, err := openGate(cfg, cf, nonces)
	if err != nil {
		return err
	}
	if gate == nil {
		if cfg.IsProduction() {
			return pkierrors.Wrap("production_profile", pkierrors.ErrAccessDenied, "production profile requires an access policy")
		}
		if len(af.files) > 0 {
			return pkierrors.Wrap("authorize", pkierrors.ErrAccessDenied, "approvals were supplied but no access policy is installed")
		}
		return nil
	}
	approvals, err := af.load()
	if err != nil {
		return err
	}
	auditor, err := openAuditor(cf, cfg)
	if err != nil {
		return err
	}
	actor, decision, err := authz.Enforce(ctx, gate, action, digest, approvals, "")
	outcome, reason := audit.OutcomeSuccess, ""
	if err != nil {
		outcome, reason = audit.OutcomeDenied, err.Error()
	}
	if logErr := auditor.Log(ctx, audit.NewEvent(string(action), actor, "", "authorization", digest, cf.backend, "", outcome, reason, authz.DecisionMeta(decision, digest))); logErr != nil && err == nil {
		err = logErr
	}
	return err
}
