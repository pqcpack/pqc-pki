package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pqcpki/internal/audit"
	"pqcpki/internal/authz"
	"pqcpki/internal/config"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

func loadConfigOrExit(stderr io.Writer) (config.Config, bool) {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid configuration: %v\n", err)
		return cfg, false
	}
	return cfg, true
}

// ---------------- operator ----------------

func runOperatorCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: pqc-pki operator keygen|approve [flags]")
		return 0
	}
	switch args[0] {
	case "keygen":
		return cmdOperatorKeygen(args[1:], stdout, stderr)
	case "approve":
		return cmdOperatorApprove(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "error: unknown operator subcommand %q\n", args[0])
	return 2
}

func cmdOperatorKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("operator keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var id, algRaw, keyOut, pubOut string
	fs.StringVar(&id, "id", "", "Operator identifier (required)")
	fs.StringVar(&algRaw, "algorithm", string(pqcmldsa.MLDSA65), "ML-DSA algorithm for the operator approval key")
	fs.StringVar(&keyOut, "key-out", "", "Private key output path (written 0600; keep on removable encrypted media) (required)")
	fs.StringVar(&pubOut, "pub-out", "", "Public key output path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if filesystem.ValidateIdentifier(id) != nil || keyOut == "" || pubOut == "" {
		fmt.Fprintln(stderr, "error: --id (a safe identifier), --key-out and --pub-out are required")
		return 2
	}
	alg, err := pqcmldsa.ParseAlgorithm(algRaw)
	if err != nil {
		return errorExit(stderr, err)
	}
	kp, err := pqcmldsa.GenerateKey(alg)
	if err != nil {
		return errorExit(stderr, err)
	}
	privPEM, err := pqcmldsa.MarshalPrivateKeyPKCS8PEM(kp.PrivateKey)
	if err != nil {
		return errorExit(stderr, err)
	}
	pubPEM, err := pqcmldsa.MarshalPublicKeyPKIXPEM(kp.PublicKey)
	if err != nil {
		return errorExit(stderr, err)
	}
	if _, err := writeExportFileWithPerm(keyOut, privPEM, filesystem.PrivateFilePerm, false); err != nil {
		return errorExit(stderr, err)
	}
	if _, err := writeExportFile(pubOut, pubPEM, false); err != nil {
		return errorExit(stderr, err)
	}
	fmt.Fprintln(stderr, "WARNING: the operator approval key is an unencrypted PKCS#8 file. Keep it on encrypted removable media or a smartcard; never on the CA host.")
	fmt.Fprintf(stdout, "Operator key generated\n  Operator:    %s\n  Algorithm:   %s\n  Fingerprint: %s\n", id, alg, kp.PublicKeyFingerprint)
	return 0
}

func cmdOperatorApprove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("operator approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var id, keyPath, actionRaw, digest, ttlRaw, out string
	fs.StringVar(&id, "id", "", "Approving operator identifier (required)")
	fs.StringVar(&keyPath, "key", "", "Operator private key PEM (required)")
	fs.StringVar(&actionRaw, "action", "", "Action being approved, e.g. root.sign-intermediate (required)")
	fs.StringVar(&digest, "digest", "", "Approval subject digest printed by --print-approval-digest (required)")
	fs.StringVar(&ttlRaw, "ttl", "30m", "Approval lifetime (max per policy, at most 168h)")
	fs.StringVar(&out, "out", "", "Approval JSON output path (default stdout)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if id == "" || keyPath == "" || actionRaw == "" || digest == "" {
		fmt.Fprintln(stderr, "error: --id, --key, --action and --digest are required")
		return 2
	}
	action, err := authz.ParseAction(actionRaw)
	if err != nil {
		return errorExit(stderr, err)
	}
	ttl, err := authz.ApprovalTTL(ttlRaw)
	if err != nil {
		return errorExit(stderr, err)
	}
	absKey, err := filepath.Abs(keyPath)
	if err != nil {
		return errorExit(stderr, err)
	}
	if err := filesystem.CheckPrivateFilePermissions(absKey); err != nil {
		return errorExit(stderr, err)
	}
	keyPEM, err := readRegularCLIFile(absKey)
	if err != nil {
		return errorExit(stderr, err)
	}
	priv, err := pqcmldsa.ParsePrivateKeyPKCS8PEM(keyPEM)
	if err != nil {
		return errorExit(stderr, err)
	}
	approval, err := authz.SignApproval(id, action, strings.TrimSpace(digest), ttl, priv, time.Now())
	if err != nil {
		return errorExit(stderr, err)
	}
	data, err := json.MarshalIndent(approval, "", "  ")
	if err != nil {
		return errorExit(stderr, err)
	}
	data = append(data, '\n')
	if out == "" {
		_, _ = stdout.Write(data)
		return 0
	}
	if _, err := writeExportFile(out, data, false); err != nil {
		return errorExit(stderr, err)
	}
	fmt.Fprintf(stdout, "Approval written\n  Operator: %s\n  Action:   %s\n  Digest:   %s\n  Expires:  %s\n", id, action, approval.SubjectDigest, approval.ExpiresAt.Format(time.RFC3339))
	return 0
}

// ---------------- access ----------------

func runAccessCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: pqc-pki access init|show|update|digest [flags]")
		return 0
	}
	cfg, ok := loadConfigOrExit(stderr)
	if !ok {
		return 1
	}
	switch args[0] {
	case "init":
		return cmdAccessInit(args[1:], cfg, stdout, stderr)
	case "show":
		return cmdAccessShow(args[1:], cfg, stdout, stderr)
	case "digest":
		return cmdAccessDigest(args[1:], cfg, stdout, stderr)
	case "update":
		return cmdAccessUpdate(args[1:], cfg, stdout, stderr)
	}
	fmt.Fprintf(stderr, "error: unknown access subcommand %q\n", args[0])
	return 2
}

// parseOperatorSpec parses "id=role1+role2:path/to/pub.pem".
func parseOperatorSpec(spec string) (authz.Operator, error) {
	idPart, rest, ok := strings.Cut(spec, "=")
	if !ok {
		return authz.Operator{}, fmt.Errorf("operator %q must look like id=role1+role2:pubkey.pem", spec)
	}
	rolesPart, path, ok := strings.Cut(rest, ":")
	if !ok || path == "" {
		return authz.Operator{}, fmt.Errorf("operator %q is missing :pubkey.pem", spec)
	}
	pubPEM, err := readRegularCLIFile(path)
	if err != nil {
		return authz.Operator{}, err
	}
	return authz.Operator{ID: strings.TrimSpace(idPart), Roles: strings.Split(rolesPart, "+"), PublicKeyPEM: string(pubPEM)}, nil
}

func cmdAccessInit(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("access init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)
	var ops, quorums stringListFlag
	var maxTTL, description string
	fs.Var(&ops, "operator", "Operator as id=role1+role2:pubkey.pem (repeatable)")
	fs.Var(&quorums, "quorum", "Quorum override as action=N (repeatable)")
	fs.StringVar(&maxTTL, "max-approval-ttl", "1h", "Maximum approval lifetime")
	fs.StringVar(&description, "description", "", "Policy description")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(ops) == 0 {
		fmt.Fprintln(stderr, "error: at least one --operator is required")
		return 2
	}
	var operators []authz.Operator
	for _, spec := range ops {
		op, err := parseOperatorSpec(spec)
		if err != nil {
			return errorExit(stderr, err)
		}
		operators = append(operators, op)
	}
	policy := authz.NewDefaultPolicy(operators)
	policy.MaxApprovalTTL = maxTTL
	policy.Description = description
	for _, q := range quorums {
		name, nRaw, ok := strings.Cut(q, "=")
		var n int
		if _, err := fmt.Sscanf(nRaw, "%d", &n); !ok || err != nil {
			fmt.Fprintf(stderr, "error: invalid --quorum %q\n", q)
			return 2
		}
		action, err := authz.ParseAction(name)
		if err != nil {
			return errorExit(stderr, err)
		}
		policy.Quorum[action] = n
	}
	if err := policy.Validate(); err != nil {
		return errorExit(stderr, err)
	}
	accessDir := cfg.ResolveAccessDir(cf.accessDir, cf.dataDir)
	if err := authz.WritePolicyFile(authz.PolicyPath(accessDir), policy, false); err != nil {
		return errorExit(stderr, err)
	}
	if auditor, err := openAuditor(cf, cfg); err == nil {
		ids := make([]string, 0, len(operators))
		for _, o := range operators {
			ids = append(ids, o.ID)
		}
		_ = auditor.Log(context.Background(), audit.NewEvent("access.policy_init", resolveAuthorizedBy(""), "", "access_policy", "policy",
			"", "", audit.OutcomeSuccess, "", map[string]string{"policy_hash": policy.Hash(), "operators": strings.Join(ids, ",")}))
	}
	fmt.Fprintf(stdout, "Access policy installed\n  Path:        %s\n  Serial:      %d\n  Policy hash: %s\n  Operators:   %d\n", authz.PolicyPath(accessDir), policy.Serial, policy.Hash(), len(operators))
	fmt.Fprintln(stdout, "  Record the policy hash in the ceremony log; every later change needs access.policy-update approvals.")
	return 0
}

func cmdAccessShow(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("access show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	policy, err := authz.LoadPolicyFile(authz.PolicyPath(cfg.ResolveAccessDir(cf.accessDir, cf.dataDir)))
	if err != nil {
		return errorExit(stderr, err)
	}
	if cf.jsonOut {
		return writeJSON(stdout, stderr, map[string]any{"policy": policy, "policy_hash": policy.Hash()})
	}
	fmt.Fprintf(stdout, "Access policy serial %d (hash %s)\n", policy.Serial, policy.Hash())
	fmt.Fprintf(stdout, "  Max approval TTL: %s\n  Operators:\n", policy.MaxApprovalTTL)
	for _, o := range policy.Operators {
		fp := "?"
		if pub, err := pqcmldsa.ParsePublicKeyPKIXPEM([]byte(o.PublicKeyPEM)); err == nil {
			fp, _ = pqcmldsa.PublicKeyFingerprintSHA256(pub)
		}
		fmt.Fprintf(stdout, "    %-16s roles=%s disabled=%t key=%s\n", o.ID, strings.Join(o.Roles, ","), o.Disabled, fp)
	}
	actions := make([]string, 0, len(policy.Quorum))
	for a := range policy.Quorum {
		actions = append(actions, string(a))
	}
	sort.Strings(actions)
	fmt.Fprintln(stdout, "  Quorum:")
	for _, a := range actions {
		fmt.Fprintf(stdout, "    %-26s %d\n", a, policy.Quorum[authz.Action(a)])
	}
	return 0
}

func loadProposedPolicy(path string) (*authz.Policy, error) {
	data, err := readRegularCLIFile(path)
	if err != nil {
		return nil, err
	}
	return authz.ParsePolicy(data)
}

func cmdAccessDigest(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("access digest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var path string
	fs.StringVar(&path, "policy", "", "Proposed policy JSON (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	proposed, err := loadProposedPolicy(path)
	if err != nil {
		return errorExit(stderr, err)
	}
	digest, err := authz.PolicyUpdateDigest(proposed)
	if err != nil {
		return errorExit(stderr, err)
	}
	return emitDigest(stdout, authz.ActionPolicyUpdate, digest)
}

func cmdAccessUpdate(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("access update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)
	af := registerApprovalFlags(fs)
	var path string
	fs.StringVar(&path, "policy", "", "Proposed policy JSON (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx := context.Background()
	proposed, err := loadProposedPolicy(path)
	if err != nil {
		return errorExit(stderr, err)
	}
	digest, err := authz.PolicyUpdateDigest(proposed)
	if err != nil {
		return errorExit(stderr, err)
	}
	if af.printDigest {
		return emitDigest(stdout, authz.ActionPolicyUpdate, digest)
	}
	accessDir := cfg.ResolveAccessDir(cf.accessDir, cf.dataDir)
	ledger, err := openLedger(ctx, cfg)
	if err != nil {
		return errorExit(stderr, err)
	}
	var nonces authz.NonceStore
	if ledger != nil {
		nonces = ledger.NonceStore()
	}
	gate, err := openGate(cfg, cf, nonces)
	if err != nil {
		return errorExit(stderr, err)
	}
	if gate == nil {
		return errorExit(stderr, pkierrors.Wrap("access_update", pkierrors.ErrInvalidInput, "no policy installed; use 'access init'"))
	}
	if proposed.Serial <= gate.Policy().Serial {
		return errorExit(stderr, pkierrors.Wrap("access_update", pkierrors.ErrInvalidInput, fmt.Sprintf("new policy serial %d must exceed current serial %d", proposed.Serial, gate.Policy().Serial)))
	}
	approvals, err := af.load()
	if err != nil {
		return errorExit(stderr, err)
	}
	auditor, err := openAuditor(cf, cfg)
	if err != nil {
		return errorExit(stderr, err)
	}
	actor, decision, err := authz.Enforce(ctx, gate, authz.ActionPolicyUpdate, digest, approvals, "")
	if err != nil {
		_ = auditor.Log(ctx, audit.NewEvent("access.policy_update", "", "", "authorization", "policy", "", "", audit.OutcomeDenied, err.Error(), map[string]string{"subject_digest": digest}))
		return errorExit(stderr, err)
	}
	if err := authz.WritePolicyFile(authz.PolicyPath(accessDir), proposed, true); err != nil {
		return errorExit(stderr, err)
	}
	meta := authz.DecisionMeta(decision, digest)
	meta["new_policy_hash"] = proposed.Hash()
	meta["new_policy_serial"] = fmt.Sprintf("%d", proposed.Serial)
	if err := auditor.Log(ctx, audit.NewEvent("access.policy_update", actor, "", "access_policy", "policy", "", "", audit.OutcomeSuccess, "", meta)); err != nil {
		return errorExit(stderr, err)
	}
	fmt.Fprintf(stdout, "Access policy updated to serial %d (hash %s), approved by %s\n", proposed.Serial, proposed.Hash(), actor)
	return 0
}

// ---------------- audit ----------------

func runAuditCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: pqc-pki audit verify|forward|status|verify-remote [flags]")
		return 0
	}
	cfg, ok := loadConfigOrExit(stderr)
	if !ok {
		return 1
	}
	fs := flag.NewFlagSet("audit "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	path := cfg.ResolveAuditFile(cf.auditFile, cf.dataDir)
	if args[0] == "verify" {
		n, err := audit.VerifyAuditLogFile(path)
		if err != nil {
			return errorExit(stderr, err)
		}
		fmt.Fprintf(stdout, "Audit hash chain verified: %d records (%s)\n", n, path)
		return 0
	}
	local, err := audit.NewFileLogger(path)
	if err != nil {
		return errorExit(stderr, err)
	}
	fwd, err := openForwarder(local, cfg)
	if err != nil {
		return errorExit(stderr, err)
	}
	if fwd == nil {
		return errorExit(stderr, pkierrors.Wrap("audit", pkierrors.ErrInvalidInput, fmt.Sprintf("%s is not configured", config.EnvAuditSink)))
	}
	ctx := context.Background()
	switch args[0] {
	case "forward":
		n, err := fwd.Forward(ctx)
		if err != nil {
			return errorExit(stderr, err)
		}
		fmt.Fprintf(stdout, "Forwarded %d audit records to %s\n", n, fwd.Sink.Name())
		return 0
	case "status":
		st, err := fwd.Status()
		if err != nil {
			return errorExit(stderr, err)
		}
		if cf.jsonOut {
			return writeJSON(stdout, stderr, st)
		}
		fmt.Fprintf(stdout, "Audit forwarding to %s: %d local, %d forwarded, %d pending\n", st.Sink, st.LocalLines, st.ForwardedLines, st.Pending)
		if st.Pending > 0 {
			return 4
		}
		return 0
	case "verify-remote":
		n, err := fwd.VerifyRemote(ctx)
		if err != nil {
			return errorExit(stderr, err)
		}
		fmt.Fprintf(stdout, "Remote write-once copies match the local log: %d records\n", n)
		return 0
	}
	fmt.Fprintf(stderr, "error: unknown audit subcommand %q\n", args[0])
	_ = os.Stderr
	return 2
}
