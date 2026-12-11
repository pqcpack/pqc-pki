package cli

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"pqcpki/internal/authz"
	"pqcpki/internal/ca/root"
	"pqcpki/internal/certificate"
	"pqcpki/internal/config"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/revocation"
)

func runRootCommand(args []string, stdout, stderr io.Writer) int {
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
	case "init":
		return cmdRootInit(subArgs, cfg, stdout, stderr)
	case "sign-intermediate":
		return cmdRootSignIntermediate(subArgs, cfg, stdout, stderr)
	case "inspect":
		return cmdRootInspect(subArgs, cfg, stdout, stderr)
	case "verify":
		return cmdRootVerify(subArgs, cfg, stdout, stderr)
	case "export":
		return cmdRootExport(subArgs, cfg, stdout, stderr)
	case "revoke":
		return cmdRootRevoke(subArgs, cfg, stdout, stderr)
	case "crl":
		return cmdRootCRL(subArgs, cfg, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown root subcommand %q\n\n", subcmd)
		printRootUsage(stderr)
		return 2
	}
}

func registerRootCommonFlags(fs *flag.FlagSet, cfg config.Config) (*commonFlags, *string) {
	cf := registerCommonFlags(fs, cfg)
	var rootDir string
	fs.StringVar(&rootDir, "root-dir", "", fmt.Sprintf("Root CA storage directory override (default %q or %s)", cfg.RootDir, config.EnvRootDir))
	return cf, &rootDir
}

func openRootManager(cf *commonFlags, rootDirOverride string, cfg config.Config, stderr io.Writer) (*root.Manager, error) {
	resolvedRootDir := cfg.ResolveRootDir(rootDirOverride, cf.dataDir)
	ctx := context.Background()
	ledger, err := openLedger(ctx, cfg)
	if err != nil {
		return nil, err
	}
	km, auditor, err := openKeyManagerAtDir(resolvedRootDir, cf, cfg, stderr)
	if err != nil {
		return nil, err
	}
	var serials certificate.SerialStore
	if ledger != nil {
		serials = ledger.SerialStore()
	}
	mgr, err := root.NewManager(resolvedRootDir, km, serials, auditor)
	if err != nil {
		return nil, err
	}
	// The Root is offline: the production profile does not require the
	// online SQL ledger or audit sink, but still requires HSM keys and a policy.
	if err := govern(ctx, mgr, cf, cfg, false, ledger); err != nil {
		return nil, err
	}
	return mgr, nil
}

func cmdRootInit(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, rootDir := registerRootCommonFlags(fs, cfg)

	var algRaw, commonName, org, ou, country, validityRaw, authorizedBy string
	var maxPathLen int
	var resume bool
	af := registerApprovalFlags(fs)
	fs.BoolVar(&resume, "resume", false, "Complete an interrupted init by self-signing the existing Root key (no new key is generated)")
	fs.StringVar(&algRaw, "algorithm", string(cfg.Algorithm), "ML-DSA algorithm (ML-DSA-44|ML-DSA-65|ML-DSA-87)")
	fs.StringVar(&commonName, "common-name", "IntelliDiode Root CA", "Root CA Common Name")
	fs.StringVar(&org, "org", "IntelliDiode", "Root CA Organization")
	fs.StringVar(&ou, "ou", "", "Root CA Organizational Unit (optional)")
	fs.StringVar(&country, "country", "", "Root CA 2-letter Country code (optional)")
	fs.StringVar(&validityRaw, "validity", "15y", "Root CA validity period (e.g. 15y, 3650d, 8760h)")
	fs.IntVar(&maxPathLen, "max-path-len", certificate.DefaultRootMaxPathLen, "Root CA path length constraint (-1 for unconstrained, >=1 for hierarchy)")
	fs.StringVar(&authorizedBy, "authorized-by", "", "Authorizing operator identity for audit log")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	alg, err := pqcmldsa.ParseAlgorithm(algRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	validity, err := certificate.ParseValidity(validityRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	authorizedBy = resolveAuthorizedBy(authorizedBy)
	initReq := root.InitRequest{
		Subject: certificate.SubjectConfig{
			CommonName:         commonName,
			Organization:       org,
			OrganizationalUnit: ou,
			Country:            country,
		},
		Algorithm:             alg,
		Validity:              validity,
		MaxPathLen:            maxPathLen,
		AuthorizedBy:          authorizedBy,
		ResumeWithExistingKey: resume,
	}
	if af.printDigest {
		digest, err := root.InitApprovalDigest(initReq)
		if err != nil {
			return errorExit(stderr, err)
		}
		return emitDigest(stdout, authz.ActionRootInit, digest)
	}
	if initReq.Approvals, err = af.load(); err != nil {
		return errorExit(stderr, err)
	}

	fmt.Fprintln(stderr, "WARNING: Creating a Root CA establishes a cryptographic trust anchor. Root CA replacement changes trust across all relying parties.")

	mgr, err := openRootManager(cf, *rootDir, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	issued, err := mgr.Init(context.Background(), initReq)
	if err != nil {
		return errorExit(stderr, err)
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, issued.Record)
	}

	fmt.Fprintf(stdout, "Initialized Offline Root CA\n")
	fmt.Fprintf(stdout, "  Authorized By:         %s\n", issued.Record.AuthorizedBy)
	fmt.Fprintf(stdout, "  Subject:               %s\n", issued.Record.Subject)
	fmt.Fprintf(stdout, "  Issuer:                %s\n", issued.Record.Issuer)
	fmt.Fprintf(stdout, "  Serial Number:         %s\n", issued.Record.SerialNumber)
	fmt.Fprintf(stdout, "  Algorithm:             %s\n", issued.Record.SubjectKeyAlgorithm)
	fmt.Fprintf(stdout, "  Cert SHA-256:          %s\n", issued.Record.CertificateFingerprint)
	fmt.Fprintf(stdout, "  Key SHA-256:           %s\n", issued.Record.PublicKeyFingerprint)
	fmt.Fprintf(stdout, "  Not Before (UTC):      %s\n", issued.Record.IssuedAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(stdout, "  Not After (UTC):       %s\n", issued.Record.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(stdout, "  Trust Posture:         Private trust anchor (NOT automatically trusted until installed)\n")
	return 0
}

func cmdRootInspect(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, rootDir := registerRootCommonFlags(fs, cfg)

	if err := fs.Parse(args); err != nil {
		return 2
	}

	mgr, err := openRootManager(cf, *rootDir, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	insp, err := mgr.Inspect(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, insp)
	}

	fmt.Fprintf(stdout, "Root CA Certificate Inspection\n")
	fmt.Fprintf(stdout, "  Version:               X.509 v%d\n", insp.Certificate.Version)
	fmt.Fprintf(stdout, "  Subject:               %s\n", insp.Record.Subject)
	fmt.Fprintf(stdout, "  Issuer:                %s\n", insp.Record.Issuer)
	fmt.Fprintf(stdout, "  Serial Number:         %s\n", insp.Record.SerialNumber)
	fmt.Fprintf(stdout, "  Public Key Algorithm:  %s\n", insp.Record.SubjectKeyAlgorithm)
	fmt.Fprintf(stdout, "  Signature Algorithm:   %s\n", insp.Record.IssuerSignatureAlgorithm)
	fmt.Fprintf(stdout, "  Basic Constraints:     CA=%t, MaxPathLen=%d\n", insp.Certificate.IsCA, insp.Certificate.MaxPathLen)
	fmt.Fprintf(stdout, "  Subject Key ID:        %s\n", insp.Record.SubjectKeyIdentifier)
	fmt.Fprintf(stdout, "  Cert SHA-256:          %s\n", insp.Record.CertificateFingerprint)
	fmt.Fprintf(stdout, "  Key SHA-256:           %s\n", insp.Record.PublicKeyFingerprint)
	fmt.Fprintf(stdout, "  Not Before (UTC):      %s\n", insp.Record.IssuedAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(stdout, "  Not After (UTC):       %s\n", insp.Record.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(stdout, "  Storage Backend:       %s (development_only=%t)\n", insp.Record.StorageBackend, insp.DevelopmentOnly)
	fmt.Fprintf(stdout, "\n%s", insp.CertificatePEM)
	return 0
}

func cmdRootVerify(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, rootDir := registerRootCommonFlags(fs, cfg)
	var certPath, trustAnchorPath string
	fs.StringVar(&certPath, "cert", "", "Optional Root certificate PEM file to verify")
	fs.StringVar(&trustAnchorPath, "trust-anchor", "", "Optional explicit trust-anchor PEM file to verify trust installation")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	mgr, err := openRootManager(cf, *rootDir, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	var certOverride []byte
	if strings.TrimSpace(certPath) != "" {
		certOverride, err = readRegularCLIFile(certPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to read --cert: %v\n", err)
			return 1
		}
	}

	var trustPool *x509.CertPool
	if strings.TrimSpace(trustAnchorPath) != "" {
		anchorPEM, err := readRegularCLIFile(trustAnchorPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to read --trust-anchor: %v\n", err)
			return 1
		}
		anchorCert, err := certificate.ParseCertificatePEM(anchorPEM)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --trust-anchor certificate: %v\n", err)
			return 1
		}
		trustPool, err = mgr.Verifier().InstallTrustAnchorPool(context.Background(), anchorCert)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to install trust anchor: %v\n", err)
			return 1
		}
	}

	res, err := mgr.Verify(context.Background(), certOverride, trustPool)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, res)
	}

	fmt.Fprintf(stdout, "Root CA Verification PASSED\n")
	fmt.Fprintf(stdout, "  Subject:               %s\n", res.Subject)
	fmt.Fprintf(stdout, "  Issuer:                %s\n", res.Issuer)
	fmt.Fprintf(stdout, "  Serial Number:         %s\n", res.SerialNumber)
	fmt.Fprintf(stdout, "  Public Key Algorithm:  %s\n", res.SubjectKeyAlgorithm)
	fmt.Fprintf(stdout, "  Signature Algorithm:   %s\n", res.SignatureAlgorithm)
	fmt.Fprintf(stdout, "  IsCA / Constraints:    %t / %t\n", res.IsCA, res.BasicConstraintsValid)
	fmt.Fprintf(stdout, "  CertSign / CRLSign:    %t / %t\n", res.HasCertSignUsage, res.HasCRLSignUsage)
	fmt.Fprintf(stdout, "  Self-Signature Valid:  %t\n", res.SelfSignatureValid)
	fmt.Fprintf(stdout, "  Expected Key Matched:  %t\n", res.ExpectedKeyMatched)
	fmt.Fprintf(stdout, "  Validity Period Valid: %t\n", res.ValidityPeriodValid)
	fmt.Fprintf(stdout, "  Trust Anchor Installed:%t\n", res.TrustAnchorInstalled)
	return 0
}

func cmdRootExport(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, rootDir := registerRootCommonFlags(fs, cfg)
	var outPath string
	var force bool
	fs.StringVar(&outPath, "out", "", "Optional output file path for Root CA certificate PEM")
	fs.BoolVar(&force, "force", false, "Overwrite --out target if it already exists")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	mgr, err := openRootManager(cf, *rootDir, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	certPEM, rec, err := mgr.ExportCertificatePEM(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if strings.TrimSpace(outPath) != "" {
		safeOut, err := writeExportFile(outPath, certPEM, force)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to export Root certificate: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Exported Root CA certificate %s (%s) to %s\n", rec.SerialNumber, rec.SubjectKeyAlgorithm, safeOut)
		return 0
	}

	_, _ = stdout.Write(certPEM)
	return 0
}

func cmdRootSignIntermediate(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root sign-intermediate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, rootDir := registerRootCommonFlags(fs, cfg)
	var csrPath, outPath, validityRaw, allowAlgsRaw, authorizedBy, certID string
	var force bool
	var crlURLs, ocspURLs, issuerURLs stringListFlag
	af := registerApprovalFlags(fs)
	fs.Var(&crlURLs, "crl-url", "CRL distribution point URL embedded in the Intermediate certificate (repeatable)")
	fs.Var(&ocspURLs, "ocsp-url", "OCSP responder URL for the Intermediate certificate (repeatable; Root OCSP is not provided by this tool)")
	fs.Var(&issuerURLs, "issuer-url", "AIA caIssuers URL of the Root certificate (repeatable)")
	fs.StringVar(&csrPath, "csr", "", "Path to Intermediate CA CSR PEM file (required)")
	fs.StringVar(&outPath, "out", "", "Optional output file path for signed Intermediate CA certificate PEM")
	fs.BoolVar(&force, "force", false, "Overwrite --out target if it already exists")
	fs.StringVar(&validityRaw, "validity", "5y", "Intermediate CA validity period (e.g. 5y, 1825d)")
	fs.StringVar(&allowAlgsRaw, "allow-alg", "", "Comma-separated permitted CSR ML-DSA algorithms (default: all ML-DSA parameter sets)")
	fs.StringVar(&authorizedBy, "authorized-by", "", "Authorizing operator identity for audit log")
	fs.StringVar(&certID, "cert-id", "intermediate-ca", "Certificate identifier for Root audit/inventory")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(csrPath) == "" {
		fmt.Fprintln(stderr, "error: --csr is required")
		return 2
	}

	validity, err := certificate.ParseValidity(validityRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	permittedSubjectAlgs, err := parseAlgorithmList(allowAlgsRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --allow-alg entry: %v\n", err)
		return 1
	}

	csrPEM, err := readRegularCLIFile(csrPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --csr: %v\n", err)
		return 1
	}

	signReq := root.SignIntermediateRequest{
		CertificateID:          certID,
		CSRPEM:                 csrPEM,
		PermittedSubjectAlgs:   permittedSubjectAlgs,
		Validity:               validity,
		AuthorizedBy:           resolveAuthorizedBy(authorizedBy),
		CRLDistributionPoints:  crlURLs,
		OCSPServers:            ocspURLs,
		IssuingCertificateURLs: issuerURLs,
	}
	if af.printDigest {
		digest, err := root.SignIntermediateApprovalDigest(signReq)
		if err != nil {
			return errorExit(stderr, err)
		}
		return emitDigest(stdout, authz.ActionRootSignIntermediate, digest)
	}
	if signReq.Approvals, err = af.load(); err != nil {
		return errorExit(stderr, err)
	}

	mgr, err := openRootManager(cf, *rootDir, cfg, stderr)
	if err != nil {
		return errorExit(stderr, err)
	}

	issued, err := mgr.SignIntermediateCSR(context.Background(), signReq)
	if err != nil {
		return errorExit(stderr, err)
	}

	if strings.TrimSpace(outPath) != "" {
		safeOut, err := writeExportFile(outPath, issued.PEM, force)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to write signed certificate: %v\n", err)
			return 1
		}
		if cf.jsonOut {
			return writeJSON(stdout, stderr, issued.Record)
		}
		fmt.Fprintf(stdout, "Signed Intermediate CA Certificate (%s -> %s)\n", issued.Record.Issuer, issued.Record.Subject)
		fmt.Fprintf(stdout, "  Serial Number:         %s\n", issued.Record.SerialNumber)
		fmt.Fprintf(stdout, "  Subject Key Algorithm: %s\n", issued.Record.SubjectKeyAlgorithm)
		fmt.Fprintf(stdout, "  Issuer Sig Algorithm:  %s\n", issued.Record.IssuerSignatureAlgorithm)
		fmt.Fprintf(stdout, "  Cert SHA-256:          %s\n", issued.Record.CertificateFingerprint)
		fmt.Fprintf(stdout, "  Written To:            %s\n", safeOut)
		return 0
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, issued.Record)
	}
	_, _ = stdout.Write(issued.PEM)
	return 0
}

func cmdRootRevoke(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, rootDir := registerRootCommonFlags(fs, cfg)
	af := registerApprovalFlags(fs)
	var serial, reasonRaw, authorizedBy string
	fs.StringVar(&serial, "serial", "", "Hex serial number of the Intermediate certificate to revoke (required)")
	fs.StringVar(&reasonRaw, "reason", "unspecified", "RFC 5280 reason (keyCompromise, cACompromise, superseded, cessationOfOperation, ...)")
	fs.StringVar(&authorizedBy, "authorized-by", "", "Operator identity (development only; approvals replace it when a policy is installed)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(serial) == "" {
		fmt.Fprintln(stderr, "error: --serial is required")
		return 2
	}
	reason, err := revocation.ParseReason(reasonRaw)
	if err != nil {
		return errorExit(stderr, err)
	}
	req := root.RevokeRequest{SerialHex: serial, Reason: reason, AuthorizedBy: resolveAuthorizedBy(authorizedBy)}
	if af.printDigest {
		digest, err := root.RevokeApprovalDigest(req)
		if err != nil {
			return errorExit(stderr, err)
		}
		return emitDigest(stdout, authz.ActionRootRevoke, digest)
	}
	if req.Approvals, err = af.load(); err != nil {
		return errorExit(stderr, err)
	}
	mgr, err := openRootManager(cf, *rootDir, cfg, stderr)
	if err != nil {
		return errorExit(stderr, err)
	}
	entry, err := mgr.Revoke(context.Background(), req)
	if err != nil {
		return errorExit(stderr, err)
	}
	if cf.jsonOut {
		return writeJSON(stdout, stderr, entry)
	}
	fmt.Fprintf(stdout, "Revoked certificate %s (reason %s) at %s by %s\n", entry.SerialHex, entry.Reason, entry.RevokedAt.Format(time.RFC3339), entry.RevokedBy)
	fmt.Fprintln(stdout, "Publish a new CRL now: pqc-pki root crl")
	return 0
}

func cmdRootCRL(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root crl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, rootDir := registerRootCommonFlags(fs, cfg)
	af := registerApprovalFlags(fs)
	var nextRaw, outPath, authorizedBy string
	var force bool
	fs.StringVar(&nextRaw, "next-update", "90d", "CRL validity window (nextUpdate - thisUpdate), at most 366d")
	fs.StringVar(&outPath, "out", "", "Optional extra output path for the CRL PEM")
	fs.BoolVar(&force, "force", false, "Overwrite --out")
	fs.StringVar(&authorizedBy, "authorized-by", "", "Operator identity (development only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	next, err := certificate.ParseValidity(nextRaw)
	if err != nil {
		return errorExit(stderr, err)
	}
	req := root.CRLRequest{NextUpdate: next, AuthorizedBy: resolveAuthorizedBy(authorizedBy)}
	if af.printDigest {
		digest, err := root.CRLApprovalDigest(req)
		if err != nil {
			return errorExit(stderr, err)
		}
		return emitDigest(stdout, authz.ActionRootCRL, digest)
	}
	if req.Approvals, err = af.load(); err != nil {
		return errorExit(stderr, err)
	}
	mgr, err := openRootManager(cf, *rootDir, cfg, stderr)
	if err != nil {
		return errorExit(stderr, err)
	}
	crl, err := mgr.CreateCRL(context.Background(), req)
	if err != nil {
		return errorExit(stderr, err)
	}
	return reportCRL(stdout, stderr, cf, crl, outPath, force)
}

func reportCRL(stdout, stderr io.Writer, cf *commonFlags, crl *revocation.CRL, outPath string, force bool) int {
	if strings.TrimSpace(outPath) != "" {
		if _, err := writeExportFile(outPath, crl.PEM, force); err != nil {
			return errorExit(stderr, err)
		}
	}
	if cf.jsonOut {
		return writeJSON(stdout, stderr, map[string]any{
			"crl_number": crl.Number.String(), "this_update": crl.ThisUpdate, "next_update": crl.NextUpdate, "entries": crl.Entries, "path": crl.Path,
		})
	}
	fmt.Fprintf(stdout, "Signed CRL #%s\n", crl.Number)
	fmt.Fprintf(stdout, "  Entries:      %d\n", crl.Entries)
	fmt.Fprintf(stdout, "  This Update:  %s\n", crl.ThisUpdate.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "  Next Update:  %s\n", crl.NextUpdate.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "  Written To:   %s (DER) and .pem\n", crl.Path)
	return 0
}
