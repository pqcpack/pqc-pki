package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pqcpki/internal/authz"
	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/certificate"
	"pqcpki/internal/config"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
	"pqcpki/internal/revocation"
)

func runIntermediateCommand(args []string, stdout, stderr io.Writer) int {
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
		return cmdIntermediateInit(subArgs, cfg, stdout, stderr)
	case "create-csr":
		return cmdIntermediateCreateCSR(subArgs, cfg, stdout, stderr)
	case "import-certificate":
		return cmdIntermediateImportCert(subArgs, cfg, stdout, stderr)
	case "inspect":
		return cmdIntermediateInspect(subArgs, cfg, stdout, stderr)
	case "verify":
		return cmdIntermediateVerify(subArgs, cfg, stdout, stderr)
	case "revoke":
		return cmdIntermediateRevoke(subArgs, cfg, stdout, stderr)
	case "crl":
		return cmdIntermediateCRL(subArgs, cfg, stdout, stderr)
	case "ocsp-serve":
		return cmdIntermediateOCSPServe(subArgs, cfg, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown intermediate subcommand %q\n\n", subcmd)
		printRootUsage(stderr)
		return 2
	}
}

func registerIntermediateCommonFlags(fs *flag.FlagSet, cfg config.Config) (*commonFlags, *string) {
	cf := registerCommonFlags(fs, cfg)
	var interDir string
	fs.StringVar(&interDir, "intermediate-dir", "", fmt.Sprintf("Intermediate CA storage directory override (default %q or %s)", cfg.IntermediateDir, config.EnvIntermediateDir))
	return cf, &interDir
}

func openIntermediateManager(cf *commonFlags, interDirOverride string, cfg config.Config, stderr io.Writer) (*intermediate.Manager, error) {
	resolvedDir := cfg.ResolveIntermediateDir(interDirOverride, cf.dataDir)
	ctx := context.Background()
	ledger, err := openLedger(ctx, cfg)
	if err != nil {
		return nil, err
	}
	km, auditor, err := openKeyManagerAtDir(resolvedDir, cf, cfg, stderr)
	if err != nil {
		return nil, err
	}
	var serials certificate.SerialStore
	if ledger != nil {
		serials = ledger.SerialStore()
	}
	mgr, err := intermediate.NewManager(resolvedDir, km, serials, auditor)
	if err != nil {
		return nil, err
	}
	if err := govern(ctx, mgr, cf, cfg, true, ledger); err != nil {
		return nil, err
	}
	return mgr, nil
}

func cmdIntermediateInit(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intermediate init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, interDir := registerIntermediateCommonFlags(fs, cfg)

	var algRaw, authorizedBy string
	af := registerApprovalFlags(fs)
	fs.StringVar(&algRaw, "algorithm", string(cfg.Algorithm), "ML-DSA algorithm (ML-DSA-44|ML-DSA-65|ML-DSA-87)")
	fs.StringVar(&authorizedBy, "authorized-by", "", "Operator identity (development only)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	alg, err := pqcmldsa.ParseAlgorithm(algRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	initReq := intermediate.InitRequest{Algorithm: alg, AuthorizedBy: strings.TrimSpace(authorizedBy)}
	if af.printDigest {
		digest, err := intermediate.InitApprovalDigest(initReq)
		if err != nil {
			return errorExit(stderr, err)
		}
		return emitDigest(stdout, authz.ActionKeyGenerate, digest)
	}
	if initReq.Approvals, err = af.load(); err != nil {
		return errorExit(stderr, err)
	}

	mgr, err := openIntermediateManager(cf, *interDir, cfg, stderr)
	if err != nil {
		return errorExit(stderr, err)
	}

	res, err := mgr.Init(context.Background(), initReq)
	if err != nil {
		return errorExit(stderr, err)
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, res)
	}

	fmt.Fprintf(stdout, "Initialized Intermediate CA Key Pair\n")
	fmt.Fprintf(stdout, "  Key ID:                %s\n", res.Metadata.KeyID)
	fmt.Fprintf(stdout, "  Algorithm:             %s\n", res.Metadata.Algorithm)
	fmt.Fprintf(stdout, "  Fingerprint (SHA-256): %s\n", res.Metadata.PublicKeyFingerprint)
	fmt.Fprintf(stdout, "  Storage Backend:       %s (%s)\n", res.Metadata.StorageBackend, res.Metadata.StorageSecurityLevel)
	return 0
}

func cmdIntermediateCreateCSR(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intermediate create-csr", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, interDir := registerIntermediateCommonFlags(fs, cfg)

	var commonName, org, ou, country, outPath string
	var force bool
	fs.StringVar(&commonName, "common-name", "IntelliDiode Intermediate CA", "Intermediate CA Common Name")
	fs.StringVar(&org, "org", "IntelliDiode", "Intermediate CA Organization")
	fs.StringVar(&ou, "ou", "", "Intermediate CA Organizational Unit (optional)")
	fs.StringVar(&country, "country", "", "Intermediate CA 2-letter Country code (optional)")
	fs.StringVar(&outPath, "out", "", "Optional output file path for Intermediate CA CSR PEM")
	fs.BoolVar(&force, "force", false, "Overwrite existing CSR or --out file")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	mgr, err := openIntermediateManager(cf, *interDir, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	created, err := mgr.CreateCSR(context.Background(), intermediate.CreateCSRRequest{
		Subject: certificate.SubjectConfig{
			CommonName:         commonName,
			Organization:       org,
			OrganizationalUnit: ou,
			Country:            country,
		},
		Force: force,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if strings.TrimSpace(outPath) != "" {
		safeOut, err := writeExportFile(outPath, created.PEM, force)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to write CSR: %v\n", err)
			return 1
		}
		if cf.jsonOut {
			return writeJSON(stdout, stderr, created)
		}
		fmt.Fprintf(stdout, "Created Intermediate CA CSR\n")
		fmt.Fprintf(stdout, "  Subject:               %s\n", created.CSR.Subject.String())
		fmt.Fprintf(stdout, "  Algorithm:             %s\n", created.Algorithm)
		fmt.Fprintf(stdout, "  CSR SHA-256:           %s\n", created.CSRFingerprint)
		fmt.Fprintf(stdout, "  Written To:            %s\n", safeOut)
		return 0
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, created)
	}
	_, _ = stdout.Write(created.PEM)
	return 0
}

func cmdIntermediateImportCert(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intermediate import-certificate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, interDir := registerIntermediateCommonFlags(fs, cfg)

	var certPath, rootPath, authorizedBy string
	fs.StringVar(&certPath, "cert", "", "Signed Intermediate CA certificate PEM path (required)")
	fs.StringVar(&rootPath, "root", "", "Trusted Root CA certificate PEM path used to verify the chain on import (required)")
	fs.StringVar(&authorizedBy, "authorized-by", "", "Operator identity for audit log")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(certPath) == "" || strings.TrimSpace(rootPath) == "" {
		fmt.Fprintln(stderr, "error: --cert and --root are required")
		return 2
	}

	certPEM, err := readRegularCLIFile(certPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --cert: %v\n", err)
		return 1
	}

	rootPEM, err := readRegularCLIFile(rootPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --root: %v\n", err)
		return 1
	}

	mgr, err := openIntermediateManager(cf, *interDir, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	rec, err := mgr.ImportCertificate(context.Background(), intermediate.ImportCertificateRequest{
		CertPEM:      certPEM,
		RootCertPEM:  rootPEM,
		AuthorizedBy: resolveAuthorizedBy(authorizedBy),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, rec)
	}

	fmt.Fprintf(stdout, "Imported Intermediate CA Certificate\n")
	fmt.Fprintf(stdout, "  Subject:               %s\n", rec.Subject)
	fmt.Fprintf(stdout, "  Issuer:                %s\n", rec.Issuer)
	fmt.Fprintf(stdout, "  Serial Number:         %s\n", rec.SerialNumber)
	fmt.Fprintf(stdout, "  Subject Key Algorithm: %s\n", rec.SubjectKeyAlgorithm)
	fmt.Fprintf(stdout, "  Issuer Sig Algorithm:  %s\n", rec.IssuerSignatureAlgorithm)
	fmt.Fprintf(stdout, "  Cert SHA-256:          %s\n", rec.CertificateFingerprint)
	return 0
}

func cmdIntermediateInspect(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intermediate inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, interDir := registerIntermediateCommonFlags(fs, cfg)

	if err := fs.Parse(args); err != nil {
		return 2
	}

	mgr, err := openIntermediateManager(cf, *interDir, cfg, stderr)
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

	fmt.Fprintf(stdout, "Intermediate CA Inspection\n")
	fmt.Fprintf(stdout, "  Key ID:                %s (%s, status=%s)\n", insp.KeyMetadata.KeyID, insp.KeyMetadata.Algorithm, insp.KeyMetadata.Status)
	fmt.Fprintf(stdout, "  Key Fingerprint:       %s\n", insp.KeyMetadata.PublicKeyFingerprint)
	fmt.Fprintf(stdout, "  Storage Backend:       %s (development_only=%t)\n", insp.KeyMetadata.StorageBackend, insp.DevelopmentOnly)
	if insp.CSRSubject != "" {
		fmt.Fprintf(stdout, "  CSR Subject:           %s (%s)\n", insp.CSRSubject, insp.CSRAlgorithm)
	}
	if insp.Record != nil {
		fmt.Fprintf(stdout, "  Certificate Subject:   %s\n", insp.Record.Subject)
		fmt.Fprintf(stdout, "  Certificate Issuer:    %s\n", insp.Record.Issuer)
		fmt.Fprintf(stdout, "  Serial Number:         %s\n", insp.Record.SerialNumber)
		fmt.Fprintf(stdout, "  Basic Constraints:     CA=%t, MaxPathLen=%d (MaxPathLenZero=%t)\n", insp.Certificate.IsCA, insp.Certificate.MaxPathLen, insp.Certificate.MaxPathLenZero)
		fmt.Fprintf(stdout, "  Cert SHA-256:          %s\n", insp.Record.CertificateFingerprint)
		fmt.Fprintf(stdout, "  Expires At (UTC):      %s\n", insp.Record.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"))
		fmt.Fprintf(stdout, "\n%s", insp.CertificatePEM)
	}
	return 0
}

func cmdIntermediateVerify(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intermediate verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, interDir := registerIntermediateCommonFlags(fs, cfg)

	var rootPath, certPath string
	fs.StringVar(&rootPath, "root", "", "Trusted Root CA certificate PEM path (required)")
	fs.StringVar(&certPath, "cert", "", "Optional Intermediate CA certificate PEM path (defaults to imported certificate)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(rootPath) == "" {
		fmt.Fprintln(stderr, "error: --root is required (trust anchor must be specified explicitly)")
		return 2
	}

	rootPEM, err := readRegularCLIFile(rootPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --root: %v\n", err)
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

	mgr, err := openIntermediateManager(cf, *interDir, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	res, err := mgr.Verify(context.Background(), intermediate.VerifyRequest{
		RootCertPEM:     rootPEM,
		CertPEMOverride: certOverride,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, res)
	}

	fmt.Fprintf(stdout, "Intermediate CA Verification PASSED\n")
	fmt.Fprintf(stdout, "  Subject:               %s\n", res.Subject)
	fmt.Fprintf(stdout, "  Issuer:                %s\n", res.Issuer)
	fmt.Fprintf(stdout, "  Serial Number:         %s\n", res.SerialNumber)
	fmt.Fprintf(stdout, "  Subject Key Algorithm: %s\n", res.SubjectKeyAlgorithm)
	fmt.Fprintf(stdout, "  Signature Algorithm:   %s\n", res.SignatureAlgorithm)
	fmt.Fprintf(stdout, "  Root Key Algorithm:    %s\n", res.RootKeyAlgorithm)
	fmt.Fprintf(stdout, "  Basic Constraints:     CA=%t, MaxPathLen=%d (MaxPathLenZero=%t)\n", res.IsCA, res.MaxPathLen, res.MaxPathLenZero)
	fmt.Fprintf(stdout, "  CertSign / CRLSign:    %t / %t\n", res.HasCertSignUsage, res.HasCRLSignUsage)
	fmt.Fprintf(stdout, "  Expected Key Matched:  %t\n", res.ExpectedKeyMatched)
	fmt.Fprintf(stdout, "  Chain Verified:        %t\n", res.ChainVerified)
	return 0
}

func cmdIntermediateRevoke(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intermediate revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, interDir := registerIntermediateCommonFlags(fs, cfg)
	af := registerApprovalFlags(fs)
	var serial, reasonRaw, authorizedBy string
	fs.StringVar(&serial, "serial", "", "Hex serial number of the Leaf certificate to revoke (required)")
	fs.StringVar(&reasonRaw, "reason", "unspecified", "RFC 5280 reason (keyCompromise, affiliationChanged, superseded, cessationOfOperation, privilegeWithdrawn, ...)")
	fs.StringVar(&authorizedBy, "authorized-by", "", "Operator identity (development only)")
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
	req := intermediate.RevokeRequest{SerialHex: serial, Reason: reason, AuthorizedBy: resolveAuthorizedBy(authorizedBy)}
	if af.printDigest {
		digest, err := intermediate.RevokeApprovalDigest(req)
		if err != nil {
			return errorExit(stderr, err)
		}
		return emitDigest(stdout, authz.ActionIntermediateRevoke, digest)
	}
	if req.Approvals, err = af.load(); err != nil {
		return errorExit(stderr, err)
	}
	mgr, err := openIntermediateManager(cf, *interDir, cfg, stderr)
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
	fmt.Fprintln(stdout, "OCSP reflects this immediately; publish a new CRL: pqc-pki intermediate crl")
	return 0
}

func cmdIntermediateCRL(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intermediate crl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, interDir := registerIntermediateCommonFlags(fs, cfg)
	af := registerApprovalFlags(fs)
	var nextRaw, outPath, authorizedBy string
	var force bool
	fs.StringVar(&nextRaw, "next-update", "7d", "CRL validity window, at most 366d")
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
	req := intermediate.CRLRequest{NextUpdate: next, AuthorizedBy: resolveAuthorizedBy(authorizedBy)}
	if af.printDigest {
		digest, err := intermediate.CRLApprovalDigest(req)
		if err != nil {
			return errorExit(stderr, err)
		}
		return emitDigest(stdout, authz.ActionIntermediateCRL, digest)
	}
	if req.Approvals, err = af.load(); err != nil {
		return errorExit(stderr, err)
	}
	mgr, err := openIntermediateManager(cf, *interDir, cfg, stderr)
	if err != nil {
		return errorExit(stderr, err)
	}
	crl, err := mgr.CreateCRL(context.Background(), req)
	if err != nil {
		return errorExit(stderr, err)
	}
	return reportCRL(stdout, stderr, cf, crl, outPath, force)
}

func cmdIntermediateOCSPServe(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intermediate ocsp-serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, interDir := registerIntermediateCommonFlags(fs, cfg)
	var listen, validityRaw, responderCertPath, responderKeyID, leafDir string
	var maxConcurrent int
	fs.StringVar(&listen, "listen", "127.0.0.1:8080", "Listen address (terminate TLS or put a cache/proxy in front for public exposure)")
	fs.StringVar(&validityRaw, "validity", "1h", "nextUpdate window for responses (max 7d)")
	fs.IntVar(&maxConcurrent, "max-concurrent", 8, "Maximum concurrent signing operations")
	fs.StringVar(&responderCertPath, "responder-cert", "", "Delegated responder certificate (issued with --profile ocsp-signer); the CA key is then not used. Required in production")
	fs.StringVar(&responderKeyID, "responder-key-id", "", "Key ID of the delegated responder key, as given to `leaf create-csr --id`")
	fs.StringVar(&leafDir, "leaf-dir", "", fmt.Sprintf("Key store holding the delegated responder key (default %q or %s)", cfg.LeafDir, config.EnvLeafDir))
	if err := fs.Parse(args); err != nil {
		return 2
	}
	validity, err := time.ParseDuration(validityRaw)
	if err != nil {
		return errorExit(stderr, err)
	}
	if (responderCertPath == "") != (responderKeyID == "") {
		fmt.Fprintln(stderr, "error: --responder-cert and --responder-key-id must be given together")
		return 2
	}
	if cfg.IsProduction() && responderCertPath == "" {
		return errorExit(stderr, pkierrors.Wrap("production_profile", pkierrors.ErrPolicyViolation,
			"the production profile requires a delegated OCSP responder (--responder-cert/--responder-key-id): the network-facing responder must not hold the Intermediate CA key"))
	}
	opts := intermediate.OCSPResponderOptions{Validity: validity, MaxConcurrent: maxConcurrent, RequireDelegated: cfg.IsProduction()}
	if responderCertPath != "" {
		data, err := readRegularCLIFile(responderCertPath)
		if err != nil {
			return errorExit(stderr, err)
		}
		if opts.DelegatedCert, err = certificate.ParseCertificatePEM(data); err != nil {
			return errorExit(stderr, err)
		}
	}
	mgr, err := openIntermediateManager(cf, *interDir, cfg, stderr)
	if err != nil {
		return errorExit(stderr, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if responderKeyID != "" {
		// The responder key lives in its own key store (on a separate token
		// in production), never next to the CA key.
		provider, err := openProvider(cf.backend, cfg.ResolveLeafDir(leafDir, cf.dataDir), cfg)
		if err != nil {
			return errorExit(stderr, err)
		}
		km, err := keystore.NewKeyManager(provider, mgr.Auditor())
		if err != nil {
			return errorExit(stderr, err)
		}
		if opts.DelegatedSigner, err = km.GetSigner(ctx, km.ReferenceFor(responderKeyID)); err != nil {
			return errorExit(stderr, err)
		}
	}
	responder, err := mgr.NewOCSPResponder(ctx, opts)
	if err != nil {
		return errorExit(stderr, err)
	}
	responder.ErrorLog = log.New(stderr, "ocsp: ", log.LstdFlags)
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return errorExit(stderr, err)
	}
	srv := revocation.NewHTTPServer(listen, responder)
	mode := "Intermediate CA key (development only)"
	if responder.ResponderCert != nil {
		mode = fmt.Sprintf("delegated responder %s, serial %x, valid until %s", responder.ResponderCert.Subject, responder.ResponderCert.SerialNumber, responder.ResponderCert.NotAfter.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(stdout, "OCSP responder for %s listening on http://%s/\n  Signing with: %s\n", responder.IssuerCert.Subject, ln.Addr(), mode)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		fmt.Fprintln(stdout, "OCSP responder stopped")
		return 0
	case err := <-errCh:
		return errorExit(stderr, err)
	}
}
