package cli

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"pqcpki/internal/audit"
	"pqcpki/internal/certificate"
	"pqcpki/internal/config"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/revocation"
)

func runCertificateCommand(args []string, stdout, stderr io.Writer) int {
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
	case "inspect":
		return cmdCertificateInspect(subArgs, cfg, stdout, stderr)
	case "verify":
		return cmdCertificateVerify(subArgs, cfg, stdout, stderr)
	case "export-chain":
		return cmdCertificateExportChain(subArgs, cfg, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown certificate subcommand %q\n\n", subcmd)
		printRootUsage(stderr)
		return 2
	}
}

func cmdCertificateInspect(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("certificate inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)

	var certPath string
	fs.StringVar(&certPath, "cert", "", "Path to X.509 certificate PEM file (required)")
	fs.StringVar(&certPath, "file", "", "Alias for --cert")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(certPath) == "" {
		fmt.Fprintln(stderr, "error: --cert is required")
		return 2
	}

	certPEM, err := readRegularCLIFile(certPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --cert: %v\n", err)
		return 1
	}

	certs, err := certificate.ParseChainPEM(certPEM)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	inspections := make([]certificate.CertificateInspection, 0, len(certs))
	for _, c := range certs {
		insp, err := certificate.InspectCertificate(c)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		inspections = append(inspections, insp)
	}

	if cf.jsonOut {
		if len(inspections) == 1 {
			return writeJSON(stdout, stderr, inspections[0])
		}
		return writeJSON(stdout, stderr, inspections)
	}

	for idx, insp := range inspections {
		if idx > 0 {
			fmt.Fprintln(stdout, "")
		}
		fmt.Fprintf(stdout, "Certificate Inspection\n")
		fmt.Fprintf(stdout, "  Version:               X.509 v%d\n", insp.Version)
		fmt.Fprintf(stdout, "  Serial Number:         %s\n", insp.SerialNumber)
		fmt.Fprintf(stdout, "  Subject:               %s\n", insp.Subject)
		fmt.Fprintf(stdout, "  Issuer:                %s\n", insp.Issuer)
		fmt.Fprintf(stdout, "  Public Key Algorithm:  %s\n", insp.PublicKeyAlgorithm)
		fmt.Fprintf(stdout, "  Signature Algorithm:   %s\n", insp.SignatureAlgorithm)
		fmt.Fprintf(stdout, "  Not Before (UTC):      %s\n", insp.NotBefore.UTC().Format("2006-01-02T15:04:05Z"))
		fmt.Fprintf(stdout, "  Not After (UTC):       %s\n", insp.NotAfter.UTC().Format("2006-01-02T15:04:05Z"))
		if len(insp.DNSNames) > 0 {
			fmt.Fprintf(stdout, "  DNS SANs:              %s\n", strings.Join(insp.DNSNames, ", "))
		}
		if len(insp.IPAddresses) > 0 {
			fmt.Fprintf(stdout, "  IP SANs:               %s\n", strings.Join(insp.IPAddresses, ", "))
		}
		if len(insp.URIs) > 0 {
			fmt.Fprintf(stdout, "  URI SANs:              %s\n", strings.Join(insp.URIs, ", "))
		}
		fmt.Fprintf(stdout, "  Basic Constraints:     CA=%t, Valid=%t, MaxPathLen=%d (MaxPathLenZero=%t)\n",
			insp.IsCA, insp.BasicConstraintsValid, insp.MaxPathLen, insp.MaxPathLenZero)
		fmt.Fprintf(stdout, "  Key Usage:             %s\n", strings.Join(insp.KeyUsage, ", "))
		if len(insp.ExtKeyUsage) > 0 {
			fmt.Fprintf(stdout, "  Extended Key Usage:    %s\n", strings.Join(insp.ExtKeyUsage, ", "))
		}
		fmt.Fprintf(stdout, "  Subject Key ID:        %s\n", insp.SubjectKeyIdentifier)
		if insp.AuthorityKeyIdentifier != "" {
			fmt.Fprintf(stdout, "  Authority Key ID:      %s\n", insp.AuthorityKeyIdentifier)
		}
		fmt.Fprintf(stdout, "  SHA-256 Fingerprint:   %s\n", insp.SHA256Fingerprint)
	}
	return 0
}

func cmdCertificateVerify(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("certificate verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)

	var leafPath, rootPath, dnsName, expectedIP, expectedURI, ekuRaw string
	var interPaths, crlPaths stringListFlag
	var fetchCRL, useOCSP bool
	var ocspURL string
	fs.Var(&crlPaths, "crl", "CRL file (DER or PEM) used for revocation checking (repeatable)")
	fs.BoolVar(&fetchCRL, "fetch-crl", false, "Download CRLs from the certificates' CRL distribution points")
	fs.BoolVar(&useOCSP, "ocsp", false, "Query the certificates' OCSP responders (AIA)")
	fs.StringVar(&ocspURL, "ocsp-url", "", "OCSP responder URL override for the Leaf (implies --ocsp)")
	fs.StringVar(&leafPath, "leaf", "", "Path to Leaf certificate PEM (or chain PEM) (required)")
	fs.Var(&interPaths, "intermediate", "Path to Intermediate CA certificate PEM (repeatable)")
	fs.StringVar(&rootPath, "root", "", "Path to trusted Root CA certificate PEM (required)")
	fs.StringVar(&dnsName, "dns", "", "Expected DNS hostname to verify")
	fs.StringVar(&expectedIP, "ip", "", "Expected IP address SAN to verify")
	fs.StringVar(&expectedURI, "uri", "", "Expected URI SAN to verify")
	fs.StringVar(&ekuRaw, "eku", "", "Extended Key Usage to enforce (server|client|mtls|any)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(leafPath) == "" || strings.TrimSpace(rootPath) == "" {
		fmt.Fprintln(stderr, "error: --leaf and --root are required")
		return 2
	}

	leafPEM, err := readRegularCLIFile(leafPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --leaf: %v\n", err)
		return 1
	}
	leafChain, err := certificate.ParseChainPEM(leafPEM)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --leaf PEM: %v\n", err)
		return 1
	}
	leafCert := leafChain[0]

	var intermediates []*x509.Certificate
	if len(leafChain) > 1 {
		intermediates = append(intermediates, leafChain[1:]...)
	}
	for _, p := range interPaths {
		interPEM, err := readRegularCLIFile(p)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to read --intermediate %q: %v\n", p, err)
			return 1
		}
		parsed, err := certificate.ParseChainPEM(interPEM)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --intermediate PEM %q: %v\n", p, err)
			return 1
		}
		intermediates = append(intermediates, parsed...)
	}

	rootPEM, err := readRegularCLIFile(rootPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --root: %v\n", err)
		return 1
	}
	rootCerts, err := certificate.ParseChainPEM(rootPEM)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --root PEM: %v\n", err)
		return 1
	}

	ekus, err := parseEKUFlag(ekuRaw, dnsName != "" || expectedIP != "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	var auditor audit.Logger = audit.NopLogger{}
	if strings.TrimSpace(cf.dataDir) != "" ||
		strings.TrimSpace(cf.auditFile) != "" ||
		strings.TrimSpace(os.Getenv(config.EnvDataDir)) != "" ||
		strings.TrimSpace(os.Getenv(config.EnvAuditFile)) != "" {
		auditor, err = openAuditor(cf, cfg)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	}
	verifier := certificate.NewCertificateVerifier(auditor)

	res, err := verifier.VerifyLeafCertificate(context.Background(), certificate.LeafVerificationRequest{
		Leaf:             leafCert,
		Intermediates:    intermediates,
		Roots:            rootCerts,
		DNSName:          dnsName,
		ExpectedIP:       expectedIP,
		ExpectedURI:      expectedURI,
		KeyUsages:        ekus,
		RequireThreeTier: true,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	var revResults []revocation.ChainResult
	if len(crlPaths) > 0 || fetchCRL || useOCSP || ocspURL != "" {
		opts := revocation.ChainOptions{FetchCRLs: fetchCRL, UseOCSP: useOCSP || ocspURL != "", OCSPURL: ocspURL}
		for _, p := range crlPaths {
			data, err := readRegularCLIFile(p)
			if err != nil {
				return errorExit(stderr, fmt.Errorf("failed to read --crl %q: %w", p, err))
			}
			der, err := revocation.DecodeCRL(data)
			if err != nil {
				return errorExit(stderr, err)
			}
			opts.CRLs = append(opts.CRLs, der)
		}
		chain := append([]*x509.Certificate{leafCert}, intermediates...)
		chain = append(chain, rootCerts[0])
		revResults, err = revocation.CheckChain(context.Background(), chain, opts)
		for _, r := range revResults {
			fmt.Fprintf(stderr, "revocation: %s serial=%s status=%s via %s\n", r.Subject, r.Serial, r.Status, r.Method)
		}
		if err != nil {
			fmt.Fprintf(stderr, "error: revocation check failed (fail-closed): %s\n", pkierrors.RedactSensitive(err.Error()))
			return 1
		}
	}

	if cf.jsonOut {
		if revResults != nil {
			return writeJSON(stdout, stderr, map[string]any{"verification": res, "revocation": revResults})
		}
		return writeJSON(stdout, stderr, res)
	}

	fmt.Fprintf(stdout, "Certificate Chain Verification PASSED\n")
	if revResults != nil {
		fmt.Fprintf(stdout, "  Revocation Status:     good (%d certificates checked)\n", len(revResults))
	}
	fmt.Fprintf(stdout, "  Subject:               %s\n", res.Subject)
	fmt.Fprintf(stdout, "  Issuer:                %s\n", res.Issuer)
	fmt.Fprintf(stdout, "  Serial Number:         %s\n", res.SerialNumber)
	fmt.Fprintf(stdout, "  Leaf Key Algorithm:    %s\n", res.SubjectKeyAlgorithm)
	fmt.Fprintf(stdout, "  Leaf Sig Algorithm:    %s\n", res.SignatureAlgorithm)
	fmt.Fprintf(stdout, "  Intermediate Key Alg:  %s\n", res.IntermediateKeyAlgorithm)
	fmt.Fprintf(stdout, "  Root Key Algorithm:    %s\n", res.RootKeyAlgorithm)
	fmt.Fprintf(stdout, "  Chain Length:          %d\n", res.ChainLength)
	fmt.Fprintf(stdout, "  IsCA / Constraints:    %t / %t\n", res.IsCA, res.BasicConstraintsValid)
	fmt.Fprintf(stdout, "  Chain Verified:        %t\n", res.ChainVerified)
	return 0
}

func cmdCertificateExportChain(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("certificate export-chain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	_ = registerCommonFlags(fs, cfg)

	var leafPath, interPath, outPath string
	var force bool
	fs.StringVar(&leafPath, "leaf", "", "Path to Leaf certificate PEM (required)")
	fs.StringVar(&interPath, "intermediate", "", "Path to Intermediate CA certificate PEM (required)")
	fs.StringVar(&outPath, "out", "", "Optional output file path for chain PEM")
	fs.BoolVar(&force, "force", false, "Overwrite --out target if it already exists")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(leafPath) == "" || strings.TrimSpace(interPath) == "" {
		fmt.Fprintln(stderr, "error: --leaf and --intermediate are required")
		return 2
	}

	leafPEM, err := readRegularCLIFile(leafPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --leaf: %v\n", err)
		return 1
	}
	interPEM, err := readRegularCLIFile(interPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --intermediate: %v\n", err)
		return 1
	}

	chainPEM, err := certificate.BuildChainPEM(leafPEM, interPEM)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}

	if strings.TrimSpace(outPath) != "" {
		safeOut, err := writeExportFile(outPath, chainPEM, force)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to write chain bundle: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Exported Leaf + Intermediate chain bundle to %s\n", safeOut)
		return 0
	}

	_, _ = stdout.Write(chainPEM)
	return 0
}

func parseEKUFlag(raw string, hasHostIdentity bool) ([]x509.ExtKeyUsage, error) {
	switch strings.TrimSpace(strings.ToLower(raw)) {
	case "":
		if hasHostIdentity {
			return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil
		}
		return []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, nil
	case "server":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil
	case "client":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil
	case "mtls":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, nil
	case "any":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, nil
	default:
		return nil, fmt.Errorf("unsupported --eku value %q (use server|client|mtls|any)", raw)
	}
}
