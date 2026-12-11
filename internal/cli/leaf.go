package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"pqcpki/internal/authz"
	"pqcpki/internal/ca/intermediate"
	"pqcpki/internal/ca/leaf"
	"pqcpki/internal/certificate"
	"pqcpki/internal/config"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

func runLeafCommand(args []string, stdout, stderr io.Writer) int {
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
	case "create-csr":
		return cmdLeafCreateCSR(subArgs, cfg, stdout, stderr)
	case "issue":
		return cmdLeafIssue(subArgs, cfg, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown leaf subcommand %q\n\n", subcmd)
		printRootUsage(stderr)
		return 2
	}
}

func cmdLeafCreateCSR(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("leaf create-csr", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)

	var leafDir, id, algRaw, cn, org, ou, country, keyOut, csrOut string
	var force bool
	var dnsList, ipList, uriList stringListFlag
	fs.StringVar(&leafDir, "leaf-dir", "", fmt.Sprintf("Endpoint Leaf storage directory (default %q or %s)", cfg.LeafDir, config.EnvLeafDir))
	fs.StringVar(&id, "id", "", "Endpoint Leaf key identifier (defaults to CommonName or first DNS SAN)")
	fs.StringVar(&algRaw, "algorithm", string(cfg.Algorithm), "ML-DSA algorithm (ML-DSA-44|ML-DSA-65|ML-DSA-87)")
	fs.StringVar(&cn, "common-name", "", "Subject Common Name (defaults to first --dns entry)")
	fs.StringVar(&cn, "cn", "", "Alias for --common-name")
	fs.StringVar(&org, "org", "", "Subject Organization (optional)")
	fs.StringVar(&ou, "ou", "", "Subject Organizational Unit (optional)")
	fs.StringVar(&country, "country", "", "Subject 2-letter Country code (optional)")
	fs.Var(&dnsList, "dns", "DNS SAN (repeatable or comma-separated)")
	fs.Var(&ipList, "ip", "IP SAN (repeatable or comma-separated)")
	fs.Var(&uriList, "uri", "URI SAN (repeatable or comma-separated)")
	fs.StringVar(&keyOut, "key-out", "", "Optional endpoint development-only PKCS#8 private key PEM output path (0600)")
	fs.StringVar(&csrOut, "csr-out", "", "Optional CSR PEM output path")
	fs.BoolVar(&force, "force", false, "Overwrite --csr-out / --key-out / existing CSR if present")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	alg, err := pqcmldsa.ParseAlgorithm(algRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if strings.TrimSpace(cn) == "" {
		switch {
		case len(dnsList) > 0:
			cn = dnsList[0]
		case len(ipList) > 0:
			cn = ipList[0]
		case len(uriList) > 0:
			cn = uriList[0]
		case strings.TrimSpace(id) != "":
			cn = id
		default:
			fmt.Fprintln(stderr, "error: --common-name (or at least one --dns/--ip/--uri/--id) is required")
			return 2
		}
	}

	if strings.TrimSpace(id) == "" {
		id = filesystem.SanitizeIdentifier(cn, "leaf-key", 120)
	}

	ips := make([]net.IP, 0, len(ipList))
	for _, rawIP := range ipList {
		parsed := net.ParseIP(rawIP)
		if parsed == nil {
			fmt.Fprintf(stderr, "error: invalid IP address %q\n", rawIP)
			return 1
		}
		ips = append(ips, parsed)
	}

	uris := make([]*url.URL, 0, len(uriList))
	for _, rawURI := range uriList {
		parsed, err := url.Parse(rawURI)
		if err != nil || parsed.Scheme == "" {
			fmt.Fprintf(stderr, "error: invalid URI SAN %q\n", rawURI)
			return 1
		}
		uris = append(uris, parsed)
	}

	resolvedLeafDir := cfg.ResolveLeafDir(leafDir, cf.dataDir)
	provider, err := openProvider(cf.backend, resolvedLeafDir, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	warnDevBackend(stderr, provider.IsDevelopmentOnly())
	auditor, err := openAuditor(cf, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	mgr, err := leaf.NewManager(resolvedLeafDir, provider, auditor)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	created, err := mgr.CreateKeyAndCSR(context.Background(), leaf.CreateCSRRequest{
		KeyID:     id,
		Algorithm: alg,
		Subject: certificate.SubjectConfig{
			CommonName:         cn,
			Organization:       org,
			OrganizationalUnit: ou,
			Country:            country,
		},
		DNSNames:    []string(dnsList),
		IPAddresses: ips,
		URIs:        uris,
		Force:       force,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
		return 1
	}
	if created.ReusedExistingKey {
		fmt.Fprintf(stderr, "NOTICE: reusing the existing active key %q for this CSR (--force); rotate the key if it may be compromised.\n", id)
	}

	if strings.TrimSpace(keyOut) != "" {
		privPEM, err := mgr.DevOnlyExportPrivateKeyPEM(context.Background(), id)
		if err != nil {
			fmt.Fprintf(stderr, "error: %s\n", pkierrors.RedactSensitive(err.Error()))
			return 1
		}
		if _, err := writeExportFileWithPerm(keyOut, privPEM, filesystem.PrivateFilePerm, force); err != nil {
			fmt.Fprintf(stderr, "error: failed to write --key-out: %v\n", err)
			return 1
		}
	}

	if strings.TrimSpace(csrOut) != "" {
		safeOut, err := writeExportFile(csrOut, created.CreatedCSR.PEM, force)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to write --csr-out: %v\n", err)
			return 1
		}
		if cf.jsonOut {
			return writeJSON(stdout, stderr, created.CreatedCSR)
		}
		fmt.Fprintf(stdout, "Created Leaf Endpoint Key & CSR\n")
		fmt.Fprintf(stdout, "  Key ID:                %s\n", created.KeyReference.KeyID)
		if created.ReusedExistingKey {
			fmt.Fprintf(stdout, "  Key:                   REUSED existing active key (--force); no new key generated\n")
		}
		fmt.Fprintf(stdout, "  Subject:               %s\n", created.CreatedCSR.CSR.Subject.String())
		fmt.Fprintf(stdout, "  Algorithm:             %s\n", created.CreatedCSR.Algorithm)
		fmt.Fprintf(stdout, "  CSR SHA-256:           %s\n", created.CreatedCSR.CSRFingerprint)
		fmt.Fprintf(stdout, "  CSR Written To:        %s\n", safeOut)
		return 0
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, created.CreatedCSR)
	}
	_, _ = stdout.Write(created.CreatedCSR.PEM)
	return 0
}

func cmdLeafIssue(args []string, cfg config.Config, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("leaf issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf, interDir := registerIntermediateCommonFlags(fs, cfg)

	var csrPath, profileName, validityRaw, outPath, chainOutPath, certID, authorizedBy, allowAlgsRaw string
	var allowDNS, allowIP, allowURI, allowCN stringListFlag
	var force bool
	var crlURLs, ocspURLs, issuerURLs stringListFlag
	af := registerApprovalFlags(fs)
	fs.Var(&crlURLs, "crl-url", "CRL distribution point URL embedded in the Leaf (repeatable)")
	fs.Var(&ocspURLs, "ocsp-url", "OCSP responder URL embedded in the Leaf AIA (repeatable)")
	fs.Var(&issuerURLs, "issuer-url", "AIA caIssuers URL of the Intermediate certificate (repeatable)")
	fs.StringVar(&csrPath, "csr", "", "Path to Leaf CSR PEM file (required)")
	fs.StringVar(&profileName, "profile", certificate.ProfileServer, fmt.Sprintf("Leaf certificate profile (%s)", strings.Join(certificate.SupportedLeafProfiles(), "|")))
	fs.StringVar(&validityRaw, "validity", "", "Leaf certificate validity period (e.g. 90d, 720h); default 90d, or 30d for ocsp-signer (max 90d)")
	fs.StringVar(&outPath, "out", "", "Optional output file path for issued Leaf certificate PEM")
	fs.StringVar(&chainOutPath, "chain-out", "", "Optional output file path for Leaf+Intermediate chain bundle PEM")
	fs.StringVar(&certID, "cert-id", "", "Optional certificate record identifier")
	fs.Var(&allowDNS, "allow-dns", "Authorized DNS domain or suffix rule (defaults to IntelliDiode enterprise policy)")
	fs.Var(&allowIP, "allow-ip", "Authorized IP/CIDR rule (defaults to IntelliDiode enterprise policy)")
	fs.Var(&allowURI, "allow-uri", "Authorized URI prefix rule (defaults to IntelliDiode enterprise policy)")
	fs.Var(&allowCN, "allow-cn", "Authorized Subject Common Name (repeatable). Needed for SAN-less profiles such as ocsp-signer; otherwise the CN must equal a SAN")
	fs.StringVar(&allowAlgsRaw, "allow-alg", "", "Optional comma-separated permitted ML-DSA algorithms")
	fs.StringVar(&authorizedBy, "authorized-by", "", "Authorizing operator identity for audit log")
	fs.BoolVar(&force, "force", false, "Overwrite --out / --chain-out target if present")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(csrPath) == "" {
		fmt.Fprintln(stderr, "error: --csr is required")
		return 2
	}

	var validity time.Duration
	if strings.TrimSpace(validityRaw) != "" {
		var err error
		if validity, err = certificate.ParseValidity(validityRaw); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	}

	permittedSubjectAlgs, err := parseAlgorithmList(allowAlgsRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --allow-alg entry: %v\n", err)
		return 1
	}

	policy := certificate.DefaultEnterpriseEnrollmentPolicy()
	if len(allowDNS) > 0 {
		policy.AllowedDNSDomains = []string(allowDNS)
	}
	if len(allowIP) > 0 {
		policy.AllowedIPCIDRs = []string(allowIP)
	}
	if len(allowURI) > 0 {
		policy.AllowedURIPrefixes = []string(allowURI)
	}
	if len(allowCN) > 0 {
		policy.AllowedCommonNames = []string(allowCN)
	}

	csrPEM, err := readRegularCLIFile(csrPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --csr: %v\n", err)
		return 1
	}

	issueReq := intermediate.IssueLeafRequest{
		CertificateID:          certID,
		CSRPEM:                 csrPEM,
		ProfileName:            profileName,
		PermittedSubjectAlgs:   permittedSubjectAlgs,
		Validity:               validity,
		Authorizer:             policy,
		AuthorizedBy:           resolveAuthorizedBy(authorizedBy),
		CRLDistributionPoints:  crlURLs,
		OCSPServers:            ocspURLs,
		IssuingCertificateURLs: issuerURLs,
	}
	if af.printDigest {
		if strings.TrimSpace(certID) == "" {
			fmt.Fprintln(stderr, "error: --cert-id is required with approvals (the ID is part of the approved subject)")
			return 2
		}
		digest, err := intermediate.IssueLeafApprovalDigest(issueReq)
		if err != nil {
			return errorExit(stderr, err)
		}
		return emitDigest(stdout, authz.ActionIntermediateIssueLeaf, digest)
	}
	if issueReq.Approvals, err = af.load(); err != nil {
		return errorExit(stderr, err)
	}

	mgr, err := openIntermediateManager(cf, *interDir, cfg, stderr)
	if err != nil {
		return errorExit(stderr, err)
	}

	res, err := mgr.IssueLeafFromCSR(context.Background(), issueReq)
	if err != nil {
		return errorExit(stderr, err)
	}

	if strings.TrimSpace(chainOutPath) != "" {
		if _, err := writeExportFile(chainOutPath, res.ChainPEM, force); err != nil {
			fmt.Fprintf(stderr, "error: failed to write --chain-out: %v\n", err)
			return 1
		}
	}

	if strings.TrimSpace(outPath) != "" {
		safeOut, err := writeExportFile(outPath, res.Issued.PEM, force)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to write --out: %v\n", err)
			return 1
		}
		if cf.jsonOut {
			return writeJSON(stdout, stderr, res.Issued.Record)
		}
		fmt.Fprintf(stdout, "Issued Leaf Certificate\n")
		fmt.Fprintf(stdout, "  Certificate ID:        %s\n", res.Issued.Record.CertificateID)
		fmt.Fprintf(stdout, "  Profile:               %s\n", res.Issued.Record.CertificateProfile)
		fmt.Fprintf(stdout, "  Subject:               %s\n", res.Issued.Record.Subject)
		fmt.Fprintf(stdout, "  Issuer:                %s\n", res.Issued.Record.Issuer)
		fmt.Fprintf(stdout, "  Serial Number:         %s\n", res.Issued.Record.SerialNumber)
		fmt.Fprintf(stdout, "  Subject Key Algorithm: %s\n", res.Issued.Record.SubjectKeyAlgorithm)
		fmt.Fprintf(stdout, "  Issuer Sig Algorithm:  %s\n", res.Issued.Record.IssuerSignatureAlgorithm)
		fmt.Fprintf(stdout, "  Cert SHA-256:          %s\n", res.Issued.Record.CertificateFingerprint)
		fmt.Fprintf(stdout, "  Written To:            %s\n", safeOut)
		return 0
	}

	if cf.jsonOut {
		return writeJSON(stdout, stderr, res.Issued.Record)
	}
	_, _ = stdout.Write(res.Issued.PEM)
	return 0
}
