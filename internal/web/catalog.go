package web

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"pqcpki/internal/authz"
	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/revocation"
)

// FlagSpec describes a CLI flag for dynamic form rendering and safe arg construction.
type FlagSpec struct {
	Name        string   `json:"name"`
	Label       string   `json:"label"`
	Type        string   `json:"type"` // string, select, bool, int, list, path
	Required    bool     `json:"required,omitempty"`
	Default     string   `json:"default,omitempty"`
	Options     []string `json:"options,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Help        string   `json:"help,omitempty"`
	SuggestKind string   `json:"suggest_kind,omitempty"` // csr, cert, crl, pub, chain, policy, any
	Advanced    bool     `json:"advanced,omitempty"`
}

// CommandSpec describes one canonical pqc-pki CLI subcommand.
type CommandSpec struct {
	Group               string     `json:"group"`
	Subcommand          string     `json:"subcommand"`
	Title               string     `json:"title"`
	Role                string     `json:"role"`
	Description         string     `json:"description"`
	SupportsCommonFlags bool       `json:"supports_common_flags"`
	SupportsApproval    bool       `json:"supports_approval"`
	SupportsJSON        bool       `json:"supports_json"`
	IsDaemon            bool       `json:"is_daemon,omitempty"`
	Flags               []FlagSpec `json:"flags"`
}

// CommandGroup groups related CommandSpec definitions for sidebar navigation.
type CommandGroup struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Commands    []CommandSpec `json:"commands"`
}

// ExecuteRequest represents a UI command execution payload.
// Either Args/RawCommand (validated against the CLI catalog) or Group+Subcommand+Flags may be supplied.
type ExecuteRequest struct {
	Group      string         `json:"group"`
	Subcommand string         `json:"subcommand"`
	Flags      map[string]any `json:"flags,omitempty"`
	Common     map[string]any `json:"common,omitempty"`
	RawCommand string         `json:"raw_command,omitempty"`
	TimeoutSec int            `json:"timeout_sec,omitempty"`
}

func algOptions() []string {
	algs := pqcmldsa.SupportedAlgorithms()
	out := make([]string, len(algs))
	for i, a := range algs {
		out[i] = string(a)
	}
	return out
}

func actionOptions() []string {
	acts := authz.AllActions()
	out := make([]string, len(acts))
	for i, a := range acts {
		out[i] = string(a)
	}
	return out
}

func commonOverrideFlags() []FlagSpec {
	return []FlagSpec{
		{Name: "dir", Label: "Base Data Dir", Type: "path", Placeholder: "./pki", Help: "Base PKI data directory override (--dir)", Advanced: true},
		{Name: "backend", Label: "Key Backend", Type: "select", Options: []string{"file", "hsm"}, Default: "", Help: "Storage backend override (--backend file|hsm)", Advanced: true},
		{Name: "access-dir", Label: "Access Policy Dir", Type: "path", Placeholder: "./pki/access", Help: "Access policy directory override (--access-dir)", Advanced: true},
		{Name: "audit-file", Label: "Audit Log File", Type: "path", Placeholder: "./pki/audit/audit.jsonl", Help: "Audit JSONL path override (--audit-file)", Advanced: true},
		{Name: "key-dir", Label: "Key Dir Override", Type: "path", Placeholder: "./pki/keys", Help: "Key store directory override (--key-dir)", Advanced: true},
	}
}

func approvalFlagSpecs() []FlagSpec {
	return []FlagSpec{
		{Name: "print-approval-digest", Label: "Print Approval Digest Only", Type: "bool", Help: "Print subject digest for M-of-N operator signing and exit without executing", Advanced: true},
		{Name: "approval", Label: "Signed Approval JSON Files", Type: "list", Placeholder: "alice.json, bob.json", Help: "Signed operator approval JSON path(s), repeatable or comma/newline separated", Advanced: true},
	}
}

// Catalog returns every supported pqc-pki command group and subcommand derived
// directly from the canonical CLI specifications.
func Catalog() []CommandGroup {
	algs := algOptions()
	leafProfiles := certificate.SupportedLeafProfiles()
	reasons := revocation.SupportedReasons()
	actions := actionOptions()

	return []CommandGroup{
		{
			ID:          "root",
			Title:       "Root CA (Role A)",
			Description: "Offline trust anchor initialization, Intermediate CSR signing, CRL publishing, and inspection.",
			Commands: []CommandSpec{
				{
					Group: "root", Subcommand: "init", Title: "root init", Role: "Root CA (Offline)",
					Description:         "Generate a dedicated Root CA ML-DSA key pair and self-signed X.509 v3 Root certificate.",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "algorithm", Label: "ML-DSA Algorithm", Type: "select", Options: algs, Default: string(pqcmldsa.DefaultAlgorithm)},
						{Name: "common-name", Label: "Common Name", Type: "string", Default: "IntelliDiode Root CA"},
						{Name: "org", Label: "Organization", Type: "string", Default: "IntelliDiode"},
						{Name: "ou", Label: "Organizational Unit", Type: "string", Placeholder: "Security Engineering"},
						{Name: "country", Label: "Country (2-letter)", Type: "string", Placeholder: "IN"},
						{Name: "validity", Label: "Validity", Type: "string", Default: "15y", Help: "Duration such as 15y, 3650d, or 8760h"},
						{Name: "max-path-len", Label: "Max Path Length", Type: "int", Default: "1"},
						{Name: "authorized-by", Label: "Authorized By", Type: "string", Placeholder: "root-ceremony-admin"},
						{Name: "resume", Label: "Resume Existing Key", Type: "bool", Help: "Complete interrupted init using existing Root key without generating a new key", Advanced: true},
						{Name: "root-dir", Label: "Root Dir Override", Type: "path", Placeholder: "./pki/root", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool", Default: "false"},
					},
				},
				{
					Group: "root", Subcommand: "sign-intermediate", Title: "root sign-intermediate", Role: "Root CA (Offline)",
					Description:         "Validate an Intermediate CA CSR and issue an X.509 v3 Intermediate CA certificate (pathLen=0).",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "csr", Label: "Intermediate CSR File", Type: "path", Required: true, SuggestKind: "csr", Placeholder: "./pki/intermediate/requests/intermediate-ca.csr.pem"},
						{Name: "out", Label: "Output Certificate File", Type: "path", SuggestKind: "cert", Placeholder: "./intermediate-ca.crt.pem"},
						{Name: "validity", Label: "Validity", Type: "string", Default: "5y"},
						{Name: "cert-id", Label: "Certificate ID", Type: "string", Default: "intermediate-ca"},
						{Name: "allow-alg", Label: "Permitted CSR Algorithms", Type: "string", Placeholder: "ML-DSA-44,ML-DSA-65,ML-DSA-87", Advanced: true},
						{Name: "authorized-by", Label: "Authorized By", Type: "string", Placeholder: "root-admin"},
						{Name: "crl-url", Label: "CRL Distribution URLs", Type: "list", Placeholder: "http://pki.example/root.crl", Advanced: true},
						{Name: "ocsp-url", Label: "OCSP URLs", Type: "list", Advanced: true},
						{Name: "issuer-url", Label: "Issuer AIA URLs", Type: "list", Advanced: true},
						{Name: "force", Label: "Overwrite Output", Type: "bool", Advanced: true},
						{Name: "root-dir", Label: "Root Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "root", Subcommand: "inspect", Title: "root inspect", Role: "Root CA (Offline)",
					Description:         "Inspect Root CA certificate metadata, Subject Key Identifier, and PEM without exposing private keys.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "root-dir", Label: "Root Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "root", Subcommand: "verify", Title: "root verify", Role: "Root CA (Offline)",
					Description:         "Verify Root CA X.509 v3 constraints, self-signature, key correspondence, and optional explicit trust anchor.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "trust-anchor", Label: "Trust Anchor PEM", Type: "path", SuggestKind: "cert", Placeholder: "./pki/root/certificates/root-ca.crt.pem"},
						{Name: "cert", Label: "Certificate Override PEM", Type: "path", SuggestKind: "cert", Advanced: true},
						{Name: "root-dir", Label: "Root Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "root", Subcommand: "export", Title: "root export", Role: "Root CA (Offline)",
					Description:         "Export the Root CA public certificate PEM.",
					SupportsCommonFlags: true,
					Flags: []FlagSpec{
						{Name: "out", Label: "Output File", Type: "path", Placeholder: "./root-ca.crt.pem"},
						{Name: "force", Label: "Overwrite Output", Type: "bool", Advanced: true},
						{Name: "root-dir", Label: "Root Dir Override", Type: "path", Advanced: true},
					},
				},
				{
					Group: "root", Subcommand: "revoke", Title: "root revoke", Role: "Root CA (Offline)",
					Description:         "Revoke an Intermediate CA certificate issued by the Root CA.",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "serial", Label: "Serial Hex", Type: "string", Required: true, Placeholder: "a1b2c3..."},
						{Name: "reason", Label: "Revocation Reason", Type: "select", Options: reasons, Default: "unspecified"},
						{Name: "authorized-by", Label: "Authorized By", Type: "string", Placeholder: "root-admin"},
						{Name: "root-dir", Label: "Root Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "root", Subcommand: "crl", Title: "root crl", Role: "Root CA (Offline)",
					Description:         "Sign and publish the Root CA Certificate Revocation List (CRL).",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "next-update", Label: "Next Update Window", Type: "string", Default: "90d", Help: "CRL validity window, max 366d"},
						{Name: "out", Label: "Extra CRL PEM Path", Type: "path", SuggestKind: "crl", Placeholder: "./root.crl.pem"},
						{Name: "authorized-by", Label: "Authorized By", Type: "string"},
						{Name: "force", Label: "Overwrite Output", Type: "bool", Advanced: true},
						{Name: "root-dir", Label: "Root Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
			},
		},
		{
			ID:          "intermediate",
			Title:       "Intermediate CA (Role B)",
			Description: "Independent Intermediate CA keypair, CSR, cert import, CRL, revocation, and OCSP responder.",
			Commands: []CommandSpec{
				{
					Group: "intermediate", Subcommand: "init", Title: "intermediate init", Role: "Intermediate CA",
					Description:         "Generate an independent ML-DSA key pair on the Intermediate CA.",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "algorithm", Label: "ML-DSA Algorithm", Type: "select", Options: algs, Default: string(pqcmldsa.DefaultAlgorithm)},
						{Name: "authorized-by", Label: "Authorized By", Type: "string"},
						{Name: "intermediate-dir", Label: "Intermediate Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "intermediate", Subcommand: "create-csr", Title: "intermediate create-csr", Role: "Intermediate CA",
					Description:         "Create an ML-DSA signed Intermediate CA Certificate Signing Request (without exposing private keys).",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "common-name", Label: "Common Name", Type: "string", Default: "IntelliDiode Intermediate CA"},
						{Name: "org", Label: "Organization", Type: "string", Default: "IntelliDiode"},
						{Name: "ou", Label: "Organizational Unit", Type: "string"},
						{Name: "country", Label: "Country (2-letter)", Type: "string"},
						{Name: "out", Label: "Output CSR File", Type: "path", SuggestKind: "csr", Placeholder: "./intermediate-ca.csr.pem"},
						{Name: "force", Label: "Overwrite Existing CSR", Type: "bool", Advanced: true},
						{Name: "intermediate-dir", Label: "Intermediate Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "intermediate", Subcommand: "import-certificate", Title: "intermediate import-certificate", Role: "Intermediate CA",
					Description:         "Validate and install the Root-signed Intermediate CA certificate against the local key and Root CA.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "cert", Label: "Signed Intermediate Cert", Type: "path", Required: true, SuggestKind: "cert", Placeholder: "./intermediate-ca.crt.pem"},
						{Name: "root", Label: "Trusted Root Cert", Type: "path", Required: true, SuggestKind: "cert", Placeholder: "./pki/root/certificates/root-ca.crt.pem"},
						{Name: "authorized-by", Label: "Authorized By", Type: "string"},
						{Name: "intermediate-dir", Label: "Intermediate Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "intermediate", Subcommand: "inspect", Title: "intermediate inspect", Role: "Intermediate CA",
					Description:         "Inspect Intermediate CA key metadata, CSR, and imported certificate.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "intermediate-dir", Label: "Intermediate Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "intermediate", Subcommand: "verify", Title: "intermediate verify", Role: "Intermediate CA",
					Description:         "Verify the Root -> Intermediate certificate chain against a trusted Root CA certificate.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "root", Label: "Trusted Root Cert", Type: "path", Required: true, SuggestKind: "cert", Placeholder: "./pki/root/certificates/root-ca.crt.pem"},
						{Name: "cert", Label: "Intermediate Cert Override", Type: "path", SuggestKind: "cert", Advanced: true},
						{Name: "intermediate-dir", Label: "Intermediate Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "intermediate", Subcommand: "revoke", Title: "intermediate revoke", Role: "Intermediate CA",
					Description:         "Revoke a Leaf certificate issued by this Intermediate CA.",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "serial", Label: "Leaf Serial Hex", Type: "string", Required: true, Placeholder: "d4e5f6..."},
						{Name: "reason", Label: "Revocation Reason", Type: "select", Options: reasons, Default: "unspecified"},
						{Name: "authorized-by", Label: "Authorized By", Type: "string"},
						{Name: "intermediate-dir", Label: "Intermediate Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "intermediate", Subcommand: "crl", Title: "intermediate crl", Role: "Intermediate CA",
					Description:         "Sign and publish the Intermediate CA Certificate Revocation List (CRL).",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "next-update", Label: "Next Update Window", Type: "string", Default: "7d"},
						{Name: "out", Label: "Extra CRL PEM Path", Type: "path", SuggestKind: "crl", Placeholder: "./intermediate.crl.pem"},
						{Name: "authorized-by", Label: "Authorized By", Type: "string"},
						{Name: "force", Label: "Overwrite Output", Type: "bool", Advanced: true},
						{Name: "intermediate-dir", Label: "Intermediate Dir Override", Type: "path", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "intermediate", Subcommand: "ocsp-serve", Title: "intermediate ocsp-serve", Role: "Intermediate CA (Daemon)",
					Description:         "Run the RFC 6960 OCSP HTTP responder as a managed background service.",
					SupportsCommonFlags: true, IsDaemon: true,
					Flags: []FlagSpec{
						{Name: "listen", Label: "Listen Address", Type: "string", Default: "127.0.0.1:8080"},
						{Name: "validity", Label: "Response Validity", Type: "string", Default: "1h"},
						{Name: "max-concurrent", Label: "Max Concurrent Signs", Type: "int", Default: "8"},
						{Name: "responder-cert", Label: "Delegated Responder Cert", Type: "path", SuggestKind: "cert", Help: "Required in production profile (--profile ocsp-signer cert)"},
						{Name: "responder-key-id", Label: "Delegated Responder Key ID", Type: "string"},
						{Name: "leaf-dir", Label: "Delegated Key Leaf Dir", Type: "path", Advanced: true},
						{Name: "intermediate-dir", Label: "Intermediate Dir Override", Type: "path", Advanced: true},
					},
				},
			},
		},
		{
			ID:          "leaf",
			Title:       "Leaf Endpoint (Role C)",
			Description: "Endpoint key/CSR generation and policy-enforced Intermediate CA leaf issuance.",
			Commands: []CommandSpec{
				{
					Group: "leaf", Subcommand: "create-csr", Title: "leaf create-csr", Role: "Leaf Endpoint",
					Description:         "Generate an endpoint-local ML-DSA key pair and CSR without transferring private keys to any CA.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "id", Label: "Key ID", Type: "string", Placeholder: "api-intellidiode-local"},
						{Name: "algorithm", Label: "ML-DSA Algorithm", Type: "select", Options: algs, Default: string(pqcmldsa.DefaultAlgorithm)},
						{Name: "common-name", Label: "Common Name", Type: "string", Placeholder: "api.intellidiode.local"},
						{Name: "dns", Label: "DNS SANs", Type: "list", Placeholder: "api.intellidiode.local"},
						{Name: "ip", Label: "IP SANs", Type: "list", Placeholder: "192.168.1.100"},
						{Name: "uri", Label: "URI SANs", Type: "list", Placeholder: "spiffe://intellidiode.local/api"},
						{Name: "org", Label: "Organization", Type: "string"},
						{Name: "ou", Label: "Organizational Unit", Type: "string", Advanced: true},
						{Name: "country", Label: "Country (2-letter)", Type: "string", Advanced: true},
						{Name: "csr-out", Label: "Output CSR File", Type: "path", Placeholder: "./api.csr.pem"},
						{Name: "key-out", Label: "Dev Key Output File (0600)", Type: "path", Help: "Writes unencrypted PKCS#8 private key ONLY to local file; never shown in GUI"},
						{Name: "leaf-dir", Label: "Leaf Dir Override", Type: "path", Advanced: true},
						{Name: "force", Label: "Overwrite / Reuse Active Key", Type: "bool", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "leaf", Subcommand: "issue", Title: "leaf issue", Role: "Intermediate CA",
					Description:         "Validate a Leaf CSR against enrollment policy & profile rules and issue a signed Leaf certificate.",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "csr", Label: "Leaf CSR File", Type: "path", Required: true, SuggestKind: "csr", Placeholder: "./api.csr.pem"},
						{Name: "profile", Label: "Certificate Profile", Type: "select", Options: leafProfiles, Default: certificate.ProfileServer},
						{Name: "validity", Label: "Validity", Type: "string", Default: "90d", Placeholder: "90d (30d default for ocsp-signer)"},
						{Name: "cert-id", Label: "Certificate ID", Type: "string", Placeholder: "api-server"},
						{Name: "out", Label: "Output Leaf Cert File", Type: "path", Placeholder: "./api.crt.pem"},
						{Name: "chain-out", Label: "Output Chain Bundle File", Type: "path", Placeholder: "./api-chain.pem"},
						{Name: "authorized-by", Label: "Authorized By", Type: "string"},
						{Name: "allow-dns", Label: "Allowed DNS Rules", Type: "list", Placeholder: ".intellidiode.local", Advanced: true},
						{Name: "allow-ip", Label: "Allowed IP CIDRs", Type: "list", Placeholder: "192.168.0.0/16", Advanced: true},
						{Name: "allow-uri", Label: "Allowed URI Prefixes", Type: "list", Advanced: true},
						{Name: "allow-cn", Label: "Allowed Common Names", Type: "list", Help: "Required for SAN-less profiles such as ocsp-signer", Advanced: true},
						{Name: "allow-alg", Label: "Allowed Algorithms", Type: "string", Advanced: true},
						{Name: "crl-url", Label: "CRL Distribution URLs", Type: "list", Advanced: true},
						{Name: "ocsp-url", Label: "OCSP Responder URLs", Type: "list", Advanced: true},
						{Name: "issuer-url", Label: "Issuer AIA URLs", Type: "list", Advanced: true},
						{Name: "intermediate-dir", Label: "Intermediate Dir Override", Type: "path", Advanced: true},
						{Name: "force", Label: "Overwrite Output", Type: "bool", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
			},
		},
		{
			ID:          "certificate",
			Title:       "Certificate & Chain",
			Description: "Inspect certificates, verify full 3-tier chains (+ CRL/OCSP), and build TLS chain bundles.",
			Commands: []CommandSpec{
				{
					Group: "certificate", Subcommand: "inspect", Title: "certificate inspect", Role: "Verification",
					Description:         "Inspect X.509 v3 certificate extensions, SANs, SKI/AKI, and fingerprints without private keys.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "cert", Label: "Certificate PEM Path", Type: "path", Required: true, SuggestKind: "cert", Placeholder: "./api.crt.pem"},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "certificate", Subcommand: "verify", Title: "certificate verify", Role: "Verification",
					Description:         "Verify a complete Root -> Intermediate -> Leaf chain with hostname/IP/URI, EKU, CRL, or OCSP validation.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "leaf", Label: "Leaf / Chain PEM", Type: "path", Required: true, SuggestKind: "cert", Placeholder: "./api.crt.pem"},
						{Name: "intermediate", Label: "Intermediate Cert PEM(s)", Type: "list", SuggestKind: "cert", Placeholder: "./pki/intermediate/certificates/intermediate-ca.crt.pem"},
						{Name: "root", Label: "Trusted Root Cert PEM", Type: "path", Required: true, SuggestKind: "cert", Placeholder: "./pki/root/certificates/root-ca.crt.pem"},
						{Name: "dns", Label: "Expected DNS SAN", Type: "string", Placeholder: "api.intellidiode.local"},
						{Name: "ip", Label: "Expected IP SAN", Type: "string", Placeholder: "192.168.1.100"},
						{Name: "uri", Label: "Expected URI SAN", Type: "string", Advanced: true},
						{Name: "eku", Label: "Extended Key Usage", Type: "select", Options: []string{"", "server", "client", "mtls", "any"}, Default: ""},
						{Name: "crl", Label: "CRL File(s) (PEM/DER)", Type: "list", SuggestKind: "crl", Advanced: true},
						{Name: "fetch-crl", Label: "Fetch CRL Distribution Points", Type: "bool", Advanced: true},
						{Name: "ocsp", Label: "Query OCSP Responder", Type: "bool", Advanced: true},
						{Name: "ocsp-url", Label: "OCSP Responder URL Override", Type: "string", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "certificate", Subcommand: "export-chain", Title: "certificate export-chain", Role: "Verification",
					Description:         "Build a Leaf + Intermediate TLS chain bundle PEM (excluding the Root CA).",
					SupportsCommonFlags: true,
					Flags: []FlagSpec{
						{Name: "leaf", Label: "Leaf Certificate PEM", Type: "path", Required: true, SuggestKind: "cert", Placeholder: "./api.crt.pem"},
						{Name: "intermediate", Label: "Intermediate Certificate PEM", Type: "path", Required: true, SuggestKind: "cert", Placeholder: "./intermediate-ca.crt.pem"},
						{Name: "out", Label: "Output Chain File", Type: "path", Placeholder: "./api-chain.pem"},
						{Name: "force", Label: "Overwrite Output", Type: "bool", Advanced: true},
					},
				},
			},
		},
		{
			ID:          "key",
			Title:       "Key Management",
			Description: "Standalone ML-DSA key pair lifecycle, verification, rotation, and public key export.",
			Commands: []CommandSpec{
				{
					Group: "key", Subcommand: "generate", Title: "key generate", Role: "Key Manager",
					Description:         "Generate a new ML-DSA key pair in the configured backend.",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "id", Label: "Key ID", Type: "string", Required: true, Placeholder: "service-signing-key"},
						{Name: "algorithm", Label: "ML-DSA Algorithm", Type: "select", Options: algs, Default: string(pqcmldsa.DefaultAlgorithm)},
						{Name: "role", Label: "Role Tag", Type: "string", Placeholder: "root | intermediate | leaf"},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "key", Subcommand: "list", Title: "key list", Role: "Key Manager",
					Description:         "List managed key metadata records in the key store.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "key", Subcommand: "inspect", Title: "key inspect", Role: "Key Manager",
					Description:         "Inspect key metadata and PKIX public key without exposing private keys.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "id", Label: "Key ID", Type: "string", Required: true, Placeholder: "root-ca-key"},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "key", Subcommand: "export-public", Title: "key export-public", Role: "Key Manager",
					Description:         "Export a key's SubjectPublicKeyInfo (PKIX) public key PEM.",
					SupportsCommonFlags: true,
					Flags: []FlagSpec{
						{Name: "id", Label: "Key ID", Type: "string", Required: true},
						{Name: "out", Label: "Output Public Key PEM", Type: "path", Placeholder: "./public.pem"},
						{Name: "force", Label: "Overwrite Output", Type: "bool", Advanced: true},
					},
				},
				{
					Group: "key", Subcommand: "verify", Title: "key verify", Role: "Key Manager",
					Description:         "Verify public/private key matching, ML-DSA signing, verification, and tamper rejection.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "id", Label: "Key ID", Type: "string", Required: true},
						{Name: "message", Label: "Custom Probe Message", Type: "string", Placeholder: "Optional test payload"},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "key", Subcommand: "rotate", Title: "key rotate", Role: "Key Manager",
					Description:         "Explicitly rotate an active key to a new key ID while preserving historical public keys.",
					SupportsCommonFlags: true, SupportsApproval: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "id", Label: "Existing Key ID", Type: "string", Required: true},
						{Name: "new-id", Label: "New Key ID", Type: "string", Placeholder: "Auto-generated if empty"},
						{Name: "algorithm", Label: "Replacement Algorithm", Type: "select", Options: append([]string{""}, algs...), Default: ""},
						{Name: "role", Label: "Replacement Role", Type: "string", Advanced: true},
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
			},
		},
		{
			ID:          "operator",
			Title:       "Operator Quorum",
			Description: "Manage operator ML-DSA approval keys and sign M-of-N action digests.",
			Commands: []CommandSpec{
				{
					Group: "operator", Subcommand: "keygen", Title: "operator keygen", Role: "Governance",
					Description:         "Generate an operator ML-DSA approval key pair on local disk (0600).",
					SupportsCommonFlags: false,
					Flags: []FlagSpec{
						{Name: "id", Label: "Operator ID", Type: "string", Required: true, Placeholder: "alice"},
						{Name: "algorithm", Label: "ML-DSA Algorithm", Type: "select", Options: algs, Default: string(pqcmldsa.DefaultAlgorithm)},
						{Name: "key-out", Label: "Private Key Path (0600)", Type: "path", Required: true, Placeholder: "./alice.key.pem"},
						{Name: "pub-out", Label: "Public Key Path", Type: "path", Required: true, Placeholder: "./alice.pub.pem"},
					},
				},
				{
					Group: "operator", Subcommand: "approve", Title: "operator approve", Role: "Governance",
					Description:         "Sign an action approval subject digest with an operator key.",
					SupportsCommonFlags: false,
					Flags: []FlagSpec{
						{Name: "id", Label: "Operator ID", Type: "string", Required: true, Placeholder: "alice"},
						{Name: "key", Label: "Operator Private Key Path", Type: "path", Required: true, Placeholder: "./alice.key.pem"},
						{Name: "action", Label: "Action Name", Type: "select", Required: true, Options: actions, Default: string(authz.ActionRootInit)},
						{Name: "digest", Label: "Subject Digest (sha256:...)", Type: "string", Required: true, Placeholder: "sha256:..."},
						{Name: "ttl", Label: "Approval TTL", Type: "string", Default: "30m"},
						{Name: "out", Label: "Output Approval JSON", Type: "path", Placeholder: "./alice-approval.json"},
					},
				},
			},
		},
		{
			ID:          "access",
			Title:       "Access Policy",
			Description: "Initialize, inspect, compute digest for, and update the quorum RBAC access policy.",
			Commands: []CommandSpec{
				{
					Group: "access", Subcommand: "init", Title: "access init", Role: "Governance",
					Description:         "Install the initial signed operator RBAC policy in the access directory.",
					SupportsCommonFlags: true,
					Flags: []FlagSpec{
						{Name: "operator", Label: "Operators", Type: "list", Required: true, Placeholder: "alice=root-officer+ca-operator:alice.pub.pem", Help: "Format: id=role1+role2:pubkey.pem"},
						{Name: "quorum", Label: "Quorum Overrides", Type: "list", Placeholder: "root.init=2", Advanced: true},
						{Name: "max-approval-ttl", Label: "Max Approval TTL", Type: "string", Default: "1h"},
						{Name: "description", Label: "Policy Description", Type: "string", Placeholder: "Enterprise PQC-PKI Quorum Policy"},
					},
				},
				{
					Group: "access", Subcommand: "show", Title: "access show", Role: "Governance",
					Description:         "Display the installed access policy, operators, key fingerprints, and quorum thresholds.",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "access", Subcommand: "digest", Title: "access digest", Role: "Governance",
					Description:         "Compute the approval subject digest for a proposed policy JSON update.",
					SupportsCommonFlags: false,
					Flags: []FlagSpec{
						{Name: "policy", Label: "Proposed Policy JSON", Type: "path", Required: true, Placeholder: "./policy-v2.json"},
					},
				},
				{
					Group: "access", Subcommand: "update", Title: "access update", Role: "Governance",
					Description:         "Apply a signed policy update requiring access.policy-update quorum approvals.",
					SupportsCommonFlags: true, SupportsApproval: true,
					Flags: []FlagSpec{
						{Name: "policy", Label: "Proposed Policy JSON", Type: "path", Required: true, Placeholder: "./policy-v2.json"},
					},
				},
			},
		},
		{
			ID:          "audit",
			Title:       "Audit Trail",
			Description: "Verify local hash-chained audit logs and synchronize/verify remote WORM audit sinks.",
			Commands: []CommandSpec{
				{
					Group: "audit", Subcommand: "verify", Title: "audit verify", Role: "Audit",
					Description:         "Verify the SHA-256 tamper-evident hash chain across the local JSONL audit log.",
					SupportsCommonFlags: true,
					Flags:               []FlagSpec{},
				},
				{
					Group: "audit", Subcommand: "forward", Title: "audit forward", Role: "Audit",
					Description:         "Forward pending local audit records to the configured remote WORM audit sink.",
					SupportsCommonFlags: true,
					Flags:               []FlagSpec{},
				},
				{
					Group: "audit", Subcommand: "status", Title: "audit status", Role: "Audit",
					Description:         "Report local, forwarded, and pending audit record counts (exit code 4 if records are pending).",
					SupportsCommonFlags: true, SupportsJSON: true,
					Flags: []FlagSpec{
						{Name: "json", Label: "JSON Output", Type: "bool"},
					},
				},
				{
					Group: "audit", Subcommand: "verify-remote", Title: "audit verify-remote", Role: "Audit",
					Description:         "Verify that remote WORM audit copies match the local hash-chained audit log.",
					SupportsCommonFlags: true,
					Flags:               []FlagSpec{},
				},
			},
		},
	}
}

// FindCommand looks up a canonical CommandSpec by group and subcommand.
func FindCommand(group, subcommand string) (CommandSpec, bool) {
	for _, g := range Catalog() {
		if g.ID != group {
			continue
		}
		for _, cmd := range g.Commands {
			if cmd.Subcommand == subcommand {
				return cmd, true
			}
		}
	}
	return CommandSpec{}, false
}

// BuildArgs validates req against the canonical command catalog and constructs
// exact argv elements (never executed via a shell).
func BuildArgs(req ExecuteRequest) (CommandSpec, []string, error) {
	if raw := strings.TrimSpace(req.RawCommand); raw != "" {
		tokens, err := SplitCLIArgs(raw)
		if err != nil {
			return CommandSpec{}, nil, pkierrors.Wrap("parse_cli_args", pkierrors.ErrInvalidInput, err.Error())
		}
		if len(tokens) > 0 {
			base := tokens[0]
			if base == "pqc-pki" || strings.HasSuffix(base, "/pqc-pki") || strings.HasSuffix(base, `\pqc-pki`) || strings.HasSuffix(base, "pqc-pki-postgres") {
				tokens = tokens[1:]
			}
		}
		spec, err := ValidateInvocation(tokens)
		if err != nil {
			return CommandSpec{}, nil, err
		}
		return spec, tokens, nil
	}

	spec, ok := FindCommand(strings.TrimSpace(req.Group), strings.TrimSpace(req.Subcommand))
	if !ok {
		return CommandSpec{}, nil, pkierrors.Wrap("validate_command", pkierrors.ErrInvalidInput, fmt.Sprintf("unknown command %q %q", req.Group, req.Subcommand))
	}

	allowed := make(map[string]FlagSpec, len(spec.Flags)+8)
	order := make([]FlagSpec, 0, len(spec.Flags)+8)
	for _, f := range spec.Flags {
		allowed[f.Name] = f
		order = append(order, f)
	}
	if spec.SupportsApproval {
		for _, f := range approvalFlagSpecs() {
			if _, exists := allowed[f.Name]; !exists {
				allowed[f.Name] = f
				order = append(order, f)
			}
		}
	}
	if spec.SupportsCommonFlags {
		for _, f := range commonOverrideFlags() {
			if _, exists := allowed[f.Name]; !exists {
				allowed[f.Name] = f
				order = append(order, f)
			}
		}
	}

	combined := make(map[string]any, len(req.Common)+len(req.Flags))
	for k, v := range req.Common {
		combined[k] = v
	}
	for k, v := range req.Flags {
		combined[k] = v
	}

	args := []string{spec.Group, spec.Subcommand}
	for _, f := range order {
		val, present := combined[f.Name]
		if !present || val == nil {
			continue
		}
		switch f.Type {
		case "bool":
			b, ok := toBool(val)
			if ok && b {
				args = append(args, "--"+f.Name)
			}
		case "list":
			items := toStringList(val)
			for _, item := range items {
				if err := checkNoControlChars(item); err != nil {
					return CommandSpec{}, nil, err
				}
				args = append(args, "--"+f.Name, item)
			}
		default:
			s := strings.TrimSpace(fmt.Sprintf("%v", val))
			if s == "" {
				continue
			}
			if err := checkNoControlChars(s); err != nil {
				return CommandSpec{}, nil, err
			}
			args = append(args, "--"+f.Name, s)
		}
	}

	for key := range combined {
		if _, known := allowed[key]; !known {
			return CommandSpec{}, nil, pkierrors.Wrap("validate_command", pkierrors.ErrInvalidInput, fmt.Sprintf("flag --%s is not supported by %s %s", key, spec.Group, spec.Subcommand))
		}
	}

	return spec, args, nil
}

// ValidateInvocation confirms argv targets an allowed pqc-pki catalog command
// without NUL bytes or recursive web-server launches.
func ValidateInvocation(args []string) (CommandSpec, error) {
	if len(args) < 2 {
		return CommandSpec{}, pkierrors.Wrap("validate_command", pkierrors.ErrInvalidInput, "command requires <group> <subcommand>")
	}
	for _, a := range args {
		if err := checkNoControlChars(a); err != nil {
			return CommandSpec{}, err
		}
	}
	spec, ok := FindCommand(args[0], args[1])
	if !ok {
		return CommandSpec{}, pkierrors.Wrap("validate_command", pkierrors.ErrInvalidInput, fmt.Sprintf("command %q %q is not an allowed PKI CLI operation", args[0], args[1]))
	}
	return spec, nil
}

// CommonFlagMetadata returns shared override and approval flag definitions for UI rendering.
func CommonFlagMetadata() (common []FlagSpec, approval []FlagSpec) {
	return commonOverrideFlags(), approvalFlagSpecs()
}

// SplitCLIArgs splits a CLI argument string supporting single/double quotes and
// backslash escapes without invoking a shell.
func SplitCLIArgs(raw string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	tokenStarted := false

	for _, r := range raw {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			tokenStarted = true
			continue
		}
		if r == '\\' && !inSingle {
			escaped = true
			tokenStarted = true
			continue
		}
		if r == '\'' && !inDouble {
			inSingle = !inSingle
			tokenStarted = true
			continue
		}
		if r == '"' && !inSingle {
			inDouble = !inDouble
			tokenStarted = true
			continue
		}
		if unicode.IsSpace(r) && !inSingle && !inDouble {
			if tokenStarted {
				args = append(args, cur.String())
				cur.Reset()
				tokenStarted = false
			}
			continue
		}
		cur.WriteRune(r)
		tokenStarted = true
	}
	if escaped || inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote or escape in command line")
	}
	if tokenStarted {
		args = append(args, cur.String())
	}
	return args, nil
}

// FormatCommandLine renders an argv slice cleanly for display and copy-paste.
func FormatCommandLine(args []string) string {
	quoted := make([]string, 0, len(args)+1)
	quoted = append(quoted, "pqc-pki")
	for _, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\"'\\$") {
			quoted = append(quoted, fmt.Sprintf("%q", a))
		} else {
			quoted = append(quoted, a)
		}
	}
	return strings.Join(quoted, " ")
}

func checkNoControlChars(s string) error {
	if strings.ContainsRune(s, '\x00') {
		return pkierrors.Wrap("validate_input", pkierrors.ErrInvalidInput, "NUL byte not permitted in CLI arguments")
	}
	return nil
}

func toBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		low := strings.ToLower(strings.TrimSpace(x))
		return low == "true" || low == "1" || low == "yes", low == "true" || low == "false" || low == "1" || low == "0"
	default:
		return false, false
	}
}

func toStringList(v any) []string {
	var out []string
	appendParts := func(s string) {
		for _, line := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' }) {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && !slices.Contains(out, trimmed) {
				out = append(out, trimmed)
			}
		}
	}
	switch x := v.(type) {
	case string:
		appendParts(x)
	case []string:
		for _, item := range x {
			appendParts(item)
		}
	case []any:
		for _, item := range x {
			appendParts(fmt.Sprintf("%v", item))
		}
	default:
		appendParts(fmt.Sprintf("%v", x))
	}
	return out
}
