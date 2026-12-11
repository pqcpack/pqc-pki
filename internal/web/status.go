package web

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"pqcpki/internal/audit"
	"pqcpki/internal/authz"
	"pqcpki/internal/certificate"
	"pqcpki/internal/config"
	"pqcpki/internal/filesystem"
	"pqcpki/internal/keystore"
)

const maxWorkspaceSuggestions = 100

// WorkspaceStatus summarizes non-secret PKI state for the Web GUI dashboard.
// It never accesses private key directories or secret material.
type WorkspaceStatus struct {
	DataDir         string                          `json:"data_dir"`
	Backend         string                          `json:"backend"`
	Profile         string                          `json:"profile"`
	DevelopmentOnly bool                            `json:"development_only"`
	RootCA          *CAStatusSummary                `json:"root_ca"`
	IntermediateCA  *IntermediateStatusSummary      `json:"intermediate_ca"`
	Keys            []keystore.KeyMetadata          `json:"keys"`
	IssuedLeafCount int                             `json:"issued_leaf_count"`
	IssuedLeafs     []certificate.CertificateRecord `json:"issued_leafs"`
	AccessPolicy    *PolicySummary                  `json:"access_policy"`
	Audit           AuditStatusSummary              `json:"audit"`
	OCSP            DaemonStatus                    `json:"ocsp"`
	SuggestedFiles  SuggestedWorkspaceFiles         `json:"suggested_files"`
}

// CAStatusSummary holds public status of a CA certificate tier.
type CAStatusSummary struct {
	Initialized bool                           `json:"initialized"`
	CertPath    string                         `json:"cert_path,omitempty"`
	Record      *certificate.CertificateRecord `json:"record,omitempty"`
}

// IntermediateStatusSummary holds public status of Intermediate CA state.
type IntermediateStatusSummary struct {
	KeyInitialized bool                           `json:"key_initialized"`
	CSRGenerated   bool                           `json:"csr_generated"`
	CSRPath        string                         `json:"csr_path,omitempty"`
	CertImported   bool                           `json:"cert_imported"`
	CertPath       string                         `json:"cert_path,omitempty"`
	Record         *certificate.CertificateRecord `json:"record,omitempty"`
}

// PolicySummary summarizes non-secret RBAC access policy configuration.
type PolicySummary struct {
	Installed   bool           `json:"installed"`
	Path        string         `json:"path,omitempty"`
	Serial      int            `json:"serial,omitempty"`
	Hash        string         `json:"hash,omitempty"`
	Operators   []string       `json:"operators,omitempty"`
	Quorum      map[string]int `json:"quorum,omitempty"`
	Description string         `json:"description,omitempty"`
}

// AuditStatusSummary summarizes local hash-chained audit verification.
type AuditStatusSummary struct {
	Path     string `json:"path"`
	Exists   bool   `json:"exists"`
	Records  int    `json:"records"`
	Verified bool   `json:"verified"`
	Error    string `json:"error,omitempty"`
}

// SuggestedWorkspaceFiles lists safe non-secret paths inside the workspace to
// accelerate CLI flag entry in the GUI (never includes private keys).
type SuggestedWorkspaceFiles struct {
	CSRs     []string `json:"csrs,omitempty"`
	Certs    []string `json:"certs,omitempty"`
	CRLs     []string `json:"crls,omitempty"`
	Policies []string `json:"policies,omitempty"`
}

// InspectWorkspace inspects public metadata and artifacts inside dataDirOverride
// without ever reading private key files.
func InspectWorkspace(cfg config.Config, dataDirOverride string, daemon DaemonStatus) WorkspaceStatus {
	dataDir := cfg.DataDir
	if strings.TrimSpace(dataDirOverride) != "" {
		dataDir = dataDirOverride
	}

	rootDir := cfg.ResolveRootDir("", dataDirOverride)
	interDir := cfg.ResolveIntermediateDir("", dataDirOverride)
	leafDir := cfg.ResolveLeafDir("", dataDirOverride)
	keyDir := cfg.ResolveKeyDir("", dataDirOverride)
	accessDir := cfg.ResolveAccessDir("", dataDirOverride)
	auditPath := cfg.ResolveAuditFile("", dataDirOverride)

	st := WorkspaceStatus{
		DataDir:         dataDir,
		Backend:         cfg.Backend,
		Profile:         cfg.Profile,
		DevelopmentOnly: !cfg.IsProduction() && strings.EqualFold(cfg.Backend, keystore.BackendFile),
		RootCA:          &CAStatusSummary{},
		IntermediateCA:  &IntermediateStatusSummary{},
		AccessPolicy:    &PolicySummary{},
		Audit: AuditStatusSummary{
			Path: auditPath,
		},
		OCSP: daemon,
	}

	// Root CA public certificate & record.
	if certPath := filepath.Join(rootDir, "certificates", "root-ca.crt.pem"); fileExists(certPath) {
		st.RootCA.CertPath = certPath
		st.RootCA.Initialized = true
		st.SuggestedFiles.Certs = append(st.SuggestedFiles.Certs, certPath)
	}
	if _, rec, _, err := certificate.LoadCertificateArtifact(filepath.Join(rootDir, "certificates"), "root-ca.crt.pem", "root-ca.record.json"); err == nil {
		st.RootCA.Initialized = true
		st.RootCA.Record = &rec
	}

	// Intermediate CA key metadata, CSR, cert, and issued Leaf records.
	if fileExists(filepath.Join(interDir, "metadata", "intermediate-ca.json")) {
		st.IntermediateCA.KeyInitialized = true
	}
	if csrPath := filepath.Join(interDir, "requests", "intermediate-ca.csr.pem"); fileExists(csrPath) {
		st.IntermediateCA.CSRGenerated = true
		st.IntermediateCA.CSRPath = csrPath
		st.SuggestedFiles.CSRs = append(st.SuggestedFiles.CSRs, csrPath)
	}
	if certPath := filepath.Join(interDir, "certificates", "intermediate-ca.crt.pem"); fileExists(certPath) {
		st.IntermediateCA.CertPath = certPath
		st.IntermediateCA.CertImported = true
		st.SuggestedFiles.Certs = append(st.SuggestedFiles.Certs, certPath)
	}
	if _, rec, _, err := certificate.LoadCertificateArtifact(filepath.Join(interDir, "certificates"), "intermediate-ca.crt.pem", "intermediate-ca.record.json"); err == nil {
		st.IntermediateCA.CertImported = true
		st.IntermediateCA.Record = &rec
	}

	st.Keys = readKeyMetadataDir(filepath.Join(keyDir, "metadata"))
	st.IssuedLeafs = readRecordDir(filepath.Join(interDir, "issued"))
	st.IssuedLeafCount = len(st.IssuedLeafs)

	// Access policy (non-secret public keys + quorum).
	polPath := authz.PolicyPath(accessDir)
	if pol, err := authz.LoadPolicyFile(polPath); err == nil && pol != nil {
		ops := make([]string, 0, len(pol.Operators))
		for _, o := range pol.Operators {
			ops = append(ops, o.ID)
		}
		quorum := make(map[string]int, len(pol.Quorum))
		for k, v := range pol.Quorum {
			quorum[string(k)] = v
		}
		st.AccessPolicy = &PolicySummary{
			Installed:   true,
			Path:        polPath,
			Serial:      pol.Serial,
			Hash:        pol.Hash(),
			Operators:   ops,
			Quorum:      quorum,
			Description: pol.Description,
		}
		st.SuggestedFiles.Policies = append(st.SuggestedFiles.Policies, polPath)
	}

	// Local audit chain check.
	if fileExists(auditPath) {
		st.Audit.Exists = true
		count, err := audit.VerifyAuditLogFile(auditPath)
		st.Audit.Records = count
		if err != nil {
			st.Audit.Error = ScrubPrivateKeys(err.Error())
		} else {
			st.Audit.Verified = true
		}
	}

	// Collect safe workspace CSR/Cert/CRL suggestions (never touching private/).
	collectGlob(&st.SuggestedFiles.CSRs, filepath.Join(leafDir, "requests"), ".csr.pem")
	collectGlob(&st.SuggestedFiles.Certs, filepath.Join(interDir, "issued"), ".crt.pem")
	collectGlob(&st.SuggestedFiles.Certs, filepath.Join(leafDir, "certificates"), ".pem")
	collectGlob(&st.SuggestedFiles.CRLs, filepath.Join(rootDir, "crl"), ".crl.pem")
	collectGlob(&st.SuggestedFiles.CRLs, filepath.Join(interDir, "crl"), ".crl.pem")
	collectGlob(&st.SuggestedFiles.CSRs, ".", ".csr.pem")
	collectGlob(&st.SuggestedFiles.Certs, ".", ".crt.pem")
	collectGlob(&st.SuggestedFiles.Certs, ".", "-chain.pem")
	collectGlob(&st.SuggestedFiles.CRLs, ".", ".crl.pem")

	st.SuggestedFiles.CSRs = dedupSort(st.SuggestedFiles.CSRs)
	st.SuggestedFiles.Certs = dedupSort(st.SuggestedFiles.Certs)
	st.SuggestedFiles.CRLs = dedupSort(st.SuggestedFiles.CRLs)
	st.SuggestedFiles.Policies = dedupSort(st.SuggestedFiles.Policies)
	return st
}

func fileExists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular()
}

func readKeyMetadataDir(metaDir string) []keystore.KeyMetadata {
	entries, err := os.ReadDir(metaDir)
	if err != nil {
		return nil
	}
	var out []keystore.KeyMetadata
	for _, e := range entries {
		if len(out) >= maxWorkspaceSuggestions || e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p, err := filesystem.ResolveSafePath(metaDir, e.Name())
		if err != nil {
			continue
		}
		data, err := filesystem.ReadRegularFile(p, filesystem.MaxKeyFileBytes)
		if err != nil {
			continue
		}
		var meta keystore.KeyMetadata
		if err := json.Unmarshal(data, &meta); err == nil && meta.KeyID != "" {
			out = append(out, meta)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func readRecordDir(dir string) []certificate.CertificateRecord {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []certificate.CertificateRecord
	for _, e := range entries {
		if len(out) >= maxWorkspaceSuggestions || e.IsDir() || !strings.HasSuffix(e.Name(), ".record.json") {
			continue
		}
		p, err := filesystem.ResolveSafePath(dir, e.Name())
		if err != nil {
			continue
		}
		data, err := filesystem.ReadRegularFile(p, filesystem.MaxKeyFileBytes)
		if err != nil {
			continue
		}
		var rec certificate.CertificateRecord
		if err := json.Unmarshal(data, &rec); err == nil && rec.CertificateID != "" {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].IssuedAt.After(out[j].IssuedAt)
	})
	return out
}

func collectGlob(dst *[]string, dir, suffix string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if len(*dst) >= maxWorkspaceSuggestions || e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), suffix) && !strings.HasSuffix(e.Name(), ".key.pem") {
			*dst = append(*dst, filepath.Join(dir, e.Name()))
		}
	}
}

func dedupSort(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		clean := filepath.Clean(item)
		if _, ok := seen[clean]; !ok {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	return out
}
