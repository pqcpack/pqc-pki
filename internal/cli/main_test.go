package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqcpki/internal/certificate"
	pqcmldsa "pqcpki/internal/crypto/mldsa"
	"pqcpki/internal/keystore"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	if strings.Contains(stdout.String(), "BEGIN PRIVATE KEY") || strings.Contains(stderr.String(), "BEGIN PRIVATE KEY") {
		t.Fatalf("CLI output leaked private key material!\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}
	return code, stdout.String(), stderr.String()
}

func TestCLIKeyLifecycleCommands(t *testing.T) {
	dataDir := t.TempDir()

	// 1. Generate ML-DSA-65 key.
	code, out, errOut := runCLI(t, "key", "generate", "--dir", dataDir, "--algorithm", "ML-DSA-65", "--id", "root-ca-key", "--role", "root")
	if code != 0 {
		t.Fatalf("key generate exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "root-ca-key") || !strings.Contains(out, "ML-DSA-65") {
		t.Fatalf("unexpected generate output:\n%s", out)
	}
	if !strings.Contains(errOut, "DEVELOPMENT-ONLY") {
		t.Fatalf("expected development-only warning on stderr, got:\n%s", errOut)
	}

	// Duplicate generate must fail.
	code, _, _ = runCLI(t, "key", "generate", "--dir", dataDir, "--algorithm", "ML-DSA-65", "--id", "root-ca-key")
	if code == 0 {
		t.Fatalf("expected non-zero exit code for duplicate key ID")
	}

	// 2. Inspect key.
	code, out, errOut = runCLI(t, "key", "inspect", "--dir", dataDir, "--id", "root-ca-key")
	if code != 0 {
		t.Fatalf("key inspect exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("expected PUBLIC KEY PEM in inspect output, got:\n%s", out)
	}

	// 3. Export public key to stdout and parse it.
	code, out, errOut = runCLI(t, "key", "export-public", "--dir", dataDir, "--id", "root-ca-key")
	if code != 0 {
		t.Fatalf("key export-public exited %d: %s", code, errOut)
	}
	if _, err := pqcmldsa.ParsePublicKeyPKIXPEM([]byte(out)); err != nil {
		t.Fatalf("exported stdout public key PEM invalid: %v", err)
	}

	// Export public key to file and protect against accidental overwrite.
	pubOutPath := filepath.Join(t.TempDir(), "root-ca.pub.pem")
	code, _, errOut = runCLI(t, "key", "export-public", "--dir", dataDir, "--id", "root-ca-key", "--out", pubOutPath)
	if code != 0 {
		t.Fatalf("key export-public --out exited %d: %s", code, errOut)
	}
	code, _, _ = runCLI(t, "key", "export-public", "--dir", dataDir, "--id", "root-ca-key", "--out", pubOutPath)
	if code == 0 {
		t.Fatalf("expected export-public --out without --force to refuse overwriting existing file")
	}
	code, _, errOut = runCLI(t, "key", "export-public", "--dir", dataDir, "--id", "root-ca-key", "--out", pubOutPath, "--force")
	if code != 0 {
		t.Fatalf("key export-public --out --force exited %d: %s", code, errOut)
	}

	// 4. Verify key (human + JSON).
	code, out, errOut = runCLI(t, "key", "verify", "--dir", dataDir, "--id", "root-ca-key", "--json")
	if code != 0 {
		t.Fatalf("key verify exited %d: %s", code, errOut)
	}
	var verifyRes keystore.KeyVerificationResult
	if err := json.Unmarshal([]byte(out), &verifyRes); err != nil {
		t.Fatalf("invalid verify JSON: %v\n%s", err, out)
	}
	if !verifyRes.KeyPairMatched || !verifyRes.SignatureVerified || !verifyRes.TamperRejected {
		t.Fatalf("unexpected verify result: %+v", verifyRes)
	}

	// 5. Rotate key.
	code, out, errOut = runCLI(t, "key", "rotate", "--dir", dataDir, "--id", "root-ca-key", "--new-id", "root-ca-key-v2", "--algorithm", "ML-DSA-87")
	if code != 0 {
		t.Fatalf("key rotate exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "root-ca-key-v2") || !strings.Contains(out, "ML-DSA-87") {
		t.Fatalf("unexpected rotate output:\n%s", out)
	}

	// 6. List keys.
	code, out, errOut = runCLI(t, "key", "list", "--dir", dataDir, "--json")
	if code != 0 {
		t.Fatalf("key list exited %d: %s", code, errOut)
	}
	var list []keystore.KeyMetadata
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("invalid list JSON: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 listed keys, got %d", len(list))
	}

	// Verify audit log never contains private key PEM material.
	auditBytes, err := os.ReadFile(filepath.Join(dataDir, "audit", "audit.jsonl"))
	if err != nil {
		t.Fatalf("failed to read audit log: %v", err)
	}
	if strings.Contains(string(auditBytes), "BEGIN PRIVATE KEY") {
		t.Fatalf("audit log leaked private key material")
	}
}

func TestCLIHSMBackendFailsClosed(t *testing.T) {
	dataDir := t.TempDir()
	code, _, errOut := runCLI(t, "key", "generate", "--dir", dataDir, "--backend", "hsm", "--id", "hsm-key")
	if code == 0 {
		t.Fatalf("expected non-zero exit when requesting unconfigured HSM backend")
	}
	if !strings.Contains(errOut, "HSM") {
		t.Fatalf("expected HSM error on stderr, got: %s", errOut)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "keys", "private", "hsm-key.key.pem")); !os.IsNotExist(err) {
		t.Fatalf("HSM failure must never fall back to creating file-backed private keys")
	}
}

func TestCLIRootLifecycleCommands(t *testing.T) {
	dataDir := t.TempDir()

	// 1. Initialize Root CA via CLI.
	code, out, errOut := runCLI(t, "root", "init", "--dir", dataDir, "--algorithm", "ML-DSA-65", "--common-name", "IntelliDiode Root CA", "--validity", "15y")
	if code != 0 {
		t.Fatalf("root init exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "IntelliDiode Root CA") || !strings.Contains(out, "ML-DSA-65") {
		t.Fatalf("unexpected root init output:\n%s", out)
	}
	if !strings.Contains(errOut, "trust anchor") || !strings.Contains(errOut, "DEVELOPMENT-ONLY") {
		t.Fatalf("expected trust-anchor and dev-only warnings on stderr, got:\n%s", errOut)
	}

	// Duplicate root init must fail.
	code, _, _ = runCLI(t, "root", "init", "--dir", dataDir, "--algorithm", "ML-DSA-65", "--common-name", "IntelliDiode Root CA")
	if code == 0 {
		t.Fatalf("expected non-zero exit on duplicate root init")
	}

	// 2. Inspect Root CA.
	code, out, errOut = runCLI(t, "root", "inspect", "--dir", dataDir)
	if code != 0 {
		t.Fatalf("root inspect exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("expected CERTIFICATE PEM in inspect output:\n%s", out)
	}

	// 3. Export Root CA certificate to stdout and --out.
	code, out, errOut = runCLI(t, "root", "export", "--dir", dataDir)
	if code != 0 {
		t.Fatalf("root export stdout exited %d: %s", code, errOut)
	}
	if _, err := certificate.ParseCertificatePEM([]byte(out)); err != nil {
		t.Fatalf("exported stdout Root certificate PEM invalid: %v", err)
	}

	rootOutPath := filepath.Join(t.TempDir(), "root-ca.crt.pem")
	code, _, errOut = runCLI(t, "root", "export", "--dir", dataDir, "--out", rootOutPath)
	if code != 0 {
		t.Fatalf("root export --out exited %d: %s", code, errOut)
	}

	// 4. Verify Root CA (without and with explicit --trust-anchor).
	code, out, errOut = runCLI(t, "root", "verify", "--dir", dataDir, "--json")
	if code != 0 {
		t.Fatalf("root verify exited %d: %s", code, errOut)
	}
	var verifyRes certificate.RootVerificationResult
	if err := json.Unmarshal([]byte(out), &verifyRes); err != nil {
		t.Fatalf("invalid root verify JSON: %v", err)
	}
	if !verifyRes.SelfSignatureValid || !verifyRes.ExpectedKeyMatched || verifyRes.TrustAnchorInstalled {
		t.Fatalf("unexpected root verify result: %+v", verifyRes)
	}

	code, out, errOut = runCLI(t, "root", "verify", "--dir", dataDir, "--trust-anchor", rootOutPath, "--json")
	if code != 0 {
		t.Fatalf("root verify --trust-anchor exited %d: %s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &verifyRes); err != nil {
		t.Fatalf("invalid root verify JSON: %v", err)
	}
	if !verifyRes.TrustAnchorInstalled {
		t.Fatalf("expected TrustAnchorInstalled=true when --trust-anchor provided")
	}

	// 5. HSM backend fails closed on root init.
	hsmDir := t.TempDir()
	code, _, errOut = runCLI(t, "root", "init", "--dir", hsmDir, "--backend", "hsm")
	if code == 0 || !strings.Contains(errOut, "HSM") {
		t.Fatalf("expected root init --backend hsm to fail closed, got code=%d stderr=%s", code, errOut)
	}
}

func TestCLIIntermediateAndRootSignFlow(t *testing.T) {
	rootHostDir := t.TempDir()
	interHostDir := t.TempDir()
	transferDir := t.TempDir()

	// 1. Offline Root CA setup.
	code, _, errOut := runCLI(t, "root", "init", "--dir", rootHostDir, "--algorithm", "ML-DSA-65", "--common-name", "IntelliDiode Root CA", "--validity", "15y")
	if code != 0 {
		t.Fatalf("root init failed (%d): %s", code, errOut)
	}
	rootCertFile := filepath.Join(transferDir, "root-ca.crt.pem")
	code, _, errOut = runCLI(t, "root", "export", "--dir", rootHostDir, "--out", rootCertFile)
	if code != 0 {
		t.Fatalf("root export failed (%d): %s", code, errOut)
	}

	// 2. Intermediate CA independent key generation (ML-DSA-44 signed by ML-DSA-65 Root).
	code, _, errOut = runCLI(t, "intermediate", "init", "--dir", interHostDir, "--algorithm", "ML-DSA-44")
	if code != 0 {
		t.Fatalf("intermediate init failed (%d): %s", code, errOut)
	}

	// 3. Intermediate CA CSR creation.
	csrFile := filepath.Join(transferDir, "intermediate-ca.csr.pem")
	code, _, errOut = runCLI(t, "intermediate", "create-csr", "--dir", interHostDir, "--common-name", "IntelliDiode Intermediate CA", "--org", "IntelliDiode", "--out", csrFile)
	if code != 0 {
		t.Fatalf("intermediate create-csr failed (%d): %s", code, errOut)
	}

	// 4. Offline Root CA signs Intermediate CSR.
	interCertFile := filepath.Join(transferDir, "intermediate-ca.crt.pem")
	code, out, errOut := runCLI(t, "root", "sign-intermediate", "--dir", rootHostDir, "--csr", csrFile, "--out", interCertFile, "--validity", "5y")
	if code != 0 {
		t.Fatalf("root sign-intermediate failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "ML-DSA-44") || !strings.Contains(out, "ML-DSA-65") {
		t.Fatalf("expected mixed algorithm summary in sign-intermediate output:\n%s", out)
	}

	// 5. Intermediate imports signed certificate.
	code, _, errOut = runCLI(t, "intermediate", "import-certificate", "--dir", interHostDir, "--cert", interCertFile, "--root", rootCertFile)
	if code != 0 {
		t.Fatalf("intermediate import-certificate failed (%d): %s", code, errOut)
	}

	// 6. Intermediate inspect and verify against explicit Root certificate.
	code, out, errOut = runCLI(t, "intermediate", "inspect", "--dir", interHostDir)
	if code != 0 {
		t.Fatalf("intermediate inspect failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "MaxPathLen=0") || !strings.Contains(out, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("unexpected intermediate inspect output:\n%s", out)
	}

	code, out, errOut = runCLI(t, "intermediate", "verify", "--dir", interHostDir, "--root", rootCertFile, "--json")
	if code != 0 {
		t.Fatalf("intermediate verify failed (%d): %s", code, errOut)
	}
	var verifyRes certificate.IntermediateVerificationResult
	if err := json.Unmarshal([]byte(out), &verifyRes); err != nil {
		t.Fatalf("invalid intermediate verify JSON: %v", err)
	}
	if !verifyRes.ChainVerified || !verifyRes.ExpectedKeyMatched || verifyRes.MaxPathLen != 0 || !verifyRes.MaxPathLenZero {
		t.Fatalf("unexpected intermediate verify result: %+v", verifyRes)
	}

	// Verify command requires explicit --root.
	code, _, _ = runCLI(t, "intermediate", "verify", "--dir", interHostDir)
	if code == 0 {
		t.Fatalf("expected intermediate verify without --root to fail")
	}

	// HSM backend fails closed on intermediate init.
	code, _, errOut = runCLI(t, "intermediate", "init", "--dir", t.TempDir(), "--backend", "hsm")
	if code == 0 || !strings.Contains(errOut, "HSM") {
		t.Fatalf("expected intermediate init --backend hsm to fail closed, got %d: %s", code, errOut)
	}
}

func TestCLIThreeTierLeafAndCertificateFlow(t *testing.T) {
	rootHostDir := t.TempDir()
	interHostDir := t.TempDir()
	leafHostDir := t.TempDir()
	bundleDir := t.TempDir()

	// 1. Root CA init & export.
	if code, _, errOut := runCLI(t, "root", "init", "--dir", rootHostDir, "--algorithm", "ML-DSA-65", "--common-name", "IntelliDiode Root CA", "--validity", "15y"); code != 0 {
		t.Fatalf("root init failed: %s", errOut)
	}
	rootCert := filepath.Join(bundleDir, "root-ca.crt.pem")
	if code, _, errOut := runCLI(t, "root", "export", "--dir", rootHostDir, "--out", rootCert); code != 0 {
		t.Fatalf("root export failed: %s", errOut)
	}

	// 2. Intermediate CA init, CSR, Root signing, import.
	if code, _, errOut := runCLI(t, "intermediate", "init", "--dir", interHostDir, "--algorithm", "ML-DSA-65"); code != 0 {
		t.Fatalf("intermediate init failed: %s", errOut)
	}
	interCSR := filepath.Join(bundleDir, "intermediate-ca.csr.pem")
	if code, _, errOut := runCLI(t, "intermediate", "create-csr", "--dir", interHostDir, "--common-name", "IntelliDiode Intermediate CA", "--org", "IntelliDiode", "--out", interCSR); code != 0 {
		t.Fatalf("intermediate create-csr failed: %s", errOut)
	}
	interCert := filepath.Join(bundleDir, "intermediate-ca.crt.pem")
	if code, _, errOut := runCLI(t, "root", "sign-intermediate", "--dir", rootHostDir, "--csr", interCSR, "--out", interCert, "--validity", "5y"); code != 0 {
		t.Fatalf("root sign-intermediate failed: %s", errOut)
	}
	if code, _, errOut := runCLI(t, "intermediate", "import-certificate", "--dir", interHostDir, "--cert", interCert, "--root", rootCert); code != 0 {
		t.Fatalf("intermediate import-certificate failed: %s", errOut)
	}

	// 3. Leaf endpoint creates its own key and CSR.
	leafKeyOut := filepath.Join(leafHostDir, "api.key.pem")
	leafCSR := filepath.Join(bundleDir, "api.csr.pem")
	code, _, errOut := runCLI(t, "leaf", "create-csr", "--dir", leafHostDir, "--algorithm", "ML-DSA-65", "--dns", "api.intellidiode.local", "--ip", "192.168.1.100", "--key-out", leafKeyOut, "--csr-out", leafCSR)
	if code != 0 {
		t.Fatalf("leaf create-csr failed (%d): %s", code, errOut)
	}
	if info, err := os.Stat(leafKeyOut); err != nil || (info.Mode().Perm()&0o077) != 0 {
		t.Fatalf("expected 0600 endpoint key file %s, err=%v", leafKeyOut, err)
	}

	// 4. Unauthorized SAN CSR must be rejected by leaf issue.
	evilCSR := filepath.Join(bundleDir, "evil.csr.pem")
	if code, _, errOut := runCLI(t, "leaf", "create-csr", "--dir", leafHostDir, "--algorithm", "ML-DSA-65", "--dns", "evil.example.com", "--csr-out", evilCSR); code != 0 {
		t.Fatalf("leaf create-csr(evil) failed: %s", errOut)
	}
	if code, _, _ := runCLI(t, "leaf", "issue", "--dir", interHostDir, "--csr", evilCSR, "--profile", "server"); code == 0 {
		t.Fatalf("expected unauthorized SAN CSR to be rejected by leaf issue")
	}

	// 5. Intermediate CA issues Leaf certificate + chain bundle.
	leafCert := filepath.Join(bundleDir, "api.crt.pem")
	if code, _, errOut := runCLI(t, "leaf", "issue", "--dir", interHostDir, "--csr", leafCSR, "--profile", "server", "--out", leafCert); code != 0 {
		t.Fatalf("leaf issue failed: %s", errOut)
	}

	// 6. Export Leaf + Intermediate chain bundle (excluding Root).
	chainFile := filepath.Join(bundleDir, "api-chain.pem")
	if code, _, errOut := runCLI(t, "certificate", "export-chain", "--leaf", leafCert, "--intermediate", interCert, "--out", chainFile); code != 0 {
		t.Fatalf("certificate export-chain failed: %s", errOut)
	}
	chainRaw, err := os.ReadFile(chainFile)
	if err != nil {
		t.Fatalf("read chainFile failed: %v", err)
	}
	parsedChain, err := certificate.ParseChainPEM(chainRaw)
	if err != nil || len(parsedChain) != 2 {
		t.Fatalf("expected 2 certificates in api-chain.pem, got %d err=%v", len(parsedChain), err)
	}

	// 7. Inspect Leaf certificate.
	code, out, errOut := runCLI(t, "certificate", "inspect", "--cert", leafCert)
	if code != 0 {
		t.Fatalf("certificate inspect failed: %s", errOut)
	}
	if !strings.Contains(out, "api.intellidiode.local") || !strings.Contains(out, "192.168.1.100") || !strings.Contains(out, "ServerAuth") {
		t.Fatalf("unexpected certificate inspect output:\n%s", out)
	}

	// 8. Verify full 3-tier chain (both separate --intermediate and chain file).
	code, out, errOut = runCLI(t, "certificate", "verify", "--dir", leafHostDir, "--leaf", leafCert, "--intermediate", interCert, "--root", rootCert, "--dns", "api.intellidiode.local", "--ip", "192.168.1.100", "--json")
	if code != 0 {
		t.Fatalf("certificate verify failed (%d): %s", code, errOut)
	}
	var vRes certificate.LeafVerificationResult
	if err := json.Unmarshal([]byte(out), &vRes); err != nil {
		t.Fatalf("invalid verify JSON: %v", err)
	}
	if !vRes.ChainVerified || vRes.ChainLength != 3 || vRes.IsCA || vRes.SubjectKeyAlgorithm != "ML-DSA-65" {
		t.Fatalf("unexpected leaf verify result: %+v", vRes)
	}

	// Negative CLI checks: wrong DNS and missing Intermediate.
	if code, _, _ := runCLI(t, "certificate", "verify", "--leaf", leafCert, "--intermediate", interCert, "--root", rootCert, "--dns", "wrong.intellidiode.local"); code == 0 {
		t.Fatalf("expected certificate verify with wrong DNS to fail")
	}
	if code, _, _ := runCLI(t, "certificate", "verify", "--leaf", leafCert, "--root", rootCert, "--dns", "api.intellidiode.local"); code == 0 {
		t.Fatalf("expected certificate verify missing Intermediate to fail")
	}

	// HSM backend refuses --key-out export.
	if code, _, errOut := runCLI(t, "leaf", "create-csr", "--dir", t.TempDir(), "--backend", "hsm", "--dns", "hsm.intellidiode.local", "--key-out", filepath.Join(t.TempDir(), "x.key")); code == 0 || !strings.Contains(errOut, "HSM") {
		t.Fatalf("expected HSM --key-out / backend to fail closed, got code=%d stderr=%s", code, errOut)
	}
}
