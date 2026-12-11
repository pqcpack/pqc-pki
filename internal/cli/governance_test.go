package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"pqcpki/internal/audit"
)

var (
	digestRE      = regexp.MustCompile(`digest=(sha256:[0-9a-f]{64})`)
	approvalCount int
)

func mustCLI(t *testing.T, args ...string) string {
	t.Helper()
	code, out, errOut := runCLI(t, args...)
	if code != 0 {
		t.Fatalf("pqc-pki %s exited %d\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), code, out, errOut)
	}
	return out
}

// approve prints the digest for cmd and returns --approval flags signed by ops.
func approve(t *testing.T, keysDir, action string, cmd []string, ops ...string) []string {
	t.Helper()
	out := mustCLI(t, append(cmd, "--print-approval-digest")...)
	m := digestRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no digest in output: %s", out)
	}
	var flags []string
	for _, op := range ops {
		approvalCount++
		path := filepath.Join(keysDir, fmt.Sprintf("%s-%s-%s-%d.json", op, strings.ReplaceAll(action, ".", "_"), m[1][7:15], approvalCount))
		mustCLI(t, "operator", "approve", "--id", op, "--key", filepath.Join(keysDir, op+".key.pem"),
			"--action", action, "--digest", m[1], "--out", path)
		flags = append(flags, "--approval", path)
	}
	return flags
}

func TestCLIGovernedLifecycle(t *testing.T) {
	data := t.TempDir()
	keys := filepath.Join(t.TempDir(), "operator-keys")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"alice", "bob", "carol"} {
		mustCLI(t, "operator", "keygen", "--id", op, "--key-out", filepath.Join(keys, op+".key.pem"), "--pub-out", filepath.Join(keys, op+".pub.pem"))
	}
	mustCLI(t, "access", "init", "--dir", data,
		"--operator", "alice=root-officer+ca-operator+crl-publisher:"+filepath.Join(keys, "alice.pub.pem"),
		"--operator", "bob=root-officer:"+filepath.Join(keys, "bob.pub.pem"),
		"--operator", "carol=key-custodian+registration-authority:"+filepath.Join(keys, "carol.pub.pem"))
	if out := mustCLI(t, "access", "show", "--dir", data); !strings.Contains(out, "root.sign-intermediate") {
		t.Fatalf("access show output:\n%s", out)
	}

	// Root init: refused without approvals, refused with one, accepted with two.
	rootInit := []string{"root", "init", "--dir", data, "--algorithm", "ML-DSA-87", "--common-name", "Gov Root", "--org", "IntelliDiode", "--validity", "10y"}
	if code, _, errOut := runCLI(t, rootInit...); code != 3 || !strings.Contains(errOut, "access denied") {
		t.Fatalf("root init without approvals: code %d, %s", code, errOut)
	}
	one := approve(t, keys, "root.init", rootInit, "alice")
	if code, _, _ := runCLI(t, append(rootInit, one...)...); code != 3 {
		t.Fatalf("root init with one approval should be denied (code 3), got %d", code)
	}
	two := approve(t, keys, "root.init", rootInit, "alice", "bob")
	if out := mustCLI(t, append(rootInit, two...)...); !strings.Contains(out, "alice+bob") {
		t.Fatalf("root init output should name approvers:\n%s", out)
	}
	// Replay of the same approvals is refused.
	if code, _, _ := runCLI(t, append(rootInit, two...)...); code == 0 {
		t.Fatal("replayed root init approvals were accepted")
	}

	interInit := []string{"intermediate", "init", "--dir", data, "--algorithm", "ML-DSA-65"}
	mustCLI(t, append(interInit, approve(t, keys, "key.generate", interInit, "carol")...)...)
	csrPath := filepath.Join(t.TempDir(), "inter.csr.pem")
	mustCLI(t, "intermediate", "create-csr", "--dir", data, "--common-name", "Gov Issuing CA", "--org", "IntelliDiode", "--out", csrPath)

	interCert := filepath.Join(t.TempDir(), "inter.crt.pem")
	sign := []string{"root", "sign-intermediate", "--dir", data, "--csr", csrPath, "--crl-url", "http://pki.test/root.crl"}
	mustCLI(t, append(append(sign, approve(t, keys, "root.sign-intermediate", sign, "alice", "bob")...), "--out", interCert)...)
	rootCert := filepath.Join(t.TempDir(), "root.crt.pem")
	mustCLI(t, "root", "export", "--dir", data, "--out", rootCert)
	mustCLI(t, "intermediate", "import-certificate", "--dir", data, "--cert", interCert, "--root", rootCert)

	leafCSR := filepath.Join(t.TempDir(), "svc.csr.pem")
	mustCLI(t, "leaf", "create-csr", "--dir", data, "--dns", "svc.intellidiode.local", "--csr-out", leafCSR)
	leafCert := filepath.Join(t.TempDir(), "svc.chain.pem")
	issue := []string{"leaf", "issue", "--dir", data, "--csr", leafCSR, "--cert-id", "svc", "--ocsp-url", "http://ocsp.pki.test/"}
	mustCLI(t, append(append(issue, approve(t, keys, "intermediate.issue-leaf", issue, "carol")...), "--chain-out", leafCert)...)

	// Delegated OCSP responder: its own key and a short-lived ocsp-signer
	// certificate issued through the same approval flow.
	respCSR := filepath.Join(t.TempDir(), "ocsp.csr.pem")
	mustCLI(t, "leaf", "create-csr", "--dir", data, "--id", "ocsp-responder", "--common-name", "Gov OCSP Responder", "--csr-out", respCSR)
	respCert := filepath.Join(t.TempDir(), "ocsp.crt.pem")
	respIssue := []string{"leaf", "issue", "--dir", data, "--csr", respCSR, "--cert-id", "ocsp-responder-1", "--profile", "ocsp-signer", "--allow-cn", "Gov OCSP Responder"}
	tooLong := append(append([]string(nil), respIssue...), "--validity", "1y")
	if code, _, errOut := runCLI(t, append(tooLong, approve(t, keys, "intermediate.issue-leaf", tooLong, "carol")...)...); code == 0 || !strings.Contains(errOut, "at most") {
		t.Fatalf("one-year ocsp-signer certificate: %d %s", code, errOut)
	}
	mustCLI(t, append(append(respIssue, approve(t, keys, "intermediate.issue-leaf", respIssue, "carol")...), "--out", respCert)...)
	if out := mustCLI(t, "certificate", "inspect", "--cert", respCert); !strings.Contains(out, "OCSPSigning") {
		t.Fatalf("ocsp-signer certificate lacks OCSPSigning:\n%s", out)
	}
	if code, _, errOut := runCLI(t, "intermediate", "ocsp-serve", "--dir", data, "--responder-cert", respCert); code != 2 || !strings.Contains(errOut, "together") {
		t.Fatalf("--responder-cert without --responder-key-id: %d %s", code, errOut)
	}

	// Collect the leaf serial from inspect output.
	inspect := mustCLI(t, "certificate", "inspect", "--cert", leafCert, "--json")
	serial := regexp.MustCompile(`"serial_number":\s*"([0-9a-f]+)"`).FindStringSubmatch(inspect)
	if serial == nil {
		t.Fatalf("no serial in inspect output:\n%s", inspect)
	}

	crlCmd := []string{"intermediate", "crl", "--dir", data}
	mustCLI(t, append(crlCmd, approve(t, keys, "intermediate.crl", crlCmd, "alice")...)...)
	crlPath := filepath.Join(data, "intermediate", "crl", "intermediate-ca.crl")
	rootCRLCmd := []string{"root", "crl", "--dir", data}
	mustCLI(t, append(rootCRLCmd, approve(t, keys, "root.crl", rootCRLCmd, "alice")...)...)
	rootCRL := filepath.Join(data, "root", "crl", "root-ca.crl.pem")
	mustCLI(t, "certificate", "verify", "--leaf", leafCert, "--root", rootCert, "--crl", crlPath, "--crl", rootCRL, "--dns", "svc.intellidiode.local")

	revoke := []string{"intermediate", "revoke", "--dir", data, "--serial", serial[1], "--reason", "keyCompromise"}
	if code, _, _ := runCLI(t, append(revoke, approve(t, keys, "intermediate.revoke", revoke, "carol")...)...); code != 3 {
		t.Fatal("a registration authority must not be able to revoke")
	}
	mustCLI(t, append(revoke, approve(t, keys, "intermediate.revoke", revoke, "alice")...)...)
	mustCLI(t, append(crlCmd, approve(t, keys, "intermediate.crl", crlCmd, "alice")...)...)
	code, _, errOut := runCLI(t, "certificate", "verify", "--leaf", leafCert, "--root", rootCert, "--crl", crlPath, "--crl", rootCRL, "--dns", "svc.intellidiode.local")
	if code == 0 || !strings.Contains(errOut, "revoked") {
		t.Fatalf("revoked leaf verified: code %d\n%s", code, errOut)
	}
	// Without any revocation source the check fails closed when requested.
	if code, _, _ := runCLI(t, "certificate", "verify", "--leaf", leafCert, "--root", rootCert, "--fetch-crl"); code == 0 {
		t.Fatal("unreachable CRL distribution point must fail closed")
	}

	if n, err := audit.VerifyAuditLogFile(filepath.Join(data, "audit", "audit.jsonl")); err != nil || n < 20 {
		t.Fatalf("audit chain: %d records, %v", n, err)
	}
	logData, _ := os.ReadFile(filepath.Join(data, "audit", "audit.jsonl"))
	for _, want := range []string{`"policy_hash"`, `"approvers":"alice,bob"`, `"outcome":"denied"`, `"action":"intermediate.revoke"`} {
		if !strings.Contains(string(logData), want) {
			t.Fatalf("audit log lacks %s", want)
		}
	}
}

func TestCLIProductionProfileFailsClosed(t *testing.T) {
	data := t.TempDir()
	t.Setenv("PQC_PKI_PROFILE", "production")
	code, _, errOut := runCLI(t, "root", "init", "--dir", data, "--authorized-by", "x")
	if code == 0 || !strings.Contains(errOut, "--backend hsm") {
		t.Fatalf("production profile must refuse file keys: %d %s", code, errOut)
	}
	code, _, errOut = runCLI(t, "root", "init", "--dir", data, "--backend", "hsm")
	if code == 0 || !strings.Contains(errOut, "PQC_PKI_HSM_MODULE") {
		t.Fatalf("production profile must require HSM configuration: %d %s", code, errOut)
	}
	// The network-facing OCSP responder may not hold the CA key in production.
	code, _, errOut = runCLI(t, "intermediate", "ocsp-serve", "--dir", data, "--backend", "hsm")
	if code == 0 || !strings.Contains(errOut, "delegated OCSP responder") {
		t.Fatalf("production OCSP responder without a delegated certificate: %d %s", code, errOut)
	}
	t.Setenv("PQC_PKI_PROFILE", "staging")
	if code, _, _ := runCLI(t, "root", "inspect", "--dir", data); code == 0 {
		t.Fatal("unknown profile must be rejected")
	}
}

func TestCLIRegressionFixes(t *testing.T) {
	data := t.TempDir()
	// ParseValidity overflow is rejected instead of wrapping to a negative duration.
	if code, _, errOut := runCLI(t, "root", "init", "--dir", data, "--validity", "99999999999y", "--authorized-by", "x"); code == 0 {
		t.Fatalf("overflowing validity accepted: %s", errOut)
	}
	if code, _, _ := runCLI(t, "root", "init", "--dir", data, "--validity", "101y", "--authorized-by", "x"); code == 0 {
		t.Fatal("validity above the 100y cap accepted")
	}
	// Import without --root is refused (no trust-on-first-use of the issuer).
	if code, _, errOut := runCLI(t, "intermediate", "import-certificate", "--dir", data, "--cert", "/dev/null"); code == 0 || !strings.Contains(errOut, "--root") {
		t.Fatalf("import without --root: %d %s", code, errOut)
	}
	// Leaf key reuse with --force is reported explicitly.
	mustCLI(t, "leaf", "create-csr", "--dir", data, "--dns", "a.intellidiode.local")
	if code, _, _ := runCLI(t, "leaf", "create-csr", "--dir", data, "--dns", "a.intellidiode.local"); code == 0 {
		t.Fatal("second create-csr without --force must fail")
	}
	code, _, errOut := runCLI(t, "leaf", "create-csr", "--dir", data, "--dns", "a.intellidiode.local", "--force")
	if code != 0 || !strings.Contains(errOut, "reusing the existing active key") {
		t.Fatalf("--force reuse notice missing: %d %s", code, errOut)
	}
}

func TestCLIAccessPolicyPin(t *testing.T) {
	data := t.TempDir()
	keys := filepath.Join(t.TempDir(), "k")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"alice", "mallory"} {
		mustCLI(t, "operator", "keygen", "--id", op, "--key-out", filepath.Join(keys, op+".key.pem"), "--pub-out", filepath.Join(keys, op+".pub.pem"))
	}
	out := mustCLI(t, "access", "init", "--dir", data, "--operator", "alice=key-custodian:"+filepath.Join(keys, "alice.pub.pem"))
	m := regexp.MustCompile(`Policy hash: sha256:([0-9a-f]{64})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no policy hash in:\n%s", out)
	}
	gen := []string{"key", "generate", "--dir", data, "--id", "k1"}

	// Correct pin: the policy is enforced normally.
	t.Setenv("PQC_PKI_ACCESS_POLICY_SHA256", m[1])
	mustCLI(t, append(gen, approve(t, keys, "key.generate", gen, "alice")...)...)

	// An attacker with write access to the data directory swaps in a policy
	// that makes them a key custodian: the pin refuses it.
	policyPath := filepath.Join(data, "access", "policy.json")
	if err := os.Remove(policyPath); err != nil {
		t.Fatal(err)
	}
	mustCLI(t, "access", "init", "--dir", data, "--operator", "mallory=key-custodian:"+filepath.Join(keys, "mallory.pub.pem"))
	gen2 := []string{"key", "generate", "--dir", data, "--id", "k2"}
	t.Setenv("PQC_PKI_ACCESS_POLICY_SHA256", "")
	flags := approve(t, keys, "key.generate", gen2, "mallory")
	t.Setenv("PQC_PKI_ACCESS_POLICY_SHA256", m[1])
	code, _, errOut := runCLI(t, append(gen2, flags...)...)
	if code != 3 || !strings.Contains(errOut, "does not match") {
		t.Fatalf("swapped policy accepted despite pin: %d %s", code, errOut)
	}
}
