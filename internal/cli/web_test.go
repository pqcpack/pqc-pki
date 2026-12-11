package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"pqcpki/internal/config"
	"pqcpki/internal/web"
)

func TestWebCLIGroupFailClosedAndHelp(t *testing.T) {
	// Non-loopback without --allow-remote fails closed cleanly.
	code, _, errOut := runCLI(t, "web", "--listen", "0.0.0.0:8090")
	if code == 0 || !strings.Contains(errOut, "allow-remote") {
		t.Fatalf("expected web non-loopback without --allow-remote to fail closed, code=%d err=%s", code, errOut)
	}

	// `pqc-pki web --help` succeeds with exit 0.
	code, _, helpErr := runCLI(t, "web", "--help")
	if code != 0 || !strings.Contains(helpErr, "-listen") {
		t.Fatalf("expected web --help to exit 0 showing flags, code=%d stderr=%s", code, helpErr)
	}
}

func TestWebGUIEndToEndThreeTierWorkflow(t *testing.T) {
	dataDir := t.TempDir()
	workDir := t.TempDir()
	cfg, err := config.LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv failed: %v", err)
	}
	cfg.DataDir = dataDir
	cfg.KeyDir = cfg.ResolveKeyDir("", dataDir)
	cfg.RootDir = cfg.ResolveRootDir("", dataDir)
	cfg.IntermediateDir = cfg.ResolveIntermediateDir("", dataDir)
	cfg.LeafDir = cfg.ResolveLeafDir("", dataDir)
	cfg.AccessDir = cfg.ResolveAccessDir("", dataDir)
	cfg.AuditFile = cfg.ResolveAuditFile("", dataDir)

	var cliMu sync.Mutex
	runner, err := web.NewRunner(func(_ context.Context, args []string, _ string, stdout, stderr io.Writer) int {
		cliMu.Lock()
		defer cliMu.Unlock()
		return run(args, stdout, stderr)
	}, workDir)
	if err != nil {
		t.Fatalf("web.NewRunner failed: %v", err)
	}

	srv, err := web.NewServer(web.ServerConfig{
		ListenAddr: "127.0.0.1:8090",
		Config:     cfg,
		WorkDir:    workDir,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("web.NewServer failed: %v", err)
	}

	// Fetch HTML & extract CSRF token.
	idxReq := httptest.NewRequest(http.MethodGet, "/", nil)
	idxReq.Host = "127.0.0.1:8090"
	idxRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", idxRec.Code)
	}
	m := regexp.MustCompile(`name="pqc-pki-csrf" content="([0-9a-f]+)"`).FindSubmatch(idxRec.Body.Bytes())
	if m == nil {
		t.Fatalf("missing CSRF meta tag")
	}
	csrf := string(m[1])

	execViaWeb := func(payload map[string]any) web.ExecutionRecord {
		t.Helper()
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/execute", bytes.NewReader(raw))
		req.Host = "127.0.0.1:8090"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/execute failed (%d): %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Result web.ExecutionRecord `json:"result"`
			Status web.WorkspaceStatus `json:"status"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode /api/execute failed: %v", err)
		}
		if strings.Contains(out.Result.Stdout, "BEGIN PRIVATE KEY") || strings.Contains(out.Result.Stderr, "BEGIN PRIVATE KEY") {
			t.Fatalf("web response leaked private key material")
		}
		return out.Result
	}

	rootCertOut := filepath.Join(workDir, "root-ca.crt.pem")
	interCSROut := filepath.Join(workDir, "intermediate-ca.csr.pem")
	interCertOut := filepath.Join(workDir, "intermediate-ca.crt.pem")
	leafKeyOut := filepath.Join(workDir, "api.key.pem")
	leafCSROut := filepath.Join(workDir, "api.csr.pem")
	leafCertOut := filepath.Join(workDir, "api.crt.pem")
	chainOut := filepath.Join(workDir, "api-chain.pem")

	// 1. Root init + export via structured UI form payloads.
	rInit := execViaWeb(map[string]any{
		"group": "root", "subcommand": "init",
		"flags":  map[string]any{"common-name": "IntelliDiode Root CA", "algorithm": "ML-DSA-65", "json": true},
		"common": map[string]any{"dir": dataDir},
	})
	if rInit.ExitCode != 0 || len(rInit.ParsedJSON) == 0 {
		t.Fatalf("root init failed: %+v", rInit)
	}
	if res := execViaWeb(map[string]any{
		"group": "root", "subcommand": "export",
		"flags":  map[string]any{"out": rootCertOut},
		"common": map[string]any{"dir": dataDir},
	}); res.ExitCode != 0 {
		t.Fatalf("root export failed: %+v", res)
	}

	// 2. Intermediate init + CSR + Root sign + import via Web GUI.
	if res := execViaWeb(map[string]any{
		"group": "intermediate", "subcommand": "init",
		"flags":  map[string]any{"algorithm": "ML-DSA-44"},
		"common": map[string]any{"dir": dataDir},
	}); res.ExitCode != 0 {
		t.Fatalf("intermediate init failed: %+v", res)
	}
	if res := execViaWeb(map[string]any{
		"group": "intermediate", "subcommand": "create-csr",
		"flags":  map[string]any{"out": interCSROut},
		"common": map[string]any{"dir": dataDir},
	}); res.ExitCode != 0 {
		t.Fatalf("intermediate create-csr failed: %+v", res)
	}
	if res := execViaWeb(map[string]any{
		"group": "root", "subcommand": "sign-intermediate",
		"flags":  map[string]any{"csr": interCSROut, "out": interCertOut},
		"common": map[string]any{"dir": dataDir},
	}); res.ExitCode != 0 {
		t.Fatalf("root sign-intermediate failed: %+v", res)
	}
	if res := execViaWeb(map[string]any{
		"group": "intermediate", "subcommand": "import-certificate",
		"flags":  map[string]any{"cert": interCertOut, "root": rootCertOut},
		"common": map[string]any{"dir": dataDir},
	}); res.ExitCode != 0 {
		t.Fatalf("intermediate import-certificate failed: %+v", res)
	}

	// 3. Leaf CSR + Issue + 3-Tier Verify via Raw Command Mode!
	if res := execViaWeb(map[string]any{
		"group": "leaf", "subcommand": "create-csr",
		"flags": map[string]any{
			"dns": "api.intellidiode.local", "key-out": leafKeyOut, "csr-out": leafCSROut,
		},
		"common": map[string]any{"dir": dataDir},
	}); res.ExitCode != 0 {
		t.Fatalf("leaf create-csr failed: %+v", res)
	}
	if res := execViaWeb(map[string]any{
		"group": "leaf", "subcommand": "issue",
		"flags": map[string]any{
			"csr": leafCSROut, "profile": "server", "out": leafCertOut, "chain-out": chainOut, "json": true,
		},
		"common": map[string]any{"dir": dataDir},
	}); res.ExitCode != 0 || len(res.ParsedJSON) == 0 {
		t.Fatalf("leaf issue failed: %+v", res)
	}

	vRes := execViaWeb(map[string]any{
		"raw_command": "pqc-pki certificate verify --dir " + dataDir + " --leaf " + leafCertOut + " --intermediate " + interCertOut + " --root " + rootCertOut + " --dns api.intellidiode.local --json",
	})
	if vRes.ExitCode != 0 || !strings.Contains(vRes.Stdout, `"chain_verified": true`) {
		t.Fatalf("raw certificate verify failed: %+v", vRes)
	}

	// 4. Audit verify & status reflected via /api/status.
	aRes := execViaWeb(map[string]any{
		"group": "audit", "subcommand": "verify",
		"common": map[string]any{"dir": dataDir},
	})
	if aRes.ExitCode != 0 || !strings.Contains(aRes.Stdout, "verified") {
		t.Fatalf("audit verify failed: %+v", aRes)
	}

	stReq := httptest.NewRequest(http.MethodGet, "/api/status?dir="+dataDir, nil)
	stReq.Host = "127.0.0.1:8090"
	stRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(stRec, stReq)
	var st web.WorkspaceStatus
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status failed: %v", err)
	}
	if !st.RootCA.Initialized || !st.IntermediateCA.CertImported || st.IssuedLeafCount != 1 || !st.Audit.Verified {
		t.Fatalf("unexpected workspace status after workflow: %+v", st)
	}
}
