package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"pqcpki/internal/config"
	pkierrors "pqcpki/internal/errors"
)

func TestCatalogCoversAllGroupsAndBuildArgsValidation(t *testing.T) {
	groups := Catalog()
	wantCounts := map[string]int{
		"root":         7,
		"intermediate": 8,
		"leaf":         2,
		"certificate":  3,
		"key":          6,
		"operator":     2,
		"access":       4,
		"audit":        4,
	}
	if len(groups) != len(wantCounts) {
		t.Fatalf("expected %d command groups, got %d", len(wantCounts), len(groups))
	}
	for _, g := range groups {
		if wantCounts[g.ID] != len(g.Commands) {
			t.Fatalf("group %q: expected %d commands, got %d", g.ID, wantCounts[g.ID], len(g.Commands))
		}
	}

	// Structured flags build exact CLI args.
	spec, args, err := BuildArgs(ExecuteRequest{
		Group:      "root",
		Subcommand: "init",
		Flags: map[string]any{
			"algorithm":   "ML-DSA-65",
			"common-name": "IntelliDiode Root CA",
			"resume":      true,
			"json":        true,
		},
		Common: map[string]any{
			"dir":     "./custom-pki",
			"backend": "file",
		},
	})
	if err != nil {
		t.Fatalf("BuildArgs failed: %v", err)
	}
	if spec.Group != "root" || spec.Subcommand != "init" {
		t.Fatalf("unexpected spec: %+v", spec)
	}
	joined := strings.Join(args, " ")
	for _, expected := range []string{"--algorithm ML-DSA-65", "--common-name IntelliDiode Root CA", "--resume", "--json", "--dir ./custom-pki"} {
		if !strings.Contains(joined, expected) {
			t.Fatalf("expected %q in built args %v", expected, args)
		}
	}

	// RawCommand strips leading binary name and supports quotes.
	_, rawArgs, err := BuildArgs(ExecuteRequest{
		RawCommand: `./bin/pqc-pki root sign-intermediate --csr "my csrs/inter.csr.pem" --validity 5y`,
	})
	if err != nil {
		t.Fatalf("BuildArgs raw failed: %v", err)
	}
	if len(rawArgs) != 6 || rawArgs[0] != "root" || rawArgs[1] != "sign-intermediate" || rawArgs[3] != "my csrs/inter.csr.pem" {
		t.Fatalf("unexpected raw parsed args: %v", rawArgs)
	}

	// Unsupported flags and disallowed commands fail closed.
	if _, _, err := BuildArgs(ExecuteRequest{
		Group:      "operator",
		Subcommand: "keygen",
		Flags:      map[string]any{"dir": "./bad"},
	}); !errors.Is(err, pkierrors.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unsupported flag on operator keygen, got %v", err)
	}
	for _, bad := range []string{
		"web --listen 0.0.0.0:9000",
		"sh -c id",
		"root unknown-subcmd",
		"root init --id a\x00b",
	} {
		if _, _, err := BuildArgs(ExecuteRequest{RawCommand: bad}); err == nil {
			t.Fatalf("expected error for disallowed command %q", bad)
		}
	}
}

func TestScrubPrivateKeysRedactsAllPrivateKeyBlocks(t *testing.T) {
	samples := []string{
		"ok header\n-----BEGIN PRIVATE KEY-----\nSECRET_LINE_1\nSECRET_LINE_2\n-----END PRIVATE KEY-----\ntrailer",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----\nTOPSECRET\n-----END ENCRYPTED PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----\nECSECRET\n-----END EC PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----\nRSASECRET\n-----END RSA PRIVATE KEY-----",
	}
	for _, s := range samples {
		scrubbed := ScrubPrivateKeys(s)
		if strings.Contains(scrubbed, "SECRET") || strings.Contains(scrubbed, "BEGIN PRIVATE") || strings.Contains(scrubbed, "BEGIN EC") || strings.Contains(scrubbed, "BEGIN RSA") || strings.Contains(scrubbed, "BEGIN ENCRYPTED") {
			t.Fatalf("ScrubPrivateKeys failed to redact secret from %q -> %q", s, scrubbed)
		}
		if !strings.Contains(scrubbed, "[REDACTED_PRIVATE_KEY_MATERIAL]") {
			t.Fatalf("expected redaction placeholder in %q", scrubbed)
		}
	}
}

func TestServerSecurityHeadersHostCSRFCapsAndAuth(t *testing.T) {
	cfg, _ := config.LoadFromEnv()
	cfg.DataDir = t.TempDir()

	// Non-loopback bind without AllowRemote must fail closed.
	runner, err := NewRunner(func(_ context.Context, _ []string, _ string, _, _ io.Writer) int { return 0 }, t.TempDir())
	if err != nil {
		t.Fatalf("NewRunner failed: %v", err)
	}
	if _, err := NewServer(ServerConfig{
		ListenAddr:  "0.0.0.0:8090",
		AllowRemote: false,
		Config:      cfg,
		Runner:      runner,
	}); !errors.Is(err, pkierrors.ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied for unpermitted remote bind, got %v", err)
	}

	// Remote bind with AllowRemote auto-generates an auth token.
	remoteSrv, err := NewServer(ServerConfig{
		ListenAddr:  "0.0.0.0:8090",
		AllowRemote: true,
		Config:      cfg,
		Runner:      runner,
	})
	if err != nil {
		t.Fatalf("remote NewServer failed: %v", err)
	}
	if !remoteSrv.AuthRequired() || len(remoteSrv.AuthToken()) < 32 {
		t.Fatalf("expected auto-generated auth token on remote bind")
	}

	// Token-protected loopback server tests full auth, host check, and CSRF enforcement.
	echoRunner, err := NewRunner(func(_ context.Context, args []string, _ string, stdout, stderr io.Writer) int {
		_, _ = fmt.Fprintf(stdout, "ran: %s\n-----BEGIN PRIVATE KEY-----\nNEVER_SHOW\n-----END PRIVATE KEY-----\n", strings.Join(args, " "))
		_, _ = fmt.Fprintln(stderr, "diag ok")
		return 0
	}, t.TempDir())
	if err != nil {
		t.Fatalf("echoRunner failed: %v", err)
	}
	srv, err := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:8090",
		AuthToken:  "super-secret-token",
		Config:     cfg,
		Runner:     echoRunner,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Check CSP & security headers on GET /.
	res, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	htmlBytes, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", res.StatusCode)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("unexpected strict CSP header: %q", csp)
	}
	if res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", res.Header)
	}

	m := regexp.MustCompile(`name="pqc-pki-csrf" content="([0-9a-f]+)"`).FindSubmatch(htmlBytes)
	if m == nil {
		t.Fatalf("CSRF meta tag missing from HTML")
	}
	csrf := string(m[1])

	// Bad Host header rejected (DNS rebinding guard).
	badHostReq := httptest.NewRequest(http.MethodGet, "/api/bootstrap", nil)
	badHostReq.Host = "evil.attacker:8090"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, badHostReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed Host header, got %d", rec.Code)
	}

	// Unauthenticated /api/bootstrap hides catalog and status.
	bsReq := httptest.NewRequest(http.MethodGet, "/api/bootstrap", nil)
	bsReq.Host = "127.0.0.1:8090"
	bsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bsRec, bsReq)
	if bsRec.Code != http.StatusOK || strings.Contains(bsRec.Body.String(), "catalog") {
		t.Fatalf("unauthenticated bootstrap leaked catalog: %s", bsRec.Body.String())
	}

	// Unauthenticated /api/status rejected with 401.
	stReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	stReq.Host = "127.0.0.1:8090"
	stRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/status, got %d", stRec.Code)
	}

	// POST /api/execute without CSRF rejected with 403.
	noCSRFReq := httptest.NewRequest(http.MethodPost, "/api/execute", strings.NewReader(`{"group":"key","subcommand":"list"}`))
	noCSRFReq.Host = "127.0.0.1:8090"
	noCSRFRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noCSRFRec, noCSRFReq)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", noCSRFRec.Code)
	}

	// Cross-origin POST rejected even with CSRF header.
	crossReq := httptest.NewRequest(http.MethodPost, "/api/execute", strings.NewReader(`{"group":"key","subcommand":"list"}`))
	crossReq.Host = "127.0.0.1:8090"
	crossReq.Header.Set("Origin", "https://evil.example")
	crossReq.Header.Set("X-CSRF-Token", csrf)
	crossRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", crossRec.Code)
	}

	// Login with CSRF yields HttpOnly session cookie, and execute redacts private keys.
	loginReq := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"token":"super-secret-token"}`))
	loginReq.Host = "127.0.0.1:8090"
	loginReq.Header.Set("X-CSRF-Token", csrf)
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed (%d): %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie on login")
	}

	execReq := httptest.NewRequest(http.MethodPost, "/api/execute", strings.NewReader(`{"group":"key","subcommand":"list"}`))
	execReq.Host = "127.0.0.1:8090"
	execReq.Header.Set("X-CSRF-Token", csrf)
	execReq.AddCookie(cookies[0])
	execRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(execRec, execReq)
	if execRec.Code != http.StatusOK {
		t.Fatalf("execute failed (%d): %s", execRec.Code, execRec.Body.String())
	}
	bodyStr := execRec.Body.String()
	if strings.Contains(bodyStr, "NEVER_SHOW") || strings.Contains(bodyStr, "BEGIN PRIVATE KEY") {
		t.Fatalf("HTTP execute response leaked private key material: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "[REDACTED_PRIVATE_KEY_MATERIAL]") {
		t.Fatalf("expected redaction marker in stdout, got %s", bodyStr)
	}
}

func TestRunnerConcurrencyDaemonAndBoundedBuffers(t *testing.T) {
	// Test bounded history (50) and concurrent Execute calls under -race, plus OCSP daemon lifecycle.
	runner, err := NewRunner(func(ctx context.Context, args []string, _ string, stdout, _ io.Writer) int {
		if len(args) >= 2 && args[0] == "intermediate" && args[1] == "ocsp-serve" {
			_, _ = fmt.Fprintln(stdout, "OCSP mock started")
			<-ctx.Done()
			_, _ = fmt.Fprintln(stdout, "OCSP mock stopped")
			return 0
		}
		if len(args) >= 2 && args[0] == "key" && args[1] == "list" {
			// Emit >2.5 MiB to verify bounded limitedWriter truncation.
			_, _ = stdout.Write(bytes.Repeat([]byte("A"), (2<<20)+1024))
			return 0
		}
		_, _ = fmt.Fprintln(stdout, `{"status":"ok"}`)
		return 0
	}, t.TempDir())
	if err != nil {
		t.Fatalf("NewRunner failed: %v", err)
	}

	// Concurrent executions exceed maxHistoryEntries (50) safely.
	var wg sync.WaitGroup
	for i := 0; i < 65; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec, err := runner.Execute(context.Background(), ExecuteRequest{Group: "root", Subcommand: "inspect"})
			if err != nil || rec.ExitCode != 0 || len(rec.ParsedJSON) == 0 {
				t.Errorf("concurrent Execute failed: rec=%+v err=%v", rec, err)
			}
		}()
	}
	wg.Wait()
	if got := len(runner.History()); got != maxHistoryEntries {
		t.Fatalf("expected bounded history len %d, got %d", maxHistoryEntries, got)
	}

	// Output truncation verified on oversized output.
	bigRec, err := runner.Execute(context.Background(), ExecuteRequest{Group: "key", Subcommand: "list"})
	if err != nil || !bigRec.Truncated || !strings.Contains(bigRec.Stdout, "truncated") {
		t.Fatalf("expected truncated output flag for >2MiB stdout, got truncated=%t", bigRec.Truncated)
	}

	// Daemon start & graceful stop.
	dRec, err := runner.Execute(context.Background(), ExecuteRequest{Group: "intermediate", Subcommand: "ocsp-serve"})
	if err != nil || !dRec.IsDaemon || dRec.ExitCode != 0 {
		t.Fatalf("daemon start failed: rec=%+v err=%v", dRec, err)
	}
	if !runner.DaemonStatus().Running {
		t.Fatalf("expected DaemonStatus.Running == true")
	}
	// Second concurrent start must be rejected cleanly.
	if _, err := runner.Execute(context.Background(), ExecuteRequest{Group: "intermediate", Subcommand: "ocsp-serve"}); err == nil {
		t.Fatalf("expected error starting duplicate OCSP daemon")
	}
	stopped := runner.StopDaemon(context.Background())
	if stopped.Running {
		t.Fatalf("expected DaemonStatus.Running == false after StopDaemon")
	}
	joinedLogs := strings.Join(stopped.Output, "\n")
	if !strings.Contains(joinedLogs, "OCSP mock started") || !strings.Contains(joinedLogs, "OCSP mock stopped") {
		t.Fatalf("unexpected daemon logs: %q", joinedLogs)
	}
}

func TestInspectWorkspaceNeverListsPrivateKeys(t *testing.T) {
	base := t.TempDir()
	privDir := filepath.Join(base, "keys", "private")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(privDir, "secret.key.pem"), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	csrDir := filepath.Join(base, "leaf", "requests")
	if err := os.MkdirAll(csrDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(csrDir, "api.csr.pem"), []byte("CSR"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, _ := config.LoadFromEnv()
	st := InspectWorkspace(cfg, base, DaemonStatus{Running: false})
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("json.Marshal(st) failed: %v", err)
	}
	if strings.Contains(string(raw), "secret.key.pem") {
		t.Fatalf("InspectWorkspace must never surface private key paths: %s", string(raw))
	}
	if !strings.Contains(string(raw), "api.csr.pem") {
		t.Fatalf("expected CSR suggestion in workspace status: %s", string(raw))
	}
	_ = time.Second
}
