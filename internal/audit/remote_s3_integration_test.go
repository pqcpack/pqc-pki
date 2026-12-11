package audit

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Requires an S3-compatible server with Object Lock support:
//
//	PQCPKI_TEST_S3_ENDPOINT=http://127.0.0.1:59000 PQCPKI_TEST_S3_CREDENTIALS_FILE=/path go test ./internal/audit -run S3
func TestS3ObjectLockSinkIntegration(t *testing.T) {
	endpoint := os.Getenv("PQCPKI_TEST_S3_ENDPOINT")
	creds := os.Getenv("PQCPKI_TEST_S3_CREDENTIALS_FILE")
	if endpoint == "" || creds == "" {
		t.Skip("PQCPKI_TEST_S3_ENDPOINT / PQCPKI_TEST_S3_CREDENTIALS_FILE not set")
	}
	ctx := context.Background()
	bucket := fmt.Sprintf("pqcpki-audit-%d", time.Now().UnixNano())
	sinkAny, err := ParseSink(fmt.Sprintf("s3://%s/ca-host-1?endpoint=%s&retention=1d&mode=COMPLIANCE", bucket, endpoint), SinkOptions{S3CredentialsFile: creds})
	if err != nil {
		t.Fatal(err)
	}
	sink := sinkAny.(*S3Sink)

	do := func(method, path string, hdr map[string]string, body []byte) *http.Response {
		t.Helper()
		u := *sink.Endpoint
		path, query, _ := strings.Cut(path, "?")
		u.Path, u.RawQuery = path, query
		req, _ := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		sink.sign(req, body)
		resp, err := sink.Client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Create a bucket with Object Lock enabled (implies versioning).
	resp := do(http.MethodPut, "/"+bucket, map[string]string{"X-Amz-Bucket-Object-Lock-Enabled": "true"}, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create bucket: HTTP %d", resp.StatusCode)
	}

	local, err := NewFileLogger(filepath.Join(t.TempDir(), "audit", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	fwd := &Forwarder{Local: local, Sink: sink}
	logger := &ForwardingLogger{Forwarder: fwd, Strict: true}
	var events []AuditEvent
	for i := 0; i < 5; i++ {
		ev := NewEvent("intermediate.issue_leaf", "alice", "intermediate", "certificate", fmt.Sprintf("leaf-%d", i), "hsm", "ML-DSA-65", OutcomeSuccess, "", nil)
		chained, _, err := local.Append(ctx, ev)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, chained)
	}
	if n, err := fwd.Forward(ctx); err != nil || n != 5 {
		t.Fatalf("Forward = %d, %v", n, err)
	}
	if err := logger.Log(ctx, NewEvent("intermediate.crl", "alice", "intermediate", "crl", "intermediate-ca", "hsm", "", OutcomeSuccess, "", nil)); err != nil {
		t.Fatalf("strict ForwardingLogger: %v", err)
	}
	if n, err := fwd.VerifyRemote(ctx); err != nil || n != 6 {
		t.Fatalf("VerifyRemote = %d, %v", n, err)
	}

	// Idempotent re-put of an existing record succeeds.
	key := sink.ObjectKey(events[0])
	line, _ := sink.Get(ctx, events[0])
	if err := sink.Put(ctx, events[0], line); err != nil {
		t.Fatalf("idempotent re-put: %v", err)
	}
	// A different record under an existing key is refused.
	if err := sink.Put(ctx, events[0], []byte(`{"forged":true}`)); err == nil {
		t.Fatal("conflicting re-put accepted")
	}

	// The retention is applied in COMPLIANCE mode.
	resp = do(http.MethodGet, "/"+bucket+"/"+key+"?retention=", nil, nil)
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(buf.String(), "COMPLIANCE") {
		t.Fatalf("object retention: HTTP %d %s", resp.StatusCode, buf.String())
	}
	// Deleting the locked version is refused.
	resp = do(http.MethodHead, "/"+bucket+"/"+key, nil, nil)
	resp.Body.Close()
	versionID := resp.Header.Get("X-Amz-Version-Id")
	if versionID == "" {
		t.Fatal("no version id (object lock requires versioning)")
	}
	resp = do(http.MethodDelete, "/"+bucket+"/"+key+"?versionId="+versionID, nil, nil)
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		t.Fatalf("DELETE of a COMPLIANCE-locked version succeeded (HTTP %d)", resp.StatusCode)
	}
	t.Logf("delete of locked version refused with HTTP %d", resp.StatusCode)
	if n, err := fwd.VerifyRemote(ctx); err != nil || n != 6 {
		t.Fatalf("VerifyRemote after delete attempt = %d, %v", n, err)
	}
}
