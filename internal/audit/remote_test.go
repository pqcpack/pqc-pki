package audit

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type collector struct {
	mu      sync.Mutex
	records map[string]string
	fail    bool
	token   string
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+c.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(r.Body)
	key := r.Header.Get("Idempotency-Key")
	if prev, ok := c.records[key]; ok && prev != string(body) {
		http.Error(w, "conflict", http.StatusConflict)
		return
	}
	c.records[key] = string(body)
	w.WriteHeader(http.StatusCreated)
}

func TestForwardingLoggerHTTPSink(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	coll := &collector{records: map[string]string{}, token: "s3cr3t"}
	srv := httptest.NewServer(coll)
	defer srv.Close()

	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sink, err := ParseSink(srv.URL, SinkOptions{BearerTokenFile: tokenFile})
	if err != nil {
		t.Fatal(err)
	}
	local, err := NewFileLogger(filepath.Join(dir, "audit", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	fwd := &Forwarder{Local: local, Sink: sink}
	logger := &ForwardingLogger{Forwarder: fwd, Strict: true}

	for i := 0; i < 3; i++ {
		if err := logger.Log(ctx, NewEvent("test.event", "op", "", "thing", "id", "", "", OutcomeSuccess, "", nil)); err != nil {
			t.Fatal(err)
		}
	}
	if len(coll.records) != 3 {
		t.Fatalf("collector has %d records, want 3", len(coll.records))
	}

	// Collector outage: strict mode surfaces the failure but keeps the record locally.
	coll.fail = true
	if err := logger.Log(ctx, NewEvent("test.event", "op", "", "thing", "id", "", "", OutcomeSuccess, "", nil)); err == nil {
		t.Fatal("strict forwarding must fail when the sink is down")
	}
	st, err := fwd.Status()
	if err != nil || st.Pending != 1 || st.LocalLines != 4 {
		t.Fatalf("status = %+v, %v", st, err)
	}
	coll.fail = false
	if n, err := fwd.Forward(ctx); err != nil || n != 1 {
		t.Fatalf("catch-up forward = %d, %v", n, err)
	}
	// Re-forwarding is a no-op.
	if n, err := fwd.Forward(ctx); err != nil || n != 0 {
		t.Fatalf("idempotent forward = %d, %v", n, err)
	}

	// Rewriting history locally is detected before anything is forwarded.
	data, _ := os.ReadFile(local.Path())
	tampered := strings.Replace(string(data), `"actor":"op"`, `"actor":"xx"`, 1)
	if err := os.WriteFile(local.Path(), []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fwd.Forward(ctx); err == nil {
		t.Fatal("forwarding a tampered log must fail")
	}
	// Truncation is detected against the cursor.
	lines := strings.SplitAfter(string(data), "\n")
	if err := os.WriteFile(local.Path(), []byte(strings.Join(lines[:2], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fwd.Forward(ctx); err == nil {
		t.Fatal("forwarding a truncated log must fail")
	}
}

func TestParseSinkRejectsInsecureConfigs(t *testing.T) {
	for _, raw := range []string{
		"http://collector.example.com/ingest",
		"https://user:pass@collector.example.com/",
		"ftp://x/",
		"s3://bucket/prefix?endpoint=http://s3.example.com",
		"s3://bucket/prefix?endpoint=https://s3.example.com&mode=WEAK",
	} {
		t.Setenv("AWS_ACCESS_KEY_ID", "a")
		t.Setenv("AWS_SECRET_ACCESS_KEY", "b")
		if _, err := ParseSink(raw, SinkOptions{}); err == nil {
			t.Fatalf("ParseSink(%q) should fail", raw)
		}
	}
	dir := t.TempDir()
	loose := filepath.Join(dir, "token")
	_ = os.WriteFile(loose, []byte("x"), 0o644)
	if _, err := ParseSink("https://collector.example.com/", SinkOptions{BearerTokenFile: loose}); err == nil {
		t.Fatal("world-readable token file must be rejected")
	}
}
