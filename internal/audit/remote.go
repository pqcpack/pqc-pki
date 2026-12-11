package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // Content-MD5 is an S3 integrity header, not a security primitive here.
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/filesystem"
)

// Sink stores audit records off-host. Put must be idempotent per event: a
// retry of an already-stored record (same event hash, same bytes) succeeds,
// while a different record under the same key is an error.
type Sink interface {
	Name() string
	Put(ctx context.Context, event AuditEvent, line []byte) error
}

// Fetcher is implemented by sinks that can return a stored record so the
// local log can be compared with the remote copy.
type Fetcher interface {
	Get(ctx context.Context, event AuditEvent) ([]byte, error)
}

// SinkOptions carries file-based secrets and TLS settings for sinks.
type SinkOptions struct {
	// BearerTokenFile holds the HTTPS sink token (private file).
	BearerTokenFile string
	// CAFile is an optional PEM bundle trusted for the sink's TLS server.
	CAFile string
	// ClientCertFile/ClientKeyFile enable mutual TLS.
	ClientCertFile string
	ClientKeyFile  string
	// S3CredentialsFile holds "access_key_id\nsecret_access_key" (private file).
	S3CredentialsFile string
	HTTPClient        *http.Client
}

func readSecretFile(path string) ([]byte, error) {
	if err := filesystem.CheckPrivateFilePermissions(path); err != nil {
		return nil, err
	}
	return filesystem.ReadRegularFile(path, 64*1024)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func buildHTTPClient(opts SinkOptions) (*http.Client, error) {
	if opts.HTTPClient != nil {
		return opts.HTTPClient, nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.CAFile != "" {
		pemData, err := filesystem.ReadRegularFile(opts.CAFile, 1<<20)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, "audit sink CA file contains no certificates")
		}
		tlsCfg.RootCAs = pool
	}
	if opts.ClientCertFile != "" || opts.ClientKeyFile != "" {
		if err := filesystem.CheckPrivateFilePermissions(opts.ClientKeyFile); err != nil {
			return nil, err
		}
		pair, err := tls.LoadX509KeyPair(opts.ClientCertFile, opts.ClientKeyFile)
		if err != nil {
			return nil, pkierrors.Wrap("audit_sink", err, "failed to load audit sink client certificate")
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("audit sink redirects are refused")
		},
	}, nil
}

// ParseSink builds a sink from a URL:
//
//	https://collector.example/ingest            JSON webhook (bearer token / mTLS)
//	s3://bucket/prefix?endpoint=https://s3.example&region=us-east-1&retention=2555d&mode=COMPLIANCE
//
// Plain http:// is only accepted for loopback hosts (local collectors, tests).
func ParseSink(raw string, opts SinkOptions) (Sink, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, "invalid audit sink URL")
	}
	if u.User != nil {
		return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, "credentials must not be embedded in the audit sink URL")
	}
	client, err := buildHTTPClient(opts)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "https", "http":
		if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
			return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, "plain http audit sinks are only allowed on loopback; use https")
		}
		s := &HTTPSink{URL: u.String(), Client: client}
		if opts.BearerTokenFile != "" {
			tok, err := readSecretFile(opts.BearerTokenFile)
			if err != nil {
				return nil, err
			}
			s.Token = strings.TrimSpace(string(tok))
		}
		return s, nil
	case "s3":
		return parseS3Sink(u, opts, client)
	}
	return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, fmt.Sprintf("unsupported audit sink scheme %q", u.Scheme))
}

// ---- HTTPS webhook sink ----

// HTTPSink POSTs each record as application/json with an Idempotency-Key.
type HTTPSink struct {
	URL    string
	Token  string
	Client *http.Client
}

// Name implements Sink.
func (s *HTTPSink) Name() string { return "https" }

// Put implements Sink.
func (s *HTTPSink) Put(ctx context.Context, event AuditEvent, line []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(bytes.TrimSpace(line)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", event.EventHash)
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("audit sink returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ---- S3 Object Lock sink (AWS Signature V4, path-style) ----

// S3Sink writes each record as an immutable object under Object Lock.
type S3Sink struct {
	Endpoint  *url.URL
	Bucket    string
	Prefix    string
	Region    string
	AccessKey string
	SecretKey string
	Mode      string // COMPLIANCE or GOVERNANCE
	Retention time.Duration
	Client    *http.Client
	now       func() time.Time
}

func parseS3Sink(u *url.URL, opts SinkOptions, client *http.Client) (*S3Sink, error) {
	q := u.Query()
	endpoint := q.Get("endpoint")
	if endpoint == "" {
		region := q.Get("region")
		if region == "" {
			region = "us-east-1"
		}
		endpoint = "https://s3." + region + ".amazonaws.com"
	}
	ep, err := url.Parse(endpoint)
	if err != nil || ep.Host == "" || (ep.Scheme != "https" && !(ep.Scheme == "http" && isLoopbackHost(ep.Hostname()))) {
		return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, "S3 endpoint must be https (http only on loopback)")
	}
	retention := 7 * 365 * 24 * time.Hour
	if r := q.Get("retention"); r != "" {
		days, err := strconv.Atoi(strings.TrimSuffix(r, "d"))
		if err != nil || days <= 0 || days > 36500 {
			return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, "retention must be <days>d")
		}
		retention = time.Duration(days) * 24 * time.Hour
	}
	mode := strings.ToUpper(q.Get("mode"))
	if mode == "" {
		mode = "COMPLIANCE"
	}
	if mode != "COMPLIANCE" && mode != "GOVERNANCE" {
		return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, "object lock mode must be COMPLIANCE or GOVERNANCE")
	}
	ak, sk := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
	if opts.S3CredentialsFile != "" {
		data, err := readSecretFile(opts.S3CredentialsFile)
		if err != nil {
			return nil, err
		}
		parts := strings.Fields(string(data))
		if len(parts) != 2 {
			return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, "S3 credentials file must contain access key id and secret key")
		}
		ak, sk = parts[0], parts[1]
	}
	if ak == "" || sk == "" {
		return nil, pkierrors.Wrap("audit_sink", pkierrors.ErrInvalidInput, "S3 credentials are not configured")
	}
	region := q.Get("region")
	if region == "" {
		region = "us-east-1"
	}
	return &S3Sink{
		Endpoint: ep, Bucket: u.Host, Prefix: strings.Trim(u.Path, "/"), Region: region,
		AccessKey: ak, SecretKey: sk, Mode: mode, Retention: retention, Client: client, now: time.Now,
	}, nil
}

// Name implements Sink.
func (s *S3Sink) Name() string { return "s3-object-lock" }

// ObjectKey returns the key for event: <prefix>/<UTC timestamp>-<event hash>.json.
func (s *S3Sink) ObjectKey(event AuditEvent) string {
	name := event.Timestamp.UTC().Format("20060102T150405.000000000Z") + "-" + event.EventHash + ".json"
	if s.Prefix == "" {
		return name
	}
	return s.Prefix + "/" + name
}

func s3Escape(path string) string {
	var b strings.Builder
	for _, c := range []byte(path) {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~', c == '/':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// sign adds AWS SigV4 headers to req for payload.
func (s *S3Sink) sign(req *http.Request, payload []byte) {
	now := s.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	payloadHash := sha256.Sum256(payload)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(payloadHash[:]))

	headers := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if lk == "content-type" || lk == "content-md5" || lk == "if-none-match" || strings.HasPrefix(lk, "x-amz-") {
			headers[lk] = strings.TrimSpace(strings.Join(v, ","))
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signedHeaders := strings.Join(names, ";")
	canonical := strings.Join([]string{
		req.Method, s3Escape(req.URL.Path), req.URL.RawQuery, canonHeaders.String(), signedHeaders, hex.EncodeToString(payloadHash[:]),
	}, "\n")
	scope := date + "/" + s.Region + "/s3/aws4_request"
	crHash := sha256.Sum256([]byte(canonical))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(crHash[:])
	key := hmacSHA256([]byte("AWS4"+s.SecretKey), date)
	key = hmacSHA256(key, s.Region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(key, stringToSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", s.AccessKey, scope, signedHeaders, sig))
}

func (s *S3Sink) objectURL(key string) *url.URL {
	u := *s.Endpoint
	u.Path = strings.TrimRight(u.Path, "/") + "/" + s.Bucket + "/" + key
	u.RawPath = ""
	return &u
}

// Put implements Sink: a conditional (If-None-Match: *) PUT with an Object
// Lock retention period. An existing object with identical content is success.
func (s *S3Sink) Put(ctx context.Context, event AuditEvent, line []byte) error {
	body := bytes.TrimSpace(line)
	key := s.ObjectKey(event)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.objectURL(key).String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	sum := md5.Sum(body) //nolint:gosec
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(sum[:]))
	req.Header.Set("If-None-Match", "*")
	req.Header.Set("X-Amz-Object-Lock-Mode", s.Mode)
	req.Header.Set("X-Amz-Object-Lock-Retain-Until-Date", s.now().UTC().Add(s.Retention).Format(time.RFC3339))
	s.sign(req, body)
	resp, err := s.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return nil
	case resp.StatusCode == http.StatusPreconditionFailed:
		existing, err := s.Get(ctx, event)
		if err != nil {
			return fmt.Errorf("audit object %s exists but could not be compared: %w", key, err)
		}
		if !bytes.Equal(existing, body) {
			return fmt.Errorf("audit object %s already exists with different content (possible tampering)", key)
		}
		return nil
	}
	return fmt.Errorf("S3 PUT %s returned HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(respBody)))
}

// Get implements Fetcher.
func (s *S3Sink) Get(ctx context.Context, event AuditEvent) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL(s.ObjectKey(event)).String(), nil)
	if err != nil {
		return nil, err
	}
	s.sign(req, nil)
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, filesystem.MaxKeyFileBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("S3 GET returned HTTP %d", resp.StatusCode)
	}
	return data, nil
}

// ---- Forwarder ----

// ForwardState is the forwarding cursor persisted next to the local log.
type ForwardState struct {
	Sink           string    `json:"sink"`
	ForwardedLines int       `json:"forwarded_lines"`
	LastEventHash  string    `json:"last_event_hash,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ForwardStatus summarizes local versus forwarded records.
type ForwardStatus struct {
	LocalLines     int    `json:"local_lines"`
	ForwardedLines int    `json:"forwarded_lines"`
	Pending        int    `json:"pending"`
	LastEventHash  string `json:"last_event_hash,omitempty"`
	Sink           string `json:"sink"`
}

// Forwarder ships the local hash-chained log to a Sink, resuming from a
// cursor that is bound to the hash of the last forwarded record (so a
// rewritten or truncated local log is detected rather than skipped).
type Forwarder struct {
	Local *FileLogger
	Sink  Sink
}

func (f *Forwarder) statePath() string { return f.Local.Path() + ".forward-state.json" }

func (f *Forwarder) loadState() (ForwardState, error) {
	var st ForwardState
	data, err := filesystem.ReadRegularFile(f.statePath(), 64*1024)
	if errors.Is(err, os.ErrNotExist) {
		return ForwardState{Sink: f.Sink.Name()}, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("corrupted audit forward state: %w", err)
	}
	return st, nil
}

func (f *Forwarder) saveState(st ForwardState) error {
	st.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return filesystem.WriteFileAtomic(f.statePath(), append(data, '\n'), filesystem.PrivateFilePerm, true)
}

func scanLines(path string, visit func(n int, ev AuditEvent, line []byte) error) error {
	file, _, err := filesystem.OpenRegularFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), int(filesystem.MaxKeyFileBytes))
	n := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		n++
		var ev AuditEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return fmt.Errorf("audit line %d invalid JSON: %w", n, err)
		}
		if err := visit(n, ev, append([]byte(nil), line...)); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Forward ships every record after the cursor. It verifies the local chain
// first and refuses to forward a log that fails verification.
func (f *Forwarder) Forward(ctx context.Context) (int, error) {
	lock, err := filesystem.LockPath(context.WithoutCancel(ctx), f.statePath(), 0)
	if err != nil {
		return 0, err
	}
	defer lock.Unlock()
	if _, err := os.Lstat(f.Local.Path()); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if _, err := VerifyAuditLogFile(f.Local.Path()); err != nil {
		return 0, fmt.Errorf("refusing to forward: %w", err)
	}
	st, err := f.loadState()
	if err != nil {
		return 0, err
	}
	sent := 0
	errStop := errors.New("stop")
	err = scanLines(f.Local.Path(), func(n int, ev AuditEvent, line []byte) error {
		if n < st.ForwardedLines {
			return nil
		}
		if n == st.ForwardedLines {
			if ev.EventHash != st.LastEventHash {
				return fmt.Errorf("local audit log diverged from forwarded history at line %d", n)
			}
			return nil
		}
		if err := f.Sink.Put(ctx, ev, line); err != nil {
			return fmt.Errorf("forwarding audit line %d to %s: %w", n, f.Sink.Name(), err)
		}
		st.ForwardedLines, st.LastEventHash, st.Sink = n, ev.EventHash, f.Sink.Name()
		sent++
		if err := f.saveState(st); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return errStop
		}
		return nil
	})
	if errors.Is(err, errStop) {
		err = ctx.Err()
	}
	if err == nil && st.ForwardedLines > 0 && sent == 0 {
		// Detect truncation: the cursor points past the end of the log.
		status, serr := f.Status()
		if serr == nil && status.LocalLines < st.ForwardedLines {
			err = fmt.Errorf("local audit log has %d lines but %d were forwarded (truncated?)", status.LocalLines, st.ForwardedLines)
		}
	}
	return sent, err
}

// Status reports local and forwarded line counts.
func (f *Forwarder) Status() (ForwardStatus, error) {
	st, err := f.loadState()
	if err != nil {
		return ForwardStatus{}, err
	}
	lines := 0
	if err := scanLines(f.Local.Path(), func(n int, _ AuditEvent, _ []byte) error { lines = n; return nil }); err != nil {
		return ForwardStatus{}, err
	}
	return ForwardStatus{LocalLines: lines, ForwardedLines: st.ForwardedLines, Pending: max(lines-st.ForwardedLines, 0), LastEventHash: st.LastEventHash, Sink: f.Sink.Name()}, nil
}

// VerifyRemote compares every forwarded record with the sink's copy.
func (f *Forwarder) VerifyRemote(ctx context.Context) (int, error) {
	fetcher, ok := f.Sink.(Fetcher)
	if !ok {
		return 0, fmt.Errorf("sink %s does not support read-back verification", f.Sink.Name())
	}
	st, err := f.loadState()
	if err != nil {
		return 0, err
	}
	checked := 0
	err = scanLines(f.Local.Path(), func(n int, ev AuditEvent, line []byte) error {
		if n > st.ForwardedLines {
			return nil
		}
		remote, err := fetcher.Get(ctx, ev)
		if err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if !bytes.Equal(bytes.TrimSpace(remote), line) {
			return fmt.Errorf("line %d differs from the remote write-once copy (local log altered)", n)
		}
		checked++
		return nil
	})
	return checked, err
}

// ForwardingLogger appends locally, then forwards synchronously. With Strict
// set (production) a forwarding failure is returned to the caller so the
// operation fails loudly; the record stays queued for `audit forward`.
type ForwardingLogger struct {
	Forwarder *Forwarder
	Strict    bool
	OnError   func(error)
}

// Log implements Logger.
func (l *ForwardingLogger) Log(ctx context.Context, event AuditEvent) error {
	if _, _, err := l.Forwarder.Local.Append(ctx, event); err != nil {
		return err
	}
	fwdCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	if _, err := l.Forwarder.Forward(fwdCtx); err != nil {
		if l.OnError != nil {
			l.OnError(err)
		}
		if l.Strict {
			return pkierrors.Wrap("audit_forward", err, "audit record stored locally but not yet in the remote write-once store")
		}
	}
	return nil
}
