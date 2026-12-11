package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pkierrors "pqcpki/internal/errors"
)

const (
	defaultExecTimeout = 60 * time.Second
	maxExecTimeout     = 5 * time.Minute
	maxOutputBytes     = 2 << 20 // 2 MiB cap per output stream
	maxHistoryEntries  = 50
	maxDaemonLogLines  = 250
)

// RunFunc executes a validated CLI invocation with argv (excluding binary name).
type RunFunc func(ctx context.Context, args []string, workDir string, stdout, stderr io.Writer) int

// ExecutionRecord captures the sanitized result of one CLI command execution.
type ExecutionRecord struct {
	ID          string          `json:"id"`
	Group       string          `json:"group"`
	Subcommand  string          `json:"subcommand"`
	CommandLine string          `json:"command_line"`
	Args        []string        `json:"args"`
	ExitCode    int             `json:"exit_code"`
	Stdout      string          `json:"stdout"`
	Stderr      string          `json:"stderr"`
	ParsedJSON  json.RawMessage `json:"parsed_json,omitempty"`
	Truncated   bool            `json:"truncated,omitempty"`
	IsDaemon    bool            `json:"is_daemon,omitempty"`
	StartedAt   time.Time       `json:"started_at"`
	FinishedAt  time.Time       `json:"finished_at"`
	DurationMs  int64           `json:"duration_ms"`
}

// DaemonStatus summarizes the managed background OCSP responder if started from the Web GUI.
type DaemonStatus struct {
	Running     bool      `json:"running"`
	CommandLine string    `json:"command_line,omitempty"`
	Args        []string  `json:"args,omitempty"`
	StartedAt   time.Time `json:"started_at,omitempty"`
	StoppedAt   time.Time `json:"stopped_at,omitempty"`
	LastExit    int       `json:"last_exit"`
	LastError   string    `json:"last_error,omitempty"`
	Output      []string  `json:"output,omitempty"`
}

// NewSubprocessRunner returns a RunFunc that executes binaryPath via exec.CommandContext
// so each CLI command gets isolated global caches, PKCS#11 sessions, and SQL handles.
// Extra env entries (KEY=VALUE) replace any matching inherited environment variables.
func NewSubprocessRunner(binaryPath string, extraEnv ...string) RunFunc {
	return func(ctx context.Context, args []string, workDir string, stdout, stderr io.Writer) int {
		cmd := exec.CommandContext(ctx, binaryPath, args...)
		if workDir != "" {
			cmd.Dir = workDir
		}
		if len(extraEnv) > 0 {
			cmd.Env = mergeEnv(os.Environ(), extraEnv)
		}
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		cmd.WaitDelay = 2 * time.Second

		err := cmd.Run()
		if err == nil {
			return 0
		}
		if ctx.Err() != nil {
			_, _ = fmt.Fprintf(stderr, "error: command terminated: %v\n", ctx.Err())
			return 1
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		_, _ = fmt.Fprintf(stderr, "error: failed to execute %s: %v\n", filepath.Base(binaryPath), err)
		return 1
	}
}

// Runner executes validated pqc-pki CLI invocations, enforces output bounds and
// private-key redaction, records bounded history, and manages the OCSP responder daemon.
type Runner struct {
	runFn   RunFunc
	workDir string
	seq     atomic.Uint64

	histMu  sync.Mutex
	history []ExecutionRecord

	daemonMu     sync.Mutex
	daemonCancel context.CancelFunc
	daemonDone   chan struct{}
	daemonState  DaemonStatus
}

// NewRunner constructs a Runner backed by runFn operating in workDir.
func NewRunner(runFn RunFunc, workDir string) (*Runner, error) {
	if runFn == nil {
		return nil, pkierrors.Wrap("new_web_runner", pkierrors.ErrInvalidInput, "command runner must not be nil")
	}
	return &Runner{
		runFn:   runFn,
		workDir: workDir,
	}, nil
}

// Execute validates req against the CLI catalog and executes it safely.
func (r *Runner) Execute(ctx context.Context, req ExecuteRequest) (*ExecutionRecord, error) {
	spec, args, err := BuildArgs(req)
	if err != nil {
		return nil, err
	}
	if spec.IsDaemon {
		return r.startDaemon(spec, args)
	}

	timeout := defaultExecTimeout
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
		if timeout > maxExecTimeout {
			timeout = maxExecTimeout
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var stdoutBuf, stderrBuf limitedWriter
	stdoutBuf.limit = maxOutputBytes
	stderrBuf.limit = maxOutputBytes

	started := time.Now().UTC()
	code := r.runFn(runCtx, args, r.workDir, &stdoutBuf, &stderrBuf)
	finished := time.Now().UTC()

	outStr := ScrubPrivateKeys(stdoutBuf.String())
	errStr := ScrubPrivateKeys(stderrBuf.String())

	var parsedJSON json.RawMessage
	trimmedOut := strings.TrimSpace(outStr)
	if (strings.HasPrefix(trimmedOut, "{") || strings.HasPrefix(trimmedOut, "[")) && json.Valid([]byte(trimmedOut)) {
		parsedJSON = json.RawMessage(trimmedOut)
	}

	rec := ExecutionRecord{
		ID:          fmt.Sprintf("run-%06d", r.seq.Add(1)),
		Group:       spec.Group,
		Subcommand:  spec.Subcommand,
		CommandLine: FormatCommandLine(args),
		Args:        append([]string(nil), args...),
		ExitCode:    code,
		Stdout:      outStr,
		Stderr:      errStr,
		ParsedJSON:  parsedJSON,
		Truncated:   stdoutBuf.truncated || stderrBuf.truncated,
		StartedAt:   started,
		FinishedAt:  finished,
		DurationMs:  finished.Sub(started).Milliseconds(),
	}

	r.appendHistory(rec)
	return &rec, nil
}

// History returns recent command executions newest-first.
func (r *Runner) History() []ExecutionRecord {
	r.histMu.Lock()
	defer r.histMu.Unlock()
	out := make([]ExecutionRecord, len(r.history))
	for i := range r.history {
		out[i] = r.history[len(r.history)-1-i]
	}
	return out
}

func (r *Runner) appendHistory(rec ExecutionRecord) {
	r.histMu.Lock()
	defer r.histMu.Unlock()
	r.history = append(r.history, rec)
	if len(r.history) > maxHistoryEntries {
		drop := len(r.history) - maxHistoryEntries
		copy(r.history, r.history[drop:])
		r.history = r.history[:maxHistoryEntries]
	}
}

func (r *Runner) startDaemon(spec CommandSpec, args []string) (*ExecutionRecord, error) {
	r.daemonMu.Lock()
	if r.daemonState.Running {
		r.daemonMu.Unlock()
		return nil, pkierrors.Wrap("start_ocsp_daemon", pkierrors.ErrInvalidInput, "OCSP responder is already running; stop it before starting a new instance")
	}

	dCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	started := time.Now().UTC()
	cmdLine := FormatCommandLine(args)

	r.daemonCancel = cancel
	r.daemonDone = done
	r.daemonState = DaemonStatus{
		Running:     true,
		CommandLine: cmdLine,
		Args:        append([]string(nil), args...),
		StartedAt:   started,
	}
	r.daemonMu.Unlock()

	logW := &daemonLogWriter{runner: r}
	go func() {
		defer close(done)
		code := r.runFn(dCtx, args, r.workDir, logW, logW)
		logW.Flush()

		r.daemonMu.Lock()
		r.daemonState.Running = false
		r.daemonState.StoppedAt = time.Now().UTC()
		r.daemonState.LastExit = code
		if code != 0 && dCtx.Err() == nil {
			r.daemonState.LastError = fmt.Sprintf("exited with code %d", code)
		}
		r.daemonCancel = nil
		r.daemonMu.Unlock()
	}()

	// Brief settle window so immediate bind/config errors surface directly in the start response.
	select {
	case <-done:
		st := r.DaemonStatus()
		joined := strings.Join(st.Output, "\n")
		rec := ExecutionRecord{
			ID:          fmt.Sprintf("run-%06d", r.seq.Add(1)),
			Group:       spec.Group,
			Subcommand:  spec.Subcommand,
			CommandLine: cmdLine,
			Args:        append([]string(nil), args...),
			ExitCode:    st.LastExit,
			Stderr:      ScrubPrivateKeys(joined),
			IsDaemon:    true,
			StartedAt:   started,
			FinishedAt:  time.Now().UTC(),
		}
		r.appendHistory(rec)
		return &rec, nil
	case <-time.After(200 * time.Millisecond):
		st := r.DaemonStatus()
		rec := ExecutionRecord{
			ID:          fmt.Sprintf("run-%06d", r.seq.Add(1)),
			Group:       spec.Group,
			Subcommand:  spec.Subcommand,
			CommandLine: cmdLine,
			Args:        append([]string(nil), args...),
			ExitCode:    0,
			Stdout:      ScrubPrivateKeys(strings.Join(st.Output, "\n")),
			IsDaemon:    true,
			StartedAt:   started,
			FinishedAt:  time.Now().UTC(),
		}
		if rec.Stdout == "" {
			rec.Stdout = fmt.Sprintf("Started %s in background.\nUse 'Stop OCSP Responder' to terminate it cleanly.", cmdLine)
		}
		r.appendHistory(rec)
		return &rec, nil
	}
}

// DaemonStatus returns a thread-safe snapshot of the background OCSP responder.
func (r *Runner) DaemonStatus() DaemonStatus {
	r.daemonMu.Lock()
	defer r.daemonMu.Unlock()
	cp := r.daemonState
	cp.Args = append([]string(nil), r.daemonState.Args...)
	cp.Output = append([]string(nil), r.daemonState.Output...)
	return cp
}

// StopDaemon gracefully terminates any running background OCSP responder.
func (r *Runner) StopDaemon(ctx context.Context) DaemonStatus {
	r.daemonMu.Lock()
	cancel := r.daemonCancel
	done := r.daemonDone
	running := r.daemonState.Running
	r.daemonMu.Unlock()

	if running && cancel != nil {
		cancel()
		if done != nil {
			select {
			case <-done:
			case <-ctx.Done():
			case <-time.After(3 * time.Second):
			}
		}
	}
	return r.DaemonStatus()
}

func (r *Runner) appendDaemonLine(line string) {
	clean := ScrubPrivateKeys(line)
	r.daemonMu.Lock()
	defer r.daemonMu.Unlock()
	r.daemonState.Output = append(r.daemonState.Output, clean)
	if len(r.daemonState.Output) > maxDaemonLogLines {
		drop := len(r.daemonState.Output) - maxDaemonLogLines
		copy(r.daemonState.Output, r.daemonState.Output[drop:])
		r.daemonState.Output = r.daemonState.Output[:maxDaemonLogLines]
	}
}

type daemonLogWriter struct {
	runner *Runner
	mu     sync.Mutex
	buf    bytes.Buffer
}

func (w *daemonLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		line, err := w.buf.ReadString('\n')
		if err != nil {
			// Put partial line back until newline or Flush.
			w.buf.WriteString(line)
			break
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed != "" {
			w.runner.appendDaemonLine(trimmed)
		}
	}
	return len(p), nil
}

func (w *daemonLogWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len() > 0 {
		trimmed := strings.TrimRight(w.buf.String(), "\r\n")
		w.buf.Reset()
		if trimmed != "" {
			w.runner.appendDaemonLine(trimmed)
		}
	}
}

type limitedWriter struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	origLen := len(p)
	if w.limit <= 0 {
		w.buf.Write(p)
		return origLen, nil
	}
	remaining := w.limit - w.buf.Len()
	if remaining <= 0 {
		w.truncated = true
		return origLen, nil
	}
	if len(p) > remaining {
		w.buf.Write(p[:remaining])
		w.truncated = true
		return origLen, nil
	}
	w.buf.Write(p)
	return origLen, nil
}

func (w *limitedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.buf.String()
	if w.truncated {
		s += "\n... [output truncated at 2 MiB limit] ..."
	}
	return s
}

func mergeEnv(base, overrides []string) []string {
	overrideKeys := make(map[string]string, len(overrides))
	for _, entry := range overrides {
		if k, v, ok := strings.Cut(entry, "="); ok {
			overrideKeys[k] = v
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, overridden := overrideKeys[k]; overridden {
				continue
			}
		}
		out = append(out, entry)
	}
	for _, entry := range overrides {
		out = append(out, entry)
	}
	return out
}
