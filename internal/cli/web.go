package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"pqcpki/internal/config"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/keystore"
	"pqcpki/internal/web"
)

const envWebToken = "PQC_PKI_WEB_TOKEN"

func runWebCommand(args []string, stdout, stderr io.Writer) int {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid configuration: %v\n", err)
		return 1
	}

	fs := flag.NewFlagSet("web", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := registerCommonFlags(fs, cfg)

	var listen, token string
	var allowRemote bool
	fs.StringVar(&listen, "listen", "127.0.0.1:8090", "HTTP listen address for the PQC-PKI Web GUI (loopback by default)")
	fs.BoolVar(&allowRemote, "allow-remote", false, "Allow binding non-loopback addresses (requires token authentication)")
	fs.StringVar(&token, "token", os.Getenv(envWebToken), "Optional access token for Web GUI API authentication (or "+envWebToken+")")

	if len(args) > 0 && args[0] == "help" {
		fs.SetOutput(stdout)
		fs.Usage()
		return 0
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	resolvedCfg, extraEnv := applyCommonOverrides(cfg, cf)
	if strings.EqualFold(resolvedCfg.Backend, keystore.BackendFile) && !resolvedCfg.IsProduction() {
		warnDevBackend(stderr, true)
	}

	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}

	runFn := buildCLIRunner(extraEnv)
	runner, err := web.NewRunner(runFn, cwd)
	if err != nil {
		return errorExit(stderr, err)
	}

	srv, err := web.NewServer(web.ServerConfig{
		ListenAddr:  listen,
		AllowRemote: allowRemote,
		AuthToken:   token,
		Config:      resolvedCfg,
		WorkDir:     cwd,
		Runner:      runner,
	})
	if err != nil {
		return errorExit(stderr, err)
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return errorExit(stderr, pkierrors.Wrap("web_listen", err, "failed to bind Web GUI HTTP listener"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpSrv := srv.HTTPServer(listen)
	fmt.Fprintf(stdout, "IntelliDiode PQC-PKI Web GUI listening on http://%s/\n", ln.Addr())
	fmt.Fprintf(stdout, "  Data Dir: %s | Backend: %s | Profile: %s\n", resolvedCfg.DataDir, resolvedCfg.Backend, resolvedCfg.Profile)
	if srv.AuthRequired() {
		if strings.TrimSpace(token) == "" {
			fmt.Fprintf(stderr, "Access Token (auto-generated for this session): %s\n", srv.AuthToken())
		} else {
			fmt.Fprintln(stderr, "Access Token Authentication: ENABLED")
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(ln) }()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		runner.StopDaemon(shutdownCtx)
		_ = httpSrv.Shutdown(shutdownCtx)
		fmt.Fprintln(stdout, "Web GUI stopped")
		return 0
	case err := <-errCh:
		runner.StopDaemon(context.Background())
		return errorExit(stderr, err)
	}
}

func applyCommonOverrides(cfg config.Config, cf *commonFlags) (config.Config, []string) {
	var extraEnv []string
	if strings.TrimSpace(cf.dataDir) != "" {
		cfg.DataDir = cf.dataDir
		cfg.KeyDir = cfg.ResolveKeyDir(cf.keyDir, cf.dataDir)
		cfg.RootDir = cfg.ResolveRootDir("", cf.dataDir)
		cfg.IntermediateDir = cfg.ResolveIntermediateDir("", cf.dataDir)
		cfg.LeafDir = cfg.ResolveLeafDir("", cf.dataDir)
		cfg.AccessDir = cfg.ResolveAccessDir(cf.accessDir, cf.dataDir)
		cfg.AuditFile = cfg.ResolveAuditFile(cf.auditFile, cf.dataDir)
		extraEnv = append(extraEnv, config.EnvDataDir+"="+cf.dataDir)
	}
	if strings.TrimSpace(cf.keyDir) != "" {
		cfg.KeyDir = cf.keyDir
		extraEnv = append(extraEnv, config.EnvKeyDir+"="+cf.keyDir)
	}
	if strings.TrimSpace(cf.backend) != "" {
		cfg.Backend = cf.backend
		extraEnv = append(extraEnv, config.EnvBackend+"="+cf.backend)
	}
	if strings.TrimSpace(cf.accessDir) != "" {
		cfg.AccessDir = cf.accessDir
		extraEnv = append(extraEnv, config.EnvAccessDir+"="+cf.accessDir)
	}
	if strings.TrimSpace(cf.auditFile) != "" {
		cfg.AuditFile = cf.auditFile
		extraEnv = append(extraEnv, config.EnvAuditFile+"="+cf.auditFile)
	}
	return cfg, extraEnv
}

func buildCLIRunner(extraEnv []string) web.RunFunc {
	if exe, err := os.Executable(); err == nil && !strings.HasSuffix(exe, ".test") {
		return web.NewSubprocessRunner(exe, extraEnv...)
	}
	var mu sync.Mutex
	return func(_ context.Context, args []string, _ string, stdout, stderr io.Writer) int {
		mu.Lock()
		defer mu.Unlock()
		return run(args, stdout, stderr)
	}
}
