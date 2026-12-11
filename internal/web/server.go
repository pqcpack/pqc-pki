package web

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"pqcpki/internal/config"
	pkierrors "pqcpki/internal/errors"
	"pqcpki/internal/revocation"
)

//go:embed assets/*
var embeddedAssets embed.FS

const (
	sessionCookieName = "pqc_pki_session"
	maxJSONBodyBytes  = 1 << 20 // 1 MiB
)

// ServerConfig configures the hardened PQC-PKI local administration Web GUI.
type ServerConfig struct {
	ListenAddr  string
	AllowRemote bool
	AuthToken   string
	Config      config.Config
	WorkDir     string
	Runner      *Runner
}

// Server serves the embedded Web GUI and CLI execution API over HTTP.
type Server struct {
	cfg          ServerConfig
	listenAddr   string
	allowedHosts map[string]struct{}
	authToken    string
	sessionToken string
	csrfToken    string
	indexTmpl    *template.Template
	handler      http.Handler
}

// NewServer validates configuration (failing closed on unsafe remote binds) and initializes HTTP routing.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Runner == nil {
		return nil, pkierrors.Wrap("new_web_server", pkierrors.ErrInvalidInput, "runner must not be nil")
	}
	listen := strings.TrimSpace(cfg.ListenAddr)
	if listen == "" {
		listen = "127.0.0.1:8090"
	}

	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, pkierrors.Wrap("new_web_server", pkierrors.ErrInvalidInput, fmt.Sprintf("invalid listen address %q: %v", listen, err))
	}
	loopback := isLoopbackHost(host)
	if !loopback && !cfg.AllowRemote {
		return nil, pkierrors.Wrap("new_web_server", pkierrors.ErrAccessDenied, fmt.Sprintf("refusing to bind non-loopback address %q without --allow-remote and authentication token", listen))
	}

	authToken := strings.TrimSpace(cfg.AuthToken)
	if !loopback && authToken == "" {
		authToken = randomHexToken(24)
	}

	var sessionToken string
	if authToken != "" {
		sessionToken = randomHexToken(24)
	}
	csrfToken := randomHexToken(24)

	tmpl, err := template.ParseFS(embeddedAssets, "assets/index.html")
	if err != nil {
		return nil, pkierrors.Wrap("new_web_server", err, "failed to parse embedded HTML template")
	}
	staticSub, err := fs.Sub(embeddedAssets, "assets")
	if err != nil {
		return nil, pkierrors.Wrap("new_web_server", err, "failed to open embedded static assets")
	}

	allowed := make(map[string]struct{})
	if loopback {
		allowed["127.0.0.1"] = struct{}{}
		allowed["::1"] = struct{}{}
		allowed["localhost"] = struct{}{}
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		allowed[strings.ToLower(host)] = struct{}{}
	}

	cfg.ListenAddr = listen
	cfg.AuthToken = authToken
	s := &Server{
		cfg:          cfg,
		listenAddr:   listen,
		allowedHosts: allowed,
		authToken:    authToken,
		sessionToken: sessionToken,
		csrfToken:    csrfToken,
		indexTmpl:    tmpl,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleIndex)
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(staticSub)))
	mux.HandleFunc("GET /api/bootstrap", s.handleBootstrap)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/history", s.handleHistory)
	mux.HandleFunc("GET /api/ocsp/status", s.handleOCSPStatus)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("POST /api/execute", s.handleExecute)
	mux.HandleFunc("POST /api/ocsp/stop", s.handleOCSPStop)

	s.handler = s.securityMiddleware(mux)
	return s, nil
}

// Handler returns the configured HTTP handler (also useful with httptest).
func (s *Server) Handler() http.Handler { return s.handler }

// AuthToken returns the active API/login token when authentication is enabled (empty on unauthenticated loopback).
func (s *Server) AuthToken() string { return s.authToken }

// AuthRequired reports whether callers must present AuthToken (via login session or Bearer header).
func (s *Server) AuthRequired() bool { return s.authToken != "" }

// HTTPServer constructs a hardened *http.Server with conservative HTTP timeouts.
func (s *Server) HTTPServer(addr string) *http.Server {
	if addr == "" {
		addr = s.listenAddr
	}
	srv := revocation.NewHTTPServer(addr, s.handler)
	// Allow CLI execution up to defaultExecTimeout cleanly over HTTP.
	srv.WriteTimeout = defaultExecTimeout + 10*time.Second
	return srv
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-cache")
		} else {
			h.Set("Cache-Control", "no-store")
		}

		if !s.isHostAllowed(r.Host) {
			http.Error(w, "forbidden host header", http.StatusForbidden)
			return
		}

		if r.Method == http.MethodPost {
			if !s.checkSameOrigin(r) {
				writeJSONError(w, http.StatusForbidden, "cross-origin POST rejected")
				return
			}
			// Check CSRF header unless authenticating cleanly via explicit Bearer token.
			if !s.hasValidBearer(r) {
				if r.URL.Path != "/api/login" && !s.checkCSRF(r) {
					writeJSONError(w, http.StatusForbidden, "invalid or missing CSRF token")
					return
				}
				// Even /api/login must verify CSRF when cookie-originated if header provided; require X-CSRF-Token on all API POSTs.
				if r.URL.Path == "/api/login" && !s.checkCSRF(r) {
					writeJSONError(w, http.StatusForbidden, "invalid or missing CSRF token")
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := struct {
		CSRFToken    string
		AuthRequired bool
	}{
		CSRFToken:    s.csrfToken,
		AuthRequired: s.AuthRequired(),
	}
	if err := s.indexTmpl.Execute(w, data); err != nil {
		http.Error(w, "failed to render interface", http.StatusInternalServerError)
	}
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	authed := s.isAuthenticated(r)
	resp := map[string]any{
		"auth_required": s.AuthRequired(),
		"authenticated": authed,
	}
	if authed {
		commonFlags, approvalFlags := CommonFlagMetadata()
		dir := strings.TrimSpace(r.URL.Query().Get("dir"))
		resp["catalog"] = Catalog()
		resp["common_flags"] = commonFlags
		resp["approval_flags"] = approvalFlags
		resp["status"] = InspectWorkspace(s.cfg.Config, dir, s.cfg.Runner.DaemonStatus())
		resp["history"] = s.cfg.Runner.History()
	}
	writeJSONResponse(w, http.StatusOK, resp)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	dir := strings.TrimSpace(r.URL.Query().Get("dir"))
	st := InspectWorkspace(s.cfg.Config, dir, s.cfg.Runner.DaemonStatus())
	writeJSONResponse(w, http.StatusOK, st)
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"history": s.cfg.Runner.History(),
	})
}

func (s *Server) handleOCSPStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	writeJSONResponse(w, http.StatusOK, s.cfg.Runner.DaemonStatus())
}

func (s *Server) handleOCSPStop(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	st := s.cfg.Runner.StopDaemon(r.Context())
	writeJSONResponse(w, http.StatusOK, st)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.AuthRequired() {
		writeJSONResponse(w, http.StatusOK, map[string]any{"authenticated": true})
		return
	}
	var payload struct {
		Token string `json:"token"`
	}
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !constantTimeEqual(strings.TrimSpace(payload.Token), s.authToken) {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.sessionToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSONResponse(w, http.StatusOK, map[string]any{"authenticated": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSONResponse(w, http.StatusOK, map[string]any{"authenticated": !s.AuthRequired()})
}

func (s *Server) handleExecute(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	var req ExecuteRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	rec, err := s.cfg.Runner.Execute(r.Context(), req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, ScrubPrivateKeys(err.Error()))
		return
	}

	var dirOverride string
	if rawDir, ok := req.Common["dir"]; ok && rawDir != nil {
		dirOverride = strings.TrimSpace(fmt.Sprintf("%v", rawDir))
	}
	if rawDir, ok := req.Flags["dir"]; ok && rawDir != nil && strings.TrimSpace(fmt.Sprintf("%v", rawDir)) != "" {
		dirOverride = strings.TrimSpace(fmt.Sprintf("%v", rawDir))
	}
	st := InspectWorkspace(s.cfg.Config, dirOverride, s.cfg.Runner.DaemonStatus())

	writeJSONResponse(w, http.StatusOK, map[string]any{
		"result": rec,
		"status": st,
	})
}

func (s *Server) isHostAllowed(rawHost string) bool {
	if s.cfg.AllowRemote {
		return rawHost != ""
	}
	host := extractHostOnly(rawHost)
	if host == "" {
		return true
	}
	_, ok := s.allowedHosts[strings.ToLower(host)]
	return ok
}

func (s *Server) checkSameOrigin(r *http.Request) bool {
	if fetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); fetchSite != "" {
		if fetchSite != "same-origin" && fetchSite != "none" {
			return false
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func (s *Server) checkCSRF(r *http.Request) bool {
	hdr := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	return hdr != "" && constantTimeEqual(hdr, s.csrfToken)
}

func (s *Server) hasValidBearer(r *http.Request) bool {
	if !s.AuthRequired() {
		return false
	}
	authzHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authzHdr, "Bearer ") {
		return false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(authzHdr, "Bearer "))
	return constantTimeEqual(tok, s.authToken)
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if !s.AuthRequired() {
		return true
	}
	if s.hasValidBearer(r) {
		return true
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	return constantTimeEqual(cookie.Value, s.sessionToken)
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.isAuthenticated(r) {
		return true
	}
	writeJSONError(w, http.StatusUnauthorized, "authentication required")
	return false
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON request: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON content")
	}
	return nil
}

func writeJSONResponse(w http.ResponseWriter, code int, val any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(val)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSONResponse(w, code, map[string]string{
		"error": ScrubPrivateKeys(msg),
	})
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func extractHostOnly(hostPort string) string {
	if strings.Contains(hostPort, ":") {
		if h, _, err := net.SplitHostPort(hostPort); err == nil {
			return h
		}
	}
	return strings.Trim(hostPort, "[]")
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomHexToken(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
