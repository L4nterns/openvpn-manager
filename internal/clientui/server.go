package clientui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ovpn-manager/internal/clientengine"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

//go:embed web/*
var webAssets embed.FS

const (
	csrfHeaderName = "X-CSRF-Token"
)

type ServerOptions struct {
	Profile            clientengine.LoadedProfile
	Vault              *clientengine.VaultStore
	Engine             *clientengine.SessionEngine
	OnRequestExit      func()
	OnCleanupComplete  func()
	OpenEnvDrawer      bool
	AutostartAttempted bool
	IsWindowHidden     func() bool

	// Optional overrides used in tests; nil uses platform defaults.
	InspectEnvFn  func(ctx context.Context, profile clientengine.LoadedProfile, vault *clientengine.VaultStore) clientengine.EnvironmentFootprint
	CleanupEnvFn  func(ctx context.Context, opts clientengine.CleanupOptions) (clientengine.CleanupResult, error)
	AutostartMgr  clientengine.AutostartManager
	SelfExePathFn func() (string, error)
}

type Server struct {
	profile            clientengine.LoadedProfile
	vault              *clientengine.VaultStore
	engine             *clientengine.SessionEngine
	onRequestExit      func()
	onCleanupComplete  func()
	openEnvDrawer      atomic.Bool
	autostartAttempted bool
	isWindowHidden     func() bool
	inspectEnvFn       func(ctx context.Context, profile clientengine.LoadedProfile, vault *clientengine.VaultStore) clientengine.EnvironmentFootprint
	cleanupEnvFn       func(ctx context.Context, opts clientengine.CleanupOptions) (clientengine.CleanupResult, error)
	autostartMgr       clientengine.AutostartManager
	selfExePathFn      func() (string, error)

	sessionSecret string

	bootstrapMu       sync.Mutex
	bootstrapToken    string
	bootstrapIssuedAt time.Time
	bootstrapUsed     bool
	bootstrapTTL      time.Duration
	nowFunc           func() time.Time

	uiActivityMu   sync.Mutex
	hasUIClient    bool
	lastUIActivity time.Time
	uiClosingAt    time.Time
	activeOps      atomic.Int32

	listener net.Listener
	httpSrv  *http.Server
	addr     string

	mu      sync.Mutex
	closed  bool
	envOpMu sync.Mutex
	vaultMu sync.Mutex
}

type profileView struct {
	Bound         bool   `json:"bound"`
	Source        string `json:"source,omitempty"`
	ProfileName   string `json:"profile_name,omitempty"`
	DefaultHost   string `json:"default_host,omitempty"`
	DefaultPort   int    `json:"default_port,omitempty"`
	Proto         string `json:"proto,omitempty"`
	EffectiveHost string `json:"effective_host,omitempty"`
	EffectivePort int    `json:"effective_port,omitempty"`
	Overridden    bool   `json:"overridden"`
	UnboundNotice string `json:"unbound_notice,omitempty"`
	Error         string `json:"error,omitempty"`
}

type vaultView struct {
	OverrideHost        string `json:"override_host,omitempty"`
	OverridePort        int    `json:"override_port,omitempty"`
	RememberPassword    bool   `json:"remember_password"`
	AutoLogin           bool   `json:"auto_login"`
	Username            string `json:"username,omitempty"`
	DraftUsername       string `json:"draft_username,omitempty"`
	HasSavedPassword    bool   `json:"has_saved_password"`
	HasSavedCredentials bool   `json:"has_saved_credentials"`
	ProtectionMode      string `json:"protection_mode"`
}

type bootstrapResponse struct {
	ProductName        string                       `json:"product_name"`
	Version            string                       `json:"version"`
	OS                 string                       `json:"os"`
	OpenEnv            bool                         `json:"open_env,omitempty"`
	AutostartAttempted bool                         `json:"autostart_attempted,omitempty"`
	HostHidden         *bool                        `json:"host_hidden,omitempty"`
	Profile            profileView                  `json:"profile"`
	Vault              vaultView                    `json:"vault"`
	Runtime            clientengine.RuntimeStatus   `json:"runtime"`
	Status             clientengine.SessionSnapshot `json:"status"`
}

type statusResponse struct {
	Runtime clientengine.RuntimeStatus   `json:"runtime"`
	Status  clientengine.SessionSnapshot `json:"status"`
}

type gatewayUpdateRequest struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Reset bool   `json:"reset"`
}

type connectAPIRequest struct {
	Username         string `json:"username"`
	Password         string `json:"password"`
	UseSavedPassword bool   `json:"use_saved_password"`
	RememberPassword bool   `json:"remember_password"`
	AutoLogin        bool   `json:"auto_login"`
	Host             string `json:"host"`
	Port             int    `json:"port"`
}

type elevateAPIRequest struct {
	OpenEnv  bool   `json:"open_env,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Username string `json:"username,omitempty"`
}

type cleanupAPIRequest struct {
	PurgeUserData bool `json:"purge_user_data"`
}

type clearVaultAPIRequest struct {
	CredentialsOnly bool `json:"credentials_only,omitempty"`
	ClearAll        bool `json:"clear_all,omitempty"`
}

type autostartAPIRequest struct {
	Enabled bool `json:"enabled"`
}

type apiErrorResponse struct {
	OK        bool   `json:"ok"`
	Error     string `json:"error"`
	ErrorCode string `json:"error_code,omitempty"`
}

func newRandomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func NewServer(opts ServerOptions) (*Server, error) {
	sessionSecret, err := newRandomToken()
	if err != nil {
		return nil, fmt.Errorf("生成会话密钥失败: %w", err)
	}
	bootTok, err := newRandomToken()
	if err != nil {
		return nil, fmt.Errorf("生成一次性启动令牌失败: %w", err)
	}
	vault := opts.Vault
	if vault == nil {
		vault = clientengine.NewVaultStore("")
	}
	eng := opts.Engine
	if eng == nil {
		eng = clientengine.NewSessionEngine(clientengine.EngineOptions{})
	}
	inspectEnvFn := opts.InspectEnvFn
	if inspectEnvFn == nil {
		inspectEnvFn = clientengine.InspectEnvironment
	}
	cleanupEnvFn := opts.CleanupEnvFn
	if cleanupEnvFn == nil {
		cleanupEnvFn = clientengine.CleanupEnvironment
	}
	autostartMgr := opts.AutostartMgr
	if autostartMgr == nil {
		autostartMgr = clientengine.NewAutostartManager()
	}
	selfExePathFn := opts.SelfExePathFn
	if selfExePathFn == nil {
		selfExePathFn = clientengine.ResolveSelfExecutable
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("监听本地界面服务端口失败: %w", err)
	}

	s := &Server{
		profile:            opts.Profile,
		vault:              vault,
		engine:             eng,
		onRequestExit:      opts.OnRequestExit,
		onCleanupComplete:  opts.OnCleanupComplete,
		autostartAttempted: opts.AutostartAttempted,
		isWindowHidden:     opts.IsWindowHidden,
		inspectEnvFn:       inspectEnvFn,
		cleanupEnvFn:       cleanupEnvFn,
		autostartMgr:       autostartMgr,
		selfExePathFn:      selfExePathFn,
		sessionSecret:      sessionSecret,
		bootstrapToken:     bootTok,
		bootstrapIssuedAt:  time.Now(),
		bootstrapTTL:       10 * time.Minute,
		nowFunc:            time.Now,
		listener:           ln,
		addr:               ln.Addr().String(),
	}
	s.openEnvDrawer.Store(opts.OpenEnvDrawer)

	mux := http.NewServeMux()
	mux.HandleFunc("/auth/handshake", s.handleHandshake)
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/assets/", s.handleAsset)
	mux.HandleFunc("/api/bootstrap", s.withAPIAuth(s.handleBootstrap))
	mux.HandleFunc("/api/status", s.withAPIAuth(s.handleStatus))
	mux.HandleFunc("/api/gateway", s.withAPIAuth(s.handleGateway))
	mux.HandleFunc("/api/connect", s.withAPIAuth(s.handleConnect))
	mux.HandleFunc("/api/disconnect", s.withAPIAuth(s.handleDisconnect))
	mux.HandleFunc("/api/elevate", s.withAPIAuth(s.handleElevate))
	mux.HandleFunc("/api/logs/clear", s.withAPIAuth(s.handleClearLogs))
	mux.HandleFunc("/api/environment", s.withAPIAuth(s.handleEnvironment))
	mux.HandleFunc("/api/environment/cleanup", s.withAPIAuth(s.handleEnvironmentCleanup))
	mux.HandleFunc("/api/autostart", s.withAPIAuth(s.handleAutostart))
	mux.HandleFunc("/api/vault/clear", s.withAPIAuth(s.handleVaultClear))
	mux.HandleFunc("/api/ui/closing", s.withAPIAuth(s.handleUIClosing))

	s.httpSrv = &http.Server{
		Handler:           s.withSecurityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	return s, nil
}

func (s *Server) Start() {
	go func() {
		_ = s.httpSrv.Serve(s.listener)
	}()
}

func (s *Server) Addr() string {
	return s.addr
}

func (s *Server) BaseURL() string {
	return "http://" + s.addr
}

func (s *Server) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

func (s *Server) invalidateBootstrapToken() {
	s.bootstrapMu.Lock()
	s.bootstrapUsed = true
	s.bootstrapToken = ""
	s.bootstrapIssuedAt = time.Time{}
	s.bootstrapMu.Unlock()
}

// WebViewTokenInitScript returns a host-injected WebView2 initialization script that delivers
// the session token strictly in renderer RAM (never touching Cookies, Session Storage LevelDB,
// Local Storage, or History SQLite on disk) and deletes the global getter on first read.
func (s *Server) WebViewTokenInitScript() string {
	s.invalidateBootstrapToken()
	return fmt.Sprintf(
		`(function(){if(window.location.origin!==%q)return;var t=%q;Object.defineProperty(window,"__evpnConsumeSessionToken",{configurable:true,enumerable:false,value:function(){delete window.__evpnConsumeSessionToken;return t;}});})();`,
		s.BaseURL(),
		s.sessionSecret,
	)
}

func (s *Server) recordUIActivity() {
	now := time.Now()
	s.uiActivityMu.Lock()
	s.hasUIClient = true
	s.lastUIActivity = now
	s.uiClosingAt = time.Time{}
	s.uiActivityMu.Unlock()
}

func (s *Server) markUIClosing() {
	now := time.Now()
	s.uiActivityMu.Lock()
	s.hasUIClient = true
	s.uiClosingAt = now
	s.uiActivityMu.Unlock()
}

// UIActivityState returns monotonic-preserving timestamps used by desktop lifecycle watchdogs (e.g. Linux/macOS).
func (s *Server) UIActivityState() (hasClient bool, lastActivity time.Time, closingAt time.Time) {
	s.uiActivityMu.Lock()
	hasClient = s.hasUIClient
	lastActivity = s.lastUIActivity
	closingAt = s.uiClosingAt
	s.uiActivityMu.Unlock()
	return hasClient, lastActivity, closingAt
}

// HasActiveOperations reports whether a long-running system or tunnel mutation
// (cleanup, autostart, connect) is currently executing on the server so Unix
// idle watchdogs never kill the process mid-operation.
func (s *Server) HasActiveOperations() bool {
	return s.activeOps.Load() > 0
}

func (s *Server) bootstrapTokenSnapshot() string {
	s.bootstrapMu.Lock()
	defer s.bootstrapMu.Unlock()
	return s.bootstrapToken
}

// LaunchURL returns the single-use handshake URL that exchanges a one-time bootstrap
// token for an origin-isolated session token via URL fragment redirect.
func (s *Server) LaunchURL() string {
	return fmt.Sprintf("http://%s/auth/handshake?token=%s", s.addr, url.QueryEscape(s.bootstrapTokenSnapshot()))
}

// ReissueBootstrapURL mints a fresh single-use bootstrap token for verified single-instance
// window reactivation (e.g. Linux desktop wakeup when tunnel runs in background).
func (s *Server) ReissueBootstrapURL() (string, error) {
	tok, err := newRandomToken()
	if err != nil {
		return "", err
	}
	s.bootstrapMu.Lock()
	s.bootstrapToken = tok
	s.bootstrapUsed = false
	s.bootstrapIssuedAt = s.now()
	s.bootstrapMu.Unlock()
	return fmt.Sprintf("http://%s/auth/handshake?token=%s", s.addr, url.QueryEscape(tok)), nil
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) consumeBootstrapToken(candidate string) bool {
	now := s.now()
	s.bootstrapMu.Lock()
	defer s.bootstrapMu.Unlock()
	if s.bootstrapUsed || s.bootstrapToken == "" {
		return false
	}
	ttl := s.bootstrapTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if !s.bootstrapIssuedAt.IsZero() && now.Sub(s.bootstrapIssuedAt) > ttl {
		s.bootstrapUsed = true
		s.bootstrapToken = ""
		s.bootstrapIssuedAt = time.Time{}
		return false
	}
	if !constantTimeEqual(candidate, s.bootstrapToken) {
		return false
	}
	s.bootstrapUsed = true
	s.bootstrapToken = ""
	s.bootstrapIssuedAt = time.Time{}
	return true
}

func (s *Server) isAllowedHost(host string) bool {
	return strings.EqualFold(strings.TrimSpace(host), s.addr)
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAllowedHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// withAPIAuth enforces origin-isolated bearer/CSRF authentication on all /api/* routes without
// using ambient localhost cookies (which are shared across ports and persisted in WebView2 profiles).
func (s *Server) withAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if !strings.EqualFold(origin, "http://"+s.addr) {
				writeJSON(w, http.StatusForbidden, apiErrorResponse{OK: false, Error: "禁止跨源请求"})
				return
			}
		}
		if fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); fetchSite != "" && fetchSite != "same-origin" && fetchSite != "none" {
			writeJSON(w, http.StatusForbidden, apiErrorResponse{OK: false, Error: "禁止跨站点访问"})
			return
		}
		hdrTok := strings.TrimSpace(r.Header.Get(csrfHeaderName))
		if hdrTok == "" {
			writeJSON(w, http.StatusUnauthorized, apiErrorResponse{OK: false, Error: "会话未认证或已失效"})
			return
		}
		if !constantTimeEqual(hdrTok, s.sessionSecret) {
			writeJSON(w, http.StatusForbidden, apiErrorResponse{OK: false, Error: "CSRF 校验令牌无效"})
			return
		}
		s.recordUIActivity()
		next(w, r)
	}
}

func (s *Server) handleHandshake(w http.ResponseWriter, r *http.Request) {
	// Strictly allow GET only so HEAD/OPTIONS probes cannot consume the one-time bootstrap token.
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tok := r.URL.Query().Get("token")
	if s.consumeBootstrapToken(tok) {
		s.recordUIActivity()
		http.Redirect(w, r, "/#session="+s.sessionSecret, http.StatusSeeOther)
		return
	}
	http.Error(w, "invalid or expired bootstrap token", http.StatusForbidden)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := webAssets.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "missing web index", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(raw)
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/assets/")
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(webAssets, "web/"+name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(name, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	_, _ = w.Write(data)
}

func (s *Server) loadCurrentVaultLocked() (clientengine.VaultData, error) {
	if !s.profile.Bound || s.profile.ProfileHash == "" {
		return clientengine.VaultData{}, nil
	}
	return s.vault.Load(s.profile.ProfileHash)
}

func (s *Server) buildBootstrap() bootstrapResponse {
	s.vaultMu.Lock()
	vaultData, _ := s.loadCurrentVaultLocked()
	s.vaultMu.Unlock()
	pv := profileView{
		Bound:  s.profile.Bound,
		Source: string(s.profile.Source),
		Error:  s.profile.Error,
	}
	if !s.profile.Bound {
		pv.UnboundNotice = clientengine.UnboundClientNotice
	} else {
		pv.ProfileName = s.profile.Profile.ProfileName
		pv.DefaultHost = s.profile.Profile.ServerHost
		pv.DefaultPort = s.profile.Profile.Port
		pv.Proto = strings.ToUpper(string(s.profile.Profile.Proto))
		pv.EffectiveHost = s.profile.Profile.ServerHost
		pv.EffectivePort = s.profile.Profile.Port
		if vaultData.OverrideHost != "" {
			pv.EffectiveHost = vaultData.OverrideHost
			pv.Overridden = true
		}
		if vaultData.OverridePort > 0 {
			pv.EffectivePort = vaultData.OverridePort
			pv.Overridden = true
		}
	}

	vv := vaultView{
		OverrideHost:        vaultData.OverrideHost,
		OverridePort:        vaultData.OverridePort,
		RememberPassword:    vaultData.RememberPassword,
		AutoLogin:           vaultData.AutoLogin,
		Username:            vaultData.Username,
		DraftUsername:       vaultData.DraftUsername,
		HasSavedPassword:    vaultData.HasSavedPassword(),
		HasSavedCredentials: vaultData.HasSavedCredentials(),
		ProtectionMode:      clientengine.VaultProtectionMode(),
	}

	var hostHidden *bool
	if s.isWindowHidden != nil {
		v := s.isWindowHidden()
		hostHidden = &v
	}

	return bootstrapResponse{
		ProductName:        version.ClientProductName,
		Version:            version.Version,
		OS:                 runtime.GOOS,
		OpenEnv:            s.openEnvDrawer.Load(),
		AutostartAttempted: s.autostartAttempted,
		HostHidden:         hostHidden,
		Profile:            pv,
		Vault:              vv,
		Runtime:            s.engine.InspectRuntime(),
		Status:             s.engine.Snapshot(),
	}
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	s.recordUIActivity()
	resp := s.buildBootstrap()
	s.openEnvDrawer.Store(false)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	s.recordUIActivity()
	writeJSON(w, http.StatusOK, statusResponse{
		Runtime: s.engine.InspectRuntime(),
		Status:  s.engine.Snapshot(),
	})
}

func (s *Server) handleUIClosing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	s.markUIClosing()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGateway(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	if !s.profile.Bound {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{
			OK:        false,
			Error:     clientengine.UnboundClientNotice,
			ErrorCode: clientengine.ErrCodeUnbound,
		})
		return
	}
	var req gatewayUpdateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: err.Error()})
		return
	}

	s.vaultMu.Lock()
	v, loadErr := s.loadCurrentVaultLocked()
	if loadErr != nil {
		s.vaultMu.Unlock()
		writeJSON(w, http.StatusInternalServerError, apiErrorResponse{OK: false, Error: fmt.Sprintf("读取已保存配置失败，已拒绝覆盖：%v", loadErr)})
		return
	}
	prevEff, prevEffErr := clientengine.EffectiveProfile(s.profile.Profile, v.OverrideHost, v.OverridePort)
	if req.Reset {
		if strings.TrimSpace(s.profile.Profile.ServerHost) == "" {
			s.vaultMu.Unlock()
			writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: "当前客户端未预置默认网关地址，请直接填写服务器地址"})
			return
		}
		v.OverrideHost = ""
		v.OverridePort = 0
	} else {
		host, err := domain.ValidatePublicHost(strings.TrimSpace(req.Host))
		if err != nil {
			s.vaultMu.Unlock()
			writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: err.Error()})
			return
		}
		if req.Port < 1 || req.Port > 65535 {
			s.vaultMu.Unlock()
			writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: "网关端口必须在 1–65535 之间"})
			return
		}
		if host == s.profile.Profile.ServerHost && req.Port == s.profile.Profile.Port {
			v.OverrideHost = ""
			v.OverridePort = 0
		} else {
			v.OverrideHost = host
			v.OverridePort = req.Port
		}
	}
	// Changing target gateway host or port invalidates any saved password/auto-login bound
	// to the previous endpoint so credentials cannot be silently replayed to another host.
	nextEff, nextEffErr := clientengine.EffectiveProfile(s.profile.Profile, v.OverrideHost, v.OverridePort)
	if prevEffErr != nil || nextEffErr != nil || !strings.EqualFold(prevEff.ServerHost, nextEff.ServerHost) || prevEff.Port != nextEff.Port {
		v.Password = ""
		v.RememberPassword = false
		v.AutoLogin = false
	}

	var saveErr error
	if v.IsEmpty() {
		saveErr = s.vault.Delete(s.profile.ProfileHash)
	} else {
		saveErr = s.vault.Save(s.profile.ProfileHash, v)
	}
	s.vaultMu.Unlock()
	if saveErr != nil {
		writeJSON(w, http.StatusInternalServerError, apiErrorResponse{OK: false, Error: saveErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"bootstrap": s.buildBootstrap(),
	})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	if !s.profile.Bound {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{
			OK:        false,
			Error:     clientengine.UnboundClientNotice,
			ErrorCode: clientengine.ErrCodeUnbound,
		})
		return
	}

	var req connectAPIRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: err.Error()})
		return
	}

	if !s.envOpMu.TryLock() {
		writeJSON(w, http.StatusConflict, apiErrorResponse{
			OK:    false,
			Error: "当前正在执行系统设置或环境清理操作，请稍候再连接",
		})
		return
	}
	defer s.envOpMu.Unlock()
	s.activeOps.Add(1)
	defer s.activeOps.Add(-1)

	s.vaultMu.Lock()
	vaultData, vaultLoadErr := s.loadCurrentVaultLocked()
	s.vaultMu.Unlock()

	overrideHost := vaultData.OverrideHost
	overridePort := vaultData.OverridePort
	if strings.TrimSpace(req.Host) != "" {
		overrideHost = strings.TrimSpace(req.Host)
	}
	if req.Port < 0 || req.Port > 65535 {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: "端口必须在 1–65535 之间"})
		return
	}
	if req.Port > 0 {
		overridePort = req.Port
	}

	effProfile, err := clientengine.EffectiveProfile(s.profile.Profile, overrideHost, overridePort)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: err.Error()})
		return
	}
	if effProfile.ServerHost == "" {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: "请先填写接入网关地址（IP 或域名）"})
		return
	}

	username := strings.TrimSpace(req.Username)
	password := req.Password
	if req.UseSavedPassword && password == "" {
		if vaultLoadErr != nil {
			writeJSON(w, http.StatusInternalServerError, apiErrorResponse{
				OK:    false,
				Error: fmt.Sprintf("读取已保存登录凭据失败，请重新输入密码：%v", vaultLoadErr),
			})
			return
		}
		// Bind saved-password reuse strictly to the vault's saved (or bound profile) gateway
		// host:port so changing target host/port requires re-entering the password explicitly.
		vaultEff, verr := clientengine.EffectiveProfile(s.profile.Profile, vaultData.OverrideHost, vaultData.OverridePort)
		if verr != nil || !strings.EqualFold(effProfile.ServerHost, vaultEff.ServerHost) || effProfile.Port != vaultEff.Port {
			writeJSON(w, http.StatusBadRequest, apiErrorResponse{
				OK:    false,
				Error: "目标接入网关或端口与已保存凭据绑定的网关不一致，请重新输入登录密码。",
			})
			return
		}
		if vaultData.RememberPassword && vaultData.Password != "" && (username == "" || username == vaultData.Username) {
			password = vaultData.Password
			if username == "" {
				username = vaultData.Username
			}
		}
	}
	if username == "" {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: "请输入登录账号"})
		return
	}
	if password == "" {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: "请输入登录密码"})
		return
	}

	// Never overwrite an existing unreadable vault file with an empty baseline, and never
	// fail a valid in-memory connection solely because best-effort vault persistence failed.
	if vaultLoadErr == nil {
		s.vaultMu.Lock()
		latestVault, latestErr := s.loadCurrentVaultLocked()
		if latestErr == nil {
			updatedVault := latestVault
			updatedVault.DraftUsername = ""
			if effProfile.ServerHost == s.profile.Profile.ServerHost && effProfile.Port == s.profile.Profile.Port {
				updatedVault.OverrideHost = ""
				updatedVault.OverridePort = 0
			} else {
				updatedVault.OverrideHost = effProfile.ServerHost
				updatedVault.OverridePort = effProfile.Port
			}
			updatedVault.Username = username
			updatedVault.RememberPassword = req.RememberPassword || req.AutoLogin
			updatedVault.AutoLogin = updatedVault.RememberPassword && req.AutoLogin
			if updatedVault.RememberPassword {
				updatedVault.Password = password
			} else {
				updatedVault.Password = ""
			}
			updatedVault = updatedVault.Sanitized()
			if updatedVault.IsEmpty() {
				_ = s.vault.Delete(s.profile.ProfileHash)
			} else {
				_ = s.vault.Save(s.profile.ProfileHash, updatedVault)
			}
		}
		s.vaultMu.Unlock()
	}

	rtStatus := s.engine.InspectRuntime()
	if !rtStatus.IsElevated {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":         false,
			"error":      clientengine.ErrElevationRequired.Error(),
			"error_code": clientengine.ErrCodeElevationRequired,
			"bootstrap":  s.buildBootstrap(),
		})
		return
	}

	if err := s.engine.Connect(clientengine.ConnectRequest{
		Profile:     effProfile,
		Username:    username,
		Password:    password,
		Mode:        clientengine.TunnelModeDesktop,
		ProfileHash: s.profile.ProfileHash,
	}); err != nil {
		var busyErr *clientengine.TunnelBusyError
		if errors.As(err, &busyErr) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"ok":         false,
				"error":      err.Error(),
				"error_code": clientengine.ErrCodeTunnelBusy,
				"bootstrap":  s.buildBootstrap(),
			})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":        false,
			"error":     err.Error(),
			"bootstrap": s.buildBootstrap(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"status":    s.engine.Snapshot(),
		"bootstrap": s.buildBootstrap(),
	})
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	go s.engine.Disconnect()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"status":    s.engine.Snapshot(),
		"bootstrap": s.buildBootstrap(),
	})
}

func (s *Server) stashPreElevationDraft(req elevateAPIRequest) {
	if !s.profile.Bound || s.profile.ProfileHash == "" {
		return
	}
	hostStr := strings.TrimSpace(req.Host)
	userStr := strings.TrimSpace(req.Username)
	if hostStr == "" && req.Port <= 0 && userStr == "" {
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	v, loadErr := s.loadCurrentVaultLocked()
	if loadErr != nil {
		// Never overwrite an unreadable vault file with an empty draft.
		return
	}
	changed := false
	if hostStr != "" {
		if validHost, err := domain.ValidatePublicHost(hostStr); err == nil {
			port := req.Port
			if port < 1 || port > 65535 {
				port = s.profile.Profile.Port
				if v.OverridePort > 0 {
					port = v.OverridePort
				}
			}
			if validHost == s.profile.Profile.ServerHost && port == s.profile.Profile.Port {
				v.OverrideHost = ""
				v.OverridePort = 0
			} else {
				v.OverrideHost = validHost
				v.OverridePort = port
			}
			changed = true
		}
	}
	if userStr != "" && v.Username != userStr {
		v.DraftUsername = userStr
		changed = true
	}
	if changed {
		_ = s.vault.Save(s.profile.ProfileHash, v)
	}
}

func (s *Server) handleElevate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	var req elevateAPIRequest
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: err.Error()})
		return
	}
	s.stashPreElevationDraft(req)

	var extraArgs []string
	if req.OpenEnv {
		extraArgs = []string{"--open-env"}
	}
	if err := s.engine.ElevateSelf(extraArgs); err != nil {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"relaunching": true,
	})
	if s.onRequestExit != nil {
		go func() {
			time.Sleep(180 * time.Millisecond)
			s.onRequestExit()
		}()
	}
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	s.engine.ClearLogs()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleEnvironment(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	s.recordUIActivity()
	env := s.inspectEnvFn(r.Context(), s.profile, s.vault)
	writeJSON(w, http.StatusOK, env)
}

func (s *Server) handleEnvironmentCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	var req cleanupAPIRequest
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: err.Error()})
		return
	}
	if !s.envOpMu.TryLock() {
		writeJSON(w, http.StatusConflict, apiErrorResponse{
			OK:    false,
			Error: "当前正在执行另一项系统设置或环境变更操作，请稍候",
		})
		return
	}
	defer s.envOpMu.Unlock()
	s.activeOps.Add(1)
	defer s.activeOps.Add(-1)

	res, err := s.cleanupEnvFn(r.Context(), clientengine.CleanupOptions{
		Profile:             s.profile,
		Vault:               s.vault,
		Engine:              s.engine,
		PurgeUserData:       req.PurgeUserData,
		DeferWebViewCleanup: true,
	})
	if err != nil {
		if errors.Is(err, clientengine.ErrElevationRequired) {
			writeJSON(w, http.StatusForbidden, apiErrorResponse{
				OK:        false,
				Error:     "卸载虚拟网卡、运行环境或系统开机自启项需要管理员权限",
				ErrorCode: clientengine.ErrCodeElevationRequired,
			})
			return
		}
		writeJSON(w, http.StatusInternalServerError, apiErrorResponse{OK: false, Error: err.Error()})
		return
	}
	if req.PurgeUserData && s.onCleanupComplete != nil {
		s.onCleanupComplete()
	}
	willAutoExit := req.PurgeUserData && s.onRequestExit != nil
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"exiting":   willAutoExit,
		"result":    res,
		"bootstrap": s.buildBootstrap(),
	})
	if willAutoExit {
		go func() {
			time.Sleep(120 * time.Millisecond)
			s.onRequestExit()
		}()
	}
}

func (s *Server) handleVaultClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	var req clearVaultAPIRequest
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: err.Error()})
		return
	}
	credentialsOnly := req.CredentialsOnly && !req.ClearAll
	s.vaultMu.Lock()
	clearErr := clientengine.ClearSavedVault(s.vault, s.profile, credentialsOnly)
	s.vaultMu.Unlock()
	if clearErr != nil {
		writeJSON(w, http.StatusInternalServerError, apiErrorResponse{OK: false, Error: clearErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"bootstrap":   s.buildBootstrap(),
		"environment": s.inspectEnvFn(r.Context(), s.profile, s.vault),
	})
}

func (s *Server) handleAutostart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiErrorResponse{OK: false, Error: "不支持的请求方式"})
		return
	}
	if !s.profile.Bound {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{
			OK:        false,
			Error:     clientengine.UnboundClientNotice,
			ErrorCode: clientengine.ErrCodeUnbound,
		})
		return
	}
	var req autostartAPIRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, apiErrorResponse{OK: false, Error: err.Error()})
		return
	}

	if !s.envOpMu.TryLock() {
		writeJSON(w, http.StatusConflict, apiErrorResponse{
			OK:    false,
			Error: "当前正在执行另一项系统设置或环境变更操作，请稍候",
		})
		return
	}
	defer s.envOpMu.Unlock()
	s.activeOps.Add(1)
	defer s.activeOps.Add(-1)

	writeAutostartError := func(err error) {
		status := http.StatusInternalServerError
		code := ""
		if errors.Is(err, clientengine.ErrElevationRequired) {
			status = http.StatusForbidden
			code = clientengine.ErrCodeElevationRequired
		}
		writeJSON(w, status, apiErrorResponse{OK: false, Error: err.Error(), ErrorCode: code})
	}

	var msg string
	if req.Enabled {
		exePath, err := s.selfExePathFn()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiErrorResponse{OK: false, Error: fmt.Sprintf("定位客户端程序路径失败: %v", err)})
			return
		}
		if err := s.autostartMgr.Enable(r.Context(), clientengine.AutostartEnableOptions{
			Profile:        s.profile,
			ExecutablePath: exePath,
		}); err != nil {
			writeAutostartError(err)
			return
		}
		s.vaultMu.Lock()
		v, _ := s.loadCurrentVaultLocked()
		s.vaultMu.Unlock()
		if v.AutoLogin && v.HasSavedPassword() {
			msg = "已开启开机自启，已联动「自动登录」，开机后自动静默连接"
		} else {
			msg = "已开启开机自启；勾选「自动登录」可开机后自动连接"
		}
	} else {
		if err := s.autostartMgr.Disable(r.Context(), s.profile); err != nil {
			writeAutostartError(err)
			return
		}
		msg = "已关闭开机自启"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"message":     msg,
		"environment": s.inspectEnvFn(r.Context(), s.profile, s.vault),
		"bootstrap":   s.buildBootstrap(),
	})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, http.ErrBodyReadAfterClose) {
			return errors.New("请求体已关闭")
		}
		return errors.New("请求参数格式无效")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("请求体包含多余数据")
	}
	return nil
}

func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return errors.New("读取请求参数失败")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("请求参数格式无效")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("请求体包含多余数据")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
