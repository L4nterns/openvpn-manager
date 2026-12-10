package serverui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	sessionTokenHdr         = "X-Session-Token"
	maxJSONBodyBytes        = 1 << 20
	maxBackupUploadBytes    = 16 << 20
	maxHTTPHeaderBytes      = 1 << 20
	downloadTTL             = 5 * time.Minute
	maxPendingDownloads     = 3
	downloadJanitorInterval = 1 * time.Minute
	purgeTokenTTL           = 10 * time.Minute
)

// SaveFileFunc saves an exported artifact using a host-native dialog.
// When sensitive is true (e.g., backup archives containing CA private keys),
// the implementation restricts destination file permissions to the current user/admin.
// When canceled is true, no file was written and err should be nil.
type SaveFileFunc func(suggestedName string, data []byte, sensitive bool) (savedPath string, canceled bool, err error)

type ServerOptions struct {
	ListenAddr       string
	SaveFile         SaveFileFunc
	OnRequestExit    func()
	OnUninstallPurge func()
}

type pendingDownload struct {
	artifact   *ExportedArtifact
	isBackup   bool
	purgeToken string
	createdAt  time.Time
	expiresAt  time.Time
}

// Server hosts the embedded frontend assets and authenticated JSON API over local loopback.
type Server struct {
	backend       Backend
	listener      net.Listener
	httpServer    *http.Server
	boundAddr     string
	allowedHosts  map[string]struct{}
	sessionSecret string

	bootstrapMu       sync.Mutex
	bootstrapToken    string
	bootstrapIssuedAt time.Time
	bootstrapUsed     bool
	bootstrapTTL      time.Duration

	saveFileMu sync.RWMutex
	saveFile   SaveFileFunc

	onRequestExit    func()
	onUninstallPurge func()

	purgeMu                  sync.Mutex
	purgeToken               string
	purgeTokenReady          bool
	purgeRequiresSaveConfirm bool
	purgeDataFingerprint     string
	purgeTokenIssuedAt       time.Time
	purgeTokenTTL            time.Duration
	dataMutationGen          uint64

	downloadsMu     sync.Mutex
	downloads       map[string]pendingDownload
	downloadTTL     time.Duration
	maxDownloads    int
	janitorInterval time.Duration
	nowFunc         func() time.Time

	indexHTML []byte
	assetsFS  fs.FS
}

func randomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func validateLoopbackListenAddr(listenAddr string) error {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("监听地址 %q 格式无效（请使用 127.0.0.1:9443 或 [::1]:9443）", listenAddr)
	}
	portHint := port
	if portHint == "" || portHint == "0" {
		portHint = "9443"
	}
	trimmedHost := strings.TrimSpace(host)
	if strings.EqualFold(trimmedHost, "localhost") {
		return nil
	}
	if addr, parseErr := netip.ParseAddr(trimmedHost); parseErr == nil && addr.IsLoopback() {
		return nil
	}
	return fmt.Errorf("管理控制台未启用 TLS，仅允许绑定本机回环地址（127.0.0.1 / ::1 / localhost），已拒绝监听 %q；如需远程访问，请绑定本机回环并配合 SSH 端口转发：ssh -L %s:127.0.0.1:%s <用户>@<服务器>", listenAddr, portHint, portHint)
}

func NewServer(backend Backend, opts ServerOptions) (*Server, error) {
	if backend == nil {
		return nil, errors.New("backend 不能为空")
	}
	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	if err := validateLoopbackListenAddr(listenAddr); err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("监听本地控制台端口 %s 失败：%w", listenAddr, err)
	}

	sessionSecret, err := randomHexToken(32)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	bootstrapToken, err := randomHexToken(32)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	subFS, err := fs.Sub(embeddedAssets, "assets")
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	indexBytes, err := fs.ReadFile(subFS, "index.html")
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	boundAddr := ln.Addr().String()
	host, port, _ := net.SplitHostPort(boundAddr)
	allowed := map[string]struct{}{
		strings.ToLower(boundAddr):                           {},
		strings.ToLower(net.JoinHostPort("127.0.0.1", port)): {},
		strings.ToLower(net.JoinHostPort("localhost", port)): {},
	}
	if host == "::1" {
		allowed[strings.ToLower(net.JoinHostPort("::1", port))] = struct{}{}
	}

	s := &Server{
		backend:           backend,
		listener:          ln,
		boundAddr:         boundAddr,
		allowedHosts:      allowed,
		sessionSecret:     sessionSecret,
		bootstrapToken:    bootstrapToken,
		bootstrapIssuedAt: time.Now(),
		bootstrapTTL:      10 * time.Minute,
		saveFile:          opts.SaveFile,
		onRequestExit:     opts.OnRequestExit,
		onUninstallPurge:  opts.OnUninstallPurge,
		purgeTokenTTL:     purgeTokenTTL,
		downloads:         make(map[string]pendingDownload),
		downloadTTL:       downloadTTL,
		maxDownloads:      maxPendingDownloads,
		janitorInterval:   downloadJanitorInterval,
		nowFunc:           time.Now,
		indexHTML:         indexBytes,
		assetsFS:          subFS,
	}

	mux := http.NewServeMux()
	s.registerRoutes(mux)

	s.httpServer = &http.Server{
		Handler:           s.withSecurityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHTTPHeaderBytes,
	}

	return s, nil
}

func (s *Server) Addr() string {
	return s.boundAddr
}

func (s *Server) BaseURL() string {
	host, port, err := net.SplitHostPort(s.boundAddr)
	if err != nil {
		return "http://" + s.boundAddr
	}
	if host == "0.0.0.0" || host == "::" || host == "" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// HandshakeURL returns the single-use URL that establishes the origin-isolated session token.
func (s *Server) HandshakeURL() string {
	s.bootstrapMu.Lock()
	tok := s.bootstrapToken
	s.bootstrapMu.Unlock()
	return s.BaseURL() + "/auth/handshake?token=" + url.QueryEscape(tok)
}

// Serve begins accepting HTTP connections until Shutdown or Close is called.
func (s *Server) Serve() error {
	stopJanitor := make(chan struct{})
	janitorDone := make(chan struct{})
	interval := s.janitorInterval
	if interval <= 0 {
		interval = downloadJanitorInterval
	}
	go func() {
		defer close(janitorDone)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.sweepExpiredDownloads()
			case <-stopJanitor:
				return
			}
		}
	}()
	defer func() {
		close(stopJanitor)
		<-janitorDone
		s.clearAllDownloads()
	}()

	err := s.httpServer.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpServer.Shutdown(ctx)
	s.clearAllDownloads()
	return err
}

func (s *Server) Close() error {
	err := s.httpServer.Close()
	s.clearAllDownloads()
	return err
}

func (s *Server) SetSaveFileFunc(fn SaveFileFunc) {
	s.saveFileMu.Lock()
	s.saveFile = fn
	s.saveFileMu.Unlock()
}

func (s *Server) getSaveFileFunc() SaveFileFunc {
	s.saveFileMu.RLock()
	fn := s.saveFile
	s.saveFileMu.RUnlock()
	return fn
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")

		if !s.isAllowedHost(r.Host) {
			http.Error(w, "Forbidden Host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedHost(reqHost string) bool {
	if _, ok := s.allowedHosts[strings.ToLower(strings.TrimSpace(reqHost))]; ok {
		return true
	}
	return strings.EqualFold(reqHost, s.boundAddr)
}

func (s *Server) isAllowedOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return s.isAllowedHost(u.Host)
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) invalidateBootstrapToken() {
	s.bootstrapMu.Lock()
	s.bootstrapUsed = true
	s.bootstrapToken = ""
	s.bootstrapIssuedAt = time.Time{}
	s.bootstrapMu.Unlock()
}

// ReissueHandshakeURL mints a fresh single-use bootstrap token (with a fresh TTL) so headless
// or fallback console hosts can deliver a new one-time link without restarting the process.
func (s *Server) ReissueHandshakeURL() (string, error) {
	tok, err := randomHexToken(32)
	if err != nil {
		return "", err
	}
	now := s.now()
	s.bootstrapMu.Lock()
	s.bootstrapToken = tok
	s.bootstrapUsed = false
	s.bootstrapIssuedAt = now
	s.bootstrapMu.Unlock()
	return fmt.Sprintf("http://%s/auth/handshake?token=%s", s.boundAddr, url.QueryEscape(tok)), nil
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

func staticAssetContentType(ext string) string {
	switch strings.ToLower(ext) {
	case ".js":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".json":
		return "application/json; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

// handleHandshake consumes the single-use bootstrap token and delivers the session token
// strictly via URL fragment (#session=...) instead of ambient localhost cookies, so frontend JS
// keeps the token exclusively in RAM without persisting it to cookies or browser storage.
func (s *Server) handleHandshake(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	tok := r.URL.Query().Get("token")
	if s.consumeBootstrapToken(tok) {
		http.Redirect(w, r, "/#session="+s.sessionSecret, http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>访问受限</title></head><body style="font-family:sans-serif;padding:48px;color:#1D2129;background:#F0F3F8;"><div style="max-width:460px;margin:0 auto;background:#fff;border:1px solid #DCE2EC;border-radius:6px;padding:24px;"><h2 style="margin:0 0 12px;font-size:18px;">一次性认证令牌无效或已失效</h2><p style="margin:0;color:#4E5969;line-height:1.6;">请重新启动服务端管理平台以获取新的本地会话令牌。</p></div></body></html>`)
}

// handleIndex serves the static console shell without embedding any secret token.
// Authenticated sessions keep the session token strictly in page JS RAM (or WebView2 host-injected
// RAM on Windows) and send it in X-Session-Token on every /api/* request.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if tok := r.URL.Query().Get("token"); tok != "" {
		s.handleHandshake(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(s.indexHTML)
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	clean := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(r.URL.Path, "/assets/")), "/")
	if clean == "" || clean == "." || strings.Contains(clean, "..") {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(s.assetsFS, clean)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", staticAssetContentType(path.Ext(clean)))
	_, _ = w.Write(data)
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAllowedOrigin(r.Header.Get("Origin")) {
			writeJSONError(w, http.StatusForbidden, "forbidden_origin", "跨源请求已被安全策略拦截", "")
			return
		}
		if fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); fetchSite != "" && fetchSite != "same-origin" && fetchSite != "none" {
			writeJSONError(w, http.StatusForbidden, "forbidden_origin", "非同源请求已被拦截", "")
			return
		}
		hdrTok := r.Header.Get(sessionTokenHdr)
		if hdrTok == "" {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized", "会话未认证或已失效", "")
			return
		}
		if !constantTimeEqual(hdrTok, s.sessionSecret) {
			writeJSONError(w, http.StatusForbidden, "invalid_session_token", "缺少或无效的会话请求令牌", "")
			return
		}
		next(w, r)
	}
}

func (s *Server) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

func (s *Server) sweepExpiredDownloads() {
	now := s.now()
	s.downloadsMu.Lock()
	for k, v := range s.downloads {
		if now.After(v.expiresAt) {
			delete(s.downloads, k)
		}
	}
	s.downloadsMu.Unlock()
}

func (s *Server) clearAllDownloads() {
	s.downloadsMu.Lock()
	for k := range s.downloads {
		delete(s.downloads, k)
	}
	s.downloadsMu.Unlock()
}

func (s *Server) effectivePurgeTokenTTL() time.Duration {
	if s.purgeTokenTTL > 0 {
		return s.purgeTokenTTL
	}
	return purgeTokenTTL
}

func (s *Server) clearPurgeTokenLocked() {
	s.purgeToken = ""
	s.purgeTokenReady = false
	s.purgeRequiresSaveConfirm = false
	s.purgeDataFingerprint = ""
	s.purgeTokenIssuedAt = time.Time{}
}

func (s *Server) currentMutationGen() uint64 {
	s.purgeMu.Lock()
	gen := s.dataMutationGen
	s.purgeMu.Unlock()
	return gen
}

func (s *Server) recordDataMutationLocked() {
	s.dataMutationGen++
	s.clearPurgeTokenLocked()
}

func (s *Server) recordDataMutation() {
	s.purgeMu.Lock()
	s.recordDataMutationLocked()
	s.purgeMu.Unlock()
}

func (s *Server) issuePurgeTokenIfUnchanged(expectedGen uint64, ready bool, requiresSaveConfirm bool, fingerprint string) (token string, fresh bool, err error) {
	tok, err := randomHexToken(32)
	if err != nil {
		return "", false, err
	}
	now := s.now()
	s.purgeMu.Lock()
	defer s.purgeMu.Unlock()
	if s.dataMutationGen != expectedGen {
		s.clearPurgeTokenLocked()
		return "", false, nil
	}
	s.purgeToken = tok
	s.purgeTokenReady = ready
	s.purgeRequiresSaveConfirm = requiresSaveConfirm
	s.purgeDataFingerprint = fingerprint
	s.purgeTokenIssuedAt = now
	return tok, true, nil
}

func (s *Server) markPurgeTokenReady(tok string) {
	if tok == "" {
		return
	}
	now := s.now()
	ttl := s.effectivePurgeTokenTTL()
	s.purgeMu.Lock()
	if s.purgeToken != "" && constantTimeEqual(tok, s.purgeToken) {
		if !s.purgeTokenIssuedAt.IsZero() && now.Sub(s.purgeTokenIssuedAt) > ttl {
			s.clearPurgeTokenLocked()
		} else {
			s.purgeTokenReady = true
		}
	}
	s.purgeMu.Unlock()
}

// consumePurgeToken atomically validates and consumes the one-time purge token so concurrent
// requests or retries after a failed purge cannot reuse it, returning the bound persistent
// data fingerprint for cross-process verification under the PKI lock.
// When the token was issued via browser download (no native save dialog), backupSavedConfirmed
// must be true; missing confirmation rejects without consuming the token so the admin can confirm.
func (s *Server) consumePurgeToken(tok string, backupSavedConfirmed bool) (fingerprint string, needsConfirm bool, ok bool) {
	if tok == "" {
		return "", false, false
	}
	now := s.now()
	ttl := s.effectivePurgeTokenTTL()
	s.purgeMu.Lock()
	defer s.purgeMu.Unlock()
	if !s.purgeTokenReady || s.purgeToken == "" {
		return "", false, false
	}
	if !s.purgeTokenIssuedAt.IsZero() && now.Sub(s.purgeTokenIssuedAt) > ttl {
		s.clearPurgeTokenLocked()
		return "", false, false
	}
	if !constantTimeEqual(tok, s.purgeToken) {
		return "", false, false
	}
	if s.purgeRequiresSaveConfirm && !backupSavedConfirmed {
		return "", true, false
	}
	fp := s.purgeDataFingerprint
	s.clearPurgeTokenLocked()
	return fp, false, true
}

func (s *Server) invalidatePurgeToken() {
	s.purgeMu.Lock()
	s.clearPurgeTokenLocked()
	s.purgeMu.Unlock()
}

func localFilePathToURL(absPath string) string {
	slash := filepath.ToSlash(absPath)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return (&url.URL{
		Scheme: "file",
		Path:   slash,
	}).String()
}

func (s *Server) storePendingDownload(art *ExportedArtifact) (string, error) {
	return s.storePendingDownloadWithKind(art, false, "")
}

func (s *Server) storePendingBackupDownload(art *ExportedArtifact, purgeToken string) (string, error) {
	return s.storePendingDownloadWithKind(art, true, purgeToken)
}

func (s *Server) storePendingDownloadWithKind(art *ExportedArtifact, isBackup bool, purgeToken string) (string, error) {
	id, err := randomHexToken(16)
	if err != nil {
		return "", err
	}
	now := s.now()
	ttl := s.downloadTTL
	if ttl <= 0 {
		ttl = downloadTTL
	}
	capLimit := s.maxDownloads
	if capLimit <= 0 {
		capLimit = maxPendingDownloads
	}

	s.downloadsMu.Lock()
	for k, v := range s.downloads {
		if now.After(v.expiresAt) {
			delete(s.downloads, k)
		}
	}
	for len(s.downloads) >= capLimit {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, v := range s.downloads {
			if first || v.createdAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.createdAt
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.downloads, oldestKey)
	}
	s.downloads[id] = pendingDownload{
		artifact:   art,
		isBackup:   isBackup,
		purgeToken: purgeToken,
		createdAt:  now,
		expiresAt:  now.Add(ttl),
	}
	s.downloadsMu.Unlock()
	return id, nil
}

func (s *Server) popPendingDownload(id string) (*ExportedArtifact, bool) {
	entry, ok := s.popPendingDownloadWithKind(id, false)
	if !ok {
		return nil, false
	}
	return entry.artifact, true
}

func (s *Server) popPendingBackupDownload(id string) (*ExportedArtifact, string, bool) {
	entry, ok := s.popPendingDownloadWithKind(id, true)
	if !ok {
		return nil, "", false
	}
	return entry.artifact, entry.purgeToken, true
}

func (s *Server) popPendingDownloadWithKind(id string, wantBackup bool) (pendingDownload, bool) {
	now := s.now()
	s.downloadsMu.Lock()
	defer s.downloadsMu.Unlock()
	for k, v := range s.downloads {
		if k != id && now.After(v.expiresAt) {
			delete(s.downloads, k)
		}
	}
	entry, ok := s.downloads[id]
	if !ok || entry.isBackup != wantBackup {
		return pendingDownload{}, false
	}
	delete(s.downloads, id)
	if now.After(entry.expiresAt) {
		return pendingDownload{}, false
	}
	return entry, true
}

func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("请求 JSON 格式错误：%w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("请求体包含多余内容")
	}
	return nil
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("请求 JSON 格式错误：%w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("请求体包含多余内容")
	}
	return nil
}

func writeDecodeJSONError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "请求体大小超过 1 MiB 上限。", "")
		return
	}
	writeJSONError(w, http.StatusBadRequest, "bad_json", err.Error(), "")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type apiErrorBody struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
	Field string `json:"field,omitempty"`
}

func writeJSONError(w http.ResponseWriter, status int, code, msg, field string) {
	writeJSON(w, status, apiErrorBody{
		Error: msg,
		Code:  code,
		Field: field,
	})
}
