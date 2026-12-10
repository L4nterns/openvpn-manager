package serverui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/unixdesktop"
)

type testClient struct {
	t            *testing.T
	srv          *Server
	http         *http.Client
	sessionToken string
}

func newAuthenticatedTestClientWithOptions(t *testing.T, backend Backend, opts ServerOptions) *testClient {
	t.Helper()
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	srv, err := NewServer(backend, opts)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Get(srv.HandshakeURL())
	if err != nil {
		t.Fatalf("handshake GET failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on handshake, got %d", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatalf("handshake must not set ambient localhost cookies, got %+v", resp.Cookies())
	}
	loc := resp.Header.Get("Location")
	const fragPrefix = "/#session="
	if !strings.HasPrefix(loc, fragPrefix) || len(loc) != len(fragPrefix)+64 {
		t.Fatalf("unexpected handshake Location header: %q", loc)
	}
	tok := strings.TrimPrefix(loc, fragPrefix)

	return &testClient{
		t:            t,
		srv:          srv,
		http:         client,
		sessionToken: tok,
	}
}

func newAuthenticatedTestClient(t *testing.T, backend Backend, saveFn SaveFileFunc) *testClient {
	t.Helper()
	return newAuthenticatedTestClientWithOptions(t, backend, ServerOptions{
		ListenAddr: "127.0.0.1:0",
		SaveFile:   saveFn,
	})
}

func (c *testClient) doJSON(method, path string, payload any) (*http.Response, []byte) {
	c.t.Helper()
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			c.t.Fatalf("marshal payload: %v", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.srv.BaseURL()+path, bodyReader)
	if err != nil {
		c.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set(sessionTokenHdr, c.sessionToken)
	if method != http.MethodGet && method != http.MethodHead && payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s failed: %v", method, path, err)
	}
	data, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		c.t.Fatalf("read response: %v", err)
	}
	return resp, data
}

func (c *testClient) doRaw(method, path, contentType string, body []byte) (*http.Response, []byte) {
	c.t.Helper()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.srv.BaseURL()+path, bodyReader)
	if err != nil {
		c.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set(sessionTokenHdr, c.sessionToken)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s failed: %v", method, path, err)
	}
	data, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		c.t.Fatalf("read response: %v", err)
	}
	return resp, data
}

func TestAuthenticationAndSecurityControls(t *testing.T) {
	mock := NewMockBackend()
	srv, err := NewServer(mock, ServerOptions{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	noRedirect := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// GET / serves only the static shell with zero embedded session secret.
	indexResp, err := noRedirect.Get(srv.BaseURL() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	indexBody, _ := io.ReadAll(indexResp.Body)
	_ = indexResp.Body.Close()
	if indexResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / expected 200 static shell, got %d", indexResp.StatusCode)
	}
	if strings.Contains(string(indexBody), srv.sessionSecret) || strings.Contains(string(indexBody), "ovpn-session-token") {
		t.Fatalf("GET / must never embed any session secret in HTML")
	}

	// Unauthenticated API requests (including GET) must be rejected with 401.
	for _, path := range []string{"/api/dashboard", "/api/accounts", "/api/sessions"} {
		resp, err := noRedirect.Get(srv.BaseURL() + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s expected 401, got %d", path, resp.StatusCode)
		}
	}

	// Static JS asset must have explicit JS Content-Type (not OS registry dependent).
	jsResp, err := noRedirect.Get(srv.BaseURL() + "/assets/app.js")
	if err != nil {
		t.Fatalf("GET /assets/app.js: %v", err)
	}
	_ = jsResp.Body.Close()
	if jsResp.StatusCode != http.StatusOK || !strings.HasPrefix(jsResp.Header.Get("Content-Type"), "application/javascript") {
		t.Fatalf("GET /assets/app.js expected 200 application/javascript, got %d %q", jsResp.StatusCode, jsResp.Header.Get("Content-Type"))
	}

	// Wrong handshake token must fail with 403.
	resp, err := noRedirect.Get(srv.BaseURL() + "/auth/handshake?token=deadbeef")
	if err != nil {
		t.Fatalf("bad handshake: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad handshake expected 403, got %d", resp.StatusCode)
	}

	// HEAD /auth/handshake must return 405 without consuming the one-time bootstrap token.
	handshakeURL := srv.HandshakeURL()
	headReq, err := http.NewRequest(http.MethodHead, handshakeURL, nil)
	if err != nil {
		t.Fatalf("new HEAD handshake req: %v", err)
	}
	headResp, err := noRedirect.Do(headReq)
	if err != nil {
		t.Fatalf("HEAD handshake: %v", err)
	}
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD handshake expected 405, got %d", headResp.StatusCode)
	}

	// Valid GET handshake redirects 303 to /#session=<token> with ZERO cookies.
	resp, err = noRedirect.Get(handshakeURL)
	if err != nil {
		t.Fatalf("valid handshake: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("valid handshake expected 303, got %d", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatalf("handshake must set zero cookies, got %+v", resp.Cookies())
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/#session=") {
		t.Fatalf("handshake expected /#session= fragment redirect, got %q", loc)
	}
	sessionTok := strings.TrimPrefix(loc, "/#session=")
	if sessionTok != srv.sessionSecret {
		t.Fatalf("handshake session token mismatch")
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("expected X-Frame-Options DENY, got %q", got)
	}
	if got := resp.Header.Get("Content-Security-Policy"); !strings.Contains(got, "base-uri 'self'") || !strings.Contains(got, "object-src 'none'") {
		t.Fatalf("expected hardened CSP directives, got %q", got)
	}

	// Replay of the one-time handshake URL must be rejected.
	replayResp, err := noRedirect.Get(handshakeURL)
	if err != nil {
		t.Fatalf("replay handshake: %v", err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusForbidden {
		t.Fatalf("replayed handshake expected 403, got %d", replayResp.StatusCode)
	}

	// GET or POST API request with wrong X-Session-Token must fail with 403.
	req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/dashboard", nil)
	req.Header.Set(sessionTokenHdr, "wrong-token")
	resp, err = noRedirect.Do(req)
	if err != nil {
		t.Fatalf("wrong token get: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET with wrong X-Session-Token expected 403, got %d", resp.StatusCode)
	}

	// Write request without X-Session-Token must fail with 401.
	req, _ = http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/service/restart", nil)
	resp, err = noRedirect.Do(req)
	if err != nil {
		t.Fatalf("missing token post: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("write without X-Session-Token expected 401, got %d", resp.StatusCode)
	}

	// Cross-origin header (including same host on another port) must be rejected even with valid token.
	for _, badOrigin := range []string{"http://malicious.example.com", "http://127.0.0.1:1", srv.BaseURL() + "/extra"} {
		req, _ = http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/service/restart", nil)
		req.Header.Set(sessionTokenHdr, sessionTok)
		req.Header.Set("Origin", badOrigin)
		resp, err = noRedirect.Do(req)
		if err != nil {
			t.Fatalf("cross-origin post (%s): %v", badOrigin, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-origin %q expected 403, got %d", badOrigin, resp.StatusCode)
		}
	}

	// Non-loopback listen addresses must be rejected with SSH port-forwarding guidance.
	for _, badListen := range []string{"0.0.0.0:9443", "[::]:9443", ":9443", "192.168.1.10:9443"} {
		if _, err := NewServer(mock, ServerOptions{ListenAddr: badListen}); err == nil || !strings.Contains(err.Error(), "ssh -L") {
			t.Fatalf("expected non-loopback listen %q rejected with ssh -L hint, got %v", badListen, err)
		}
	}

	// Host header DNS rebinding must be rejected.
	req, _ = http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/dashboard", nil)
	req.Header.Set(sessionTokenHdr, sessionTok)
	req.Host = "rebind.attacker.invalid:8080"
	resp, err = noRedirect.Do(req)
	if err != nil {
		t.Fatalf("host header rebind: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected Host header expected 403, got %d", resp.StatusCode)
	}
}

func containsEmojiRune(s string) bool {
	for _, r := range s {
		if (r >= 0x2600 && r <= 0x27BF) || (r >= 0x1F300 && r <= 0x1FAFF) {
			return true
		}
	}
	return false
}

func TestEmbeddedAssetsIntegrity(t *testing.T) {
	tc := newAuthenticatedTestClient(t, NewMockBackend(), nil)

	resp, htmlBytes := tc.doJSON(http.MethodGet, "/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d", resp.StatusCode)
	}
	html := string(htmlBytes)
	for _, mustHave := range []string{
		"安全接入管理平台",
		`data-module="overview"`,
		`data-module="network"`,
		`data-module="accounts"`,
		`data-module="distribution"`,
		`data-module="sessions"`,
		"运行总览",
		"网络与服务",
		"账号管理",
		"客户端分发",
		"会话与日志",
		"导出 Windows 客户端",
		"导出 Linux 客户端",
		"windows/amd64 · .exe",
		"linux/amd64 · 静态内嵌",
		"适用于 Windows 10/11 及 Server (64 位)，内置 OpenVPN 2.7.10 与官方驱动，支持桌面、命令行与 Windows 服务。",
		"适用于 Linux x86_64，内置独立 OpenVPN 2.7.10 引擎，支持桌面、命令行与 systemd 服务。",
		"适用于 Apple Silicon (macOS 12+)，内置 OpenVPN 2.7.10，支持桌面、命令行与 launchd 服务。",
		"导出 .ovpn 配置",
		"其他平台标准配置 (.ovpn)",
		"服务器后台服务部署",
		"sudo ./&lt;客户端文件名&gt; service install --user &lt;账号&gt;",
		"Start-Process -Wait -NoNewWindow -FilePath \".\\&lt;客户端文件名&gt;\" -ArgumentList \"service\",\"install\",\"--user\",\"&lt;账号&gt;\"",
		"开通向导",
		"运行环境与数据管理",
		`id="ind-btn-service" data-goto="network"`,
		`id="fw-linux-tabs"`,
		`id="fw-empty-note"`,
		`id="net-env-strip"`,
		`id="btn-backup-export"`,
		`id="btn-backup-import"`,
		`id="input-backup-file"`,
		"导出备份",
		"导入恢复",
		"彻底卸载并清空数据",
		`id="purge-backup-gate"`,
		`id="btn-purge-export-backup"`,
		"先导出备份",
		"高级配置（固定 IP / 节点子网）",
		`type="text" id="acct-f-expires" class="input mono" placeholder="YYYY-MM-DD" maxlength="10"`,
		`id="acct-f-expires-picker"`,
		`id="btn-pick-expires"`,
		`id="btn-acct-search-clear"`,
		`id="btn-log-filter-clear"`,
		`id="btn-fill-next-ip"`,
		`id="btn-oplog-jump-bottom"`,
		`id="btn-log-jump-bottom"`,
		`id="pki-ca-expiry-notice"`,
		"自动刷新 (5s)",
		"默认连接地址（公网 IP 或域名，可选）",
		`placeholder="可选；留空则由客户端首次连接时填写"`,
	} {
		if !strings.Contains(html, mustHave) {
			t.Errorf("index.html missing expected content: %q", mustHave)
		}
	}
	assertHTMLOrder := func(label string, tokens ...string) {
		t.Helper()
		prev := -1
		for _, tok := range tokens {
			idx := strings.Index(html, tok)
			if idx < 0 {
				t.Errorf("%s: token %q not found in index.html", label, tok)
				return
			}
			if idx <= prev {
				t.Errorf("%s: token %q (pos %d) must appear after previous token (pos %d)", label, tok, idx, prev)
				return
			}
			prev = idx
		}
	}
	assertHTMLOrder("sidebar nav order",
		`data-module="overview"`,
		`data-module="network"`,
		`data-module="accounts"`,
		`data-module="distribution"`,
		`data-module="sessions"`,
	)
	assertHTMLOrder("topbar indicator order",
		`id="ind-btn-pki"`,
		`id="ind-btn-service"`,
		`id="ind-btn-listen"`,
		`id="ind-btn-mgmt"`,
	)
	assertHTMLOrder("overview KPI order",
		`id="kpi-pki-main"`,
		`id="kpi-service-main"`,
		`id="kpi-listen-main"`,
		`id="kpi-sessions-main"`,
	)
	assertHTMLOrder("distribution deploy command order",
		`id="dist-svc-cmd-win"`,
		`id="dist-svc-cmd-linux"`,
		`id="dist-svc-cmd-darwin"`,
	)
	for _, forbidden := range []string{
		`type="date" id="acct-f-expires"`,
		`id="dist-public-host" class="input mono" placeholder="如 vpn.corp.example.com 或 203.0.113.10" required`,
		"disable-dco",
		"\u7eff\u8272",
		"12 字节",
		"\u4f01\u4e1a\u5185\u7f51\u5b89\u5168\u63a5\u5165",
		"log-auto-follow",
		"log-hide-polling",
		"mode-badges",
		"mode-pill",
		"overview-ops-notice",
		"net-autostart-badge",
		"服务自启与卸载",
		"仅卸载服务（保留数据）",
		"卸载运行环境（保留数据）",
		"btn-uninstall-service",
		"应用并重启服务",
		"purge-confirm-input",
		"UNINSTALL",
		"自动刷新 (3s)",
	} {
		if strings.Contains(html, forbidden) {
			t.Errorf("index.html contains forbidden content: %q", forbidden)
		}
	}
	if containsEmojiRune(html) {
		t.Errorf("index.html must not contain emoji characters")
	}

	resp, cssBytes := tc.doJSON(http.MethodGet, "/assets/app.css", nil)
	if resp.StatusCode != http.StatusOK || len(cssBytes) < 1000 {
		t.Fatalf("GET /assets/app.css failed: status=%d len=%d", resp.StatusCode, len(cssBytes))
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/css") {
		t.Errorf("unexpected CSS content-type: %q", resp.Header.Get("Content-Type"))
	}
	css := string(cssBytes)
	for _, mustCSS := range []string{
		`input[type="password"]::-ms-reveal`,
		`input[type="password"]::-ms-clear`,
		"top: auto;",
		"bottom: 18px;",
		"left: calc(var(--sidebar-w) + (100vw - var(--sidebar-w)) / 2);",
		"pointer-events: none;",
		"user-select: text;",
		".toast-close",
		".expiry-cell",
		".input::placeholder",
		"flex: 1 0 auto;",
		".log-card {",
		".log-jump-bottom",
		".next-ip-pill",
		".input-clear-btn",
		".env-status-strip",
		".purge-backup-gate",
		".kpi-sub-warn",
		".kpi-sub-danger",
		".pki-expiry-warn",
		".pki-expiry-danger",
	} {
		if !strings.Contains(css, mustCSS) {
			t.Errorf("app.css missing expected rule: %q", mustCSS)
		}
	}
	if strings.Contains(css, "\u7eff\u8272") || strings.Contains(css, ".mode-badges") || strings.Contains(css, ".mode-pill") || strings.Contains(css, ".ops-notice-bar") {
		t.Errorf("app.css must not contain forbidden phrasing or removed mode-pill/ops-notice-bar rules")
	}
	if containsEmojiRune(css) {
		t.Errorf("app.css must not contain emoji characters")
	}

	resp, jsBytes := tc.doJSON(http.MethodGet, "/assets/app.js", nil)
	if resp.StatusCode != http.StatusOK || len(jsBytes) < 2000 {
		t.Fatalf("GET /assets/app.js failed: status=%d len=%d", resp.StatusCode, len(jsBytes))
	}
	js := string(jsBytes)
	for _, forbiddenJS := range []string{
		"window.alert(", "window.confirm(", "alert(", "confirm(",
		"sudo ./enterprise-vpn-client-",
		"userspace-c2c",
		"disable-dco",
		"\u7eff\u8272",
		"12 字节",
		"\u4f01\u4e1a\u5185\u7f51\u5b89\u5168\u63a5\u5165",
		"log-auto-follow",
		"log-hide-polling",
		"overview-fw-reminder",
		"net-autostart-badge",
		"backup_exported",
		"purge-confirm-input",
		"btn-uninstall-service",
		"服务端配置待同步",
		"purge_data",
		"两级卸载",
		"全局流量接管",
		"has_residual_driver",
	} {
		if strings.Contains(js, forbiddenJS) {
			t.Errorf("app.js contains forbidden snippet: %q", forbiddenJS)
		}
	}
	if containsEmojiRune(js) {
		t.Errorf("app.js must not contain emoji characters")
	}
	for _, mustJS := range []string{
		"sudo ./<客户端文件名> service install --user <账号>",
		"showPicker",
		"syncUninstallPurgeButton",
		"证书变更未生效",
		`aria-label="关闭"`,
		"未预置默认地址（终端连接时填写",
		"请先在「默认连接地址」中填写服务器 IP 或域名后再导出通用 .ovpn",
		"请点击「初始化 PKI」",
		"不足 24 小时 · CA 有效至 ",
		"当前为只读权限，请以管理员身份打开终端重新运行。",
		"当前为只读权限，请使用 sudo 重新运行。",
		"/api/service/autostart",
		"/api/service/uninstall",
		"/api/backup/export",
		"/api/backup/import",
		"has_backupable_data",
		"has_residual_env",
		"前往重建 PKI",
		"purge_token",
		"for_purge",
		"darwin_note",
		"linux_ufw",
		"linux_firewalld",
		"linux_iptables",
		"fw-linux-tabs",
		"adapter_name",
		"driver_name",
		"syncPurgeModalGate",
		"syncNetworkApplyButton",
		"port_listening",
		"Promise.allSettled",
		"EnterpriseVPN-Server",
		"createSmartLogScroller",
		"hasSelectionInside",
		"flashCopiedButton",
		"computeNextAvailableStaticIP",
		"syncTransientPoll",
		"START_PENDING",
		"STOP_PENDING",
		"服务正在启动中",
		"服务正在停止中",
		"尚未就绪，可稍候或查看运行日志",
		"visibilitychange",
		"isDocumentHidden",
		"CA 已过期",
		"CA 临期 (",
		"ca_days_left <= 90",
		"pki-ca-expiry-notice",
		"CA 根证书将于 ",
		"CA 根证书已过期，须重建 PKI 并重新分发客户端",
		"校验异常",
	} {
		if !strings.Contains(js, mustJS) {
			t.Errorf("app.js missing expected string: %q", mustJS)
		}
	}
}

func TestDashboardAndServiceLifecycleAPI(t *testing.T) {
	mock := NewMockBackend()
	tc := newAuthenticatedTestClient(t, mock, nil)

	resp, data := tc.doJSON(http.MethodGet, "/api/dashboard", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/dashboard = %d: %s", resp.StatusCode, string(data))
	}
	var dash DashboardSnapshot
	if err := json.Unmarshal(data, &dash); err != nil {
		t.Fatalf("decode dashboard: %v", err)
	}
	if dash.ServiceState != domain.ServiceRunning || !dash.PortListening || dash.OnlineCount != 5 || dash.AccountsTotal != 7 {
		t.Fatalf("unexpected initial dashboard: state=%s portListening=%v online=%d total=%d", dash.ServiceState, dash.PortListening, dash.OnlineCount, dash.AccountsTotal)
	}
	if dash.PoolLayout.Gateway != "10.8.0.1" || dash.PoolLayout.StaticMax != "10.8.0.99" {
		t.Fatalf("unexpected pool layout: %+v", dash.PoolLayout)
	}

	// Stop -> Start -> Restart
	resp, _ = tc.doJSON(http.MethodPost, "/api/service/stop", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stop service = %d", resp.StatusCode)
	}
	_, data = tc.doJSON(http.MethodGet, "/api/dashboard", nil)
	_ = json.Unmarshal(data, &dash)
	if dash.ServiceState != domain.ServiceStopped || dash.OnlineCount != 0 {
		t.Fatalf("expected stopped with 0 sessions, got state=%s online=%d", dash.ServiceState, dash.OnlineCount)
	}

	resp, _ = tc.doJSON(http.MethodPost, "/api/service/start", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("start service = %d", resp.StatusCode)
	}
	resp, _ = tc.doJSON(http.MethodPost, "/api/service/restart", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restart service = %d", resp.StatusCode)
	}

	// Non-admin must receive 403 privilege_required on service restart.
	mock.SetAdmin(false)
	resp, data = tc.doJSON(http.MethodPost, "/api/service/restart", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin restart expected 403, got %d: %s", resp.StatusCode, string(data))
	}
	mock.SetAdmin(true)
	resp, _ = tc.doJSON(http.MethodPost, "/api/service/restart", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin restart expected 200, got %d", resp.StatusCode)
	}

	// AutoStart toggle and single-tier uninstall API endpoint (gated by for_purge backup token).
	resp, data = tc.doJSON(http.MethodPost, "/api/service/autostart", map[string]bool{"enabled": false})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "已关闭") {
		t.Fatalf("autostart off failed: status=%d body=%s", resp.StatusCode, string(data))
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/service/autostart", map[string]bool{"enabled": true})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "已开启") {
		t.Fatalf("autostart on failed: status=%d body=%s", resp.StatusCode, string(data))
	}
	// Uninstall is blocked with 412 until backup is exported with for_purge=true.
	resp, data = tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("uninstall before backup export expected 412, got %d: %s", resp.StatusCode, string(data))
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("backup export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var expBackup struct {
		DownloadURL string `json:"download_url"`
		PurgeToken  string `json:"purge_token"`
	}
	_ = json.Unmarshal(data, &expBackup)
	if expBackup.PurgeToken == "" {
		t.Fatalf("expected purge_token in for_purge backup export response: %s", string(data))
	}
	if expBackup.DownloadURL != "" {
		dlResp, _ := tc.doJSON(http.MethodGet, expBackup.DownloadURL, nil)
		if dlResp.StatusCode != http.StatusOK {
			t.Fatalf("backup download expected 200, got %d", dlResp.StatusCode)
		}
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token":            expBackup.PurgeToken,
		"backup_saved_confirmed": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("uninstall after backup export failed: status=%d body=%s", resp.StatusCode, string(data))
	}
	_, data = tc.doJSON(http.MethodGet, "/api/dashboard", nil)
	_ = json.Unmarshal(data, &dash)
	if dash.ServiceState != domain.ServiceNotInstalled || dash.AccountsTotal != 0 || dash.Cert.Present {
		t.Fatalf("uninstall must clear service, accounts & PKI: state=%s accounts=%d cert=%v", dash.ServiceState, dash.AccountsTotal, dash.Cert.Present)
	}
}

func TestBackupExportImportAndPurgeGateAPI(t *testing.T) {
	var mu sync.Mutex
	cancelDialog := false
	var capturedZip []byte

	saveFn := func(suggestedName string, data []byte, sensitive bool) (string, bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if !sensitive {
			t.Errorf("backup export save hook expected sensitive=true")
		}
		if cancelDialog {
			return "", true, nil
		}
		capturedZip = append([]byte(nil), data...)
		return `C:\Backups\` + suggestedName, false, nil
	}

	mock := NewMockBackend()
	tc := newAuthenticatedTestClient(t, mock, saveFn)

	type dashBackupView struct {
		HasBackupableData bool   `json:"has_backupable_data"`
		HasServerData     bool   `json:"has_server_data"`
		AdapterName       string `json:"adapter_name"`
		DriverName        string `json:"driver_name"`
		AccountsTotal     int    `json:"accounts_total"`
		Cert              struct {
			Present bool   `json:"present"`
			CARange string `json:"ca_range"`
		} `json:"cert"`
	}
	readDash := func(c *testClient) (dashBackupView, []byte) {
		t.Helper()
		resp, raw := c.doJSON(http.MethodGet, "/api/dashboard", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/dashboard = %d: %s", resp.StatusCode, string(raw))
		}
		var v dashBackupView
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("decode dashboard: %v", err)
		}
		return v, raw
	}

	type backupExportResp struct {
		Canceled    bool   `json:"canceled"`
		SavedPath   string `json:"saved_path"`
		DownloadURL string `json:"download_url"`
		Filename    string `json:"filename"`
		SizeBytes   int    `json:"size_bytes"`
		PurgeToken  string `json:"purge_token"`
	}

	// 1. Dashboard no longer exposes session-level backup_exported; purge without token returns 412.
	initial, initialRaw := readDash(tc)
	if !initial.HasBackupableData || !initial.HasServerData {
		t.Fatalf("expected has_backupable_data=true and has_server_data=true, got %+v", initial)
	}
	if strings.Contains(string(initialRaw), "backup_exported") {
		t.Fatalf("dashboard JSON must not include removed backup_exported field: %s", string(initialRaw))
	}
	resp, data := tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("purge before backup export expected 412, got %d: %s", resp.StatusCode, string(data))
	}

	// 2. Standalone normal backup export (for_purge omitted or false) MUST NOT issue purge_token or unlock purge.
	for _, body := range []any{nil, map[string]bool{"for_purge": false}} {
		resp, data = tc.doJSON(http.MethodPost, "/api/backup/export", body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("standalone backup export expected 200, got %d: %s", resp.StatusCode, string(data))
		}
		var exp backupExportResp
		if err := json.Unmarshal(data, &exp); err != nil {
			t.Fatalf("decode standalone backup export resp: %v", err)
		}
		if exp.Canceled || exp.SavedPath == "" || exp.PurgeToken != "" {
			t.Fatalf("standalone backup export must save without issuing purge_token, got %+v", exp)
		}
		resp, data = tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{})
		if resp.StatusCode != http.StatusPreconditionFailed {
			t.Fatalf("standalone backup export must NOT unlock purge, expected 412, got %d: %s", resp.StatusCode, string(data))
		}
	}

	// 3. Canceled for_purge=true desktop save MUST NOT unlock uninstall.
	mu.Lock()
	cancelDialog = true
	mu.Unlock()
	resp, data = tc.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("canceled for_purge export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var canceledExp backupExportResp
	if err := json.Unmarshal(data, &canceledExp); err != nil {
		t.Fatalf("decode canceled backup export resp: %v", err)
	}
	if !canceledExp.Canceled || canceledExp.PurgeToken != "" {
		t.Fatalf("expected canceled=true and empty purge_token, got %+v", canceledExp)
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("purge after canceled for_purge export expected 412, got %d: %s", resp.StatusCode, string(data))
	}

	// 4. Saved for_purge=true returns purge_token, and any data mutation invalidates it -> 412.
	mu.Lock()
	cancelDialog = false
	mu.Unlock()
	resp, data = tc.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("saved for_purge export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var staleExp backupExportResp
	if err := json.Unmarshal(data, &staleExp); err != nil {
		t.Fatalf("decode saved for_purge export resp: %v", err)
	}
	if staleExp.Canceled || staleExp.SavedPath == "" || staleExp.PurgeToken == "" || len(capturedZip) == 0 {
		t.Fatalf("unexpected saved for_purge export response: %+v zipLen=%d", staleExp, len(capturedZip))
	}
	// Mutate data (create an account) -> previously issued purge_token must be invalidated.
	resp, data = tc.doJSON(http.MethodPost, "/api/accounts", CreateAccountRequest{
		Username: "ops.invalidate",
		Password: "StrongPassword!2026",
		Enabled:  true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create account expected 201, got %d: %s", resp.StatusCode, string(data))
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": staleExp.PurgeToken,
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("purge token must be invalidated after account creation, expected 412, got %d: %s", resp.StatusCode, string(data))
	}

	// 5. Fresh for_purge=true export -> wrong token rejected (412), valid token succeeds (200) and consumes token.
	resp, data = tc.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fresh for_purge export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var freshExp backupExportResp
	if err := json.Unmarshal(data, &freshExp); err != nil || freshExp.PurgeToken == "" {
		t.Fatalf("expected fresh purge_token, got %s (err=%v)", string(data), err)
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": "0000000000000000000000000000000000000000000000000000000000000000",
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("wrong purge_token expected 412, got %d: %s", resp.StatusCode, string(data))
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": freshExp.PurgeToken,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("purge with valid purge_token expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	if _, _, ok := tc.srv.consumePurgeToken(freshExp.PurgeToken, true); ok {
		t.Fatalf("purge_token must be consumed after successful purge")
	}
	afterPurge, _ := readDash(tc)
	if afterPurge.AccountsTotal != 0 || afterPurge.Cert.Present || afterPurge.HasBackupableData || afterPurge.HasServerData {
		t.Fatalf("expected clean state after purge (has_server_data=false), got %+v", afterPurge)
	}

	// 6. When HasBackupableData is false, uninstall succeeds without any token -> 200 OK.
	resp, data = tc.doJSON(http.MethodPost, "/api/service/uninstall", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("purge when HasBackupableData=false expected 200 without token, got %d: %s", resp.StatusCode, string(data))
	}

	// 7. POST /api/backup/import restores data and invalidates any previous purge token.
	resp, data = tc.doRaw(http.MethodPost, "/api/backup/import", "application/zip", capturedZip)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/backup/import expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var impResp struct {
		OK      bool     `json:"ok"`
		Message string   `json:"message"`
		Logs    []string `json:"logs"`
	}
	if err := json.Unmarshal(data, &impResp); err != nil || !impResp.OK {
		t.Fatalf("unexpected backup import response: %s (err=%v)", string(data), err)
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": freshExp.PurgeToken,
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("reusing consumed token after backup import expected 412, got %d: %s", resp.StatusCode, string(data))
	}

	// 8. Headless web download flow:
	//    - Normal export + download does NOT unlock purge
	//    - for_purge=true before GET download -> 412
	//    - mutation before GET download invalidates token even after GET download -> 412
	//    - fresh for_purge=true + GET download -> 200 OK
	headlessClient := newAuthenticatedTestClient(t, NewMockBackend(), nil)

	// 8a. Standalone web export + download must NOT unlock purge.
	resp, data = headlessClient.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("headless standalone export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var dlStandalone backupExportResp
	if err := json.Unmarshal(data, &dlStandalone); err != nil || dlStandalone.DownloadURL == "" || dlStandalone.PurgeToken != "" {
		t.Fatalf("headless standalone export unexpected resp: %s (err=%v)", string(data), err)
	}
	if dlResp, _ := headlessClient.doJSON(http.MethodGet, dlStandalone.DownloadURL, nil); dlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET standalone backup download expected 200, got %d", dlResp.StatusCode)
	}
	resp, _ = headlessClient.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("headless purge after standalone download expected 412, got %d", resp.StatusCode)
	}

	// 8b. for_purge=true issued token is NOT ready until GET download completes, and mutation invalidates it.
	resp, data = headlessClient.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("headless for_purge export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var dlStale backupExportResp
	if err := json.Unmarshal(data, &dlStale); err != nil || dlStale.DownloadURL == "" || dlStale.PurgeToken == "" {
		t.Fatalf("expected download_url and purge_token: %s (err=%v)", string(data), err)
	}
	// Before GET download -> 412
	resp, _ = headlessClient.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": dlStale.PurgeToken,
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("headless purge before GET download expected 412, got %d", resp.StatusCode)
	}
	// Apply network mutation before download -> invalidates token even if stale URL is downloaded later.
	cfgMut := domain.DefaultServerNetworkConfig()
	resp, data = headlessClient.doJSON(http.MethodPost, "/api/network/apply", ApplyNetworkRequest{
		Config:            cfgMut,
		MigrationStrategy: domain.SubnetStrategyAbort,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply network expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	if dlResp, _ := headlessClient.doJSON(http.MethodGet, dlStale.DownloadURL, nil); dlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET stale download expected 200, got %d", dlResp.StatusCode)
	}
	resp, _ = headlessClient.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": dlStale.PurgeToken,
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("headless purge with mutated stale token expected 412, got %d", resp.StatusCode)
	}

	// 8c. Fresh for_purge=true -> before GET 412 -> after GET without backup_saved_confirmed 412 (token kept)
	//    -> after explicit backup_saved_confirmed=true 200.
	resp, data = headlessClient.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("headless fresh for_purge export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var dlExp struct {
		DownloadURL      string `json:"download_url"`
		PurgeToken       string `json:"purge_token"`
		NeedsSaveConfirm bool   `json:"needs_save_confirm"`
		BackupSHA256     string `json:"backup_sha256"`
	}
	if err := json.Unmarshal(data, &dlExp); err != nil || dlExp.DownloadURL == "" || dlExp.PurgeToken == "" || !dlExp.NeedsSaveConfirm || len(dlExp.BackupSHA256) != 64 {
		t.Fatalf("expected download_url, purge_token, needs_save_confirm=true, backup_sha256 in headless backup export: %s (err=%v)", string(data), err)
	}
	resp, _ = headlessClient.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token":            dlExp.PurgeToken,
		"backup_saved_confirmed": true,
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("headless purge before downloading backup expected 412, got %d", resp.StatusCode)
	}
	dlResp, dlBytes := headlessClient.doJSON(http.MethodGet, dlExp.DownloadURL, nil)
	if dlResp.StatusCode != http.StatusOK || len(dlBytes) == 0 {
		t.Fatalf("GET %s expected 200 with zip bytes, got status=%d len=%d", dlExp.DownloadURL, dlResp.StatusCode, len(dlBytes))
	}
	// Missing explicit save confirmation -> 412 backup_confirm_required (and token remains usable once confirmed).
	resp, data = headlessClient.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": dlExp.PurgeToken,
	})
	if resp.StatusCode != http.StatusPreconditionFailed || !strings.Contains(string(data), "backup_confirm_required") {
		t.Fatalf("headless purge without backup_saved_confirmed expected 412 backup_confirm_required, got %d: %s", resp.StatusCode, string(data))
	}
	resp, data = headlessClient.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token":            dlExp.PurgeToken,
		"backup_saved_confirmed": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("headless purge after downloading backup + explicit confirm expected 200, got %d: %s", resp.StatusCode, string(data))
	}
}

func TestAccountsAndSubnetMigrationFlow(t *testing.T) {
	mock := NewMockBackend()
	tc := newAuthenticatedTestClient(t, mock, nil)

	// Generate password utility.
	resp, data := tc.doJSON(http.MethodPost, "/api/utils/generate-password", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("generate-password status = %d", resp.StatusCode)
	}
	var pwResp struct {
		Password string `json:"password"`
	}
	_ = json.Unmarshal(data, &pwResp)
	if err := domain.ValidatePasswordStrength(pwResp.Password); err != nil {
		t.Fatalf("generated password failed strength check: %v", err)
	}

	// Create valid account with fixed IP & iroute.
	resp, data = tc.doJSON(http.MethodPost, "/api/accounts", CreateAccountRequest{
		Username:  "branch.shenzhen-gw",
		Password:  pwResp.Password,
		Enabled:   true,
		FixedIP:   "10.8.0.55",
		ExpiresAt: "2028-06-30",
		IRoutes:   []string{"192.168.155.0/24"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create account expected 201, got %d: %s", resp.StatusCode, string(data))
	}
	var mut AccountMutationResult
	_ = json.Unmarshal(data, &mut)
	if !mut.IRouteDrift || mut.Account.FixedIP != "10.8.0.55" {
		t.Fatalf("unexpected mutation result: %+v", mut)
	}

	// Duplicate username -> 409 Conflict.
	resp, _ = tc.doJSON(http.MethodPost, "/api/accounts", CreateAccountRequest{
		Username: "branch.shenzhen-gw",
		Password: pwResp.Password,
		Enabled:  true,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate create expected 409, got %d", resp.StatusCode)
	}

	// Fixed IP inside dynamic pool -> 400 validation error.
	resp, _ = tc.doJSON(http.MethodPost, "/api/accounts", CreateAccountRequest{
		Username: "ops.testuser",
		Password: pwResp.Password,
		Enabled:  true,
		FixedIP:  "10.8.0.150",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("dynamic-range fixed ip expected 400, got %d", resp.StatusCode)
	}

	// Disable online user disconnects session.
	resp, data = tc.doJSON(http.MethodPost, "/api/accounts/ops.zhangwei/enabled", map[string]bool{"enabled": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable user expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	_ = json.Unmarshal(data, &mut)
	if mut.DisconnectedSessions != 1 || mut.Account.Enabled {
		t.Fatalf("expected 1 disconnected session and enabled=false, got %+v", mut)
	}

	// Subnet change conflict detection & remap migration.
	resp, data = tc.doJSON(http.MethodPost, "/api/network/check-conflicts", map[string]string{"vpn_network": "10.99.0.0/24"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("check-conflicts expected 200, got %d", resp.StatusCode)
	}
	var confResp struct {
		Conflicts []domain.SubnetConflict `json:"conflicts"`
	}
	_ = json.Unmarshal(data, &confResp)
	if len(confResp.Conflicts) < 5 {
		t.Fatalf("expected fixed IP conflicts, got %+v", confResp.Conflicts)
	}

	// Applying with abort must fail.
	newCfg := domain.DefaultServerNetworkConfig()
	newCfg.VPNNetwork = "10.99.0.0/24"
	resp, _ = tc.doJSON(http.MethodPost, "/api/network/apply", ApplyNetworkRequest{
		Config:            newCfg,
		MigrationStrategy: domain.SubnetStrategyAbort,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("apply with abort expected 400, got %d", resp.StatusCode)
	}

	// Applying with remap_offset succeeds and remaps 10.8.0.55 -> 10.99.0.55.
	resp, data = tc.doJSON(http.MethodPost, "/api/network/apply", ApplyNetworkRequest{
		Config:            newCfg,
		MigrationStrategy: domain.SubnetStrategyRemapOffset,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply with remap_offset expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	_, data = tc.doJSON(http.MethodGet, "/api/accounts", nil)
	var listResp struct {
		Accounts []AccountView `json:"accounts"`
	}
	_ = json.Unmarshal(data, &listResp)
	foundRemapped := false
	for _, a := range listResp.Accounts {
		if a.Username == "branch.shenzhen-gw" && a.FixedIP == "10.99.0.55" {
			foundRemapped = true
		}
	}
	if !foundRemapped {
		t.Fatalf("expected branch.shenzhen-gw fixed IP remapped to 10.99.0.55")
	}

	// Delete created account.
	resp, _ = tc.doJSON(http.MethodDelete, "/api/accounts/branch.shenzhen-gw", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete account expected 200, got %d", resp.StatusCode)
	}
}

func TestPKIFirewallDistributionAndLogsAPI(t *testing.T) {
	mock := NewMockBackend()
	tc := newAuthenticatedTestClient(t, mock, nil)

	// PKI overwrite guard + renew.
	resp, _ := tc.doJSON(http.MethodPost, "/api/pki/init", map[string]bool{"overwrite": false})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("init existing PKI without overwrite expected 409, got %d", resp.StatusCode)
	}
	resp, data := tc.doJSON(http.MethodPost, "/api/pki/renew", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renew server cert expected 200, got %d: %s", resp.StatusCode, string(data))
	}

	// Firewall commands return Windows, Linux (UFW / firewalld / iptables), and macOS scripts/notes.
	cfg := domain.DefaultServerNetworkConfig()
	cfg.PushRoutes = []string{"192.168.50.0/24"}
	resp, data = tc.doJSON(http.MethodPost, "/api/network/firewall-commands", cfg)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("firewall-commands expected 200, got %d", resp.StatusCode)
	}
	var fw FirewallCommands
	_ = json.Unmarshal(data, &fw)
	if !strings.Contains(fw.WindowsPowerShell, "netsh advfirewall") ||
		!strings.Contains(fw.LinuxUFW, "ufw allow") ||
		!strings.Contains(fw.LinuxFirewalld, "firewall-cmd --permanent --add-port") ||
		!strings.Contains(fw.LinuxFirewalld, "firewall-cmd --permanent --add-masquerade") ||
		!strings.Contains(fw.LinuxIptables, "iptables") ||
		!strings.Contains(fw.LinuxIptables, "ip_forward=1") ||
		fw.LinuxShell != fw.LinuxIptables ||
		!strings.Contains(fw.DarwinShell, "net.inet.ip.forwarding=1") ||
		fw.DarwinNote != "" {
		t.Fatalf("incomplete firewall commands: %+v", fw)
	}
	if strings.Contains(fw.LinuxIptables, "ufw") || strings.Contains(fw.LinuxIptables, "firewall-cmd") {
		t.Fatalf("linux_iptables must not contain commented ufw/firewalld alternatives: %s", fw.LinuxIptables)
	}

	// macOS without NAT/C2C/iroutes returns empty DarwinShell and non-empty DarwinNote.
	simpleMock := NewMockBackend()
	simpleMock.ConfigureScenario(func(b *MockBackend) {
		b.accounts = nil
		b.appliedIRoutes = nil
	})
	simpleTC := newAuthenticatedTestClient(t, simpleMock, nil)
	resp, data = simpleTC.doJSON(http.MethodPost, "/api/network/firewall-commands", domain.DefaultServerNetworkConfig())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("simple firewall-commands expected 200, got %d", resp.StatusCode)
	}
	var fwSimple FirewallCommands
	_ = json.Unmarshal(data, &fwSimple)
	if !strings.HasPrefix(fwSimple.WindowsPowerShell, "# 放行 OpenVPN 服务端入站端口（管理员 PowerShell 执行）\n") ||
		fwSimple.DarwinShell != "" ||
		!strings.Contains(fwSimple.DarwinNote, "UDP 1194") {
		t.Fatalf("unexpected simple firewall commands: %+v", fwSimple)
	}

	// Save settings & export all supported artifacts via HTTP download.
	resp, _ = tc.doJSON(http.MethodPut, "/api/settings", domain.AppSettings{
		PublicHost:  "gw.enterprise.example.com",
		ProfileName: "hq-vpn",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save settings expected 200, got %d", resp.StatusCode)
	}

	for _, kind := range []ArtifactKind{ArtifactWindowsExe, ArtifactLinuxBin, ArtifactDarwinBin, ArtifactClientOVPN} {
		resp, data = tc.doJSON(http.MethodPost, "/api/distribution/export", ExportArtifactRequest{Kind: kind})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("export %s expected 200, got %d: %s", kind, resp.StatusCode, string(data))
		}
		var expResp struct {
			Filename    string `json:"filename"`
			Size        int    `json:"size"`
			DownloadURL string `json:"download_url"`
		}
		_ = json.Unmarshal(data, &expResp)
		if expResp.DownloadURL == "" || expResp.Size == 0 {
			t.Fatalf("export %s missing download_url/size: %+v", kind, expResp)
		}

		dlResp, dlBytes := tc.doJSON(http.MethodGet, expResp.DownloadURL, nil)
		if dlResp.StatusCode != http.StatusOK || len(dlBytes) != expResp.Size {
			t.Fatalf("download %s failed: status=%d got=%d want=%d", kind, dlResp.StatusCode, len(dlBytes), expResp.Size)
		}
		if kind == ArtifactClientOVPN {
			if !strings.Contains(string(dlBytes), "remote gw.enterprise.example.com 1194") {
				t.Fatalf("exported .ovpn missing configured remote host")
			}
		} else {
			prof, err := domain.ReadOverlayFromExecutable(dlBytes)
			if err != nil {
				t.Fatalf("exported %s invalid overlay: %v", kind, err)
			}
			if prof.ServerHost != "gw.enterprise.example.com" || prof.ProfileName != "hq-vpn" {
				t.Fatalf("exported %s profile mismatch: %+v", kind, prof)
			}
		}

		// One-time download URL must expire immediately after consumption.
		secondResp, _ := tc.doJSON(http.MethodGet, expResp.DownloadURL, nil)
		if secondResp.StatusCode != http.StatusNotFound {
			t.Fatalf("second download of %s expected 404, got %d", kind, secondResp.StatusCode)
		}
	}

	// Explicitly clearing public_host in export request (has_public_host=true, public_host="")
	// overrides a saved non-empty PublicHost so WYSIWYG preview matches exported artifact.
	resp, _ = tc.doJSON(http.MethodPut, "/api/settings", domain.AppSettings{
		PublicHost:  "saved.enterprise.example.com",
		ProfileName: "hq-vpn",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save settings expected 200, got %d", resp.StatusCode)
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/distribution/export", ExportArtifactRequest{
		Kind:          ArtifactWindowsExe,
		HasPublicHost: true,
		PublicHost:    "",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("explicit empty host export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var explicitEmptyResp struct {
		DownloadURL string `json:"download_url"`
	}
	_ = json.Unmarshal(data, &explicitEmptyResp)
	dlResp, dlBytes := tc.doJSON(http.MethodGet, explicitEmptyResp.DownloadURL, nil)
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("download explicit empty host failed: %d", dlResp.StatusCode)
	}
	if prof, err := domain.ReadOverlayFromExecutable(dlBytes); err != nil || prof.ServerHost != "" {
		t.Fatalf("expected explicit empty ServerHost overriding saved host, got %+v err=%v", prof, err)
	}
	resp, _ = tc.doJSON(http.MethodPost, "/api/distribution/export", ExportArtifactRequest{
		Kind:          ArtifactClientOVPN,
		HasPublicHost: true,
		PublicHost:    "",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("explicit empty host .ovpn export expected 400, got %d", resp.StatusCode)
	}

	// Clearing default public host allows exporting Windows/Linux/macOS clients with empty ServerHost,
	// rejects .ovpn without host, and accepts .ovpn with inline public_host override.
	resp, data = tc.doJSON(http.MethodPut, "/api/settings", domain.AppSettings{
		PublicHost:  "",
		ProfileName: "hq-vpn",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save empty public_host expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	for _, kind := range []ArtifactKind{ArtifactWindowsExe, ArtifactLinuxBin, ArtifactDarwinBin} {
		resp, data = tc.doJSON(http.MethodPost, "/api/distribution/export", ExportArtifactRequest{Kind: kind})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("export %s without default host expected 200, got %d: %s", kind, resp.StatusCode, string(data))
		}
		var expResp struct {
			DownloadURL string `json:"download_url"`
		}
		_ = json.Unmarshal(data, &expResp)
		dlResp, dlBytes := tc.doJSON(http.MethodGet, expResp.DownloadURL, nil)
		if dlResp.StatusCode != http.StatusOK {
			t.Fatalf("download %s without host failed: %d", kind, dlResp.StatusCode)
		}
		prof, err := domain.ReadOverlayFromExecutable(dlBytes)
		if err != nil || prof.ServerHost != "" || prof.ProfileName != "hq-vpn" {
			t.Fatalf("expected empty-host overlay for %s, got %+v err=%v", kind, prof, err)
		}
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/distribution/export", ExportArtifactRequest{Kind: ArtifactClientOVPN})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(data), "导出通用 .ovpn") {
		t.Fatalf("export .ovpn without host expected 400 validation error, got %d: %s", resp.StatusCode, string(data))
	}
	resp, data = tc.doJSON(http.MethodPost, "/api/distribution/export", ExportArtifactRequest{
		Kind:        ArtifactClientOVPN,
		PublicHost:  "198.51.100.55",
		ProfileName: "总部办公",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export .ovpn with inline public_host & profile_name expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var zhExp struct {
		Filename    string `json:"filename"`
		DownloadURL string `json:"download_url"`
	}
	_ = json.Unmarshal(data, &zhExp)
	if zhExp.Filename != "总部办公.ovpn" {
		t.Fatalf("expected inline profile_name applied, got %q", zhExp.Filename)
	}
	zhDLResp, _ := tc.doJSON(http.MethodGet, zhExp.DownloadURL, nil)
	cd := zhDLResp.Header.Get("Content-Disposition")
	if !strings.Contains(cd, `filename="client.ovpn"`) || !strings.Contains(cd, "filename*=UTF-8''") {
		t.Fatalf("expected ASCII fallback + RFC5987 UTF-8 Content-Disposition for Chinese filename, got %q", cd)
	}

	// Sessions & logs endpoints.
	resp, data = tc.doJSON(http.MethodGet, "/api/sessions", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/sessions expected 200, got %d", resp.StatusCode)
	}
	resp, _ = tc.doJSON(http.MethodPost, "/api/sessions/disconnect", map[string]string{"cn": "dev.linmin"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disconnect session expected 200, got %d", resp.StatusCode)
	}
	resp, data = tc.doJSON(http.MethodGet, "/api/logs/server?lines=5", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/logs/server expected 200, got %d", resp.StatusCode)
	}
	var logSnap ServerLogSnapshot
	_ = json.Unmarshal(data, &logSnap)
	if len(logSnap.Lines) != 5 {
		t.Fatalf("expected 5 log lines, got %d", len(logSnap.Lines))
	}
	resp, _ = tc.doJSON(http.MethodGet, "/api/logs/operations", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/logs/operations expected 200, got %d", resp.StatusCode)
	}
}

func TestNativeSaveFileHookOnExport(t *testing.T) {
	var capturedName string
	var capturedLen int
	var capturedSensitive bool
	saveFn := func(suggestedName string, data []byte, sensitive bool) (string, bool, error) {
		capturedName = suggestedName
		capturedLen = len(data)
		capturedSensitive = sensitive
		return `C:\Exports\` + suggestedName, false, nil
	}
	tc := newAuthenticatedTestClient(t, NewMockBackend(), saveFn)

	resp, data := tc.doJSON(http.MethodPost, "/api/distribution/export", ExportArtifactRequest{Kind: ArtifactWindowsExe})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("native save export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	if capturedName != "enterprise-vpn-client-corp-vpn-windows-amd64.exe" || capturedLen == 0 || !capturedSensitive {
		t.Fatalf("save hook did not receive expected sensitive artifact: name=%q len=%d sensitive=%v", capturedName, capturedLen, capturedSensitive)
	}
	if !strings.Contains(string(data), "saved_path") {
		t.Fatalf("expected saved_path in response: %s", string(data))
	}
}

type elevateOverrideBackend struct {
	Backend
	elevateErr error
}

func (b *elevateOverrideBackend) ElevateSelf(_ context.Context) error {
	return b.elevateErr
}

func TestHandleElevateSelfExitCallback(t *testing.T) {
	// Canceled UAC / elevate error must NOT trigger OnRequestExit.
	cancelCalls := atomic.Int32{}
	failBackend := &elevateOverrideBackend{
		Backend:    NewMockBackend(),
		elevateErr: errors.New("已取消管理员权限授权"),
	}
	failClient := newAuthenticatedTestClientWithOptions(t, failBackend, ServerOptions{
		OnRequestExit: func() {
			cancelCalls.Add(1)
		},
	})
	resp, data := failClient.doJSON(http.MethodPost, "/api/system/elevate", nil)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on elevate failure, got %d: %s", resp.StatusCode, string(data))
	}
	time.Sleep(200 * time.Millisecond)
	if got := cancelCalls.Load(); got != 0 {
		t.Fatalf("OnRequestExit must not be invoked on elevate failure, got %d calls", got)
	}

	// Unsupported environment must also NOT trigger OnRequestExit.
	mock := NewMockBackend()
	mock.ConfigureScenario(func(b *MockBackend) {
		b.canElevate = false
	})
	unsupportedCalls := atomic.Int32{}
	unsupportedClient := newAuthenticatedTestClientWithOptions(t, mock, ServerOptions{
		OnRequestExit: func() {
			unsupportedCalls.Add(1)
		},
	})
	resp, data = unsupportedClient.doJSON(http.MethodPost, "/api/system/elevate", nil)
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 on unsupported elevate, got %d: %s", resp.StatusCode, string(data))
	}
	time.Sleep(200 * time.Millisecond)
	if got := unsupportedCalls.Load(); got != 0 {
		t.Fatalf("OnRequestExit must not be invoked when unsupported, got %d calls", got)
	}

	// Successful elevate returns 200 JSON and triggers OnRequestExit asynchronously.
	okBackend := &elevateOverrideBackend{
		Backend:    NewMockBackend(),
		elevateErr: nil,
	}
	exitCh := make(chan struct{}, 1)
	okClient := newAuthenticatedTestClientWithOptions(t, okBackend, ServerOptions{
		OnRequestExit: func() {
			select {
			case exitCh <- struct{}{}:
			default:
			}
		},
	})
	resp, data = okClient.doJSON(http.MethodPost, "/api/system/elevate", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on elevate success, got %d: %s", resp.StatusCode, string(data))
	}
	var okBody struct {
		OK          bool `json:"ok"`
		Relaunching bool `json:"relaunching"`
	}
	if err := json.Unmarshal(data, &okBody); err != nil || !okBody.OK || !okBody.Relaunching {
		t.Fatalf("unexpected elevate success body: %s (err=%v)", string(data), err)
	}
	select {
	case <-exitCh:
	case <-time.After(time.Second):
		t.Fatal("expected OnRequestExit to be called after successful elevate")
	}
}

func TestHeadlessRunLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, NewMockBackend(), RunOptions{
			ListenAddr: "127.0.0.1:0",
			Headless:   true,
		})
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run(Headless=true) returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run(Headless=true) did not shut down after context cancel")
	}
}

func TestPendingDownloadsBoundedCapTTLEvictionAndStress(t *testing.T) {
	mock := NewMockBackend()
	srv, err := NewServer(mock, ServerOptions{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	var mu sync.Mutex
	curTime := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}
	srv.downloadTTL = 5 * time.Minute
	srv.maxDownloads = 3
	srv.janitorInterval = 20 * time.Millisecond

	// 1. Max-3-entry cap evicts oldest entries immediately.
	ids := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		mu.Lock()
		curTime = curTime.Add(time.Second)
		mu.Unlock()
		id, err := srv.storePendingDownload(&ExportedArtifact{
			Filename: "art.bin",
			Data:     bytes.Repeat([]byte{byte(i)}, 64*1024),
		})
		if err != nil {
			t.Fatalf("storePendingDownload[%d]: %v", i, err)
		}
		ids = append(ids, id)
	}
	srv.downloadsMu.Lock()
	gotLen := len(srv.downloads)
	srv.downloadsMu.Unlock()
	if gotLen != 3 {
		t.Fatalf("expected download pool capped at 3 entries, got %d", gotLen)
	}
	if _, ok := srv.popPendingDownload(ids[0]); ok {
		t.Fatal("oldest download[0] should have been evicted")
	}
	if _, ok := srv.popPendingDownload(ids[1]); ok {
		t.Fatal("second-oldest download[1] should have been evicted")
	}
	if art, ok := srv.popPendingDownload(ids[4]); !ok || len(art.Data) != 64*1024 {
		t.Fatalf("newest download[4] should remain available")
	}

	// 2. TTL expiration evicts stale entries automatically.
	mu.Lock()
	curTime = curTime.Add(6 * time.Minute)
	mu.Unlock()
	srv.sweepExpiredDownloads()
	srv.downloadsMu.Lock()
	afterSweep := len(srv.downloads)
	srv.downloadsMu.Unlock()
	if afterSweep != 0 {
		t.Fatalf("expected 0 entries after TTL sweep, got %d", afterSweep)
	}

	// 3. Repeated export + dashboard polling stress test must keep downloads bounded and zero goroutine leaks.
	baseGoroutines := runtime.NumGoroutine()
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve() }()

	httpCli := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := httpCli.Get(srv.HandshakeURL())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	sessionTok := strings.TrimPrefix(resp.Header.Get("Location"), "/#session=")

	for i := 0; i < 25; i++ {
		dReq, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/dashboard", nil)
		dReq.Header.Set(sessionTokenHdr, sessionTok)
		rDash, err := httpCli.Do(dReq)
		if err != nil || rDash.StatusCode != http.StatusOK {
			t.Fatalf("dashboard poll[%d] failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, rDash.Body)
		_ = rDash.Body.Close()

		req, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/distribution/export", strings.NewReader(`{"kind":"client_ovpn"}`))
		req.Header.Set(sessionTokenHdr, sessionTok)
		req.Header.Set("Content-Type", "application/json")
		rExp, err := httpCli.Do(req)
		if err != nil || rExp.StatusCode != http.StatusOK {
			t.Fatalf("export[%d] failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, rExp.Body)
		_ = rExp.Body.Close()
	}
	srv.downloadsMu.Lock()
	afterStressLen := len(srv.downloads)
	srv.downloadsMu.Unlock()
	if afterStressLen > 3 {
		t.Fatalf("download pool exceeded cap after 25 uncollected exports: %d", afterStressLen)
	}

	httpCli.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	<-serveDone

	srv.downloadsMu.Lock()
	afterCloseLen := len(srv.downloads)
	srv.downloadsMu.Unlock()
	if afterCloseLen != 0 {
		t.Fatalf("expected downloads cleared on Shutdown, got %d", afterCloseLen)
	}
	time.Sleep(100 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > baseGoroutines+6 {
		t.Fatalf("goroutine leak after server stress + shutdown: before=%d after=%d", baseGoroutines, after)
	}
}

func TestDisconnectSessionByRealAddrDuplicateCN(t *testing.T) {
	mock := NewMockBackend()
	mock.mu.Lock()
	mock.sessions = []domain.OnlineSession{
		{CN: "ops.zhangwei", VirtualIP: "10.8.0.24", RealAddr: "192.0.2.10:50001"},
		{CN: "ops.zhangwei", VirtualIP: "10.8.0.25", RealAddr: "192.0.2.20:50002"},
		{CN: "dev.linmin", VirtualIP: "10.8.0.104", RealAddr: "198.51.100.30:50003"},
	}
	mock.mu.Unlock()

	tc := newAuthenticatedTestClient(t, mock, nil)

	// 1. Kick single session by real_addr under duplicate-cn -> ONLY that session is removed.
	resp, data := tc.doJSON(http.MethodPost, "/api/sessions/disconnect", DisconnectSessionRequest{
		CN:       "ops.zhangwei",
		RealAddr: "192.0.2.10:50001",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disconnect by real_addr expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	_, sessRaw := tc.doJSON(http.MethodGet, "/api/sessions", nil)
	var sessResp struct {
		Sessions []domain.OnlineSession `json:"sessions"`
	}
	_ = json.Unmarshal(sessRaw, &sessResp)
	if len(sessResp.Sessions) != 2 {
		t.Fatalf("expected 2 remaining sessions after per-addr kick, got %+v", sessResp.Sessions)
	}
	for _, s := range sessResp.Sessions {
		if s.RealAddr == "192.0.2.10:50001" {
			t.Fatalf("kicked session 192.0.2.10:50001 still present")
		}
	}

	// 2. Backward compatibility: passing only {cn} still kicks remaining session(s) for that CN.
	resp, data = tc.doJSON(http.MethodPost, "/api/sessions/disconnect", map[string]string{"cn": "ops.zhangwei"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disconnect by cn only expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	_, sessRaw = tc.doJSON(http.MethodGet, "/api/sessions", nil)
	_ = json.Unmarshal(sessRaw, &sessResp)
	if len(sessResp.Sessions) != 1 || sessResp.Sessions[0].CN != "dev.linmin" {
		t.Fatalf("expected only dev.linmin remaining, got %+v", sessResp.Sessions)
	}

	// 3. Empty cn and real_addr returns 400.
	resp, _ = tc.doJSON(http.MethodPost, "/api/sessions/disconnect", DisconnectSessionRequest{})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty disconnect request expected 400, got %d", resp.StatusCode)
	}
}

type failingUninstallBackend struct {
	Backend
	mu        sync.Mutex
	failPurge bool
}

func (b *failingUninstallBackend) UninstallServer(ctx context.Context, expectedPurgeFingerprint string) (*ServiceActionResult, error) {
	b.mu.Lock()
	shouldFail := b.failPurge
	b.mu.Unlock()
	if shouldFail {
		return nil, errors.New("simulated purge uninstall failure")
	}
	return b.Backend.UninstallServer(ctx, expectedPurgeFingerprint)
}

func TestPurgeTokenAtomicityMutationRaceTTLAndServiceInvalidation(t *testing.T) {
	// 1. Atomic single-use consumption even when UninstallServer fails.
	failBackend := &failingUninstallBackend{
		Backend:   NewMockBackend(),
		failPurge: true,
	}
	tcFail := newAuthenticatedTestClient(t, failBackend, func(name string, _ []byte, _ bool) (string, bool, error) {
		return "/tmp/" + name, false, nil
	})
	resp, data := tcFail.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export backup expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var expFail struct {
		PurgeToken string `json:"purge_token"`
	}
	if err := json.Unmarshal(data, &expFail); err != nil || expFail.PurgeToken == "" {
		t.Fatalf("expected purge_token, got %s (err=%v)", string(data), err)
	}
	// First purge attempt fails inside backend -> 500, and token MUST already be consumed atomically.
	resp, data = tcFail.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": expFail.PurgeToken,
	})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on simulated uninstall failure, got %d: %s", resp.StatusCode, string(data))
	}
	// Retry with same token even after backend recovers -> MUST be rejected with 412!
	failBackend.mu.Lock()
	failBackend.failPurge = false
	failBackend.mu.Unlock()
	resp, data = tcFail.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": expFail.PurgeToken,
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("retrying consumed purge_token after failed uninstall expected 412, got %d: %s", resp.StatusCode, string(data))
	}

	// 2. Concurrent mutation while SaveFile dialog is open prevents minting a stale purge_token (409 backup_stale).
	dialogOpen := make(chan struct{})
	releaseDialog := make(chan struct{})
	var tcRace *testClient
	tcRace = newAuthenticatedTestClient(t, NewMockBackend(), func(name string, _ []byte, _ bool) (string, bool, error) {
		close(dialogOpen)
		<-releaseDialog
		return "/tmp/" + name, false, nil
	})

	exportDone := make(chan struct {
		status int
		body   []byte
	}, 1)
	go func() {
		r, b := tcRace.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
		exportDone <- struct {
			status int
			body   []byte
		}{r.StatusCode, b}
	}()

	<-dialogOpen
	// Mutate server state while the native Save dialog is still open!
	mutResp, mutBody := tcRace.doJSON(http.MethodPost, "/api/accounts", CreateAccountRequest{
		Username: "race.mutated",
		Password: "RacePassword!2026",
		Enabled:  true,
	})
	if mutResp.StatusCode != http.StatusCreated {
		t.Fatalf("concurrent create account expected 201, got %d: %s", mutResp.StatusCode, string(mutBody))
	}
	close(releaseDialog)

	expRes := <-exportDone
	if expRes.status != http.StatusConflict || !strings.Contains(string(expRes.body), "backup_stale") {
		t.Fatalf("expected 409 backup_stale when data mutated during backup save dialog, got %d: %s", expRes.status, string(expRes.body))
	}
	if strings.Contains(string(expRes.body), "purge_token") {
		t.Fatalf("stale export response must not contain purge_token: %s", string(expRes.body))
	}

	// 3. TTL expiration (10-minute default) rejects expired purge_token.
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	tcTTL := newAuthenticatedTestClient(t, NewMockBackend(), func(name string, _ []byte, _ bool) (string, bool, error) {
		return "/tmp/" + name, false, nil
	})
	tcTTL.srv.nowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	resp, data = tcTTL.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("TTL test export expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var expTTL struct {
		PurgeToken string `json:"purge_token"`
	}
	if err := json.Unmarshal(data, &expTTL); err != nil || expTTL.PurgeToken == "" {
		t.Fatalf("expected purge_token for TTL test, got %s", string(data))
	}
	clockMu.Lock()
	now = now.Add(purgeTokenTTL + time.Second)
	clockMu.Unlock()
	resp, data = tcTTL.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": expTTL.PurgeToken,
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expired purge_token expected 412, got %d: %s", resp.StatusCode, string(data))
	}

	// 4. StartService and RestartService invalidate prior purge_token.
	tcInv := newAuthenticatedTestClient(t, NewMockBackend(), func(name string, _ []byte, _ bool) (string, bool, error) {
		return "/tmp/" + name, false, nil
	})
	issueFreshToken := func() string {
		t.Helper()
		r, b := tcInv.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("export backup expected 200, got %d: %s", r.StatusCode, string(b))
		}
		var out struct {
			PurgeToken string `json:"purge_token"`
		}
		if err := json.Unmarshal(b, &out); err != nil || out.PurgeToken == "" {
			t.Fatalf("missing purge_token: %s", string(b))
		}
		return out.PurgeToken
	}

	for _, tcAction := range []struct {
		name    string
		path    string
		payload any
	}{
		{name: "start", path: "/api/service/start", payload: nil},
		{name: "restart", path: "/api/service/restart", payload: nil},
	} {
		tok := issueFreshToken()
		actResp, actBody := tcInv.doJSON(http.MethodPost, tcAction.path, tcAction.payload)
		if actResp.StatusCode != http.StatusOK {
			t.Fatalf("%s expected 200, got %d: %s", tcAction.name, actResp.StatusCode, string(actBody))
		}
		purgeResp, purgeBody := tcInv.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
			"purge_token": tok,
		})
		if purgeResp.StatusCode != http.StatusPreconditionFailed {
			t.Fatalf("purge_token must be invalidated after %s, expected 412, got %d: %s", tcAction.name, purgeResp.StatusCode, string(purgeBody))
		}
	}
}

func TestAuthRedirectHTMLAndFileURLHelpers(t *testing.T) {
	t.Parallel()

	target := "http://127.0.0.1:9443/auth/handshake?token=deadbeef01234567"
	doc, err := unixdesktop.BuildAuthRedirectHTML(target, "正在连接本地控制台...", "正在打开本地安全管理控制台...")
	if err != nil {
		t.Fatalf("BuildAuthRedirectHTML failed: %v", err)
	}
	htmlStr := string(doc)
	if !strings.Contains(htmlStr, `http-equiv="refresh"`) ||
		!strings.Contains(htmlStr, `window.location.replace("http://127.0.0.1:9443/auth/handshake?token=deadbeef01234567")`) {
		t.Fatalf("unexpected auth redirect HTML:\n%s", htmlStr)
	}

	// Reject non-http or control-char URLs.
	for _, bad := range []string{"javascript:alert(1)", "file:///etc/passwd", "http://127.0.0.1:1/\r\nSet-Cookie: a=b"} {
		if _, err := unixdesktop.BuildAuthRedirectHTML(bad, "", ""); err == nil {
			t.Fatalf("expected BuildAuthRedirectHTML(%q) to fail", bad)
		}
	}

	// Verify file:// URL formatting for Unix paths and spaces.
	if got := localFilePathToURL("/tmp/enterprisevpn-auth-1/launch.html"); got != "file:///tmp/enterprisevpn-auth-1/launch.html" {
		t.Fatalf("unexpected Unix file URL: %q", got)
	}
	if got := localFilePathToURL("/tmp/my dir/launch.html"); got != "file:///tmp/my%20dir/launch.html" {
		t.Fatalf("unexpected escaped Unix file URL: %q", got)
	}
	if got := localFilePathToURL("C:/Users/Alice Test/Temp/launch.html"); got != "file:///C:/Users/Alice%20Test/Temp/launch.html" {
		t.Fatalf("unexpected Windows-style file URL: %q", got)
	}
}

func TestDownloadEndpointsRejectHEADWithoutConsumingOneTimeTokens(t *testing.T) {
	tc := newAuthenticatedTestClient(t, NewMockBackend(), nil)

	// 1. Export artifact -> HEAD must return 405 without popping download -> GET still returns 200.
	resp, data := tc.doJSON(http.MethodPost, "/api/distribution/export", map[string]string{"kind": "client_ovpn"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export artifact expected 200, got %d: %s", resp.StatusCode, string(data))
	}
	var artExp struct {
		DownloadURL string `json:"download_url"`
	}
	if err := json.Unmarshal(data, &artExp); err != nil || artExp.DownloadURL == "" {
		t.Fatalf("missing download_url: %s (err=%v)", string(data), err)
	}

	headResp, _ := tc.doRaw(http.MethodHead, artExp.DownloadURL, "", nil)
	if headResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD %s expected 405, got %d", artExp.DownloadURL, headResp.StatusCode)
	}
	if allow := headResp.Header.Get("Allow"); allow != http.MethodGet {
		t.Fatalf("HEAD %s expected Allow: GET, got %q", artExp.DownloadURL, allow)
	}

	getResp, getBody := tc.doRaw(http.MethodGet, artExp.DownloadURL, "", nil)
	if getResp.StatusCode != http.StatusOK || len(getBody) == 0 {
		t.Fatalf("GET %s after HEAD expected 200 with payload, got %d len=%d", artExp.DownloadURL, getResp.StatusCode, len(getBody))
	}

	// Second GET must now fail with 404 (one-time download consumed by first GET).
	replayResp, _ := tc.doRaw(http.MethodGet, artExp.DownloadURL, "", nil)
	if replayResp.StatusCode != http.StatusNotFound {
		t.Fatalf("second GET %s expected 404, got %d", artExp.DownloadURL, replayResp.StatusCode)
	}

	// 2. Export backup with for_purge=true -> HEAD must return 405 without popping download or marking purge_token ready!
	bResp, bData := tc.doJSON(http.MethodPost, "/api/backup/export", map[string]bool{"for_purge": true})
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("export backup expected 200, got %d: %s", bResp.StatusCode, string(bData))
	}
	var bakExp struct {
		DownloadURL string `json:"download_url"`
		PurgeToken  string `json:"purge_token"`
	}
	if err := json.Unmarshal(bData, &bakExp); err != nil || bakExp.DownloadURL == "" || bakExp.PurgeToken == "" {
		t.Fatalf("missing backup download_url/purge_token: %s (err=%v)", string(bData), err)
	}

	headBak, _ := tc.doRaw(http.MethodHead, bakExp.DownloadURL, "", nil)
	if headBak.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD %s expected 405, got %d", bakExp.DownloadURL, headBak.StatusCode)
	}
	if allow := headBak.Header.Get("Allow"); allow != http.MethodGet {
		t.Fatalf("HEAD %s expected Allow: GET, got %q", bakExp.DownloadURL, allow)
	}

	// Purge token must NOT be marked ready by a rejected HEAD probe.
	prematurePurge, _ := tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token": bakExp.PurgeToken,
	})
	if prematurePurge.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("purge before GET download expected 412, got %d", prematurePurge.StatusCode)
	}

	// Subsequent GET downloads the backup and marks purge_token ready.
	getBak, bakBody := tc.doRaw(http.MethodGet, bakExp.DownloadURL, "", nil)
	if getBak.StatusCode != http.StatusOK || len(bakBody) == 0 {
		t.Fatalf("GET %s after HEAD expected 200 with zip payload, got %d len=%d", bakExp.DownloadURL, getBak.StatusCode, len(bakBody))
	}

	purgeOK, purgeBody := tc.doJSON(http.MethodPost, "/api/service/uninstall", map[string]any{
		"purge_token":            bakExp.PurgeToken,
		"backup_saved_confirmed": true,
	})
	if purgeOK.StatusCode != http.StatusOK {
		t.Fatalf("purge after GET backup download expected 200, got %d: %s", purgeOK.StatusCode, string(purgeBody))
	}
}

func TestWebViewTokenInitScriptInvalidatesBootstrapAndAvoidsDiskStorage(t *testing.T) {
	srv, err := NewServer(NewMockBackend(), ServerOptions{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	handshakeURL := srv.HandshakeURL()
	script := srv.WebViewTokenInitScript()

	// 1. Init script binds strictly to the server's own origin, delivers sessionSecret in RAM,
	//    and self-deletes the global getter on first read.
	for _, want := range []string{
		fmt.Sprintf("window.location.origin!==%q", srv.BaseURL()),
		"__evpnConsumeSessionToken",
		"delete window.__evpnConsumeSessionToken",
		srv.sessionSecret,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("WebViewTokenInitScript missing %q in %s", want, script)
		}
	}

	// 2. Generating the WebView init script immediately invalidates the HTTP handshake token.
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(handshakeURL)
	if err != nil {
		t.Fatalf("GET handshakeURL: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("handshakeURL after WebViewTokenInitScript expected 403, got %d", resp.StatusCode)
	}

	// 3. Embedded frontend JS MUST keep session tokens strictly in page RAM on ALL platforms
	//    consume __evpnConsumeSessionToken on Windows WebView2, NEVER touch
	//    sessionStorage, localStorage, or document.cookie, verify backup SHA-256 via WebCrypto,
	//    and render a clear session-expired screen on 401/refresh.
	rawJS, err := embeddedAssets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	jsText := string(rawJS)
	if !strings.Contains(jsText, `typeof window.__evpnConsumeSessionToken === "function"`) {
		t.Fatalf("assets/app.js must consume __evpnConsumeSessionToken")
	}
	for _, forbidden := range []string{"sessionStorage", "localStorage", "document.cookie"} {
		if strings.Contains(jsText, forbidden) {
			t.Fatalf("assets/app.js must NOT persist or touch %q (pure RAM token invariant)", forbidden)
		}
	}
	if !strings.Contains(jsText, "renderSessionExpiredScreen") {
		t.Fatalf("assets/app.js must render a clear session-expired notice on 401 or browser refresh")
	}
	if !strings.Contains(jsText, `window.crypto.subtle.digest("SHA-256"`) {
		t.Fatalf("assets/app.js must verify downloaded backup blob SHA-256 via crypto.subtle.digest")
	}
}

func TestServerUIBootstrapTTLAndReissueHandshakeURL(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	srv, err := NewServer(NewMockBackend(), ServerOptions{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.nowFunc = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	srv.bootstrapMu.Lock()
	srv.bootstrapIssuedAt = now
	srv.bootstrapMu.Unlock()

	go func() { _ = srv.Serve() }()
	defer srv.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Bootstrap token past 10-minute TTL MUST be rejected with 403.
	firstURL := srv.HandshakeURL()
	mu.Lock()
	now = now.Add(srv.bootstrapTTL + time.Second)
	mu.Unlock()
	respExp, err := client.Get(firstURL)
	if err != nil {
		t.Fatal(err)
	}
	respExp.Body.Close()
	if respExp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired server handshake URL expected 403, got %d", respExp.StatusCode)
	}

	// 2. ReissueHandshakeURL mints a fresh working one-time URL.
	reissuedURL, err := srv.ReissueHandshakeURL()
	if err != nil || reissuedURL == firstURL {
		t.Fatalf("ReissueHandshakeURL failed: url=%q err=%v", reissuedURL, err)
	}
	respOK, err := client.Get(reissuedURL)
	if err != nil {
		t.Fatal(err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusSeeOther || !strings.HasPrefix(respOK.Header.Get("Location"), "/#session=") {
		t.Fatalf("reissued handshake URL expected 303 with /#session=, got %d loc=%q", respOK.StatusCode, respOK.Header.Get("Location"))
	}
	// Replay of reissued one-time token MUST return 403.
	respReplay, err := client.Get(reissuedURL)
	if err != nil {
		t.Fatal(err)
	}
	respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusForbidden {
		t.Fatalf("replayed reissued handshake URL expected 403, got %d", respReplay.StatusCode)
	}
}
