package clientui

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ovpn-manager/internal/clientengine"
	"ovpn-manager/internal/domain"
)

type stubRuntime struct {
	elevated        bool
	elevateErr      error
	elevatedOK      bool
	lastElevateArgs []string
}

func (r *stubRuntime) Inspect() clientengine.RuntimeStatus {
	return clientengine.RuntimeStatus{
		OS:           "windows",
		Arch:         "amd64",
		IsElevated:   r.elevated,
		CanElevate:   !r.elevated,
		EngineReady:  true,
		DriverReady:  true,
		AdapterReady: true,
		Summary:      "stub runtime",
	}
}

func (r *stubRuntime) Prepare(_ context.Context, _ func(string)) (clientengine.PreparedEngine, error) {
	if !r.elevated {
		return clientengine.PreparedEngine{}, clientengine.ErrElevationRequired
	}
	return clientengine.PreparedEngine{}, clientengine.ErrEngineNotFound
}

func (r *stubRuntime) StartProcess(_ context.Context, _ string, _ []string, _ string) (clientengine.ManagedProcess, error) {
	return nil, clientengine.ErrEngineNotFound
}

func (r *stubRuntime) ElevateSelf(args []string) error {
	if r.elevateErr != nil {
		return r.elevateErr
	}
	r.elevatedOK = true
	r.lastElevateArgs = append([]string(nil), args...)
	return nil
}

func makeBoundProfile(t *testing.T) clientengine.LoadedProfile {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "UI-Test-CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	prof := domain.ClientOverlayProfile{
		ProfileName: "总部办公网",
		ServerHost:  "vpn.corp.example.com",
		Port:        1194,
		Proto:       domain.ProtoUDP,
		CACertPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		TLSKeyPEM: "-----BEGIN OpenVPN Static key V1-----\n" +
			strings.Repeat("abcdef0123456789abcdef0123456789\n", 16) +
			"-----END OpenVPN Static key V1-----",
	}
	return clientengine.LoadedProfile{
		Bound:       true,
		Source:      domain.ProfileSourceOverlay,
		Profile:     prof,
		ProfileHash: clientengine.ProfileHash(prof),
	}
}

func performHandshake(t *testing.T, srv *Server) (*http.Client, string, string) {
	t.Helper()
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(srv.LaunchURL())
	if err != nil {
		t.Fatalf("handshake GET: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on handshake, got %d", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatalf("handshake must not set ambient localhost cookies, got %+v", resp.Cookies())
	}
	loc := resp.Header.Get("Location")
	const fragPrefix = "/#session="
	if !strings.HasPrefix(loc, fragPrefix) || len(loc) != len(fragPrefix)+64 {
		t.Fatalf("unexpected handshake Location: %q", loc)
	}
	tok := strings.TrimPrefix(loc, fragPrefix)

	idxResp, err := client.Get("http://" + srv.Addr() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	htmlBytes, _ := io.ReadAll(idxResp.Body)
	idxResp.Body.Close()
	if idxResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on static index shell, got %d", idxResp.StatusCode)
	}
	return client, tok, string(htmlBytes)
}

func TestClientUIServerAuthAndSecurityHeaders(t *testing.T) {
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     &stubRuntime{elevated: false},
		TempBaseDir: t.TempDir(),
	})

	srv, err := NewServer(ServerOptions{
		Profile:      clientengine.LoadedProfile{Bound: false},
		Vault:        vault,
		Engine:       eng,
		AutostartMgr: &stubAutostartMgr{},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	base := "http://" + srv.Addr()
	rawClient := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Static index/assets serve with ZERO embedded secrets, while unauthenticated /api/* returns 401.
	idxResp, err := rawClient.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(idxResp.Body)
	idxResp.Body.Close()
	if idxResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for static GET /, got %d", idxResp.StatusCode)
	}
	html := string(htmlBytes)
	if strings.Contains(html, srv.sessionSecret) || strings.Contains(html, "csrf-token") || strings.Contains(html, "<script>") {
		t.Fatalf("index HTML must never embed secrets or inline scripts")
	}
	csp := idxResp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self';") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") || !strings.Contains(csp, "base-uri 'self'") {
		t.Fatalf("expected strict CSP, got %q", csp)
	}
	if idxResp.Header.Get("X-Frame-Options") != "DENY" || idxResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", idxResp.Header)
	}

	resp, err := rawClient.Get(base + "/api/bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated GET /api/bootstrap, got %d", resp.StatusCode)
	}

	// 2. HEAD /auth/handshake MUST return 405 and MUST NOT consume the one-time bootstrap token.
	launchURL := srv.LaunchURL()
	headReq, _ := http.NewRequest(http.MethodHead, launchURL, nil)
	headResp, err := rawClient.Do(headReq)
	if err != nil {
		t.Fatal(err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for HEAD /auth/handshake, got %d", headResp.StatusCode)
	}

	// 3. First GET /auth/handshake exchanges bootstrap token for 303 -> /#session=<token> with ZERO cookies.
	hsResp, err := rawClient.Get(launchURL)
	if err != nil {
		t.Fatal(err)
	}
	hsResp.Body.Close()
	if hsResp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(hsResp.Header.Get("Location"), "/#session=") {
		t.Fatalf("expected 303 -> /#session=..., got status=%d loc=%q", hsResp.StatusCode, hsResp.Header.Get("Location"))
	}
	if len(hsResp.Cookies()) != 0 {
		t.Fatalf("handshake must not emit localhost cookies, got %+v", hsResp.Cookies())
	}
	csrfTok := strings.TrimPrefix(hsResp.Header.Get("Location"), "/#session=")

	// 4. Replay of one-time bootstrap token MUST fail with 403.
	replayResp, err := rawClient.Get(launchURL)
	if err != nil {
		t.Fatal(err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on bootstrap token replay, got %d", replayResp.StatusCode)
	}

	// 4b. Reissued bootstrap token works once and cannot be replayed.
	reissuedURL, err := srv.ReissueBootstrapURL()
	if err != nil {
		t.Fatal(err)
	}
	freshResp, err := rawClient.Get(reissuedURL)
	if err != nil {
		t.Fatal(err)
	}
	freshResp.Body.Close()
	if freshResp.StatusCode != http.StatusSeeOther || freshResp.Header.Get("Location") != "/#session="+csrfTok {
		t.Fatalf("expected reissued bootstrap token to redirect to /#session=..., got %d %q", freshResp.StatusCode, freshResp.Header.Get("Location"))
	}
	freshReplay, err := rawClient.Get(reissuedURL)
	if err != nil {
		t.Fatal(err)
	}
	freshReplay.Body.Close()
	if freshReplay.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on reissued bootstrap token replay, got %d", freshReplay.StatusCode)
	}

	// 5. API with wrong X-CSRF-Token fails 403.
	badCsrfReq, _ := http.NewRequest(http.MethodGet, base+"/api/bootstrap", nil)
	badCsrfReq.Header.Set(csrfHeaderName, "wrong-token")
	badCsrfResp, err := rawClient.Do(badCsrfReq)
	if err != nil {
		t.Fatal(err)
	}
	badCsrfResp.Body.Close()
	if badCsrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong X-CSRF-Token, got %d", badCsrfResp.StatusCode)
	}

	// 6. API with foreign Origin fails 403.
	req, _ := http.NewRequest(http.MethodGet, base+"/api/bootstrap", nil)
	req.Header.Set(csrfHeaderName, csrfTok)
	req.Header.Set("Origin", "http://evil.example.com")
	resp, err = rawClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin request, got %d", resp.StatusCode)
	}

	// 7. Authenticated unbound bootstrap returns expected notice.
	req, _ = http.NewRequest(http.MethodGet, base+"/api/bootstrap", nil)
	req.Header.Set(csrfHeaderName, csrfTok)
	resp, err = rawClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var boot bootstrapResponse
	if err := json.NewDecoder(resp.Body).Decode(&boot); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if boot.Profile.Bound || boot.Profile.UnboundNotice != clientengine.UnboundClientNotice {
		t.Fatalf("unexpected unbound bootstrap: %+v", boot.Profile)
	}
}

func TestClientUIGatewayOverrideConnectAndElevateAPI(t *testing.T) {
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	rt := &stubRuntime{elevated: false}
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     rt,
		TempBaseDir: t.TempDir(),
	})
	prof := makeBoundProfile(t)

	exitCalled := make(chan struct{}, 1)
	srv, err := NewServer(ServerOptions{
		Profile:      prof,
		Vault:        vault,
		Engine:       eng,
		AutostartMgr: &stubAutostartMgr{},
		OnRequestExit: func() {
			select {
			case exitCalled <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	client, csrfTok, _ := performHandshake(t, srv)
	base := "http://" + srv.Addr()
	doRawPOST := func(path string, rawBody []byte) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(rawBody))
		req.Header.Set(csrfHeaderName, csrfTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}
	doPOST := func(path string, body any) *http.Response {
		b, _ := json.Marshal(body)
		return doRawPOST(path, b)
	}

	// 0. Strict JSON decoding: unknown field and trailing JSON tokens must return 400.
	resp := doRawPOST("/api/gateway", []byte(`{"host":"198.51.100.88","port":443,"unknown_field":1}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown JSON field, got %d", resp.StatusCode)
	}
	resp = doRawPOST("/api/gateway", []byte(`{"reset":true}{"trailing":1}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for trailing JSON token, got %d", resp.StatusCode)
	}

	// 1. Invalid gateway host rejected.
	resp = doPOST("/api/gateway", gatewayUpdateRequest{Host: "127.0.0.1", Port: 1194})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for loopback gateway, got %d", resp.StatusCode)
	}

	// 2. Valid gateway override saved to vault and reflected in bootstrap.
	resp = doPOST("/api/gateway", gatewayUpdateRequest{Host: "198.51.100.88", Port: 443})
	var gwRes struct {
		OK        bool              `json:"ok"`
		Bootstrap bootstrapResponse `json:"bootstrap"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&gwRes); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !gwRes.Bootstrap.Profile.Overridden || gwRes.Bootstrap.Profile.EffectiveHost != "198.51.100.88" || gwRes.Bootstrap.Profile.EffectivePort != 443 {
		t.Fatalf("unexpected gateway override response: %+v", gwRes)
	}

	// 3. Connect while non-elevated saves username by default + encrypted password + auto_login and returns 403 ELEVATION_REQUIRED.
	resp = doPOST("/api/connect", connectAPIRequest{
		Username:         "zhangwei",
		Password:         "MySecret#99",
		RememberPassword: true,
		AutoLogin:        true,
	})
	var errRes apiErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || errRes.ErrorCode != clientengine.ErrCodeElevationRequired {
		t.Fatalf("expected 403 ELEVATION_REQUIRED, got status=%d body=%+v", resp.StatusCode, errRes)
	}

	saved, err := vault.Load(prof.ProfileHash)
	if err != nil || saved.Username != "zhangwei" || saved.Password != "MySecret#99" || !saved.RememberPassword || !saved.AutoLogin {
		t.Fatalf("expected credentials + auto_login saved before elevation prompt, got %+v err=%v", saved, err)
	}

	// 4. Reset gateway restores embedded host/port.
	resp = doPOST("/api/gateway", gatewayUpdateRequest{Reset: true})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on gateway reset, got %d", resp.StatusCode)
	}

	// 5a. Elevate error (e.g. UAC canceled) returns 400 and must NOT call OnRequestExit.
	rt.elevateErr = clientengine.ErrElevationRequired
	resp = doPOST("/api/elevate", map[string]any{})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected elevate error 400, got %d", resp.StatusCode)
	}
	select {
	case <-exitCalled:
		t.Fatalf("OnRequestExit must not be called when elevate fails")
	case <-time.After(250 * time.Millisecond):
	}
	rt.elevateErr = nil

	// 5b. Elevate endpoint calls runtime.ElevateSelf and schedules exit callback.
	resp = doPOST("/api/elevate", map[string]any{})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !rt.elevatedOK {
		t.Fatalf("expected elevate 200, status=%d elevatedOK=%v", resp.StatusCode, rt.elevatedOK)
	}
	select {
	case <-exitCalled:
	case <-time.After(time.Second):
		t.Fatalf("expected OnRequestExit callback after elevate")
	}
}

func TestClientUIEmbeddedAssetsAndSecurityInvariants(t *testing.T) {
	// 1. Verify embedded UI assets contain reconnecting banner, cancel-reconnect wiring, and clean settings copy.
	idxBytes, err := webAssets.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := webAssets.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(idxBytes), `id="reconnect-banner"`) || !strings.Contains(string(idxBytes), `id="conn-status-pill"`) {
		t.Fatalf("web/index.html missing reconnect status UI elements")
	}
	if !strings.Contains(string(jsBytes), `snap.stage === "reconnecting"`) || !strings.Contains(string(jsBytes), "取消重连并断开") {
		t.Fatalf("web/app.js missing reconnecting state rendering or cancel-reconnect label")
	}
	if !strings.Contains(string(jsBytes), "未设置（请填写网关地址）") {
		t.Fatalf("web/app.js missing empty-host prompt text")
	}
	if strings.Contains(string(jsBytes), "PREVIEW_MODE") || strings.Contains(string(jsBytes), "__captureReady") {
		t.Fatalf("web/app.js must not ship preview capture hooks in production assets")
	}

	// 2. Handshake consumes one-time bootstrap token even when a valid session cookie is already present (Fix #8).
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	prof := makeBoundProfile(t)
	if err := vault.Save(prof.ProfileHash, clientengine.VaultData{
		Username:         "alice",
		Password:         "OriginalSecret!123",
		RememberPassword: true,
		AutoLogin:        true,
	}); err != nil {
		t.Fatal(err)
	}
	rt := &stubRuntime{elevated: false}
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     rt,
		TempBaseDir: t.TempDir(),
	})
	srv, err := NewServer(ServerOptions{
		Profile:      prof,
		Vault:        vault,
		Engine:       eng,
		AutostartMgr: &stubAutostartMgr{},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()

	client, csrfTok, _ := performHandshake(t, srv)
	freshURL, err := srv.ReissueBootstrapURL()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(freshURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on reissued handshake, got %d", resp.StatusCode)
	}
	// Replaying that same token MUST fail (token was consumed!).
	unauthClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	replayResp, err := unauthClient.Get(freshURL)
	if err != nil {
		t.Fatal(err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 replaying already-used bootstrap token, got %d", replayResp.StatusCode)
	}

	// 3. /api/connect clearing remember_password before 403 ELEVATION_REQUIRED returns fresh bootstrap
	//    with has_saved_password=false so the UI immediately clears the password sentinel (Fix #4).
	connBody := strings.NewReader(`{"username":"alice","use_saved_password":true,"remember_password":false,"auto_login":false}`)
	req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/connect", connBody)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(csrfHeaderName, csrfTok)
	connResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var errPayload struct {
		OK        bool               `json:"ok"`
		ErrorCode string             `json:"error_code"`
		Bootstrap *bootstrapResponse `json:"bootstrap"`
	}
	if err := json.NewDecoder(connResp.Body).Decode(&errPayload); err != nil {
		t.Fatal(err)
	}
	connResp.Body.Close()
	if connResp.StatusCode != http.StatusForbidden || errPayload.ErrorCode != clientengine.ErrCodeElevationRequired {
		t.Fatalf("expected 403 ELEVATION_REQUIRED, got status=%d body=%+v", connResp.StatusCode, errPayload)
	}
	if errPayload.Bootstrap == nil || errPayload.Bootstrap.Vault.HasSavedPassword {
		t.Fatalf("expected updated bootstrap with has_saved_password=false on 403 after vault update, got %+v", errPayload.Bootstrap)
	}
	afterVault, err := vault.Load(prof.ProfileHash)
	if err != nil {
		t.Fatal(err)
	}
	if afterVault.RememberPassword || afterVault.Password != "" {
		t.Fatalf("expected vault password cleared when user unchecked remember_password, got %+v", afterVault)
	}
}

func TestClientUIEmptyDefaultGatewayFlow(t *testing.T) {
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	rt := &stubRuntime{elevated: false}
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     rt,
		TempBaseDir: t.TempDir(),
	})
	prof := makeBoundProfile(t)
	prof.Profile.ServerHost = ""
	prof.ProfileHash = clientengine.ProfileHash(prof.Profile)

	srv, err := NewServer(ServerOptions{
		Profile:      prof,
		Vault:        vault,
		Engine:       eng,
		AutostartMgr: &stubAutostartMgr{},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	client, csrfTok, _ := performHandshake(t, srv)
	base := "http://" + srv.Addr()
	doPOST := func(path string, body any) *http.Response {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(b))
		req.Header.Set(csrfHeaderName, csrfTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	// 1. Reset gateway must fail when no default host is embedded.
	resp := doPOST("/api/gateway", gatewayUpdateRequest{Reset: true})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when resetting empty default gateway, got %d", resp.StatusCode)
	}

	// 2. Connect without any host returns 400 with clear prompt.
	resp = doPOST("/api/connect", connectAPIRequest{
		Username: "alice",
		Password: "StrongPassword!1",
	})
	var errRes apiErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(errRes.Error, "接入网关地址") {
		t.Fatalf("expected 400 missing gateway host, got status=%d body=%+v", resp.StatusCode, errRes)
	}

	// 3. Connect with typed host+port validates, persists host+username by default to vault, and reaches elevation check cleanly.
	resp = doPOST("/api/connect", connectAPIRequest{
		Username: "alice",
		Password: "StrongPassword!1",
		Host:     "198.51.100.44",
		Port:     1194,
	})
	var elevRes apiErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&elevRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || elevRes.ErrorCode != clientengine.ErrCodeElevationRequired {
		t.Fatalf("expected 403 ELEVATION_REQUIRED after saving typed host, got status=%d body=%+v", resp.StatusCode, elevRes)
	}
	saved, err := vault.Load(prof.ProfileHash)
	if err != nil || saved.OverrideHost != "198.51.100.44" || saved.OverridePort != 1194 || saved.Username != "alice" || saved.RememberPassword || saved.AutoLogin {
		t.Fatalf("expected typed gateway + default remembered username saved to vault, got %+v err=%v", saved, err)
	}
}

func TestClientUIEnvironmentVaultClearElevateDraftAndUXAssets(t *testing.T) {
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	rt := &stubRuntime{elevated: false}
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     rt,
		TempBaseDir: t.TempDir(),
	})
	prof := makeBoundProfile(t)
	if err := vault.Save(prof.ProfileHash, clientengine.VaultData{
		OverrideHost:     "198.51.100.9",
		OverridePort:     8443,
		RememberPassword: true,
		AutoLogin:        true,
		Username:         "alice",
		Password:         "TopSecret!1",
	}); err != nil {
		t.Fatal(err)
	}

	cleanupCalled := false
	cleanupNeedElevate := true
	srv, err := NewServer(ServerOptions{
		Profile:       prof,
		Vault:         vault,
		Engine:        eng,
		OpenEnvDrawer: true,
		AutostartMgr:  &stubAutostartMgr{},
		InspectEnvFn: func(_ context.Context, p clientengine.LoadedProfile, v *clientengine.VaultStore) clientengine.EnvironmentFootprint {
			saved, _ := v.Load(p.ProfileHash)
			return clientengine.EnvironmentFootprint{
				OS:                             "windows",
				IsElevated:                     rt.elevated,
				CanElevate:                     !rt.elevated,
				AutostartStatus:                clientengine.EnvStatusClean,
				AutostartSummary:               "未开启（关闭客户端即完全退出，不注册开机自启项）",
				ServiceStatus:                  clientengine.EnvStatusClean,
				ServiceSummary:                 "未安装",
				AdapterInstalled:               true,
				AdapterName:                    "EnterpriseVPN-Client",
				AdapterStatus:                  clientengine.EnvStatusInstalled,
				AdapterSummary:                 "已安装虚拟网卡 (EnterpriseVPN-Client)",
				DriverInstalled:                true,
				DriverName:                     "ovpn-dco",
				DriverStatus:                   clientengine.EnvStatusInstalled,
				DriverSummary:                  "已注册内核加速驱动 (ovpn-dco)",
				VaultHasData:                   !saved.IsEmpty(),
				VaultHasCredentials:            saved.HasSavedCredentials(),
				VaultHasGatewayOverride:        saved.HasGatewayOverride(),
				HasSystemFootprint:             true,
				NeedsElevationForSystemCleanup: !rt.elevated,
			}
		},
		CleanupEnvFn: func(_ context.Context, opts clientengine.CleanupOptions) (clientengine.CleanupResult, error) {
			cleanupCalled = true
			if cleanupNeedElevate {
				return clientengine.CleanupResult{}, clientengine.ErrElevationRequired
			}
			if opts.PurgeUserData {
				_ = clientengine.ClearSavedVault(opts.Vault, opts.Profile, false)
			}
			return clientengine.CleanupResult{
				OK:          true,
				Steps:       []string{"已移除虚拟网卡", "已卸载内核驱动"},
				FinalNotice: clientengine.FinalCleanupNotice,
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()

	client, csrfTok, _ := performHandshake(t, srv)
	base := "http://" + srv.Addr()
	doReq := func(method, path string, body any) *http.Response {
		var reader io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, base+path, reader)
		req.Header.Set(csrfHeaderName, csrfTok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// 1. Initial bootstrap reports open_env=true once, then clears it.
	resp := doReq(http.MethodGet, "/api/bootstrap", nil)
	var boot1 bootstrapResponse
	_ = json.NewDecoder(resp.Body).Decode(&boot1)
	resp.Body.Close()
	if !boot1.OpenEnv || !boot1.Vault.HasSavedCredentials {
		t.Fatalf("expected OpenEnv=true and HasSavedCredentials=true, got %+v", boot1)
	}
	resp = doReq(http.MethodGet, "/api/bootstrap", nil)
	var boot2 bootstrapResponse
	_ = json.NewDecoder(resp.Body).Decode(&boot2)
	resp.Body.Close()
	if boot2.OpenEnv {
		t.Fatalf("expected OpenEnv consumed on second bootstrap")
	}

	// 2. GET /api/environment returns structured footprint.
	resp = doReq(http.MethodGet, "/api/environment", nil)
	var env clientengine.EnvironmentFootprint
	_ = json.NewDecoder(resp.Body).Decode(&env)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !env.AdapterInstalled || !env.NeedsElevationForSystemCleanup {
		t.Fatalf("unexpected /api/environment response: status=%d env=%+v", resp.StatusCode, env)
	}

	// 3. POST /api/vault/clear works WITHOUT elevation and clears credentials while keeping gateway when credentials_only=true.
	resp = doReq(http.MethodPost, "/api/vault/clear", clearVaultAPIRequest{CredentialsOnly: true})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/vault/clear, got %d", resp.StatusCode)
	}
	afterClear, _ := vault.Load(prof.ProfileHash)
	if afterClear.HasSavedCredentials() || afterClear.OverrideHost != "198.51.100.9" {
		t.Fatalf("expected credentials cleared and gateway preserved, got %+v", afterClear)
	}

	// 3b. POST /api/vault/clear with clear_all=true resets saved credentials, auto-login, AND gateway override cleanly.
	_ = vault.Save(prof.ProfileHash, clientengine.VaultData{
		Username:         "bob",
		Password:         "BobSecret!2026",
		RememberPassword: true,
		AutoLogin:        true,
		OverrideHost:     "198.51.100.9",
		OverridePort:     8443,
	})
	resp = doReq(http.MethodPost, "/api/vault/clear", clearVaultAPIRequest{ClearAll: true})
	var clearAllResp struct {
		OK          bool                              `json:"ok"`
		Bootstrap   bootstrapResponse                 `json:"bootstrap"`
		Environment clientengine.EnvironmentFootprint `json:"environment"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&clearAllResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !clearAllResp.OK {
		t.Fatalf("expected 200 on /api/vault/clear clear_all=true, got status=%d body=%+v", resp.StatusCode, clearAllResp)
	}
	afterClearAll, _ := vault.Load(prof.ProfileHash)
	if afterClearAll.HasSavedCredentials() || afterClearAll.AutoLogin || afterClearAll.OverrideHost != "" || afterClearAll.OverridePort != 0 {
		t.Fatalf("expected clear_all=true to wipe credentials, auto-login, and gateway override, got %+v", afterClearAll)
	}
	if clearAllResp.Bootstrap.Profile.Overridden || clearAllResp.Bootstrap.Vault.HasSavedCredentials {
		t.Fatalf("expected fresh reset bootstrap after clear_all=true, got %+v", clearAllResp.Bootstrap)
	}

	// 4. POST /api/environment/cleanup returns 403 ELEVATION_REQUIRED when elevation is needed.
	resp = doReq(http.MethodPost, "/api/environment/cleanup", cleanupAPIRequest{PurgeUserData: false})
	var cleanErr apiErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&cleanErr)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || cleanErr.ErrorCode != clientengine.ErrCodeElevationRequired || !cleanupCalled {
		t.Fatalf("expected 403 ELEVATION_REQUIRED on cleanup, got status=%d body=%+v", resp.StatusCode, cleanErr)
	}

	// 5. POST /api/environment/cleanup succeeds when elevated.
	cleanupNeedElevate = false
	rt.elevated = true
	resp = doReq(http.MethodPost, "/api/environment/cleanup", cleanupAPIRequest{PurgeUserData: true})
	var cleanOK struct {
		OK     bool                       `json:"ok"`
		Result clientengine.CleanupResult `json:"result"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&cleanOK)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !cleanOK.OK || cleanOK.Result.FinalNotice != clientengine.FinalCleanupNotice {
		t.Fatalf("unexpected cleanup success response: status=%d body=%+v", resp.StatusCode, cleanOK)
	}

	// 6. POST /api/elevate preserves non-sensitive draft username & gateway and forwards --open-env.
	resp = doReq(http.MethodPost, "/api/elevate", elevateAPIRequest{
		OpenEnv:  true,
		Host:     "203.0.113.55",
		Port:     443,
		Username: "draft_user",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(rt.lastElevateArgs) != 1 || rt.lastElevateArgs[0] != "--open-env" {
		t.Fatalf("expected --open-env forwarded to ElevateSelf, status=%d args=%v", resp.StatusCode, rt.lastElevateArgs)
	}
	stashed, _ := vault.Load(prof.ProfileHash)
	if stashed.OverrideHost != "203.0.113.55" || stashed.OverridePort != 443 || stashed.DraftUsername != "draft_user" || stashed.Username != "" || stashed.Password != "" {
		t.Fatalf("unexpected pre-elevation draft stash: %+v", stashed)
	}

	// 7. Authenticated API activity & closing endpoint update UIActivityState; ReissueBootstrapURL mints fresh single-use URL.
	resp = doReq(http.MethodGet, "/api/status", nil)
	resp.Body.Close()
	resp = doReq(http.MethodPost, "/api/ui/closing", nil)
	resp.Body.Close()
	hasClient, lastAct, closingAt := srv.UIActivityState()
	if !hasClient || lastAct.IsZero() || closingAt.IsZero() {
		t.Fatalf("expected UIActivityState populated: has=%v last=%v closing=%v", hasClient, lastAct, closingAt)
	}
	freshURL, err := srv.ReissueBootstrapURL()
	if err != nil || !strings.Contains(freshURL, "/auth/handshake?token=") {
		t.Fatalf("ReissueBootstrapURL failed: url=%q err=%v", freshURL, err)
	}

	// 8. Verify embedded web assets implement required UX upgrades and contain zero banned/geek wording.
	idxBytes, err := webAssets.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := webAssets.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := webAssets.ReadFile("web/app.css")
	if err != nil {
		t.Fatal(err)
	}
	idxText := string(idxBytes)
	jsText := string(jsBytes)
	cssText := string(cssBytes)
	for _, want := range []string{`id="btn-open-env"`, `id="btn-conn-open-env"`, `id="env-drawer-backdrop"`, `id="btn-clear-saved-creds"`, `id="disconnect-confirm-bar"`, `id="gateway-edit-actions"`, `id="btn-preview-jump-bottom"`, `id="btn-drawer-jump-bottom"`, `id="chk-remember-pass"`, `id="chk-auto-login"`, `id="btn-autostart-toggle"`, `id="btn-cleanup-purge" type="button" class="btn-env-danger" disabled`, `class="env-summary-card"`, "设置", "清除记录", "开机自启", "安全接入客户端"} {
		if !strings.Contains(idxText, want) {
			t.Fatalf("web/index.html missing %s", want)
		}
	}
	for _, want := range []string{"/api/environment", "/api/environment/cleanup", "/api/autostart", "/api/vault/clear", "/api/ui/closing", "仅当前登录用户可读", "Escape", "createSmartLogScroller", "hasSelectionInside", "applySmartLoginFocus", "flashCopiedButton", "syncCleanupButtonsState", "syncConnectButtonState", "joinZhList", "maybeTriggerAutoLogin", "formatHostPort", "lastRenderedFailureKey", "lastPushedNetworkSig", "visibilitychange", "document.hidden", "25000", "draftOverridesSaved", "!state.environment", "envLoading", "envLoadFailed", "检查失败，请点击「刷新」重试", "本机环境检查未能完成"} {
		if !strings.Contains(jsText, want) {
			t.Fatalf("web/app.js missing %q", want)
		}
	}
	if strings.Contains(cssText, ".btn-env-secondary") {
		t.Fatalf("web/app.css must not contain dead selector .btn-env-secondary")
	}
	for _, forbidden := range []string{"06" + "00", "\u7eff\u8272", "\u4f01\u4e1a\u5185\u7f51\u5b89\u5168\u63a5\u5165", "chk-remember-user", "/api/service", "btn-svc-show-install", "env-receipt-box", "env-autostart-feedback", "本机已无残留数据", "elevate-pre-hint", "security-note", "saved-pass-badge", "gateway-override-tag", "gateway-edit-hint", "utility-compact", "log-toggle-btn-compact"} {
		if strings.Contains(idxText, forbidden) || strings.Contains(jsText, forbidden) {
			t.Fatalf("embedded client web assets must NOT contain forbidden text %q", forbidden)
		}
	}
}

func TestClientUIGatewayResetDeletesEmptyVaultFile(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	vault := clientengine.NewVaultStore(vaultDir)
	rt := &stubRuntime{elevated: true}
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     rt,
		TempBaseDir: t.TempDir(),
	})
	prof := makeBoundProfile(t)

	srv, err := NewServer(ServerOptions{
		Profile:      prof,
		Vault:        vault,
		Engine:       eng,
		AutostartMgr: &stubAutostartMgr{},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	client, csrfTok, _ := performHandshake(t, srv)
	postJSON := func(path string, body any) *http.Response {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, csrfTok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	vaultFile := filepath.Join(vaultDir, prof.ProfileHash+".json")
	resp := postJSON("/api/gateway", gatewayUpdateRequest{Host: "198.51.100.42", Port: 443})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("override gateway expected 200, got %d", resp.StatusCode)
	}
	if _, err := os.Stat(vaultFile); err != nil {
		t.Fatalf("expected vault file created after gateway override: %v", err)
	}

	// Resetting gateway when no credentials are saved must delete the vault file completely.
	resp = postJSON("/api/gateway", gatewayUpdateRequest{Reset: true})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset gateway expected 200, got %d", resp.StatusCode)
	}
	if _, err := os.Stat(vaultFile); !os.IsNotExist(err) {
		t.Fatalf("expected empty vault file deleted after gateway reset, stat err=%v", err)
	}
}

type stubAutostartMgr struct {
	mu         sync.Mutex
	enabled    bool
	lastEnable clientengine.AutostartEnableOptions
	ops        []string
	enableErr  error
	disableErr error
	enteredCh  chan string
	releaseCh  chan struct{}
}

func (m *stubAutostartMgr) EntryName(_ clientengine.LoadedProfile) string {
	return `\EnterpriseVPN\Client-corp`
}

func (m *stubAutostartMgr) maybeBlock(op string, retErr error) error {
	m.mu.Lock()
	entered := m.enteredCh
	release := m.releaseCh
	m.mu.Unlock()
	if entered != nil {
		entered <- op
	}
	if release != nil {
		<-release
	}
	return retErr
}

func (m *stubAutostartMgr) Enable(_ context.Context, opts clientengine.AutostartEnableOptions) error {
	m.mu.Lock()
	err := m.enableErr
	m.mu.Unlock()
	if err := m.maybeBlock("enable", err); err != nil {
		return err
	}
	m.mu.Lock()
	m.ops = append(m.ops, "enable")
	m.lastEnable = opts
	m.enabled = true
	m.mu.Unlock()
	return nil
}

func (m *stubAutostartMgr) Disable(_ context.Context, _ clientengine.LoadedProfile) error {
	m.mu.Lock()
	err := m.disableErr
	m.mu.Unlock()
	if err := m.maybeBlock("disable", err); err != nil {
		return err
	}
	m.mu.Lock()
	m.ops = append(m.ops, "disable")
	m.enabled = false
	m.mu.Unlock()
	return nil
}

func (m *stubAutostartMgr) Status(_ context.Context, _ clientengine.LoadedProfile) (clientengine.AutostartStatusInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return clientengine.AutostartStatusInfo{
		Enabled: m.enabled,
		Name:    `\EnterpriseVPN\Client-corp`,
	}, nil
}

func TestClientUIAutostartAPIAndTunnelLockConflict(t *testing.T) {
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	prof := makeBoundProfile(t)
	rt := &stubRuntime{elevated: true}
	tempBaseDir := t.TempDir()
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     rt,
		TempBaseDir: tempBaseDir,
	})
	autoMgr := &stubAutostartMgr{}
	var exitCalled atomic.Bool
	var cleanupDoneCalled atomic.Bool

	srv, err := NewServer(ServerOptions{
		Profile:           prof,
		Vault:             vault,
		Engine:            eng,
		AutostartMgr:      autoMgr,
		OnRequestExit:     func() { exitCalled.Store(true) },
		OnCleanupComplete: func() { cleanupDoneCalled.Store(true) },
		SelfExePathFn:     func() (string, error) { return `C:\Tools\enterprise-vpn-client.exe`, nil },
		InspectEnvFn: func(_ context.Context, _ clientengine.LoadedProfile, _ *clientengine.VaultStore) clientengine.EnvironmentFootprint {
			return clientengine.EnvironmentFootprint{
				IsElevated:                   rt.elevated,
				AutostartEnabled:             autoMgr.enabled,
				AutostartName:                autoMgr.EntryName(prof),
				HasRemovableSystemComponents: autoMgr.enabled,
			}
		},
		CleanupEnvFn: func(_ context.Context, opts clientengine.CleanupOptions) (clientengine.CleanupResult, error) {
			if !opts.DeferWebViewCleanup {
				t.Errorf("GUI /api/environment/cleanup must set DeferWebViewCleanup=true")
			}
			return clientengine.CleanupResult{OK: true, FinalNotice: clientengine.FinalCleanupNotice}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()

	client, csrfTok, _ := performHandshake(t, srv)
	postJSON := func(path string, body any) *http.Response {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, csrfTok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	// 1. Removed /api/service endpoint must return 404.
	resp := postJSON("/api/service", map[string]any{"action": "status"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("removed /api/service expected 404, got %d", resp.StatusCode)
	}

	// 2. Elevation required from AutostartMgr maps to 403 + ELEVATION_REQUIRED.
	autoMgr.enableErr = clientengine.ErrElevationRequired
	resp = postJSON("/api/autostart", autostartAPIRequest{Enabled: true})
	var errRes apiErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || errRes.ErrorCode != clientengine.ErrCodeElevationRequired {
		t.Fatalf("expected 403 ELEVATION_REQUIRED, got status=%d body=%+v", resp.StatusCode, errRes)
	}
	autoMgr.enableErr = nil

	// 3. Toggling autostart succeeds cleanly.
	resp = postJSON("/api/autostart", autostartAPIRequest{Enabled: true})
	var autoRes struct {
		OK          bool                              `json:"ok"`
		Message     string                            `json:"message"`
		Environment clientengine.EnvironmentFootprint `json:"environment"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&autoRes); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !autoRes.OK || !autoRes.Environment.AutostartEnabled {
		t.Fatalf("enable autostart must succeed even with headless service installed: status=%d res=%+v", resp.StatusCode, autoRes)
	}
	if autoMgr.lastEnable.ExecutablePath != `C:\Tools\enterprise-vpn-client.exe` {
		t.Fatalf("unexpected executable path passed to autostart enable: %q", autoMgr.lastEnable.ExecutablePath)
	}

	// 4. When another active session holds the kernel tunnel lock, /api/connect returns 409 TUNNEL_BUSY.
	heldLock, lerr := clientengine.AcquireTunnelLock(tempBaseDir, clientengine.TunnelLockHolder{
		Mode:        clientengine.TunnelModeService,
		ServiceName: "enterprise-vpn-client-corp",
		ProfileHash: prof.ProfileHash,
		PID:         99999,
	})
	if lerr != nil {
		t.Fatalf("AcquireTunnelLock: %v", lerr)
	}
	resp = postJSON("/api/connect", connectAPIRequest{
		Username:         "ops01",
		Password:         "StrongPass!2026",
		RememberPassword: true,
	})
	errRes = apiErrorResponse{}
	_ = json.NewDecoder(resp.Body).Decode(&errRes)
	resp.Body.Close()
	heldLock.Release()
	if resp.StatusCode != http.StatusConflict || errRes.ErrorCode != clientengine.ErrCodeTunnelBusy || !strings.Contains(errRes.Error, "enterprise-vpn-client-corp") {
		t.Fatalf("expected 409 TUNNEL_BUSY when kernel tunnel lock held, got status=%d body=%+v", resp.StatusCode, errRes)
	}

	// 5. Disable autostart lifecycle succeeds.
	resp = postJSON("/api/autostart", autostartAPIRequest{Enabled: false})
	autoRes = struct {
		OK          bool                              `json:"ok"`
		Message     string                            `json:"message"`
		Environment clientengine.EnvironmentFootprint `json:"environment"`
	}{}
	if err := json.NewDecoder(resp.Body).Decode(&autoRes); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !autoRes.OK || autoRes.Environment.AutostartEnabled {
		t.Fatalf("disable autostart failed: status=%d res=%+v", resp.StatusCode, autoRes)
	}
	if strings.Join(autoMgr.ops, ",") != "enable,disable" {
		t.Fatalf("autostart ops = %v, want [enable disable]", autoMgr.ops)
	}

	// 6. Complete purge cleanup triggers BOTH OnCleanupComplete and automatic delayed OnRequestExit.
	resp = postJSON("/api/environment/cleanup", cleanupAPIRequest{PurgeUserData: true})
	var cleanAutoExit struct {
		OK      bool `json:"ok"`
		Exiting bool `json:"exiting"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&cleanAutoExit)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !cleanAutoExit.OK || !cleanAutoExit.Exiting || !cleanupDoneCalled.Load() {
		t.Fatalf("expected 200, exiting=true, and OnCleanupComplete invoked, status=%d body=%+v called=%v", resp.StatusCode, cleanAutoExit, cleanupDoneCalled.Load())
	}
	time.Sleep(220 * time.Millisecond)
	if !exitCalled.Load() {
		t.Fatal("expected purge /api/environment/cleanup to automatically trigger OnRequestExit")
	}
}

func TestClientUIAutostartConcurrencyWriteTimeoutAndPortValidation(t *testing.T) {
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	prof := makeBoundProfile(t)
	rt := &stubRuntime{elevated: true}
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     rt,
		TempBaseDir: t.TempDir(),
	})

	autoEntered := make(chan string, 2)
	autoRelease := make(chan struct{})
	cleanupEntered := make(chan struct{}, 2)
	cleanupRelease := make(chan struct{})

	autoMgr := &stubAutostartMgr{
		enteredCh: autoEntered,
		releaseCh: autoRelease,
	}

	srv, err := NewServer(ServerOptions{
		Profile:       prof,
		Vault:         vault,
		Engine:        eng,
		AutostartMgr:  autoMgr,
		SelfExePathFn: func() (string, error) { return `C:\Tools\enterprise-vpn-client.exe`, nil },
		InspectEnvFn: func(_ context.Context, _ clientengine.LoadedProfile, _ *clientengine.VaultStore) clientengine.EnvironmentFootprint {
			return clientengine.EnvironmentFootprint{IsElevated: true}
		},
		CleanupEnvFn: func(_ context.Context, _ clientengine.CleanupOptions) (clientengine.CleanupResult, error) {
			cleanupEntered <- struct{}{}
			<-cleanupRelease
			return clientengine.CleanupResult{OK: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if srv.httpSrv.WriteTimeout != 120*time.Second {
		t.Fatalf("expected WriteTimeout=120s, got %v", srv.httpSrv.WriteTimeout)
	}
	srv.Start()
	defer srv.Close()

	client, csrfTok, _ := performHandshake(t, srv)
	postJSON := func(path string, body any) *http.Response {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, csrfTok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	// 1. Concurrent POST /api/autostart + /api/autostart and /api/environment/cleanup -> 409 Conflict.
	firstDone := make(chan int, 1)
	go func() {
		resp := postJSON("/api/autostart", autostartAPIRequest{Enabled: true})
		firstDone <- resp.StatusCode
		resp.Body.Close()
	}()
	select {
	case <-autoEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("first /api/autostart did not enter AutostartMgr")
	}

	respDup := postJSON("/api/autostart", autostartAPIRequest{Enabled: false})
	var conflictBody apiErrorResponse
	_ = json.NewDecoder(respDup.Body).Decode(&conflictBody)
	respDup.Body.Close()
	if respDup.StatusCode != http.StatusConflict || !strings.Contains(conflictBody.Error, "正在执行") {
		t.Fatalf("expected 409 Conflict on concurrent /api/autostart, got status=%d body=%+v", respDup.StatusCode, conflictBody)
	}

	respCleanConflict := postJSON("/api/environment/cleanup", cleanupAPIRequest{PurgeUserData: false})
	respCleanConflict.Body.Close()
	if respCleanConflict.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on /api/environment/cleanup while /api/autostart active, got %d", respCleanConflict.StatusCode)
	}

	close(autoRelease)
	if code := <-firstDone; code != http.StatusOK {
		t.Fatalf("first /api/autostart expected 200, got %d", code)
	}

	// 2. Reverse direction: cleanup holds envOpMu -> concurrent /api/autostart returns 409 Conflict.
	autoMgr.mu.Lock()
	autoMgr.enteredCh = nil
	autoMgr.releaseCh = nil
	autoMgr.mu.Unlock()
	cleanDone := make(chan int, 1)
	go func() {
		resp := postJSON("/api/environment/cleanup", cleanupAPIRequest{PurgeUserData: false})
		cleanDone <- resp.StatusCode
		resp.Body.Close()
	}()
	select {
	case <-cleanupEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup did not enter CleanupEnvFn")
	}
	respAutoConflict := postJSON("/api/autostart", autostartAPIRequest{Enabled: false})
	respAutoConflict.Body.Close()
	if respAutoConflict.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on /api/autostart while cleanup active, got %d", respAutoConflict.StatusCode)
	}
	close(cleanupRelease)
	if code := <-cleanDone; code != http.StatusOK {
		t.Fatalf("cleanup expected 200, got %d", code)
	}

	// 3. Negative and >65535 ports must be rejected with 400 on /api/connect.
	for _, badPort := range []int{-1, -100, 65536, 70000} {
		respConn := postJSON("/api/connect", connectAPIRequest{
			Username: "alice",
			Password: "Password!1234",
			Host:     "198.51.100.10",
			Port:     badPort,
		})
		respConn.Body.Close()
		if respConn.StatusCode != http.StatusBadRequest {
			t.Fatalf("/api/connect port=%d expected 400, got %d", badPort, respConn.StatusCode)
		}
	}
}

func TestPrepareAutostartConnectConditions(t *testing.T) {
	prof := makeBoundProfile(t)
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	rt := &stubRuntime{elevated: true}
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     rt,
		TempBaseDir: t.TempDir(),
	})

	if err := vault.Save(prof.ProfileHash, clientengine.VaultData{
		Username:         "zhangwei",
		Password:         "AutoPass!2026",
		RememberPassword: true,
		AutoLogin:        true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. AutostartMode=true + elevated + AutoLogin + saved password -> ready.
	req, ok := prepareAutostartConnect(DesktopOptions{Profile: prof, AutostartMode: true}, vault, eng)
	if !ok || req.Username != "zhangwei" || req.Password != "AutoPass!2026" || req.Mode != clientengine.TunnelModeDesktop {
		t.Fatalf("expected prepareAutostartConnect ready, got ok=%v req=%+v", ok, req)
	}

	// 2. AutostartMode=false -> false.
	if _, ok := prepareAutostartConnect(DesktopOptions{Profile: prof, AutostartMode: false}, vault, eng); ok {
		t.Fatalf("expected false when AutostartMode=false")
	}

	// 3. OpenEnvDrawer=true -> false.
	if _, ok := prepareAutostartConnect(DesktopOptions{Profile: prof, AutostartMode: true, OpenEnvDrawer: true}, vault, eng); ok {
		t.Fatalf("expected false when OpenEnvDrawer=true")
	}

	// 4. Non-elevated -> false.
	rt.elevated = false
	eng.InvalidateRuntimeCache()
	if _, ok := prepareAutostartConnect(DesktopOptions{Profile: prof, AutostartMode: true}, vault, eng); ok {
		t.Fatalf("expected false when not elevated")
	}
	rt.elevated = true
	eng.InvalidateRuntimeCache()

	// 5. AutoLogin=false -> false.
	_ = vault.Save(prof.ProfileHash, clientengine.VaultData{
		Username:         "zhangwei",
		Password:         "AutoPass!2026",
		RememberPassword: true,
		AutoLogin:        false,
	})
	if _, ok := prepareAutostartConnect(DesktopOptions{Profile: prof, AutostartMode: true}, vault, eng); ok {
		t.Fatalf("expected false when AutoLogin=false")
	}
}

func TestServerUIActivityStatePreservesMonotonicClockAndHostHiddenBootstrap(t *testing.T) {
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     &stubRuntime{elevated: true},
		TempBaseDir: t.TempDir(),
	})

	var hidden atomic.Bool
	hidden.Store(true)
	srv, err := NewServer(ServerOptions{
		Profile:        clientengine.LoadedProfile{Bound: false},
		Vault:          vault,
		Engine:         eng,
		AutostartMgr:   &stubAutostartMgr{},
		IsWindowHidden: hidden.Load,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	// 1. UIActivityState preserves Go monotonic clock readings across recordUIActivity & markUIClosing.
	srv.recordUIActivity()
	hasClient, lastAct, closingAt := srv.UIActivityState()
	if !hasClient || lastAct.IsZero() || !closingAt.IsZero() {
		t.Fatalf("unexpected initial UIActivityState: has=%v last=%v closing=%v", hasClient, lastAct, closingAt)
	}
	if !strings.Contains(lastAct.String(), " m=") {
		t.Fatalf("lastUIActivity MUST preserve Go monotonic clock reading, got %q", lastAct.String())
	}

	time.Sleep(5 * time.Millisecond)
	srv.markUIClosing()
	hasClient, lastAct2, closingAt2 := srv.UIActivityState()
	if !hasClient || lastAct2.IsZero() || closingAt2.IsZero() {
		t.Fatalf("expected closingAt populated: has=%v last=%v closing=%v", hasClient, lastAct2, closingAt2)
	}
	if !strings.Contains(closingAt2.String(), " m=") {
		t.Fatalf("uiClosingAt MUST preserve Go monotonic clock reading, got %q", closingAt2.String())
	}
	if !closingAt2.After(lastAct2) {
		t.Fatalf("expected monotonic ordering closingAt2 (%v) > lastAct2 (%v)", closingAt2, lastAct2)
	}

	time.Sleep(5 * time.Millisecond)
	srv.recordUIActivity()
	_, lastAct3, closingAt3 := srv.UIActivityState()
	if !closingAt3.IsZero() || !lastAct3.After(closingAt2) {
		t.Fatalf("expected recordUIActivity to clear closingAt and advance monotonically: last=%v closing=%v", lastAct3, closingAt3)
	}

	// 2. /api/bootstrap reflects live IsWindowHidden state so silent autostart & reloads stay consistent.
	client, csrfTok, _ := performHandshake(t, srv)
	getBoot := func() bootstrapResponse {
		req, _ := http.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/bootstrap", nil)
		req.Header.Set(csrfHeaderName, csrfTok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET /api/bootstrap: %v", err)
		}
		defer resp.Body.Close()
		var boot bootstrapResponse
		if err := json.NewDecoder(resp.Body).Decode(&boot); err != nil {
			t.Fatalf("decode bootstrap: %v", err)
		}
		return boot
	}

	bootHidden := getBoot()
	if bootHidden.HostHidden == nil || !*bootHidden.HostHidden {
		t.Fatalf("expected HostHidden=true in bootstrap while host window hidden, got %v", bootHidden.HostHidden)
	}
	hidden.Store(false)
	bootVisible := getBoot()
	if bootVisible.HostHidden == nil || *bootVisible.HostHidden {
		t.Fatalf("expected HostHidden=false in bootstrap once host window visible, got %v", bootVisible.HostHidden)
	}

	// 3. Embedded web/app.js exposes host visibility hook and unified isUIHidden() gating.
	rawJS, err := webAssets.ReadFile("web/app.js")
	if err != nil {
		t.Fatalf("read web/app.js: %v", err)
	}
	jsText := string(rawJS)
	for _, snippet := range []string{
		"let hostWindowVisible = true;",
		"window.__evpnSetHostVisible =",
		"function isUIHidden()",
		"function syncPollingForVisibility()",
		"window.__evpnInitialHidden",
	} {
		if !strings.Contains(jsText, snippet) {
			t.Fatalf("web/app.js missing expected host visibility snippet %q", snippet)
		}
	}
}

func TestClientUIVaultCorruptionDoesNotOverwriteOrBlockConnect(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	prof := makeBoundProfile(t)
	corruptRaw := []byte("{corrupt-vault-json-must-not-be-overwritten")
	vaultFile := filepath.Join(vaultDir, prof.ProfileHash+".json")
	if err := os.WriteFile(vaultFile, corruptRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	vault := clientengine.NewVaultStore(vaultDir)
	rt := &stubRuntime{elevated: false}
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     rt,
		TempBaseDir: t.TempDir(),
	})
	srv, err := NewServer(ServerOptions{
		Profile:      prof,
		Vault:        vault,
		Engine:       eng,
		AutostartMgr: &stubAutostartMgr{},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()

	client, csrfTok, _ := performHandshake(t, srv)
	postJSON := func(path string, body any) *http.Response {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, csrfTok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	// /api/gateway must fail closed (500) rather than overwriting an unreadable vault.
	gwResp := postJSON("/api/gateway", gatewayUpdateRequest{Host: "198.51.100.42", Port: 443})
	gwResp.Body.Close()
	if gwResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 from /api/gateway on unreadable vault, got %d", gwResp.StatusCode)
	}

	// /api/connect with explicit in-memory password must NOT overwrite the unreadable vault
	// and must NOT block on vault failure (proceeds to elevation check -> 403 ELEVATION_REQUIRED).
	connResp := postJSON("/api/connect", connectAPIRequest{
		Username:         "alice",
		Password:         "StrongPass!2026",
		RememberPassword: false,
	})
	connResp.Body.Close()
	if connResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected /api/connect to reach elevation gate (403) despite unreadable vault, got %d", connResp.StatusCode)
	}

	gotRaw, err := os.ReadFile(vaultFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotRaw) != string(corruptRaw) {
		t.Fatalf("unreadable vault file was overwritten! got=%q", string(gotRaw))
	}
}

func TestClientWebViewTokenInitScriptInvalidatesBootstrapAndAvoidsDiskStorage(t *testing.T) {
	vault := clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     &stubRuntime{elevated: true},
		TempBaseDir: t.TempDir(),
	})
	srv, err := NewServer(ServerOptions{
		Profile:      clientengine.LoadedProfile{Bound: false},
		Vault:        vault,
		Engine:       eng,
		AutostartMgr: &stubAutostartMgr{},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	launchURL := srv.LaunchURL()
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
	resp, err := client.Get(launchURL)
	if err != nil {
		t.Fatalf("GET launchURL: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("launchURL after WebViewTokenInitScript expected 403, got %d", resp.StatusCode)
	}

	// 3. Embedded frontend JS MUST keep session tokens strictly in page RAM on ALL platforms
	//    consume __evpnConsumeSessionToken on Windows WebView2, NEVER touch
	//    sessionStorage, localStorage, or document.cookie, and render a clear session-expired screen.
	rawJS, err := webAssets.ReadFile("web/app.js")
	if err != nil {
		t.Fatalf("read web/app.js: %v", err)
	}
	jsText := string(rawJS)
	if !strings.Contains(jsText, `typeof window.__evpnConsumeSessionToken === "function"`) {
		t.Fatalf("web/app.js must consume __evpnConsumeSessionToken")
	}
	for _, forbidden := range []string{"sessionStorage", "localStorage", "document.cookie"} {
		if strings.Contains(jsText, forbidden) {
			t.Fatalf("web/app.js must NOT persist or touch %q (pure RAM token invariant)", forbidden)
		}
	}
	if !strings.Contains(jsText, "renderClientSessionExpiredScreen") {
		t.Fatalf("web/app.js must render a clear session-expired notice on 401 or browser refresh")
	}
	if !strings.Contains(jsText, "dns_warning") || !strings.Contains(jsText, "dns-warning-banner") {
		t.Fatalf("web/app.js must surface explicit DNS degradation warning banner when snap.dns_warning is set")
	}
	rawHTML, err := webAssets.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read web/index.html: %v", err)
	}
	if !strings.Contains(string(rawHTML), `id="dns-warning-banner"`) {
		t.Fatalf("web/index.html missing #dns-warning-banner element")
	}
}

func TestClientUIGatewayPasswordBindingAndBootstrapTTL(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	vault := clientengine.NewVaultStore(vaultDir)
	prof := makeBoundProfile(t)
	if err := vault.Save(prof.ProfileHash, clientengine.VaultData{
		Username:         "alice",
		Password:         "BoundGatewayPass!2026",
		RememberPassword: true,
		AutoLogin:        true,
	}); err != nil {
		t.Fatal(err)
	}

	eng := clientengine.NewSessionEngine(clientengine.EngineOptions{
		Runtime:     &stubRuntime{elevated: true},
		TempBaseDir: t.TempDir(),
	})
	srv, err := NewServer(ServerOptions{
		Profile:      prof,
		Vault:        vault,
		Engine:       eng,
		AutostartMgr: &stubAutostartMgr{},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()

	// 1. Expired bootstrap token (> bootstrapTTL) MUST return 403, and ReissueBootstrapURL mints a fresh one.
	expiredURL := srv.LaunchURL()
	srv.bootstrapMu.Lock()
	srv.bootstrapIssuedAt = time.Now().Add(-(srv.bootstrapTTL + time.Minute))
	srv.bootstrapMu.Unlock()

	noRedir := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	respExp, err := noRedir.Get(expiredURL)
	if err != nil {
		t.Fatal(err)
	}
	respExp.Body.Close()
	if respExp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired client bootstrap URL expected 403, got %d", respExp.StatusCode)
	}
	freshURL, err := srv.ReissueBootstrapURL()
	if err != nil || freshURL == expiredURL {
		t.Fatalf("ReissueBootstrapURL failed: url=%q err=%v", freshURL, err)
	}
	respFresh, err := noRedir.Get(freshURL)
	if err != nil {
		t.Fatal(err)
	}
	respFresh.Body.Close()
	if respFresh.StatusCode != http.StatusSeeOther {
		t.Fatalf("reissued client bootstrap URL expected 303, got %d", respFresh.StatusCode)
	}
	csrfTok := strings.TrimPrefix(respFresh.Header.Get("Location"), "/#session=")
	postJSON := func(path string, body any) *http.Response {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, csrfTok)
		resp, err := noRedir.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	// 2. Attempting use_saved_password=true with an altered gateway host MUST return 400.
	respMismatch := postJSON("/api/connect", connectAPIRequest{
		Host:             "198.51.100.99",
		Port:             prof.Profile.Port,
		Username:         "alice",
		UseSavedPassword: true,
	})
	respMismatch.Body.Close()
	if respMismatch.StatusCode != http.StatusBadRequest {
		t.Fatalf("use_saved_password with altered gateway expected 400, got %d", respMismatch.StatusCode)
	}

	// 3. Changing target gateway via /api/gateway MUST clear saved password and auto-login.
	respGW := postJSON("/api/gateway", gatewayUpdateRequest{
		Host: "198.51.100.99",
		Port: 443,
	})
	respGW.Body.Close()
	if respGW.StatusCode != http.StatusOK {
		t.Fatalf("/api/gateway expected 200, got %d", respGW.StatusCode)
	}
	afterVault, err := vault.Load(prof.ProfileHash)
	if err != nil {
		t.Fatal(err)
	}
	if afterVault.Password != "" || afterVault.RememberPassword || afterVault.AutoLogin {
		t.Fatalf("changing gateway must clear saved password/auto-login, got %+v", afterVault)
	}
}
