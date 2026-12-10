package main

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
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ovpn-manager/internal/clientengine"
	"ovpn-manager/internal/clientui"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

type fakeServiceMgr struct {
	installedOpts *clientengine.ServiceInstallOptions
	lastAction    string
	status        clientengine.ServiceStatusInfo
}

func (f *fakeServiceMgr) ServiceName(profile clientengine.LoadedProfile) string {
	return version.WindowsClientServicePrefix + clientengine.ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
}
func (f *fakeServiceMgr) Install(_ context.Context, opts clientengine.ServiceInstallOptions) error {
	cp := opts
	f.installedOpts = &cp
	f.lastAction = "install"
	return nil
}
func (f *fakeServiceMgr) Uninstall(_ context.Context, _ clientengine.LoadedProfile) error {
	f.lastAction = "uninstall"
	return nil
}
func (f *fakeServiceMgr) Start(_ context.Context, _ clientengine.LoadedProfile) error {
	f.lastAction = "start"
	return nil
}
func (f *fakeServiceMgr) Stop(_ context.Context, _ clientengine.LoadedProfile) error {
	f.lastAction = "stop"
	return nil
}
func (f *fakeServiceMgr) Restart(_ context.Context, _ clientengine.LoadedProfile) error {
	f.lastAction = "restart"
	return nil
}
func (f *fakeServiceMgr) Status(_ context.Context, profile clientengine.LoadedProfile) (clientengine.ServiceStatusInfo, error) {
	if f.status.ServiceName != "" {
		return f.status, nil
	}
	return clientengine.ServiceStatusInfo{
		Installed:   false,
		State:       domain.ServiceNotInstalled,
		ServiceName: f.ServiceName(profile),
	}, nil
}
func (f *fakeServiceMgr) Run(_ context.Context, _ clientengine.LoadedProfile, _ *clientengine.SessionEngine, _ func(string)) error {
	f.lastAction = "run"
	return nil
}

type fakeAutostartMgr struct {
	enabled bool
	ops     []string
}

func (f *fakeAutostartMgr) EntryName(profile clientengine.LoadedProfile) string {
	return version.WindowsAutostartTaskPrefix + clientengine.ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
}
func (f *fakeAutostartMgr) Enable(_ context.Context, _ clientengine.AutostartEnableOptions) error {
	f.ops = append(f.ops, "enable")
	f.enabled = true
	return nil
}
func (f *fakeAutostartMgr) Disable(_ context.Context, _ clientengine.LoadedProfile) error {
	f.ops = append(f.ops, "disable")
	f.enabled = false
	return nil
}
func (f *fakeAutostartMgr) Status(_ context.Context, profile clientengine.LoadedProfile) (clientengine.AutostartStatusInfo, error) {
	return clientengine.AutostartStatusInfo{
		Enabled: f.enabled,
		Name:    f.EntryName(profile),
	}, nil
}

func makeBoundExeFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CLI-Test-CA"},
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
		ProfileName: "corp-hq",
		ServerHost:  "vpn.corp.example.com",
		Port:        1194,
		Proto:       domain.ProtoUDP,
		CACertPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		TLSKeyPEM: "-----BEGIN OpenVPN Static key V1-----\n" +
			strings.Repeat("0123456789abcdef0123456789abcdef\n", 16) +
			"-----END OpenVPN Static key V1-----",
	}
	exeBytes, err := domain.AppendOverlayToExecutable([]byte("FAKE-EXE"), prof)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), version.ClientBinaryName+".exe")
	if err := os.WriteFile(p, exeBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCLIVersionVerifyStatusAndServiceSubcommands(t *testing.T) {
	boundExe := makeBoundExeFile(t)
	unboundExe := filepath.Join(t.TempDir(), "unbound.exe")
	if err := os.WriteFile(unboundExe, []byte("BARE-STUB"), 0o755); err != nil {
		t.Fatal(err)
	}

	fakeMgr := &fakeServiceMgr{}
	desktopCalled := false
	deps := cliDeps{
		exePathFn:       func() (string, error) { return boundExe, nil },
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(t.TempDir()) },
		newEngineFn: func() *clientengine.SessionEngine {
			return clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()})
		},
		newServiceMgrFn:   func() clientengine.ServiceManager { return fakeMgr },
		newAutostartMgrFn: func() clientengine.AutostartManager { return &fakeAutostartMgr{} },
		runDesktopFn: func(_ clientui.DesktopOptions) error {
			desktopCalled = true
			return nil
		},
	}

	// 1. version & --version
	for _, arg := range []string{"version", "--version"} {
		var out, errBuf bytes.Buffer
		code := runCLI([]string{arg}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 0 || strings.TrimSpace(out.String()) != version.Version {
			t.Fatalf("%s failed: code=%d out=%q err=%q", arg, code, out.String(), errBuf.String())
		}
	}

	// 2. verify-profile & --verify-profile on bound exe
	for _, arg := range []string{"verify-profile", "--verify-profile"} {
		var out, errBuf bytes.Buffer
		code := runCLI([]string{arg}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 0 || strings.TrimSpace(out.String()) != "PROFILE OK" {
			t.Fatalf("%s failed: code=%d out=%q err=%q", arg, code, out.String(), errBuf.String())
		}
	}

	// 3. verify-profile on unbound exe fails with exit code 1
	unboundDeps := deps
	unboundDeps.exePathFn = func() (string, error) { return unboundExe, nil }
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"--verify-profile"}, &out, &errBuf, strings.NewReader(""), unboundDeps)
		if code != 1 {
			t.Fatalf("expected exit 1 for unbound verify-profile, got %d", code)
		}
	}

	// 4. status --json returns valid JSON with bound profile
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"status", "--json"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 0 {
			t.Fatalf("status --json failed: code=%d err=%s", code, errBuf.String())
		}
		var parsed map[string]any
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("status --json invalid JSON: %v", err)
		}
		if parsed["version"] != version.Version {
			t.Fatalf("unexpected status version: %v", parsed["version"])
		}
	}

	// 5. service install --user + --pass-stdin + --host + --port
	{
		var out, errBuf bytes.Buffer
		code := runCLI(
			[]string{"service", "install", "--user", "node01", "--pass-stdin", "--host", "198.51.100.12", "--port", "443"},
			&out, &errBuf, strings.NewReader("NodeSecret#42\n"), deps,
		)
		if code != 0 {
			t.Fatalf("service install failed: code=%d err=%s", code, errBuf.String())
		}
		if fakeMgr.installedOpts == nil || fakeMgr.installedOpts.Username != "node01" || fakeMgr.installedOpts.Password != "NodeSecret#42" || fakeMgr.installedOpts.OverrideHost != "198.51.100.12" || fakeMgr.installedOpts.OverridePort != 443 {
			t.Fatalf("unexpected service install opts: %+v", fakeMgr.installedOpts)
		}
	}

	// 6. Default no-arg and --wait-exit-pid launch desktop GUI
	{
		var capturedWaitPID int
		waitDeps := deps
		waitDeps.runDesktopFn = func(opts clientui.DesktopOptions) error {
			desktopCalled = true
			capturedWaitPID = opts.WaitExitPID
			return nil
		}
		var out, errBuf bytes.Buffer
		code := runCLI(nil, &out, &errBuf, strings.NewReader(""), waitDeps)
		if code != 0 || !desktopCalled || capturedWaitPID != 0 {
			t.Fatalf("expected default no-arg to invoke RunDesktop, code=%d called=%v waitPID=%d", code, desktopCalled, capturedWaitPID)
		}

		desktopCalled = false
		code = runCLI([]string{"--wait-exit-pid", "4321"}, &out, &errBuf, strings.NewReader(""), waitDeps)
		if code != 0 || !desktopCalled || capturedWaitPID != 4321 {
			t.Fatalf("expected --wait-exit-pid to forward PID 4321, code=%d called=%v waitPID=%d", code, desktopCalled, capturedWaitPID)
		}
	}

	// 7. Unknown top-level subcommand must return exit code 2 and NOT launch desktop GUI.
	{
		desktopCalled = false
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"foobar"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 2 || desktopCalled {
			t.Fatalf("expected exit 2 without launching desktop for unknown subcmd, code=%d called=%v err=%q", code, desktopCalled, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "未知子命令") {
			t.Fatalf("expected unknown subcommand message in stderr, got %q", errBuf.String())
		}
	}

	// 8. Unknown service subcommand returns exit 2 without internal 'run' or '--port' example.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"service", "bogus"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 2 {
			t.Fatalf("expected exit 2 for unknown service subcmd, got %d", code)
		}
		errMsg := errBuf.String()
		if !strings.Contains(errMsg, "install|start|stop|restart|status|uninstall") ||
			strings.Contains(errMsg, "|run") ||
			strings.Contains(errMsg, "--port") {
			t.Fatalf("unexpected service unknown subcmd error message: %q", errMsg)
		}
	}
}

func makeBoundExeWithHost(t *testing.T, serverHost string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "CLI-NoHost-CA"},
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
		ProfileName: "corp-flex",
		ServerHost:  serverHost,
		Port:        1194,
		Proto:       domain.ProtoUDP,
		CACertPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		TLSKeyPEM: "-----BEGIN OpenVPN Static key V1-----\n" +
			strings.Repeat("0123456789abcdef0123456789abcdef\n", 16) +
			"-----END OpenVPN Static key V1-----",
	}
	exeBytes, err := domain.AppendOverlayToExecutable([]byte("\x7fELF-STUB"), prof)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), version.ClientBinaryName+"-flex")
	if err := os.WriteFile(p, exeBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCLIEmptyDefaultGatewayHostBehavior(t *testing.T) {
	noHostExe := makeBoundExeWithHost(t, "")
	fakeMgr := &fakeServiceMgr{}
	vaultDir := t.TempDir()
	deps := cliDeps{
		exePathFn:       func() (string, error) { return noHostExe, nil },
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(vaultDir) },
		newEngineFn: func() *clientengine.SessionEngine {
			return clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()})
		},
		newServiceMgrFn:   func() clientengine.ServiceManager { return fakeMgr },
		newAutostartMgrFn: func() clientengine.AutostartManager { return &fakeAutostartMgr{} },
		runDesktopFn:      func(_ clientui.DesktopOptions) error { return nil },
	}

	// 1. verify-profile passes with PROFILE OK even when ServerHost is empty.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"--verify-profile"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 0 || strings.TrimSpace(out.String()) != "PROFILE OK" {
			t.Fatalf("verify-profile on empty-host binary failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	}

	// 2. status prints 未预置（连接时指定）.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"status"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 0 || !strings.Contains(out.String(), "未预置（连接时指定）") {
			t.Fatalf("status on empty-host binary unexpected: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	}

	// 3. connect without --host exits 1 with clear --host hint.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"connect", "--user", "alice", "--pass", "StrongPass!123"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 1 || !strings.Contains(errBuf.String(), "--host") {
			t.Fatalf("connect without --host expected exit 1 with --host hint, got code=%d err=%q", code, errBuf.String())
		}
	}

	// 4. service install without --host exits 1 with clear --host hint.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"service", "install", "--user", "node01", "--pass", "NodePass!123"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 1 || !strings.Contains(errBuf.String(), "--host") {
			t.Fatalf("service install without --host expected exit 1 with --host hint, got code=%d err=%q", code, errBuf.String())
		}
	}

	// 5. service install WITH --host succeeds.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"service", "install", "--user", "node01", "--pass-stdin", "--host", "198.51.100.77"}, &out, &errBuf, strings.NewReader("NodePass!123\n"), deps)
		if code != 0 || fakeMgr.installedOpts == nil || fakeMgr.installedOpts.OverrideHost != "198.51.100.77" {
			t.Fatalf("service install with --host failed: code=%d err=%q opts=%+v", code, errBuf.String(), fakeMgr.installedOpts)
		}
	}

	// 6. status on preset-host binary with saved gateway prints effective gateway and embedded default neutrally.
	{
		presetExe := makeBoundExeWithHost(t, "vpn.corp.example.com")
		loaded, err := clientengine.LoadProfileFromPath(presetExe)
		if err != nil {
			t.Fatal(err)
		}
		ovVaultDir := t.TempDir()
		store := clientengine.NewVaultStore(ovVaultDir)
		if err := store.Save(loaded.ProfileHash, clientengine.VaultData{
			OverrideHost: "198.51.100.88",
			OverridePort: 443,
		}); err != nil {
			t.Fatal(err)
		}
		ovDeps := deps
		ovDeps.exePathFn = func() (string, error) { return presetExe, nil }
		ovDeps.newVaultFn = func() *clientengine.VaultStore { return clientengine.NewVaultStore(ovVaultDir) }
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"status"}, &out, &errBuf, strings.NewReader(""), ovDeps)
		if code != 0 || !strings.Contains(out.String(), "接入网关: 198.51.100.88:443") || !strings.Contains(out.String(), "内嵌默认: vpn.corp.example.com:1194") {
			t.Fatalf("status with preset host + saved gateway unexpected: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	}
}

func TestCLIUninstallSubcommandAndOpenEnvFlag(t *testing.T) {
	boundExe := makeBoundExeFile(t)
	var gotOpts clientengine.CleanupOptions
	var returnErr error
	var returnDriverKept string
	var gotDesktopOpts clientui.DesktopOptions

	deps := cliDeps{
		exePathFn:       func() (string, error) { return boundExe, nil },
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(t.TempDir()) },
		newEngineFn: func() *clientengine.SessionEngine {
			return clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()})
		},
		newServiceMgrFn: func() clientengine.ServiceManager { return &fakeServiceMgr{} },
		cleanupEnvFn: func(_ context.Context, opts clientengine.CleanupOptions) (clientengine.CleanupResult, error) {
			gotOpts = opts
			if returnErr != nil {
				return clientengine.CleanupResult{}, returnErr
			}
			return clientengine.CleanupResult{
				OK:               true,
				Steps:            []string{"已移除虚拟加密网卡 (" + version.WindowsClientAdapterName + ")", "已卸载 ovpn-dco 内核驱动"},
				DriverKeptReason: returnDriverKept,
				FinalNotice:      clientengine.FinalCleanupNotice,
			}, nil
		},
		runDesktopFn: func(opts clientui.DesktopOptions) error {
			gotDesktopOpts = opts
			return nil
		},
	}

	// 1. --help lists uninstall, autostart, vault and contains zero forbidden wording.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"--help"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 0 || !strings.Contains(out.String(), version.ClientBinaryName+" uninstall") || !strings.Contains(out.String(), version.ClientBinaryName+" autostart") {
			t.Fatalf("help missing uninstall/autostart: code=%d out=%q", code, out.String())
		}
		if strings.Contains(out.String(), "\u7eff\u8272") {
			t.Fatalf("help output must not contain forbidden wording: %q", out.String())
		}
	}

	// 2. Unified complete uninstall always sets PurgeUserData=true and prints concise one-line output.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"uninstall"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 0 || !gotOpts.PurgeUserData {
			t.Fatalf("uninstall failed: code=%d purge=%v err=%q", code, gotOpts.PurgeUserData, errBuf.String())
		}
		if strings.TrimSpace(out.String()) != "已卸载并清理全部本机数据。" {
			t.Fatalf("expected concise one-line uninstall output, got: %q", out.String())
		}
	}

	// 2b. When shared driver is kept, prints one concise hint line.
	{
		returnDriverKept = "检测到本机存在服务端，已安全保留共享内核驱动 ovpn-dco"
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"uninstall"}, &out, &errBuf, strings.NewReader(""), deps)
		returnDriverKept = ""
		if code != 0 || !strings.Contains(out.String(), "已卸载并清理全部本机数据。") || !strings.Contains(out.String(), "已安全保留共享内核驱动 ovpn-dco") {
			t.Fatalf("unexpected uninstall output with DriverKeptReason: code=%d out=%q", code, out.String())
		}
	}

	// 3. Unknown flags on uninstall (e.g., --purge) are rejected with exit code 2.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"uninstall", "--purge"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 2 {
			t.Fatalf("expected exit 2 for unknown uninstall flag, got code=%d err=%q", code, errBuf.String())
		}
	}

	// 4. uninstall elevation required returns exit code 1 with clear message
	{
		returnErr = clientengine.ErrElevationRequired
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"uninstall"}, &out, &errBuf, strings.NewReader(""), deps)
		returnErr = nil
		if code != 1 || !strings.Contains(errBuf.String(), "管理员") {
			t.Fatalf("expected exit 1 with admin hint, got code=%d err=%q", code, errBuf.String())
		}
	}

	// 5. --open-env forwards OpenEnvDrawer=true to RunDesktop
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"--open-env"}, &out, &errBuf, strings.NewReader(""), deps)
		if code != 0 || !gotDesktopOpts.OpenEnvDrawer {
			t.Fatalf("expected --open-env forwarded to RunDesktop, code=%d opts=%+v", code, gotDesktopOpts)
		}
	}
}

func TestCLIEnvGatewayAndVaultClearSubcommands(t *testing.T) {
	boundExe := makeBoundExeFile(t)
	loaded, err := clientengine.LoadProfileFromPath(boundExe)
	if err != nil {
		t.Fatal(err)
	}
	vaultDir := t.TempDir()
	store := clientengine.NewVaultStore(vaultDir)
	if err := store.Save(loaded.ProfileHash, clientengine.VaultData{
		RememberPassword: true,
		AutoLogin:        true,
		Username:         "alice",
		Password:         "SavedSecret!2026",
	}); err != nil {
		t.Fatal(err)
	}

	fakeAuto := &fakeAutostartMgr{}
	deps := cliDeps{
		exePathFn:       func() (string, error) { return boundExe, nil },
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(vaultDir) },
		newEngineFn: func() *clientengine.SessionEngine {
			return clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()})
		},
		newServiceMgrFn:   func() clientengine.ServiceManager { return &fakeServiceMgr{} },
		newAutostartMgrFn: func() clientengine.AutostartManager { return fakeAuto },
		inspectEnvFn: func(_ context.Context, _ clientengine.LoadedProfile, _ *clientengine.VaultStore) clientengine.EnvironmentFootprint {
			return clientengine.EnvironmentFootprint{
				OS:               "windows",
				IsElevated:       true,
				AutostartStatus:  clientengine.EnvStatusClean,
				AutostartSummary: "未开启",
				AdapterStatus:    clientengine.EnvStatusInstalled,
				AdapterSummary:   "已安装虚拟网卡 (" + version.WindowsClientAdapterName + ")",
				DriverStatus:     clientengine.EnvStatusInstalled,
				DriverSummary:    "已注册内核加速驱动 (ovpn-dco)",
				VaultStatus:      clientengine.EnvStatusInstalled,
				VaultSummary:     "已保存登录账号与密码",
			}
		},
	}

	// 0. autostart enable / status --json / disable + vault show --json
	{
		var out, errBuf bytes.Buffer
		if code := runCLI([]string{"autostart", "enable"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 || !fakeAuto.enabled {
			t.Fatalf("autostart enable failed: code=%d err=%q", code, errBuf.String())
		}
		out.Reset()
		if code := runCLI([]string{"autostart", "status", "--json"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 || !strings.Contains(out.String(), `"enabled": true`) {
			t.Fatalf("autostart status --json failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
		out.Reset()
		if code := runCLI([]string{"autostart", "disable"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 || fakeAuto.enabled {
			t.Fatalf("autostart disable failed: code=%d err=%q", code, errBuf.String())
		}
		out.Reset()
		if code := runCLI([]string{"vault", "show", "--json"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 || !strings.Contains(out.String(), `"auto_login": true`) {
			t.Fatalf("vault show --json failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	}

	// 1. env & env --json (verify GUI-aligned order: 开机自启 -> 网卡驱动 -> 虚拟网卡 -> 本机记录)
	{
		var out, errBuf bytes.Buffer
		if code := runCLI([]string{"env"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 || !strings.Contains(out.String(), version.WindowsClientAdapterName) || !strings.Contains(out.String(), "ovpn-dco") {
			t.Fatalf("env plain failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
		envText := out.String()
		idxAuto := strings.Index(envText, "1. 开机自启")
		idxDriver := strings.Index(envText, "2. 网卡驱动")
		idxAdapter := strings.Index(envText, "3. 虚拟网卡")
		idxVault := strings.Index(envText, "4. 本机记录")
		if idxAuto < 0 || idxDriver <= idxAuto || idxAdapter <= idxDriver || idxVault <= idxAdapter {
			t.Fatalf("env output order does not match GUI (开机自启 -> 网卡驱动 -> 虚拟网卡 -> 本机记录): %q", envText)
		}
		out.Reset()
		errBuf.Reset()
		if code := runCLI([]string{"env", "--json"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 {
			t.Fatalf("env --json failed: code=%d err=%q", code, errBuf.String())
		}
		var fp clientengine.EnvironmentFootprint
		if err := json.Unmarshal(out.Bytes(), &fp); err != nil || fp.AdapterStatus != clientengine.EnvStatusInstalled {
			t.Fatalf("env --json invalid: %v out=%s", err, out.String())
		}
	}

	// 2. gateway show / set / reset
	{
		var out, errBuf bytes.Buffer
		if code := runCLI([]string{"gateway", "set", "--host", "198.51.100.25", "--port", "443"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 {
			t.Fatalf("gateway set failed: code=%d err=%q", code, errBuf.String())
		}
		out.Reset()
		if code := runCLI([]string{"gateway", "show", "--json"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 || !strings.Contains(out.String(), `"effective_host": "198.51.100.25"`) || !strings.Contains(out.String(), `"overridden": true`) {
			t.Fatalf("gateway show --json failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}

		// 3. vault clear clears credentials ONLY while preserving custom gateway override.
		out.Reset()
		if code := runCLI([]string{"vault", "clear"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 {
			t.Fatalf("vault clear failed: code=%d err=%q", code, errBuf.String())
		}
		afterCredClear, err := store.Load(loaded.ProfileHash)
		if err != nil {
			t.Fatal(err)
		}
		if afterCredClear.Username != "" || afterCredClear.Password != "" || afterCredClear.OverrideHost != "198.51.100.25" || afterCredClear.OverridePort != 443 {
			t.Fatalf("vault clear should remove creds and preserve gateway override, got %+v", afterCredClear)
		}

		// 4. gateway reset restores default gateway.
		out.Reset()
		if code := runCLI([]string{"gateway", "reset"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 {
			t.Fatalf("gateway reset failed: code=%d err=%q", code, errBuf.String())
		}
		afterReset, _ := store.Load(loaded.ProfileHash)
		if afterReset.OverrideHost != "" || afterReset.OverridePort != 0 {
			t.Fatalf("expected gateway override cleared after reset, got %+v", afterReset)
		}

		// 5. vault clear --all wipes everything.
		_ = store.Save(loaded.ProfileHash, clientengine.VaultData{
			Username:     "bob",
			OverrideHost: "203.0.113.9",
			OverridePort: 1195,
		})
		out.Reset()
		if code := runCLI([]string{"vault", "clear", "--all"}, &out, &errBuf, strings.NewReader(""), deps); code != 0 {
			t.Fatalf("vault clear --all failed: code=%d err=%q", code, errBuf.String())
		}
		afterAll, _ := store.Load(loaded.ProfileHash)
		if !afterAll.IsEmpty() {
			t.Fatalf("expected completely empty vault after vault clear --all, got %+v", afterAll)
		}
	}

	// 6. gateway reset on empty-default-host binary must return exit 1.
	{
		noHostExe := makeBoundExeWithHost(t, "")
		noHostDeps := deps
		noHostDeps.exePathFn = func() (string, error) { return noHostExe, nil }
		var out, errBuf bytes.Buffer
		if code := runCLI([]string{"gateway", "reset"}, &out, &errBuf, strings.NewReader(""), noHostDeps); code != 1 {
			t.Fatalf("expected exit 1 for gateway reset on empty-default-host binary, got %d", code)
		}
	}
}

func TestClientCLIStrictPortValidationAndHelpFlags(t *testing.T) {
	boundExe := makeBoundExeFile(t)
	fakeMgr := &fakeServiceMgr{}
	deps := cliDeps{
		exePathFn:       func() (string, error) { return boundExe, nil },
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(t.TempDir()) },
		newEngineFn: func() *clientengine.SessionEngine {
			return clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()})
		},
		newServiceMgrFn:   func() clientengine.ServiceManager { return fakeMgr },
		newAutostartMgrFn: func() clientengine.AutostartManager { return &fakeAutostartMgr{} },
		runDesktopFn:      func(_ clientui.DesktopOptions) error { return nil },
	}

	// --help includes connect [--pass P] [--pass-stdin] and gateway show [--json].
	var helpOut, helpErr bytes.Buffer
	if code := runCLI([]string{"--help"}, &helpOut, &helpErr, strings.NewReader(""), deps); code != 0 {
		t.Fatalf("--help failed: code=%d", code)
	}
	if !strings.Contains(helpOut.String(), "[--pass P] [--pass-stdin]") || !strings.Contains(helpOut.String(), "show [--json]") {
		t.Fatalf("--help missing documented flags:\n%s", helpOut.String())
	}

	// connect and service install must reject explicit invalid --port <= 0 or > 65535.
	for _, badPort := range []string{"-1", "0", "70000"} {
		var out, errBuf bytes.Buffer
		if code := runCLI([]string{"connect", "--port", badPort, "--user", "alice", "--pass", "Secret!123456"}, &out, &errBuf, strings.NewReader(""), deps); code != 1 {
			t.Fatalf("connect --port %s expected exit 1, got %d (err=%q)", badPort, code, errBuf.String())
		}
		out.Reset()
		errBuf.Reset()
		if code := runCLI([]string{"service", "install", "--user", "node01", "--pass", "Secret!123456", "--port", badPort}, &out, &errBuf, strings.NewReader(""), deps); code != 1 {
			t.Fatalf("service install --port %s expected exit 1, got %d (err=%q)", badPort, code, errBuf.String())
		}
	}
}

func TestWindowsClientGUIAutoElevateFlow(t *testing.T) {
	boundExe := makeBoundExeFile(t)

	// Verify defaultDeps wires all auto-elevation hooks cleanly.
	def := defaultDeps()
	if def.shouldAutoElevateFn == nil || def.isElevatedFn == nil || def.activateExistingFn == nil || def.elevateSelfFn == nil || def.showGUIErrorFn == nil {
		t.Fatal("defaultDeps() missing auto-elevation hooks")
	}

	runCase := func(args []string, elevated, existing bool, elevateErr error) (rc int, desktopCalled, activated, errShown bool, elevateCalls int, elevateArgs []string) {
		var out, errBuf bytes.Buffer
		deps := cliDeps{
			exePathFn:       func() (string, error) { return boundExe, nil },
			loadProfileFn:   clientengine.LoadProfileFromPath,
			verifyProfileFn: clientengine.VerifyProfileFromPath,
			newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(t.TempDir()) },
			newEngineFn: func() *clientengine.SessionEngine {
				return clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()})
			},
			shouldAutoElevateFn: func() bool { return true },
			isElevatedFn:        func() bool { return elevated },
			activateExistingFn: func(_ clientengine.LoadedProfile) bool {
				activated = true
				return existing
			},
			elevateSelfFn: func(extraArgs []string) error {
				elevateCalls++
				elevateArgs = append([]string(nil), extraArgs...)
				return elevateErr
			},
			showGUIErrorFn: func(_, _ string) { errShown = true },
			runDesktopFn: func(_ clientui.DesktopOptions) error {
				desktopCalled = true
				return nil
			},
		}
		rc = runCLI(args, &out, &errBuf, strings.NewReader(""), deps)
		return
	}

	// 1. Already elevated -> opens desktop GUI directly without probing or elevating.
	if rc, desk, act, errBox, el, _ := runCase(nil, true, false, nil); rc != 0 || !desk || act || errBox || el != 0 {
		t.Fatalf("elevated launch failed: rc=%d desk=%v act=%v errBox=%v el=%d", rc, desk, act, errBox, el)
	}
	// 2. Non-elevated with existing instance running -> wakes tray window and exits 0 with ZERO UAC!
	if rc, desk, act, errBox, el, _ := runCase(nil, false, true, nil); rc != 0 || desk || !act || errBox || el != 0 {
		t.Fatalf("existing instance wake must bypass UAC: rc=%d desk=%v act=%v errBox=%v el=%d", rc, desk, act, errBox, el)
	}
	// 3. Non-elevated with no running instance -> triggers UAC (forwarding --open-env) and exits 0.
	if rc, desk, act, errBox, el, elArgs := runCase([]string{"--open-env"}, false, false, nil); rc != 0 || desk || !act || errBox || el != 1 || len(elArgs) != 1 || elArgs[0] != "--open-env" {
		t.Fatalf("non-elevated UAC success failed: rc=%d desk=%v act=%v errBox=%v el=%d args=%v", rc, desk, act, errBox, el, elArgs)
	}
	// 4. User cancels UAC (ERROR_CANCELLED / ErrElevationCanceled) -> silent exit 0 without error box or window.
	if rc, desk, act, errBox, el, _ := runCase(nil, false, false, fmt.Errorf("%w", clientengine.ErrElevationCanceled)); rc != 0 || desk || !act || errBox || el != 1 {
		t.Fatalf("UAC cancel must exit 0 silently: rc=%d desk=%v act=%v errBox=%v el=%d", rc, desk, act, errBox, el)
	}
	// 5. Non-cancel elevation failure -> shows error box and returns 1.
	if rc, desk, act, errBox, el, _ := runCase(nil, false, false, errors.New("shell error")); rc != 1 || desk || !act || !errBox || el != 1 {
		t.Fatalf("UAC fatal error must show box and exit 1: rc=%d desk=%v act=%v errBox=%v el=%d", rc, desk, act, errBox, el)
	}
}

func TestServiceInstallIgnoresPersonalVaultGatewayOverride(t *testing.T) {
	noHostExe := makeBoundExeWithHost(t, "")
	presetExe := makeBoundExeWithHost(t, "vpn.corp.example.com")
	vaultDir := t.TempDir()
	store := clientengine.NewVaultStore(vaultDir)
	fakeMgr := &fakeServiceMgr{}

	deps := cliDeps{
		exePathFn:       func() (string, error) { return noHostExe, nil },
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn:      func() *clientengine.VaultStore { return store },
		newEngineFn: func() *clientengine.SessionEngine {
			return clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()})
		},
		newServiceMgrFn:   func() clientengine.ServiceManager { return fakeMgr },
		newAutostartMgrFn: func() clientengine.AutostartManager { return &fakeAutostartMgr{} },
		runDesktopFn:      func(_ clientui.DesktopOptions) error { return nil },
	}

	// 1. Save a personal gateway override via `gateway set` on the empty-host binary.
	var out, errBuf bytes.Buffer
	if rc := runCLI([]string{"gateway", "set", "--host", "198.51.100.42", "--port", "12345"}, &out, &errBuf, strings.NewReader(""), deps); rc != 0 {
		t.Fatalf("gateway set failed: rc=%d err=%q", rc, errBuf.String())
	}

	// 2. `service install` without --host MUST NEVER inherit personal Vault OverrideHost/OverridePort!
	out.Reset()
	errBuf.Reset()
	if rc := runCLI([]string{"service", "install", "--user", "node01", "--pass", "StrongPass!2026"}, &out, &errBuf, strings.NewReader(""), deps); rc != 1 {
		t.Fatalf("SECURITY VIOLATION: service install without --host must NOT inherit personal Vault override, got rc=%d opts=%+v", rc, fakeMgr.installedOpts)
	}
	if fakeMgr.installedOpts != nil {
		t.Fatalf("expected mgr.Install not called when default host absent and --host omitted, got %+v", fakeMgr.installedOpts)
	}

	// 3. On a preset-host binary with a personal Vault override saved, `service install` without --host/--port
	//    MUST ignore the personal Vault override and pass empty OverrideHost/OverridePort (using signed embedded profile).
	presetDeps := deps
	presetDeps.exePathFn = func() (string, error) { return presetExe, nil }
	out.Reset()
	errBuf.Reset()
	if rc := runCLI([]string{"gateway", "set", "--host", "198.51.100.99", "--port", "5555"}, &out, &errBuf, strings.NewReader(""), presetDeps); rc != 0 {
		t.Fatalf("gateway set on preset binary failed: rc=%d err=%q", rc, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := runCLI([]string{"service", "install", "--user", "node01", "--pass", "StrongPass!2026"}, &out, &errBuf, strings.NewReader(""), presetDeps); rc != 0 {
		t.Fatalf("service install on preset binary failed: rc=%d err=%q", rc, errBuf.String())
	}
	if fakeMgr.installedOpts == nil || fakeMgr.installedOpts.OverrideHost != "" || fakeMgr.installedOpts.OverridePort != 0 {
		t.Fatalf("SECURITY VIOLATION: service install must ignore personal Vault override on preset binary, got %+v", fakeMgr.installedOpts)
	}

	// 4. Explicit CLI --host / --port work cleanly.
	out.Reset()
	errBuf.Reset()
	if rc := runCLI([]string{"service", "install", "--user", "node01", "--pass", "StrongPass!2026", "--host", "203.0.113.8", "--port", "443"}, &out, &errBuf, strings.NewReader(""), deps); rc != 0 {
		t.Fatalf("service install explicit override failed: rc=%d err=%q", rc, errBuf.String())
	}
	if fakeMgr.installedOpts == nil || fakeMgr.installedOpts.OverrideHost != "203.0.113.8" || fakeMgr.installedOpts.OverridePort != 443 {
		t.Fatalf("expected explicit 203.0.113.8:443 override, got %+v", fakeMgr.installedOpts)
	}
}

func TestCLIStatusReadOnlyNeverCreatesSessionEngine(t *testing.T) {
	boundExe := makeBoundExeFile(t)
	var inspectCalls int
	deps := cliDeps{
		exePathFn:       func() (string, error) { return boundExe, nil },
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(t.TempDir()) },
		newEngineFn: func() *clientengine.SessionEngine {
			t.Fatal("read-only cmdStatus must NEVER call newEngineFn (which triggers stale session/DNS cleanup)")
			return nil
		},
		inspectRuntimeFn: func() clientengine.RuntimeStatus {
			inspectCalls++
			return clientengine.RuntimeStatus{Summary: "mock-ready"}
		},
		newServiceMgrFn:   func() clientengine.ServiceManager { return &fakeServiceMgr{} },
		newAutostartMgrFn: func() clientengine.AutostartManager { return &fakeAutostartMgr{} },
	}
	var out, errBuf bytes.Buffer
	if rc := runCLI([]string{"status"}, &out, &errBuf, strings.NewReader(""), deps); rc != 0 {
		t.Fatalf("status failed: rc=%d err=%q", rc, errBuf.String())
	}
	if rc := runCLI([]string{"status", "--json"}, &out, &errBuf, strings.NewReader(""), deps); rc != 0 {
		t.Fatalf("status --json failed: rc=%d err=%q", rc, errBuf.String())
	}
	if inspectCalls != 2 {
		t.Fatalf("expected 2 read-only inspectRuntimeFn calls, got %d", inspectCalls)
	}
}

func TestCLIUnixAutostartParityWaitWakeAndCancel(t *testing.T) {
	boundExe := makeBoundExeFile(t)
	loaded, err := clientengine.LoadProfileFromPath(boundExe)
	if err != nil {
		t.Fatal(err)
	}
	vaultDir := t.TempDir()
	store := clientengine.NewVaultStore(vaultDir)
	if err := store.Save(loaded.ProfileHash, clientengine.VaultData{
		Username:         "alice",
		Password:         "Secret!2026",
		RememberPassword: true,
		AutoLogin:        true,
	}); err != nil {
		t.Fatal(err)
	}

	runCase := func(args []string, existing bool, elevateErr error) (rc int, waitedPID int, activated, desktopCalled bool, elevCalls int, elevArgs []string) {
		var out, errBuf bytes.Buffer
		deps := cliDeps{
			exePathFn:       func() (string, error) { return boundExe, nil },
			loadProfileFn:   clientengine.LoadProfileFromPath,
			verifyProfileFn: clientengine.VerifyProfileFromPath,
			newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(vaultDir) },
			newEngineFn: func() *clientengine.SessionEngine {
				return clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()})
			},
			shouldAutoElevateFn: func() bool { return false }, // Unix path
			isElevatedFn:        func() bool { return false },
			waitExitPIDFn: func(pid int, _ uint32) {
				waitedPID = pid
			},
			activateExistingFn: func(_ clientengine.LoadedProfile) bool {
				activated = true
				return existing
			},
			elevateSelfFn: func(extraArgs []string) error {
				elevCalls++
				elevArgs = append([]string(nil), extraArgs...)
				return elevateErr
			},
			runDesktopFn: func(_ clientui.DesktopOptions) error {
				desktopCalled = true
				return nil
			},
		}
		rc = runCLI(args, &out, &errBuf, strings.NewReader(""), deps)
		return
	}

	// 1. --autostart --wait-exit-pid waits for PID and wakes existing instance without elevating or launching desktop.
	if rc, waited, act, desk, elev, _ := runCase([]string{"--autostart", "--wait-exit-pid", "4321"}, true, nil); rc != 0 || waited != 4321 || !act || desk || elev != 0 {
		t.Fatalf("Unix autostart existing-instance wake failed: rc=%d waited=%d act=%v desk=%v elev=%d", rc, waited, act, desk, elev)
	}

	// 2. --autostart when user cancels elevation (ErrElevationCanceled) exits 0 silently without launching desktop!
	if rc, waited, act, desk, elev, elArgs := runCase([]string{"--autostart", "--wait-exit-pid", "777"}, false, fmt.Errorf("%w", clientengine.ErrElevationCanceled)); rc != 0 || waited != 777 || !act || desk || elev != 1 || len(elArgs) != 1 || elArgs[0] != "--autostart" {
		t.Fatalf("Unix autostart ErrElevationCanceled must exit 0 silently: rc=%d waited=%d act=%v desk=%v elev=%d args=%v", rc, waited, act, desk, elev, elArgs)
	}

	// 3. --autostart elevation success exits 0 cleanly without launching un-elevated desktop.
	if rc, _, act, desk, elev, _ := runCase([]string{"--autostart"}, false, nil); rc != 0 || !act || desk || elev != 1 {
		t.Fatalf("Unix autostart elevation success failed: rc=%d act=%v desk=%v elev=%d", rc, act, desk, elev)
	}
}

type failingPrepareRuntime struct{}

func (failingPrepareRuntime) Inspect() clientengine.RuntimeStatus {
	return clientengine.RuntimeStatus{}
}
func (failingPrepareRuntime) Prepare(_ context.Context, _ func(string)) (clientengine.PreparedEngine, error) {
	return clientengine.PreparedEngine{}, clientengine.ErrElevationRequired
}
func (failingPrepareRuntime) StartProcess(_ context.Context, _ string, _ []string, _ string) (clientengine.ManagedProcess, error) {
	return nil, errors.New("unused")
}
func (failingPrepareRuntime) ElevateSelf([]string) error { return nil }

func TestCLIConnectUsernameSwitchClearsSavedPasswordAndValidatesBeforeSave(t *testing.T) {
	boundExe := makeBoundExeFile(t)
	loaded, err := clientengine.LoadProfileFromPath(boundExe)
	if err != nil {
		t.Fatal(err)
	}
	vaultDir := t.TempDir()
	store := clientengine.NewVaultStore(vaultDir)
	if err := store.Save(loaded.ProfileHash, clientengine.VaultData{
		Username:         "alice",
		Password:         "AliceSecret#2026",
		RememberPassword: true,
		AutoLogin:        true,
	}); err != nil {
		t.Fatal(err)
	}

	deps := cliDeps{
		exePathFn:       func() (string, error) { return boundExe, nil },
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(vaultDir) },
		newEngineFn: func() *clientengine.SessionEngine {
			return clientengine.NewSessionEngine(clientengine.EngineOptions{
				Runtime:     failingPrepareRuntime{},
				TempBaseDir: t.TempDir(),
			})
		},
	}

	// 1. Invalid credentials (control character in username) MUST fail validation and NEVER mutate Vault.
	{
		var out, errBuf bytes.Buffer
		rc := runCLI([]string{"connect", "--user", "bad\nuser", "--pass", "SomePass"}, &out, &errBuf, strings.NewReader(""), deps)
		if rc != 1 {
			t.Fatalf("expected exit 1 on invalid control char username, got %d", rc)
		}
		got, err := store.Load(loaded.ProfileHash)
		if err != nil {
			t.Fatal(err)
		}
		if got.Username != "alice" || got.Password != "AliceSecret#2026" || !got.RememberPassword || !got.AutoLogin {
			t.Fatalf("Vault must remain untouched when credential validation fails, got %+v", got)
		}
	}

	// 2. Switching username (`bob` != `alice`) without --remember-pass/--auto-login MUST clear
	//    Alice's saved password and AutoLogin instead of binding them to `bob`!
	{
		var out, errBuf bytes.Buffer
		rc := runCLI([]string{"connect", "--user", "bob", "--pass", "BobTempPass#2026"}, &out, &errBuf, strings.NewReader(""), deps)
		// Engine Prepare fails quickly with ErrElevationRequired -> rc=1 after Connect() succeeded.
		if rc != 1 {
			t.Fatalf("expected exit 1 from failingPrepareRuntime, got %d", rc)
		}
		got, err := store.Load(loaded.ProfileHash)
		if err != nil {
			t.Fatal(err)
		}
		if got.Username != "bob" || got.Password != "" || got.RememberPassword || got.AutoLogin {
			t.Fatalf("SECURITY VIOLATION: username switch without --remember-pass must clear saved password & AutoLogin, got %+v", got)
		}
	}
}

func TestCLIServiceSubcommandFlagGuardsAndStatusJSONRedaction(t *testing.T) {
	boundExe := makeBoundExeFile(t)
	svcMgr := &fakeServiceMgr{}
	deps := cliDeps{
		exePathFn:       func() (string, error) { return boundExe, nil },
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn:      func() *clientengine.VaultStore { return clientengine.NewVaultStore(t.TempDir()) },
		newEngineFn: func() *clientengine.SessionEngine {
			return clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()})
		},
		newServiceMgrFn: func() clientengine.ServiceManager { return svcMgr },
	}

	// `service uninstall --help` and `service stop --help` MUST return 0 and NEVER invoke Uninstall/Stop!
	for _, sub := range []string{"uninstall", "stop", "start", "restart", "status", "run"} {
		var out, errBuf bytes.Buffer
		rc := runCLI([]string{"service", sub, "--help"}, &out, &errBuf, strings.NewReader(""), deps)
		if rc != 0 {
			t.Fatalf("service %s --help expected exit 0, got %d (err=%q)", sub, rc, errBuf.String())
		}
		if svcMgr.lastAction != "" {
			t.Fatalf("service %s --help MUST NOT execute destructive action, lastAction=%q", sub, svcMgr.lastAction)
		}
	}
	// Unknown flags & trailing positional args on `service uninstall` must exit 2 without executing.
	for _, badArgs := range [][]string{
		{"service", "uninstall", "--bogus"},
		{"service", "uninstall", "extra"},
		{"service", "stop", "extra"},
	} {
		var out, errBuf bytes.Buffer
		rc := runCLI(badArgs, &out, &errBuf, strings.NewReader(""), deps)
		if rc != 2 || svcMgr.lastAction != "" {
			t.Fatalf("expected exit 2 and zero ops for %v, got rc=%d lastAction=%q", badArgs, rc, svcMgr.lastAction)
		}
	}

	// `service status --json` emits valid JSON.
	{
		var out, errBuf bytes.Buffer
		rc := runCLI([]string{"service", "status", "--json"}, &out, &errBuf, strings.NewReader(""), deps)
		if rc != 0 || !strings.Contains(out.String(), `"ServiceName"`) && !strings.Contains(out.String(), `"service_name"`) {
			t.Fatalf("service status --json unexpected: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}
	}

	// `status --json` MUST redact embedded CA certificate and tls-crypt static key PEMs.
	{
		var out, errBuf bytes.Buffer
		rc := runCLI([]string{"status", "--json"}, &out, &errBuf, strings.NewReader(""), deps)
		if rc != 0 {
			t.Fatalf("status --json failed: rc=%d err=%q", rc, errBuf.String())
		}
		raw := out.String()
		if strings.Contains(raw, "BEGIN CERTIFICATE") || strings.Contains(raw, "BEGIN OpenVPN Static key") {
			t.Fatalf("status --json must redact CA/TLS PEM secrets:\n%s", raw)
		}
	}

	// Unbound binary must still serve --help for autostart/gateway/vault with exit code 0,
	// and mutually exclusive --pass + --pass-stdin or explicit empty --pass must exit 2.
	unboundDeps := deps
	unboundDeps.verifyProfileFn = func(string) (*clientengine.LoadedProfile, error) {
		return nil, errors.New("not bound")
	}
	for _, helpArgs := range [][]string{
		{"autostart", "--help"},
		{"gateway", "--help"},
		{"vault", "--help"},
	} {
		var out, errBuf bytes.Buffer
		if rc := runCLI(helpArgs, &out, &errBuf, strings.NewReader(""), unboundDeps); rc != 0 {
			t.Fatalf("unbound %v expected exit 0, got %d (err=%q)", helpArgs, rc, errBuf.String())
		}
	}
	for _, badPassArgs := range [][]string{
		{"connect", "--user", "alice", "--pass", "secret", "--pass-stdin"},
		{"connect", "--user", "alice", "--pass="},
		{"service", "install", "--user", "alice", "--pass", "secret", "--pass-stdin"},
		{"service", "install", "--user", "alice", "--pass="},
	} {
		var out, errBuf bytes.Buffer
		if rc := runCLI(badPassArgs, &out, &errBuf, strings.NewReader(""), deps); rc != 2 {
			t.Fatalf("expected exit 2 for conflicting/empty pass flags %v, got %d (err=%q)", badPassArgs, rc, errBuf.String())
		}
	}
}
