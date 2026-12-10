package main

import (
	"bufio"
	"bytes"
	"context"
	"debug/macho"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ovpn-manager/internal/app"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/serverui"
	"ovpn-manager/internal/version"
)

type fakeServiceCtl struct {
	mu              sync.Mutex
	isAdmin         bool
	state           domain.ServiceState
	autoStart       bool
	relaunchErr     error
	relaunchCalled  int
	lastRelaunchArg []string
}

func (f *fakeServiceCtl) QueryState() (domain.ServiceState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, nil
}
func (f *fakeServiceCtl) QueryAutoStart() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.autoStart, nil
}
func (f *fakeServiceCtl) SetAutoStart(enabled bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.autoStart = enabled
	return nil
}
func (f *fakeServiceCtl) Start(time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = domain.ServiceRunning
	return nil
}
func (f *fakeServiceCtl) Stop(time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = domain.ServiceStopped
	return nil
}
func (f *fakeServiceCtl) Restart(time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = domain.ServiceRunning
	return nil
}
func (f *fakeServiceCtl) Install() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state == domain.ServiceNotInstalled {
		f.state = domain.ServiceStopped
	}
	return []string{"mock service installed"}, nil
}
func (f *fakeServiceCtl) Uninstall(time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = domain.ServiceNotInstalled
	return nil
}
func (f *fakeServiceCtl) IsAdmin() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.isAdmin
}
func (f *fakeServiceCtl) RequestAdminRelaunch(args []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.relaunchCalled++
	f.lastRelaunchArg = append([]string(nil), args...)
	return f.relaunchErr
}

type fakeNetInspector struct{}

func (fakeNetInspector) IsPortListening(domain.Proto, int, string) (bool, error) { return true, nil }
func (fakeNetInspector) VerifyLocalTCPPortOwner(int, string) error               { return nil }
func (fakeNetInspector) IsIPv4ForwardingEnabled() (bool, error)                  { return true, nil }

func buildSyntheticMachO64TestStub() []byte {
	const (
		textSize     = 0x4000
		linkeditOff  = textSize
		linkeditData = 0x120
	)
	baseLen := uint64(linkeditOff + linkeditData)
	sigSize := domain.MachOCodeSignatureSize(baseLen, version.ClientBinaryName+"-test")
	totalLen := baseLen + sigSize
	buf := make([]byte, totalLen)
	le := binary.LittleEndian

	le.PutUint32(buf[0:4], macho.Magic64)
	le.PutUint32(buf[4:8], uint32(macho.CpuArm64))
	le.PutUint32(buf[12:16], uint32(macho.TypeExec))
	le.PutUint32(buf[16:20], 3)
	le.PutUint32(buf[20:24], 72+80+72+16)
	le.PutUint32(buf[24:28], 0x200085)

	off := uint64(32)
	le.PutUint32(buf[off:off+4], 0x19)
	le.PutUint32(buf[off+4:off+8], 72+80)
	copy(buf[off+8:off+24], "__TEXT")
	le.PutUint64(buf[off+24:off+32], 0x100000000)
	le.PutUint64(buf[off+32:off+40], textSize)
	le.PutUint64(buf[off+48:off+56], textSize)
	le.PutUint32(buf[off+56:off+60], 5)
	le.PutUint32(buf[off+60:off+64], 5)
	le.PutUint32(buf[off+64:off+68], 1)

	secOff := off + 72
	copy(buf[secOff:secOff+16], "__text")
	copy(buf[secOff+16:secOff+32], "__TEXT")
	le.PutUint64(buf[secOff+32:secOff+40], 0x100001000)
	le.PutUint64(buf[secOff+40:secOff+48], 0x100)
	le.PutUint32(buf[secOff+48:secOff+52], 0x1000)
	off += 72 + 80

	linkFilesz := totalLen - linkeditOff
	linkVmsz := (linkFilesz + 0x3fff) &^ 0x3fff
	le.PutUint32(buf[off:off+4], 0x19)
	le.PutUint32(buf[off+4:off+8], 72)
	copy(buf[off+8:off+24], "__LINKEDIT")
	le.PutUint64(buf[off+24:off+32], 0x100004000)
	le.PutUint64(buf[off+32:off+40], linkVmsz)
	le.PutUint64(buf[off+40:off+48], linkeditOff)
	le.PutUint64(buf[off+48:off+56], linkFilesz)
	le.PutUint32(buf[off+56:off+60], 1)
	le.PutUint32(buf[off+60:off+64], 1)
	off += 72

	le.PutUint32(buf[off:off+4], 0x1d)
	le.PutUint32(buf[off+4:off+8], 16)
	le.PutUint32(buf[off+8:off+12], uint32(baseLen))
	le.PutUint32(buf[off+12:off+16], uint32(sigSize))
	return buf
}

func setupTestEnv(t *testing.T) (string, *app.Services, *fakeServiceCtl, app.EmbeddedPayloads) {
	t.Helper()
	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	dataDir := filepath.Join(root, "data")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	ovpnBinName := "openvpn"
	selfBinName := version.ServerBinaryName
	if runtime.GOOS == "windows" {
		ovpnBinName = "openvpn.exe"
		selfBinName = version.ServerBinaryName + ".exe"
	}
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	_ = os.MkdirAll(appDir, 0o755)
	_ = os.MkdirAll(binDir, 0o755)
	_ = os.MkdirAll(cfgDir, 0o755)
	_ = os.MkdirAll(logDir, 0o755)

	fakeOvpnExe := filepath.Join(binDir, ovpnBinName)
	_ = os.WriteFile(fakeOvpnExe, []byte("fake-ovpn"), 0o755)
	selfExe := filepath.Join(appDir, selfBinName)
	_ = os.WriteFile(selfExe, []byte("MZ-enterprise-vpn-server-binary"), 0o755)

	winStub := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0x90}, 128)...)
	linuxStub := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{0x00}, 128)...)
	darwinStub := buildSyntheticMachO64TestStub()
	payloads := app.EmbeddedPayloads{
		ClientStubWindows: winStub,
		ClientStubLinux:   linuxStub,
		ClientStubDarwin:  darwinStub,
	}

	paths := infra.RuntimePaths{
		AppDir:                  appDir,
		DataDir:                 dataDir,
		OpenVPNDir:              ovpnDir,
		BinDir:                  binDir,
		ConfigDir:               cfgDir,
		LogDir:                  logDir,
		OpenVPNExe:              fakeOvpnExe,
		OpenVPNInstalled:        true,
		BundledRuntimeAvailable: true,
	}
	ctl := &fakeServiceCtl{isAdmin: true, state: domain.ServiceStopped}
	mgmtProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unusedMgmtPort := mgmtProbe.Addr().(*net.TCPAddr).Port
	_ = mgmtProbe.Close()
	svc := app.NewServices(app.Options{
		Paths:        paths,
		Payloads:     payloads,
		SelfExePath:  selfExe,
		ACL:          &infra.NoopACLManager{},
		ServiceCtl:   ctl,
		NetInspector: fakeNetInspector{},
		MgmtPort:     unusedMgmtPort,
		DeployRuntimeFn: func(targetDir string, _ infra.ACLManager) (infra.DeployRuntimeResult, error) {
			return infra.DeployRuntimeResult{TargetDir: ovpnDir, DriverVersion: "2.8.15.0", Steps: []string{"mock runtime deployed"}}, nil
		},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			return infra.RuntimeCleanupResult{Steps: []string{"mock runtime cleaned"}}, nil
		},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})
	return root, svc, ctl, payloads
}

func TestBackendAdapterFullContract(t *testing.T) {
	_, svc, ctl, _ := setupTestEnv(t)
	adapter := newBackendAdapter(svc, nil, false)
	ctx := context.Background()

	// When service is NOT_INSTALLED (e.g. co-located client keeps runtime/<fp16>), server adapter/driver/data-plane must stay empty.
	ctl.state = domain.ServiceNotInstalled
	dashUninstalled, err := adapter.GetDashboard(ctx)
	if err != nil {
		t.Fatalf("GetDashboard(NOT_INSTALLED): %v", err)
	}
	if dashUninstalled.DataPlaneMode != "" || dashUninstalled.AdapterName != "" || dashUninstalled.DriverName != "" {
		t.Fatalf("expected empty DataPlaneMode/AdapterName/DriverName when service is NOT_INSTALLED, got mode=%q adapter=%q driver=%q",
			dashUninstalled.DataPlaneMode, dashUninstalled.AdapterName, dashUninstalled.DriverName)
	}
	ctl.state = domain.ServiceStopped

	dash, err := adapter.GetDashboard(ctx)
	if err != nil || dash.AppVersion != version.Version || !dash.AvailableArtifacts.WindowsExe || !dash.AvailableArtifacts.LinuxBin {
		t.Fatalf("GetDashboard unexpected: %+v %v", dash, err)
	}
	if !strings.Contains(strings.Join(dash.DriftDetails, "\n"), "「网络与服务」") || strings.Contains(strings.Join(dash.DriftDetails, "\n"), "「网络与路由部署」") {
		t.Fatalf("expected updated tab name 「网络与服务」 in drift details, got %v", dash.DriftDetails)
	}
	if dash.DataPlaneMode != "ovpn-dco" && dash.DataPlaneMode != "tap-windows6" && dash.DataPlaneMode != "userspace" {
		t.Fatalf("expected canonical DataPlaneMode enum when service is installed, got %q", dash.DataPlaneMode)
	}

	if _, err := svc.InstallServerService(); err != nil {
		t.Fatalf("InstallServerService failed: %v", err)
	}
	if _, err := adapter.InitPKI(ctx, false); err != nil {
		t.Fatalf("InitPKI failed: %v", err)
	}
	dashAfterPKI, err := adapter.GetDashboard(ctx)
	if err != nil || !strings.Contains(dashAfterPKI.Cert.CASerial, ":") || !strings.Contains(dashAfterPKI.Cert.ServerSerial, ":") {
		t.Fatalf("expected colon-separated cert serials, got CA=%q Server=%q err=%v", dashAfterPKI.Cert.CASerial, dashAfterPKI.Cert.ServerSerial, err)
	}
	if !strings.Contains(dashAfterPKI.Cert.CARange, "至") || !dashAfterPKI.HasBackupableData || dashAfterPKI.AdapterName == "" || dashAfterPKI.DriverName == "" {
		t.Fatalf("expected CARange/HasBackupableData/AdapterName/DriverName populated, got cert=%+v hasBackup=%v adapter=%q driver=%q",
			dashAfterPKI.Cert, dashAfterPKI.HasBackupableData, dashAfterPKI.AdapterName, dashAfterPKI.DriverName)
	}
	if dashAfterPKI.DataPlaneMode != "ovpn-dco" && dashAfterPKI.DataPlaneMode != "tap-windows6" && dashAfterPKI.DataPlaneMode != "userspace" {
		t.Fatalf("expected canonical DataPlaneMode enum after service install, got %q", dashAfterPKI.DataPlaneMode)
	}
	if _, err := adapter.InitPKI(ctx, false); !errors.Is(err, serverui.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate InitPKI, got %v", err)
	}

	if _, err := adapter.CreateAccount(ctx, serverui.CreateAccountRequest{
		Username:  "alice",
		Password:  "AliceStrong!2026",
		Enabled:   true,
		FixedIP:   "10.8.0.10",
		ExpiresAt: "2030-12-31",
		IRoutes:   []string{"192.168.40.0/24"},
	}); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}
	if _, err := adapter.CreateAccount(ctx, serverui.CreateAccountRequest{
		Username:  "expired_user",
		Password:  "ExpiredStrong!2026",
		Enabled:   true,
		ExpiresAt: "2020-01-01",
	}); err != nil {
		t.Fatalf("CreateAccount expired_user failed: %v", err)
	}
	dashAcct, err := adapter.GetDashboard(ctx)
	if err != nil || dashAcct.AccountsTotal != 2 || dashAcct.AccountsEnabled != 1 {
		t.Fatalf("expected AccountsTotal=2 AccountsEnabled=1 (excluding expired), got total=%d enabled=%d err=%v",
			dashAcct.AccountsTotal, dashAcct.AccountsEnabled, err)
	}
	if _, err := adapter.DeleteAccount(ctx, "expired_user"); err != nil {
		t.Fatalf("DeleteAccount expired_user failed: %v", err)
	}
	accts, err := adapter.ListAccounts(ctx)
	if err != nil || len(accts) != 1 || accts[0].ExpiresInDays == nil {
		t.Fatalf("ListAccounts unexpected: %+v %v", accts, err)
	}

	cfg := domain.DefaultServerNetworkConfig()
	if _, err := adapter.ApplyNetworkConfig(ctx, serverui.ApplyNetworkRequest{
		Config:            cfg,
		MigrationStrategy: domain.SubnetStrategyAbort,
	}); err != nil {
		t.Fatalf("ApplyNetworkConfig failed: %v", err)
	}

	if _, err := adapter.SaveAppSettings(ctx, domain.AppSettings{PublicHost: "vpn.corp.example.com", ProfileName: "政企内网"}); err != nil {
		t.Fatalf("SaveAppSettings failed: %v", err)
	}

	for _, kind := range []serverui.ArtifactKind{
		serverui.ArtifactWindowsExe,
		serverui.ArtifactLinuxBin,
		serverui.ArtifactClientOVPN,
	} {
		art, err := adapter.ExportArtifact(ctx, serverui.ExportArtifactRequest{Kind: kind, ProfileName: "临时标识"})
		if err != nil {
			t.Fatalf("ExportArtifact(%s) with inline profile_name failed: err=%v", kind, err)
		}
		if art == nil || len(art.Data) == 0 || !strings.Contains(art.Filename, "临时标识") {
			t.Fatalf("ExportArtifact(%s) returned unexpected artifact: %+v", kind, art)
		}
	}

	if _, err := adapter.RenewServerCert(ctx); err != nil {
		t.Fatalf("RenewServerCert failed: %v", err)
	}
	if conflicts, err := adapter.CheckSubnetConflicts(ctx, "10.9.0.0/24"); err != nil || len(conflicts) != 1 {
		t.Fatalf("CheckSubnetConflicts unexpected: %+v %v", conflicts, err)
	}
	if fw, err := adapter.GetFirewallCommands(ctx, cfg); err != nil ||
		!strings.Contains(fw.LinuxUFW, "ufw allow") ||
		!strings.Contains(fw.LinuxFirewalld, "firewall-cmd --permanent --add-port") ||
		!strings.Contains(fw.LinuxIptables, "iptables") ||
		fw.LinuxShell != fw.LinuxIptables ||
		!strings.Contains(fw.DarwinShell, "net.inet.ip.forwarding=1") ||
		fw.DarwinNote != "" {
		t.Fatalf("GetFirewallCommands unexpected: %+v %v", fw, err)
	}

	if _, err := adapter.UpdateAccount(ctx, serverui.UpdateAccountRequest{
		Username: "alice",
		Enabled:  true,
		FixedIP:  "10.8.0.10",
	}); err != nil {
		t.Fatalf("UpdateAccount failed: %v", err)
	}
	if _, err := adapter.SetAccountEnabled(ctx, "alice", false); err != nil {
		t.Fatalf("SetAccountEnabled failed: %v", err)
	}
	if _, err := adapter.DeleteAccount(ctx, "alice"); err != nil {
		t.Fatalf("DeleteAccount failed: %v", err)
	}
	if _, err := adapter.DeleteAccount(ctx, "alice"); !errors.Is(err, serverui.ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting missing account, got %v", err)
	}

	if _, err := adapter.StartService(ctx); err != nil {
		t.Fatalf("StartService failed: %v", err)
	}
	if res, err := adapter.SetServiceAutoStart(ctx, true); err != nil || !res.ServiceAutoStart {
		t.Fatalf("SetServiceAutoStart(true) failed: res=%+v err=%v", res, err)
	}
	if res, err := adapter.SetServiceAutoStart(ctx, false); err != nil || res.ServiceAutoStart {
		t.Fatalf("SetServiceAutoStart(false) failed: res=%+v err=%v", res, err)
	}
	if _, err := adapter.RestartService(ctx); err != nil {
		t.Fatalf("RestartService failed: %v", err)
	}
	if _, err := adapter.StopService(ctx); err != nil {
		t.Fatalf("StopService failed: %v", err)
	}
	if err := adapter.ElevateSelf(ctx); err != nil {
		t.Fatalf("ElevateSelf failed: %v", err)
	}
	if sessions, err := adapter.ListOnlineSessions(ctx); err != nil || len(sessions) != 0 {
		t.Fatalf("ListOnlineSessions unexpected: %+v %v", sessions, err)
	}
	if logs, err := adapter.GetServerLogs(ctx, 50); err != nil || logs == nil {
		t.Fatalf("GetServerLogs failed: %v", err)
	}
	opLogs, err := adapter.GetOperationLogs(ctx)
	if err != nil || len(opLogs) < 5 {
		t.Fatalf("expected recorded operation logs, got %d (%v)", len(opLogs), err)
	}

	// Non-admin privilege error maps to serverui.ErrPrivilegeNeeded.
	ctl.isAdmin = false
	if _, err := adapter.StartService(ctx); !errors.Is(err, serverui.ErrPrivilegeNeeded) {
		t.Fatalf("expected ErrPrivilegeNeeded, got %v", err)
	}
}

func TestCLISubcommandsAndVerifyBundle(t *testing.T) {
	root, svc, _, payloads := setupTestEnv(t)

	webViewCleanupCalls := 0
	execCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		var uiHeadless bool
		rc := runCLI(args, cliDeps{
			stdout:        &out,
			stderr:        &errBuf,
			payloads:      payloads,
			checkServerRT: func() error { return nil },
			newServices:   func(string, string) *app.Services { return svc },
			cleanupWebView: func(extra string) []string {
				webViewCleanupCalls++
				return []string{"已清理 WebView2 缓存目录（mock）"}
			},
			runUI: func(_ context.Context, _ serverui.Backend, opts serverui.RunOptions) error {
				uiHeadless = opts.Headless
				return nil
			},
		})
		_ = uiHeadless
		return rc, out.String(), errBuf.String()
	}

	if rc, out, _ := execCLI("version"); rc != 0 || strings.TrimSpace(out) != version.Version {
		t.Fatalf("version failed: rc=%d out=%q", rc, out)
	}
	if rc, out, _ := execCLI("--version"); rc != 0 || strings.TrimSpace(out) != version.Version {
		t.Fatalf("--version failed: rc=%d out=%q", rc, out)
	}
	if rc, out, errOut := execCLI("verify-bundle"); rc != 0 || strings.TrimSpace(out) != "BUNDLE OK" {
		t.Fatalf("verify-bundle failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	// Dev placeholder payloads must fail verify-bundle closed.
	{
		var out, errBuf bytes.Buffer
		if rc := runCLI([]string{"verify-bundle"}, cliDeps{
			stdout:        &out,
			stderr:        &errBuf,
			payloads:      loadEmbeddedPayloads(),
			checkServerRT: func() error { return nil },
		}); rc == 0 {
			t.Fatal("expected dev placeholder embedded stubs to fail verify-bundle")
		}
	}

	if rc, _, errOut := execCLI("pki", "init"); rc != 0 {
		t.Fatalf("pki init failed: rc=%d err=%s", rc, errOut)
	}
	if rc, _, errOut := execCLI("account", "add", "--user", "bob", "--pass", "BobStrong!2026", "--fixed-ip", "10.8.0.20"); rc != 0 {
		t.Fatalf("account add failed: rc=%d err=%s", rc, errOut)
	}
	if rc, out, errOut := execCLI("account", "list"); rc != 0 || !strings.Contains(out, "bob") {
		t.Fatalf("account list failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, _, errOut := execCLI("apply", "--port", "1194", "--proto", "udp"); rc != 0 {
		t.Fatalf("apply failed: rc=%d err=%s", rc, errOut)
	}
	if rc, out, errOut := execCLI("status", "--json"); rc != 0 {
		t.Fatalf("status --json failed: rc=%d err=%s", rc, errOut)
	} else {
		var h app.HealthSnapshot
		if err := json.Unmarshal([]byte(out), &h); err != nil || h.Version != version.Version || !h.HasClientStubDarwin {
			t.Fatalf("status json invalid: %v\n%s", err, out)
		}
	}
	// Verify darwin-arm64 export + Mach-O codesign verification + darwin firewall CLI.
	macOut := filepath.Join(root, version.ClientBinaryName+"-corp-darwin-arm64")
	if rc, _, errOut := execCLI("export", "--platform", "darwin-arm64", "--host", "vpn.example.com", "-o", macOut); rc != 0 {
		t.Fatalf("export darwin-arm64 failed: rc=%d err=%s", rc, errOut)
	}
	if rc, out, errOut := execCLI("verify-client", macOut); rc != 0 || !strings.Contains(out, "CLIENT OK") || !strings.Contains(out, "codesign=ok") {
		t.Fatalf("verify-client darwin-arm64 failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, out, errOut := execCLI("firewall", "--os", "darwin"); rc != 0 || !strings.Contains(out, "macOS 默认未启用按端口拦截的防火墙") || !strings.Contains(out, "UDP 1194") {
		t.Fatalf("firewall --os darwin (simple mode) failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, out, errOut := execCLI("firewall", "--os", "linux"); rc != 0 || !strings.Contains(out, "ufw allow 1194/udp") || !strings.Contains(out, "firewall-cmd --permanent --add-port=1194/udp") || !strings.Contains(out, "iptables -I INPUT -p udp --dport 1194 -j ACCEPT") {
		t.Fatalf("firewall --os linux failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, out, _ := execCLI("status"); rc != 0 || !strings.Contains(out, version.ServerProductName) {
		t.Fatalf("status plain failed: rc=%d out=%q", rc, out)
	}

	outLinux := filepath.Join(root, "out-linux-amd64")
	if rc, _, errOut := execCLI("export", "--os", "linux", "--arch", "amd64", "--host", "vpn.example.com", "--profile", "corp", "-o", outLinux); rc != 0 {
		t.Fatalf("export --os linux --arch amd64 failed: rc=%d err=%s", rc, errOut)
	}
	exportedLinux, err := os.ReadFile(outLinux)
	if err != nil {
		t.Fatal(err)
	}
	if prof, src, err := domain.LoadClientProfile(exportedLinux, "", nil); err != nil || src != domain.ProfileSourceOverlay || prof.ServerHost != "vpn.example.com" {
		t.Fatalf("exported linux binary profile load failed: src=%q prof=%+v err=%v", src, prof, err)
	}
	if rc, out, errOut := execCLI("verify-client", outLinux); rc != 0 || !strings.HasPrefix(strings.TrimSpace(out), "CLIENT OK") {
		t.Fatalf("verify-client linux failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, _, _ := execCLI("export", "--os", "freebsd", "--arch", "arm64", "--host", "vpn.example.com", "--profile", "corp", "-o", filepath.Join(root, "bad-out")); rc == 0 {
		t.Fatal("expected unsupported target rejected by CLI export whitelist")
	}

	outOVPN := filepath.Join(root, "corp.ovpn")
	if rc, _, errOut := execCLI("export", "--platform", "ovpn", "--host", "vpn.example.com", "--profile", "corp", "-o", outOVPN); rc != 0 {
		t.Fatalf("export ovpn failed: rc=%d err=%s", rc, errOut)
	}

	outLinuxIPv6 := filepath.Join(root, "out-linux-v6")
	if rc, _, errOut := execCLI("export", "--os", "linux", "--arch", "amd64", "--host", "2001:db8::1", "--profile", "corp", "-o", outLinuxIPv6); rc != 0 {
		t.Fatalf("export ipv6 linux failed: rc=%d err=%s", rc, errOut)
	}
	if rc, out, errOut := execCLI("verify-client", outLinuxIPv6); rc != 0 || !strings.Contains(out, "[2001:db8::1]:1194") {
		t.Fatalf("verify-client IPv6 bracket formatting failed: rc=%d out=%q err=%q", rc, out, errOut)
	}

	for _, sub := range [][]string{
		{"account", "disable", "--user", "bob"},
		{"account", "enable", "--user", "bob"},
		{"account", "del", "--user", "bob"},
		{"pki", "renew"},
		{"service", "install"},
		{"service", "autostart", "on"},
		{"service", "autostart", "status"},
		{"service", "autostart", "off"},
		{"service", "start"},
		{"service", "restart"},
		{"service", "status"},
		{"service", "stop"},
		{"web", "--listen", "127.0.0.1:19443"},
		{"gui"},
		{"help"},
	} {
		if rc, _, errOut := execCLI(sub...); rc != 0 {
			t.Fatalf("subcommand %v failed: rc=%d err=%s", sub, rc, errOut)
		}
	}

	// service uninstall is removed (returns exit 2); uninstall without --yes fails closed with exit 2.
	if rc, _, _ := execCLI("service", "uninstall"); rc != 2 {
		t.Fatalf("expected removed service uninstall to return 2, got rc=%d", rc)
	}
	if rc, _, errOut := execCLI("uninstall"); rc != 2 || !strings.Contains(errOut, "--yes") {
		t.Fatalf("expected uninstall without --yes to return 2, got rc=%d err=%q", rc, errOut)
	}
	if webViewCleanupCalls != 0 {
		t.Fatalf("expected no WebView cleanup before confirmed uninstall, got %d", webViewCleanupCalls)
	}
	if rc, _, errOut := execCLI("uninstall", "--yes"); rc != 0 {
		t.Fatalf("uninstall --yes failed: rc=%d err=%s", rc, errOut)
	}
	if webViewCleanupCalls != 1 {
		t.Fatalf("expected uninstall --yes to clean WebView2 cache once, got %d", webViewCleanupCalls)
	}
	if rc, out, _ := execCLI("service", "status"); rc != 0 || !strings.Contains(out, infra.PlatformServiceName()) {
		t.Fatalf("service status must print platform service name %s, got rc=%d out=%q", infra.PlatformServiceName(), rc, out)
	}
}

func TestWaitExitPIDParsingAndHandoff(t *testing.T) {
	_, svc, _, payloads := setupTestEnv(t)

	cases := []struct {
		name         string
		args         []string
		wantRC       int
		wantWaitPID  int
		wantDataDir  string
		wantUI       bool
		wantHeadless bool
	}{
		{
			name:        "top-level wait-exit-pid launches GUI",
			args:        []string{"--wait-exit-pid", "1234"},
			wantRC:      0,
			wantWaitPID: 1234,
			wantUI:      true,
		},
		{
			name:        "leading wait-exit-pid with gui subcommand preserves flags",
			args:        []string{"--wait-exit-pid=5678", "gui", "--data-dir", `C:\custom\data`},
			wantRC:      0,
			wantWaitPID: 5678,
			wantDataDir: `C:\custom\data`,
			wantUI:      true,
		},
		{
			name:        "subcommand wait-exit-pid inside gui",
			args:        []string{"gui", "--wait-exit-pid", "2468", "--data-dir", `C:\sub\data`},
			wantRC:      0,
			wantWaitPID: 2468,
			wantDataDir: `C:\sub\data`,
			wantUI:      true,
		},
		{
			name:         "leading wait-exit-pid with web subcommand",
			args:         []string{"-wait-exit-pid", "1357", "web", "--listen", "127.0.0.1:19443"},
			wantRC:       0,
			wantWaitPID:  1357,
			wantUI:       true,
			wantHeadless: true,
		},
		{
			name:   "missing wait-exit-pid value returns exit 2",
			args:   []string{"--wait-exit-pid"},
			wantRC: 2,
		},
		{
			name:   "non-numeric wait-exit-pid returns exit 2",
			args:   []string{"--wait-exit-pid=abc"},
			wantRC: 2,
		},
		{
			name:   "negative wait-exit-pid returns exit 2",
			args:   []string{"gui", "--wait-exit-pid", "-5"},
			wantRC: 2,
		},
	}

	for _, tc := range cases {
		var out, errBuf bytes.Buffer
		var waitedPID int
		var waitedTimeout time.Duration
		var gotDataDir string
		var uiCalled bool
		var gotHeadless bool
		var waitBeforeUI bool

		rc := runCLI(tc.args, cliDeps{
			stdout:        &out,
			stderr:        &errBuf,
			payloads:      payloads,
			checkServerRT: func() error { return nil },
			waitExitPID: func(pid int, timeout time.Duration) {
				waitedPID = pid
				waitedTimeout = timeout
				if !uiCalled {
					waitBeforeUI = true
				}
			},
			newServices: func(dataDir, _ string) *app.Services {
				gotDataDir = dataDir
				return svc
			},
			runUI: func(_ context.Context, _ serverui.Backend, opts serverui.RunOptions) error {
				uiCalled = true
				gotHeadless = opts.Headless
				return nil
			},
		})
		if rc != tc.wantRC {
			t.Errorf("%s: rc = %d, want %d (stderr=%q)", tc.name, rc, tc.wantRC, errBuf.String())
		}
		if waitedPID != tc.wantWaitPID {
			t.Errorf("%s: waitedPID = %d, want %d", tc.name, waitedPID, tc.wantWaitPID)
		}
		if tc.wantWaitPID > 0 && (waitedTimeout != 5*time.Second || !waitBeforeUI) {
			t.Errorf("%s: wait timeout=%v beforeUI=%v, want 5s before runUI", tc.name, waitedTimeout, waitBeforeUI)
		}
		if uiCalled != tc.wantUI || gotHeadless != tc.wantHeadless || gotDataDir != tc.wantDataDir {
			t.Errorf("%s: ui=%v headless=%v dataDir=%q, want ui=%v headless=%v dataDir=%q",
				tc.name, uiCalled, gotHeadless, gotDataDir, tc.wantUI, tc.wantHeadless, tc.wantDataDir)
		}
	}
}

func TestCompiledOvpnServerBinaryAuthVerifyFastPath(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "Program Files Sub")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binName := version.ServerBinaryName
	ldflags := "-s -w"
	goExe := "go"
	if runtime.GOOS == "windows" {
		binName = version.ServerBinaryName + ".exe"
		ldflags = "-H=windowsgui -s -w"
		candidate := filepath.Join(os.Getenv("USERPROFILE"), "sdk", "go1.23.4", "bin", "go.exe")
		if _, err := os.Stat(candidate); err == nil {
			goExe = candidate
		}
	} else {
		if _, err := exec.LookPath("go"); err != nil {
			t.Skip("go toolchain not installed on Linux test host")
		}
	}
	binPath := filepath.Join(binDir, binName)
	buildCmd := exec.Command(goExe, "build", "-ldflags", ldflags, "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build enterprise-vpn-server failed: %v\n%s", err, string(out))
	}

	// Verify --version works cleanly with redirected stdout even under -H=windowsgui.
	verOut, err := exec.Command(binPath, "--version").CombinedOutput()
	if err != nil || strings.TrimSpace(string(verOut)) != version.Version {
		t.Fatalf("compiled -H=windowsgui --version failed: out=%q err=%v", string(verOut), err)
	}

	// Verify `enterprise-vpn-server.exe auth-verify <cred>` reads co-located users.csv and ignores env override.
	pwHash, err := domain.HashPassword("FastPathPass!2026", domain.MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	csvBytes, err := domain.EncodeUsersCSV([]domain.Account{
		{Username: "alice", PasswordHash: pwHash, Enabled: true, FixedIP: "10.8.0.2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	credPath := filepath.Join(dir, "cred.txt")
	if err := os.WriteFile(credPath, []byte("alice\r\nFastPathPass!2026\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "users.csv"), csvBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if out, err := exec.Command(binPath, "auth-verify", credPath).CombinedOutput(); err != nil {
		t.Fatalf("expected exit 0 from `enterprise-vpn-server.exe auth-verify`, err=%v out=%s", err, string(out))
	}

	badCred := filepath.Join(dir, "bad.txt")
	_ = os.WriteFile(badCred, []byte("alice\nWrongPassword!2026\n"), 0o600)
	if err := exec.Command(binPath, "auth-verify", badCred).Run(); err == nil {
		t.Fatal("expected non-zero exit for wrong password")
	}

	// Verify explicit --data-dir + --openvpn-dir flags on both auth-verify and auth-evict fast paths.
	customDataDir := filepath.Join(dir, "custom-data")
	customOvpnDir := filepath.Join(dir, "custom-ovpn")
	if err := os.MkdirAll(customDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(customOvpnDir, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDataDir, "users.csv"), csvBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binPath, "auth-verify", "--data-dir", customDataDir, "--openvpn-dir", customOvpnDir, credPath).CombinedOutput(); err != nil {
		t.Fatalf("expected exit 0 from `enterprise-vpn-server auth-verify --data-dir ... --openvpn-dir ...`, err=%v out=%s", err, string(out))
	}
	acfPath := filepath.Join(dir, "acf.txt")
	if err := os.WriteFile(acfPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binPath, "auth-evict", "--data-dir", customDataDir, "--openvpn-dir", customOvpnDir, "--user", "alice", "--control-file", acfPath).CombinedOutput(); err != nil {
		t.Fatalf("expected exit 0 from `enterprise-vpn-server auth-evict --data-dir ... --openvpn-dir ...`, err=%v out=%s", err, string(out))
	}
	if got, _ := os.ReadFile(acfPath); strings.TrimSpace(string(got)) != "1" {
		t.Fatalf("auth-evict did not write \"1\" to control file, got %q", string(got))
	}
}

func TestServerCLIParitySubcommands(t *testing.T) {
	_, svc, ctl, payloads := setupTestEnv(t)

	var svcRunCalled bool
	var svcRunDataDir string
	activeSvc := svc
	execWithStdin := func(stdin string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		rc := runCLI(args, cliDeps{
			stdin:         strings.NewReader(stdin),
			stdout:        &out,
			stderr:        &errBuf,
			payloads:      payloads,
			checkServerRT: func() error { return nil },
			newServices:   func(string, string) *app.Services { return activeSvc },
			runServerService: func(dataDir, _ string) error {
				svcRunCalled = true
				svcRunDataDir = dataDir
				return nil
			},
		})
		return rc, out.String(), errBuf.String()
	}

	if rc, _, errOut := execWithStdin("", "pki", "init"); rc != 0 {
		t.Fatalf("pki init: rc=%d err=%s", rc, errOut)
	}
	if rc, _, errOut := execWithStdin("", "account", "add", "--user", "alice", "--pass", "AliceInitial!2026", "--fixed-ip", "10.8.0.10"); rc != 0 {
		t.Fatalf("account add: rc=%d err=%s", rc, errOut)
	}

	// 1. account edit positional username + --password-stdin + --fixed-ip + --iroutes + --expires + --disable
	if rc, out, errOut := execWithStdin("AliceEdited!2026\n", "account", "edit", "alice",
		"--password-stdin", "--fixed-ip", "10.8.0.15", "--iroutes", "192.168.77.0/24", "--expires", "2030-12-31", "--disable"); rc != 0 {
		t.Fatalf("account edit failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	accts, _ := svc.ListAccounts()
	if len(accts) != 1 || accts[0].FixedIP != "10.8.0.15" || accts[0].Enabled || accts[0].ExpiresAt != "2030-12-31" || len(accts[0].IRoutes) != 1 {
		t.Fatalf("account edit did not persist fields: %+v", accts)
	}
	if !domain.VerifyUsersConstantTime("alice", "AliceEdited!2026", []domain.Account{{Username: "alice", PasswordHash: accts[0].PasswordHash, Enabled: true}}, time.Now()) {
		t.Fatal("account edit --password-stdin did not update password hash")
	}
	// Explicit empty password via --password "" or --password-stdin empty line MUST fail closed (never silently keep old password).
	if rc, _, errOut := execWithStdin("", "account", "edit", "alice", "--password", ""); rc == 0 || !strings.Contains(errOut, "密码不能为空") {
		t.Fatalf("expected non-zero rejection for account edit --password \"\", got rc=%d err=%q", rc, errOut)
	}
	if rc, _, errOut := execWithStdin("\n", "account", "edit", "alice", "--password-stdin"); rc == 0 || !strings.Contains(errOut, "密码不能为空") {
		t.Fatalf("expected non-zero rejection for account edit --password-stdin empty line, got rc=%d err=%q", rc, errOut)
	}
	accts, _ = svc.ListAccounts()
	if !domain.VerifyUsersConstantTime("alice", "AliceEdited!2026", []domain.Account{{Username: "alice", PasswordHash: accts[0].PasswordHash, Enabled: true}}, time.Now()) {
		t.Fatal("failed empty password edit must preserve existing password hash")
	}

	// 2. account edit --clear-fixed-ip --clear-iroutes --clear-expires --enable
	if rc, _, errOut := execWithStdin("", "account", "edit", "alice",
		"--clear-fixed-ip", "--clear-iroutes", "--clear-expires", "--enable"); rc != 0 {
		t.Fatalf("account edit clear failed: rc=%d err=%s", rc, errOut)
	}
	accts, _ = svc.ListAccounts()
	if accts[0].FixedIP != "" || len(accts[0].IRoutes) != 0 || accts[0].ExpiresAt != "" || !accts[0].Enabled {
		t.Fatalf("account edit clear fields mismatch: %+v", accts[0])
	}
	// Conflicting flags must exit 2, and `account add --disable` alias must create disabled account.
	if rc, _, _ := execWithStdin("", "account", "add", "--user", "disalias", "--pass", "DisAlias!2026", "--disable"); rc != 0 {
		t.Fatalf("account add --disable failed: rc=%d", rc)
	}
	accts, _ = svc.ListAccounts()
	foundDis := false
	for _, a := range accts {
		if a.Username == "disalias" {
			foundDis = true
			if a.Enabled {
				t.Fatal("account add --disable created an enabled account")
			}
		}
	}
	if !foundDis {
		t.Fatal("account add --disable missing from accounts")
	}
	_, _ = svc.DeleteAccount("disalias")
	if rc, _, _ := execWithStdin("", "account", "edit", "alice", "--enable", "--disable"); rc != 2 {
		t.Fatalf("expected exit 2 for --enable + --disable, got %d", rc)
	}
	if rc, _, _ := execWithStdin("", "account", "edit", "alice", "--fixed-ip", "10.8.0.5", "--clear-fixed-ip"); rc != 2 {
		t.Fatalf("expected exit 2 for --fixed-ip + --clear-fixed-ip, got %d", rc)
	}

	// 3. settings set / show --json / clear-public-host
	if rc, out, errOut := execWithStdin("", "settings", "set", "--public-host", "vpn.test.example.com", "--profile-name", "hq-vpn", "--json"); rc != 0 || !strings.Contains(out, "vpn.test.example.com") {
		t.Fatalf("settings set failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, out, errOut := execWithStdin("", "settings", "show", "--json"); rc != 0 || !strings.Contains(out, `"profile_name": "hq-vpn"`) {
		t.Fatalf("settings show --json failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, out, errOut := execWithStdin("", "settings", "set", "--clear-public-host"); rc != 0 || !strings.Contains(out, "<未预置>") {
		t.Fatalf("settings clear-public-host failed: rc=%d out=%q err=%q", rc, out, errOut)
	}

	if rc, out, errOut := execWithStdin("", "account", "list", "--json"); rc != 0 || strings.Contains(out, "password_hash") || strings.Contains(out, "pbkdf2_sha256") || !strings.Contains(out, `"username": "alice"`) {
		t.Fatalf("account list --json must strip password_hash and list alice: rc=%d out=%q err=%q", rc, out, errOut)
	}

	// 4. apply --client-to-client + firewall --os windows/linux/darwin + apply --proto tcp auto-zeros mssfix
	if rc, _, errOut := execWithStdin("", "apply", "--port", "1194", "--proto", "udp", "--client-to-client"); rc != 0 {
		t.Fatalf("apply c2c failed: rc=%d err=%s", rc, errOut)
	}
	if rc, out, errOut := execWithStdin("", "firewall", "--os", "windows"); rc != 0 || !strings.Contains(out, "EnterpriseVPN-ClientToClient") {
		t.Fatalf("firewall windows failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, out, errOut := execWithStdin("", "firewall", "--os", "linux"); rc != 0 || !strings.Contains(out, "iptables -I FORWARD -s 10.8.0.0/24 -d 10.8.0.0/24 -j ACCEPT") {
		t.Fatalf("firewall linux failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, out, errOut := execWithStdin("", "firewall", "--os", "darwin"); rc != 0 || !strings.Contains(out, "net.inet.ip.forwarding=1") {
		t.Fatalf("firewall darwin failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, _, _ := execWithStdin("", "firewall", "--os", "solaris"); rc != 2 {
		t.Fatalf("expected exit 2 for invalid --os, got %d", rc)
	}
	if rc, _, errOut := execWithStdin("", "apply", "--proto", "tcp"); rc != 0 {
		t.Fatalf("apply --proto tcp auto-mssfix failed: rc=%d err=%s", rc, errOut)
	}
	if h := svc.InspectHealth(); h.AppliedConfig == nil || h.AppliedConfig.Proto != domain.ProtoTCP || h.AppliedConfig.MSSFix != 0 {
		t.Fatalf("expected TCP with mssfix=0, got %+v", h.AppliedConfig)
	}
	// Switching back from TCP to UDP without --mssfix restores default 1400; explicit --mssfix 0 keeps 0.
	if rc, _, errOut := execWithStdin("", "apply", "--proto", "udp"); rc != 0 {
		t.Fatalf("apply --proto udp from tcp failed: rc=%d err=%s", rc, errOut)
	}
	if h := svc.InspectHealth(); h.AppliedConfig == nil || h.AppliedConfig.Proto != domain.ProtoUDP || h.AppliedConfig.MSSFix != version.DefaultMSSFix {
		t.Fatalf("expected UDP switching from TCP to restore mssfix=%d, got %+v", version.DefaultMSSFix, h.AppliedConfig)
	}
	if rc, _, errOut := execWithStdin("", "apply", "--proto", "udp", "--mssfix", "0"); rc != 0 {
		t.Fatalf("apply --proto udp --mssfix 0 failed: rc=%d err=%s", rc, errOut)
	}
	if h := svc.InspectHealth(); h.AppliedConfig == nil || h.AppliedConfig.Proto != domain.ProtoUDP || h.AppliedConfig.MSSFix != 0 {
		t.Fatalf("expected explicit UDP mssfix=0 preserved, got %+v", h.AppliedConfig)
	}

	// 5. logs & sessions list / kick validation
	logPath := svc.InspectHealth().Paths.ServerLog()
	_ = os.WriteFile(logPath, []byte("line-1\nline-2\n"), 0o600)
	if rc, out, errOut := execWithStdin("", "logs", "--lines", "10"); rc != 0 || !strings.Contains(out, "line-2") {
		t.Fatalf("logs failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, _, _ := execWithStdin("", "logs", "--lines", "0"); rc != 2 {
		t.Fatalf("expected exit 2 for --lines 0, got %d", rc)
	}
	// Stopped service returns [] cleanly without dialing management port.
	_ = ctl.Stop(0)
	if rc, out, errOut := execWithStdin("", "sessions", "list", "--json"); rc != 0 || !strings.Contains(out, "[]") {
		t.Fatalf("sessions list --json (stopped) failed: rc=%d out=%q err=%q", rc, out, errOut)
	}

	// Start an ephemeral mock management TCP server to verify live `sessions list` and `sessions kick`.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock mgmt: %v", err)
	}
	defer ln.Close()
	mgmtPort := ln.Addr().(*net.TCPAddr).Port
	var killMu sync.Mutex
	var killCmds []string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = fmt.Fprint(c, "ENTER PASSWORD:")
				sc := bufio.NewScanner(c)
				if !sc.Scan() {
					return
				}
				_, _ = fmt.Fprint(c, "SUCCESS: password is ok\r\n")
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					switch {
					case line == "status 3":
						_, _ = fmt.Fprint(c, "TITLE\tOpenVPN 2.7\r\nHEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher\r\nCLIENT_LIST\tUNDEF\tudp6:198.51.100.99:44123\t\t\t0\t0\t2026-12-08 11:59:00\t1796731140\tUNDEF\t0\t0\t[undef]\r\nCLIENT_LIST\talice\tudp6:203.0.113.5:54321\t10.8.0.10\t\t1024\t2048\t2026-12-08 12:00:00\t1796731200\talice\t1\t0\tAES-256-GCM\r\nEND\r\n")
					case strings.HasPrefix(line, "kill "), strings.HasPrefix(line, "client-kill "):
						killMu.Lock()
						killCmds = append(killCmds, line)
						killMu.Unlock()
						_, _ = fmt.Fprint(c, "SUCCESS: client killed\r\n")
					case line == "quit":
						return
					}
				}
			}(conn)
		}
	}()

	mgmtPaths := svc.InspectHealth().Paths
	_ = os.WriteFile(mgmtPaths.MgmtPWFile(), []byte("MockMgmtPass!2026\n"), 0o600)
	_ = ctl.Start(0)
	activeSvc = app.NewServices(app.Options{
		Paths:             mgmtPaths,
		Payloads:          payloads,
		SelfExePath:       filepath.Join(mgmtPaths.AppDir, version.ServerBinaryName),
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        ctl,
		NetInspector:      fakeNetInspector{},
		MgmtPort:          mgmtPort,
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})
	if rc, out, errOut := execWithStdin("", "sessions", "list", "--json"); rc != 0 || !strings.Contains(out, `"cn": "alice"`) || !strings.Contains(out, "203.0.113.5:54321") || strings.Contains(out, "UNDEF") {
		t.Fatalf("sessions list --json (live) failed or leaked UNDEF: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, out, errOut := execWithStdin("", "sessions", "kick", "--user", "alice"); rc != 0 || !strings.Contains(out, "alice") {
		t.Fatalf("sessions kick --user failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if rc, out, errOut := execWithStdin("", "sessions", "kick", "--addr", "203.0.113.5:54321"); rc != 0 || !strings.Contains(out, "203.0.113.5:54321") {
		t.Fatalf("sessions kick --addr failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	killMu.Lock()
	gotKills := append([]string(nil), killCmds...)
	killMu.Unlock()
	if len(gotKills) != 2 || gotKills[0] != "client-kill 1 "+infra.MgmtHaltAdminKick || gotKills[1] != "client-kill 1 "+infra.MgmtHaltAdminKick {
		t.Fatalf("unexpected kill commands sent to management: %v", gotKills)
	}
	if rc, _, _ := execWithStdin("", "sessions", "kick"); rc != 2 {
		t.Fatalf("expected exit 2 for sessions kick without --user/--addr, got %d", rc)
	}
	if rc, _, _ := execWithStdin("", "sessions", "kick", "--user", "alice", "--addr", "1.2.3.4:5"); rc != 2 {
		t.Fatalf("expected exit 2 for sessions kick with both --user and --addr, got %d", rc)
	}

	// 6. service run invokes runServerService and skips parent console attach.
	if shouldAttachParentConsole([]string{"service", "run"}) {
		t.Fatal("service run must NOT attach parent console")
	}
	if rc, _, errOut := execWithStdin("", "service", "run", "--data-dir", `C:\ProgramData\EnterpriseVPN\server`); rc != 0 || !svcRunCalled || svcRunDataDir != `C:\ProgramData\EnterpriseVPN\server` {
		t.Fatalf("service run failed: rc=%d called=%v dir=%q err=%q", rc, svcRunCalled, svcRunDataDir, errOut)
	}
}

func TestWindowsServerGUIAutoElevateFlow(t *testing.T) {
	_, svc, ctl, payloads := setupTestEnv(t)

	var lastBackend serverui.Backend
	var lastStderr string
	runCase := func(args []string, isAdmin, existing bool, relaunchErr error) (rc int, uiCalled, activated, errShown bool, relaunchCount int) {
		ctl.mu.Lock()
		ctl.isAdmin = isAdmin
		ctl.relaunchErr = relaunchErr
		ctl.relaunchCalled = 0
		ctl.mu.Unlock()
		lastBackend = nil
		lastStderr = ""

		var out, errBuf bytes.Buffer
		rc = runCLI(args, cliDeps{
			stdout:            &out,
			stderr:            &errBuf,
			payloads:          payloads,
			newServices:       func(string, string) *app.Services { return svc },
			shouldAutoElevate: func() bool { return true },
			activateExistingGUI: func() bool {
				activated = true
				return existing
			},
			showGUIError: func(_, _ string) { errShown = true },
			runUI: func(_ context.Context, b serverui.Backend, _ serverui.RunOptions) error {
				uiCalled = true
				lastBackend = b
				return nil
			},
		})
		lastStderr = errBuf.String()
		ctl.mu.Lock()
		relaunchCount = ctl.relaunchCalled
		ctl.mu.Unlock()
		return rc, uiCalled, activated, errShown, relaunchCount
	}

	// 1. Already admin -> opens GUI directly without activating or relaunching.
	if rc, ui, act, errBox, rel := runCase(nil, true, false, nil); rc != 0 || !ui || act || errBox || rel != 0 {
		t.Fatalf("admin GUI failed: rc=%d ui=%v act=%v errBox=%v rel=%d", rc, ui, act, errBox, rel)
	}
	// 2. Non-admin with existing instance running -> wakes existing instance and exits 0 with ZERO UAC!
	if rc, ui, act, errBox, rel := runCase(nil, false, true, nil); rc != 0 || ui || !act || errBox || rel != 0 {
		t.Fatalf("non-admin existing instance must wake without UAC: rc=%d ui=%v act=%v errBox=%v rel=%d", rc, ui, act, errBox, rel)
	}
	// 3. Non-admin without existing instance -> triggers UAC relaunch and exits 0 without opening read-only window.
	if rc, ui, act, errBox, rel := runCase([]string{"gui"}, false, false, nil); rc != 0 || ui || !act || errBox || rel != 1 {
		t.Fatalf("non-admin UAC success failed: rc=%d ui=%v act=%v errBox=%v rel=%d", rc, ui, act, errBox, rel)
	}
	// 4. User cancels UAC (ERROR_CANCELLED / ErrElevationCanceled) -> silent exit 0 without error dialog or window.
	if rc, ui, act, errBox, rel := runCase(nil, false, false, &infra.EnvironmentError{Message: "已取消", Cause: infra.ErrElevationCanceled}); rc != 0 || ui || !act || errBox || rel != 1 {
		t.Fatalf("non-admin UAC cancel must exit 0 silently: rc=%d ui=%v act=%v errBox=%v rel=%d", rc, ui, act, errBox, rel)
	}
	// 5. Non-cancel elevation failure -> shows Win32 error box and returns 1.
	if rc, ui, act, errBox, rel := runCase(nil, false, false, errors.New("shell failure")); rc != 1 || ui || !act || !errBox || rel != 1 {
		t.Fatalf("non-admin UAC fatal error must show box and return 1: rc=%d ui=%v act=%v errBox=%v rel=%d", rc, ui, act, errBox, rel)
	}
	// 6. Headless web mode when non-admin -> fails fast with exit 1, zero UI launch, zero UAC.
	if rc, ui, act, errBox, rel := runCase([]string{"web"}, false, false, nil); rc != 1 || ui || act || errBox || rel != 0 {
		t.Fatalf("non-admin headless web must fail fast: rc=%d ui=%v act=%v errBox=%v rel=%d stderr=%q", rc, ui, act, errBox, rel, lastStderr)
	}
	if !strings.Contains(lastStderr, "启动 Web 管理控制台需要") {
		t.Fatalf("expected clear privilege error on stderr for non-admin web, got %q", lastStderr)
	}
	// 7. Headless web mode when admin -> launches cleanly with CanElevate=false and ElevateSelf returning ErrUnsupported.
	if rc, ui, act, errBox, rel := runCase([]string{"web"}, true, false, nil); rc != 0 || !ui || act || errBox || rel != 0 {
		t.Fatalf("admin headless web failed: rc=%d ui=%v act=%v errBox=%v rel=%d", rc, ui, act, errBox, rel)
	}
	if lastBackend == nil {
		t.Fatal("expected runUI to receive backend adapter for admin web")
	}
	if dash, err := lastBackend.GetDashboard(context.Background()); err != nil || dash.CanElevate {
		t.Fatalf("expected headless web CanElevate=false, got %+v err=%v", dash, err)
	}
	if err := lastBackend.ElevateSelf(context.Background()); !errors.Is(err, serverui.ErrUnsupported) {
		t.Fatalf("expected headless web ElevateSelf to return ErrUnsupported, got %v", err)
	}
	// Even if privileges were checked as non-admin on a headless adapter directly, CanElevate must stay false.
	ctl.mu.Lock()
	ctl.isAdmin = false
	ctl.mu.Unlock()
	if dash, err := lastBackend.GetDashboard(context.Background()); err != nil || dash.CanElevate {
		t.Fatalf("expected headless adapter CanElevate=false even when non-admin, got %+v err=%v", dash, err)
	}
}

func TestServerCLIExportExplicitEmptyHostOverridesSavedPublicHost(t *testing.T) {
	_, svc, _, payloads := setupTestEnv(t)
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig: %v", err)
	}
	if _, err := svc.SaveSettings(infra.ServerSettings{
		PublicHost:  "198.51.100.99",
		ProfileName: "corp",
	}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	execCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		rc := runCLI(args, cliDeps{
			stdout:      &out,
			stderr:      &errBuf,
			payloads:    payloads,
			newServices: func(string, string) *app.Services { return svc },
		})
		return rc, out.String(), errBuf.String()
	}

	outDir := t.TempDir()
	// 1. Omitting --host uses saved PublicHost ("198.51.100.99").
	defaultExe := filepath.Join(outDir, "default.exe")
	if rc, _, errOut := execCLI("export", "--platform", "windows-amd64", "-o", defaultExe); rc != 0 {
		t.Fatalf("export default failed: rc=%d err=%s", rc, errOut)
	}
	rawDef, _ := os.ReadFile(defaultExe)
	profDef, err := domain.ReadOverlayFromExecutable(rawDef)
	if err != nil || profDef.ServerHost != "198.51.100.99" {
		t.Fatalf("expected default export to embed saved PublicHost, got host=%q err=%v", profDef.ServerHost, err)
	}

	// 2. Explicit `--host ""` clears PublicHost so exported binary has empty default gateway.
	emptyExe := filepath.Join(outDir, "empty-host.exe")
	if rc, _, errOut := execCLI("export", "--platform", "windows-amd64", "--host", "", "-o", emptyExe); rc != 0 {
		t.Fatalf("export --host \"\" failed: rc=%d err=%s", rc, errOut)
	}
	rawEmpty, _ := os.ReadFile(emptyExe)
	profEmpty, err := domain.ReadOverlayFromExecutable(rawEmpty)
	if err != nil || profEmpty.ServerHost != "" {
		t.Fatalf("expected export --host \"\" to clear ServerHost, got host=%q err=%v", profEmpty.ServerHost, err)
	}

	// 3. Explicit `--host ""` on `.ovpn` must reject instead of silently falling back to saved PublicHost.
	emptyOVPN := filepath.Join(outDir, "empty.ovpn")
	if rc, _, errOut := execCLI("export", "--platform", "ovpn", "--host", "", "-o", emptyOVPN); rc == 0 || !strings.Contains(errOut, "导出通用 .ovpn") {
		t.Fatalf("expected export --platform ovpn --host \"\" to fail closed, got rc=%d err=%q", rc, errOut)
	}
}

func TestSessionsListJSONEmptyOutputsArray(t *testing.T) {
	_, svc, _, payloads := setupTestEnv(t)

	var out, errBuf bytes.Buffer
	rc := runCLI([]string{"sessions", "list", "--json"}, cliDeps{
		stdout:      &out,
		stderr:      &errBuf,
		payloads:    payloads,
		newServices: func(string, string) *app.Services { return svc },
	})
	if rc != 0 {
		t.Fatalf("sessions list --json failed: rc=%d err=%s", rc, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("expected empty sessions JSON to be [], got %q", out.String())
	}
}

func TestServerCLIBackupExportImportRoundTrip(t *testing.T) {
	_, srcSvc, _, payloads := setupTestEnv(t)
	if _, err := srcSvc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if _, err := srcSvc.CreateAccount(app.CreateAccountInput{
		Username: "cli.backup.user",
		Password: "CliBackupPass!2026",
		Enabled:  true,
		FixedIP:  "10.8.0.44",
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := srcSvc.SaveSettings(infra.ServerSettings{
		PublicHost:  "vpn.cli-backup.example.com",
		ProfileName: "cli-backup",
	}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if _, err := srcSvc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig: %v", err)
	}

	zipPath := filepath.Join(t.TempDir(), "server-backup.zip")
	var out, errBuf bytes.Buffer
	rc := runCLI([]string{"backup", "export", "-o", zipPath}, cliDeps{
		stdout:      &out,
		stderr:      &errBuf,
		payloads:    payloads,
		newServices: func(string, string) *app.Services { return srcSvc },
	})
	if rc != 0 || !strings.Contains(out.String(), "已导出备份:") {
		t.Fatalf("backup export CLI failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	if _, err := os.Stat(zipPath); err != nil {
		t.Fatalf("expected exported zip at %s: %v", zipPath, err)
	}

	// Import into a brand new server instance via CLI (positional path before flags).
	_, dstSvc, _, _ := setupTestEnv(t)
	out.Reset()
	errBuf.Reset()
	rc = runCLI([]string{"backup", "import", zipPath}, cliDeps{
		stdout:      &out,
		stderr:      &errBuf,
		payloads:    payloads,
		newServices: func(string, string) *app.Services { return dstSvc },
	})
	if rc != 0 || !strings.Contains(out.String(), "服务端备份已导入并恢复") {
		t.Fatalf("backup import CLI failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	accts, err := dstSvc.ListAccounts()
	if err != nil || len(accts) != 1 || accts[0].Username != "cli.backup.user" || accts[0].FixedIP != "10.8.0.44" {
		t.Fatalf("expected restored account cli.backup.user, got %+v err=%v", accts, err)
	}
	st := dstSvc.GetSettings()
	if st.PublicHost != "vpn.cli-backup.example.com" || st.ProfileName != "cli-backup" {
		t.Fatalf("expected restored settings, got %+v", st)
	}

	// Verify adapter ExportBackup + ImportBackup contract too.
	adapter := newBackendAdapter(dstSvc, nil, false)
	ctx := context.Background()
	art, err := adapter.ExportBackup(ctx)
	if err != nil || art == nil || len(art.Data) == 0 || art.ContentType != "application/zip" {
		t.Fatalf("adapter.ExportBackup failed: art=%+v err=%v", art, err)
	}
	impRes, err := adapter.ImportBackup(ctx, art.Data)
	if err != nil || impRes == nil || !impRes.OK {
		t.Fatalf("adapter.ImportBackup failed: res=%+v err=%v", impRes, err)
	}
}

func TestOfflineServicesIsolationUppercaseProtoStdinCapAndVerifyClientRegularFile(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "offline-data")
	persistedOvpn := filepath.Join(root, "persisted-ovpn")
	explicitOvpn := filepath.Join(root, "explicit-ovpn")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Seed settings.json with a saved openvpn_dir so NewServices would re-resolve host paths if Offline were not honored.
	settingsBytes, _ := json.Marshal(infra.ServerSettings{
		OpenVPNDir:  persistedOvpn,
		PublicHost:  "offline.example.com",
		ProfileName: "offline-prof",
	})
	if err := os.WriteFile(filepath.Join(dataDir, "settings.json"), settingsBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Offline without --openvpn-dir: must keep ServiceExe == "" and isolated dataDir/openvpn, NOT persistedOvpn!
	offSvc, err := newOfflineServices(app.EmbeddedPayloads{}, dataDir, "")
	if err != nil {
		t.Fatalf("newOfflineServices failed: %v", err)
	}
	hOff := offSvc.InspectHealth()
	if hOff.Paths.ServiceExe != "" {
		t.Fatalf("offline mode must never restore host ServiceExe, got %q", hOff.Paths.ServiceExe)
	}
	wantDefaultOvpn, _ := filepath.Abs(filepath.Join(dataDir, "openvpn"))
	if hOff.Paths.OpenVPNDir != wantDefaultOvpn || !hOff.Paths.OpenVPNInstalled {
		t.Fatalf("offline mode must ignore settings.json openvpn_dir: got dir=%q installed=%v want=%q",
			hOff.Paths.OpenVPNDir, hOff.Paths.OpenVPNInstalled, wantDefaultOvpn)
	}
	// Saving settings in offline mode must also keep ServiceExe == "" and OpenVPNInstalled == true.
	if _, err := offSvc.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  explicitOvpn,
		PublicHost:  "offline2.example.com",
		ProfileName: "offline-prof2",
	}); err != nil {
		t.Fatalf("offline SaveSettings failed: %v", err)
	}
	if hAfter := offSvc.InspectHealth(); hAfter.Paths.ServiceExe != "" || hAfter.Paths.OpenVPNDir != wantDefaultOvpn {
		t.Fatalf("offline SaveSettings must not alter offline paths/ServiceExe: got %+v", hAfter.Paths)
	}

	// 2. Offline WITH explicit --openvpn-dir: ConfigDir and LogDir must match platform ResolveRuntimePaths!
	offExplicit, err := newOfflineServices(app.EmbeddedPayloads{}, dataDir, explicitOvpn)
	if err != nil {
		t.Fatalf("newOfflineServices(explicit) failed: %v", err)
	}
	refPaths := infra.ResolveRuntimePaths(defaultAppDir(), dataDir, explicitOvpn)
	hExp := offExplicit.InspectHealth()
	if hExp.Paths.ServiceExe != "" || !hExp.Paths.ExplicitOpenVPNDir {
		t.Fatalf("offline explicit paths invalid: ServiceExe=%q Explicit=%v", hExp.Paths.ServiceExe, hExp.Paths.ExplicitOpenVPNDir)
	}
	if hExp.Paths.ConfigDir != refPaths.ConfigDir || hExp.Paths.LogDir != refPaths.LogDir {
		t.Fatalf("offline explicit ConfigDir/LogDir mismatch: got (%q, %q), want (%q, %q)",
			hExp.Paths.ConfigDir, hExp.Paths.LogDir, refPaths.ConfigDir, refPaths.LogDir)
	}

	// 3. Uppercase --proto TCP / --proto UDP must properly zero and restore mssfix=1400.
	_, svc, _, payloads := setupTestEnv(t)
	execCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		rc := runCLI(args, cliDeps{
			stdout:      &out,
			stderr:      &errBuf,
			payloads:    payloads,
			newServices: func(string, string) *app.Services { return svc },
		})
		return rc, out.String(), errBuf.String()
	}
	if rc, _, errOut := execCLI("pki", "init"); rc != 0 {
		t.Fatalf("pki init: rc=%d err=%s", rc, errOut)
	}
	if rc, _, errOut := execCLI("apply", "--proto", "TCP"); rc != 0 {
		t.Fatalf("apply --proto TCP failed: rc=%d err=%s", rc, errOut)
	}
	if h := svc.InspectHealth(); h.AppliedConfig == nil || h.AppliedConfig.Proto != domain.ProtoTCP || h.AppliedConfig.MSSFix != 0 {
		t.Fatalf("expected uppercase --proto TCP to set tcp/mssfix=0, got %+v", h.AppliedConfig)
	}
	if rc, _, errOut := execCLI("apply", "--proto", "UDP"); rc != 0 {
		t.Fatalf("apply --proto UDP failed: rc=%d err=%s", rc, errOut)
	}
	if h := svc.InspectHealth(); h.AppliedConfig == nil || h.AppliedConfig.Proto != domain.ProtoUDP || h.AppliedConfig.MSSFix != version.DefaultMSSFix {
		t.Fatalf("expected uppercase --proto UDP from TCP to restore mssfix=%d, got %+v", version.DefaultMSSFix, h.AppliedConfig)
	}

	// 4. readSingleLineFromStdin caps input at 64 KiB cleanly.
	okLine := strings.Repeat("a", 64*1024)
	if got, err := readSingleLineFromStdin(strings.NewReader(okLine + "\n")); err != nil || len(got) != 64*1024 {
		t.Fatalf("expected 64 KiB line accepted, len=%d err=%v", len(got), err)
	}
	tooLong := strings.Repeat("b", 64*1024+16) + "\n"
	if _, err := readSingleLineFromStdin(strings.NewReader(tooLong)); err == nil {
		t.Fatal("expected >64 KiB stdin line rejected cleanly")
	}

	// 5. verify-client rejects non-regular targets (e.g., directory) via infra.ReadRegularFile.
	if rc, _, errOut := execCLI("verify-client", root); rc == 0 || !strings.Contains(errOut, "CLIENT INVALID") {
		t.Fatalf("expected verify-client on directory rejected cleanly, rc=%d err=%q", rc, errOut)
	}
}

func TestGetDashboardReusesInspectHealthAccounts(t *testing.T) {
	_, svc, _, _ := setupTestEnv(t)
	adapter := newBackendAdapter(svc, nil, false)
	ctx := context.Background()

	// Fresh server with no PKI and no accounts -> HasBackupableData=false, IPv4ForwardingNeeded=false.
	d0, err := adapter.GetDashboard(ctx)
	if err != nil {
		t.Fatalf("GetDashboard(empty): %v", err)
	}
	if d0.HasBackupableData || d0.AccountsTotal != 0 || d0.AccountsEnabled != 0 || d0.IPv4ForwardingNeeded {
		t.Fatalf("unexpected empty dashboard: hasBackup=%v total=%d enabled=%d fwdNeeded=%v",
			d0.HasBackupableData, d0.AccountsTotal, d0.AccountsEnabled, d0.IPv4ForwardingNeeded)
	}

	// Create an enabled account with iroute BEFORE PKI init -> HasBackupableData=true and IPv4ForwardingNeeded=true purely from reused health.Accounts!
	if _, err := adapter.CreateAccount(ctx, serverui.CreateAccountRequest{
		Username: "branch.ops",
		Password: "BranchOpsPass!2026",
		Enabled:  true,
		IRoutes:  []string{"192.168.77.0/24"},
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	d1, err := adapter.GetDashboard(ctx)
	if err != nil {
		t.Fatalf("GetDashboard(account only): %v", err)
	}
	if !d1.HasBackupableData || d1.AccountsTotal != 1 || d1.AccountsEnabled != 1 || !d1.IPv4ForwardingNeeded {
		t.Fatalf("expected GetDashboard to derive counts/backup/forwarding from reused accounts, got hasBackup=%v total=%d enabled=%d fwdNeeded=%v",
			d1.HasBackupableData, d1.AccountsTotal, d1.AccountsEnabled, d1.IPv4ForwardingNeeded)
	}
}

func TestBuildCertDetailCARangeLabels(t *testing.T) {
	_, svc, _, _ := setupTestEnv(t)
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	pkiDir := svc.InspectHealth().Paths.PKIDir()

	expired := buildCertDetail(pkiDir, domain.CertSummary{Present: true, Valid: false, CADaysLeft: -1})
	if !strings.Contains(expired.CARange, "(已过期)") {
		t.Fatalf("expected CARange to contain (已过期) when CADaysLeft < 0, got %q", expired.CARange)
	}

	under24h := buildCertDetail(pkiDir, domain.CertSummary{Present: true, Valid: true, CADaysLeft: 0})
	if !strings.Contains(under24h.CARange, "(不足 24 小时)") {
		t.Fatalf("expected CARange to contain (不足 24 小时) when CADaysLeft == 0, got %q", under24h.CARange)
	}

	normal := buildCertDetail(pkiDir, domain.CertSummary{Present: true, Valid: true, CADaysLeft: 45})
	if !strings.Contains(normal.CARange, "(余 45 天)") {
		t.Fatalf("expected CARange to contain (余 45 天) when CADaysLeft == 45, got %q", normal.CARange)
	}
}

func TestFormatServerCLIStatusPKI(t *testing.T) {
	cases := []struct {
		name string
		cert domain.CertSummary
		want string
	}{
		{"absent", domain.CertSummary{Present: false}, "未初始化"},
		{"valid", domain.CertSummary{Present: true, Valid: true, ServerDaysLeft: 824, CADaysLeft: 3649}, "服务端 剩余 824 天 · CA 剩余 3649 天"},
		{"under24h", domain.CertSummary{Present: true, Valid: true, ServerDaysLeft: 0, CADaysLeft: 0}, "服务端 不足 24 小时 · CA 不足 24 小时"},
		{"expired", domain.CertSummary{Present: true, Valid: false, ServerDaysLeft: -1, CADaysLeft: -2}, "服务端 已过期 · CA 已过期"},
		{"invalid_non_expired", domain.CertSummary{Present: true, Valid: false, ServerDaysLeft: 120, CADaysLeft: 3000}, "服务端 校验异常 · CA 剩余 3000 天"},
	}
	for _, tc := range cases {
		if got := formatServerCLIStatusPKI(tc.cert); got != tc.want {
			t.Errorf("%s: formatServerCLIStatusPKI = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestBackendAdapterUninstallWarningAndPurgeState(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "EnterpriseVPN", "server")
	ovpnDir := filepath.Join(tmp, "ovpn")
	if err := os.MkdirAll(filepath.Join(ovpnDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	ovpnExe := filepath.Join(ovpnDir, "bin", "openvpn")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
	}
	if err := os.WriteFile(ovpnExe, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}

	paths := infra.RuntimePaths{
		AppDir:                  tmp,
		DataDir:                 dataDir,
		OpenVPNDir:              ovpnDir,
		BinDir:                  filepath.Join(ovpnDir, "bin"),
		ConfigDir:               filepath.Join(dataDir, "config"),
		LogDir:                  filepath.Join(dataDir, "log"),
		OpenVPNExe:              ovpnExe,
		OpenVPNInstalled:        true,
		BundledRuntimeAvailable: true,
		ExplicitOpenVPNDir:      true,
	}
	cleanupWarn := "移除 tap-windows6 驱动 oem6.inf 未完全成功：access denied"
	svc := app.NewServices(app.Options{
		Paths:             paths,
		AllowUserProfile:  true,
		SkipPostStartWait: true,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        &fakeServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		NetInspector:      fakeNetInspector{},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			return infra.RuntimeCleanupResult{
				Steps:   []string{cleanupWarn},
				Warning: cleanupWarn,
			}, nil
		},
	})
	adapter := newBackendAdapter(svc, nil, true)

	// Fresh state before any write: DataDir does not exist -> HasServerData must be false.
	d0, err := adapter.GetDashboard(ctx)
	if err != nil {
		t.Fatalf("GetDashboard(fresh): %v", err)
	}
	if d0.HasServerData {
		t.Fatalf("expected HasServerData=false on fresh dataDir, got true")
	}

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	d1, err := adapter.GetDashboard(ctx)
	if err != nil {
		t.Fatalf("GetDashboard(after PKI): %v", err)
	}
	if !d1.HasServerData {
		t.Fatalf("expected HasServerData=true after PKI init")
	}

	// Full uninstall: export backup first so GUI purge gate passes, then verify warning propagated AND DataDir deleted -> HasServerData becomes false.
	bArt, err := svc.ExportBackup()
	if err != nil {
		t.Fatalf("ExportBackup before GUI purge: %v", err)
	}
	resPurge, err := adapter.UninstallServer(ctx, bArt.DataFingerprint)
	if err != nil {
		t.Fatalf("UninstallServer: %v", err)
	}
	if resPurge.Warning != cleanupWarn {
		t.Fatalf("expected purge Warning=%q propagated, got %q", cleanupWarn, resPurge.Warning)
	}
	if !strings.Contains(resPurge.Message, "未完全完成") {
		t.Fatalf("expected honest partial-cleanup message, got %q", resPurge.Message)
	}
	dPurge, err := adapter.GetDashboard(ctx)
	if err != nil {
		t.Fatalf("GetDashboard(after purge): %v", err)
	}
	if dPurge.HasServerData {
		t.Fatalf("expected HasServerData=false after purge uninstall")
	}

	// Error path: cleanup warning must also be surfaced in returned error and operation log.
	svcErr := app.NewServices(app.Options{
		Paths:             paths,
		AllowUserProfile:  true,
		SkipPostStartWait: true,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        &fakeServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		NetInspector:      fakeNetInspector{},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			return infra.RuntimeCleanupResult{
				Steps:   []string{cleanupWarn},
				Warning: cleanupWarn,
			}, errors.New("simulated cleanup failure")
		},
	})
	adapterErr := newBackendAdapter(svcErr, nil, true)
	if _, err := adapterErr.UninstallServer(ctx, ""); err == nil || !strings.Contains(err.Error(), cleanupWarn) {
		t.Fatalf("expected UninstallServer error to include warning %q, got %v", cleanupWarn, err)
	}
}

func TestShouldAttachParentConsoleForGUIHeadless(t *testing.T) {
	if !shouldAttachParentConsole([]string{"gui", "--headless"}) {
		t.Fatal("expected gui --headless to attach parent console so auth URL is visible")
	}
	if !shouldAttachParentConsole([]string{"gui", "-headless=true"}) {
		t.Fatal("expected gui -headless=true to attach parent console")
	}
	if shouldAttachParentConsole([]string{"gui"}) {
		t.Fatal("plain gui launch must not attach parent console")
	}
}

func TestServerCLIRejectsTrailingArgsAndHelpReturnsZero(t *testing.T) {
	_, svc, _, payloads := setupTestEnv(t)

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		rc := runCLI(args, cliDeps{
			stdin:       strings.NewReader(""),
			stdout:      &out,
			stderr:      &errBuf,
			payloads:    payloads,
			newServices: func(string, string) *app.Services { return svc },
		})
		return rc, out.String(), errBuf.String()
	}

	// Trailing stray positional arguments MUST be rejected with exit code 2 instead of
	// silently dropping subsequent --data-dir / --openvpn-dir flags.
	for _, badArgs := range [][]string{
		{"service", "status", "extra", "--data-dir", "/tmp/ignored"},
		{"uninstall", "--yes", "extra"},
		{"apply", "extra"},
		{"status", "extra"},
		{"logs", "extra"},
		{"firewall", "extra"},
		{"export", "extra"},
		{"settings", "show", "extra"},
		{"sessions", "list", "extra"},
		{"pki", "init", "extra"},
	} {
		rc, _, errOut := run(badArgs...)
		if rc != 2 {
			t.Fatalf("%v expected exit 2, got %d (stderr=%q)", badArgs, rc, errOut)
		}
	}

	// Subcommand --help must return exit code 0 without executing destructive actions.
	for _, helpArgs := range [][]string{
		{"status", "--help"},
		{"service", "--help"},
		{"service", "status", "--help"},
		{"service", "autostart", "--help"},
		{"uninstall", "--help"},
		{"pki", "--help"},
		{"account", "--help"},
		{"backup", "--help"},
	} {
		rc, _, errOut := run(helpArgs...)
		if rc != 0 {
			t.Fatalf("help %v expected exit 0, got %d (stderr=%q)", helpArgs, rc, errOut)
		}
	}
}
