package app

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

type mockServiceCtl struct {
	mu             sync.Mutex
	isAdmin        bool
	state          domain.ServiceState
	autoStart      bool
	startCount     int
	stopCount      int
	restartCount   int
	installCount   int
	uninstallCount int
	startErr       error
	installErr     error
	failNextStart  bool
	failRestart    bool
}

func (m *mockServiceCtl) QueryState() (domain.ServiceState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state, nil
}
func (m *mockServiceCtl) QueryAutoStart() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.autoStart, nil
}
func (m *mockServiceCtl) SetAutoStart(enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.autoStart = enabled
	return nil
}
func (m *mockServiceCtl) Start(time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.startCount++
	if m.failNextStart {
		m.failNextStart = false
		return errors.New("simulated service start failure")
	}
	if m.startErr != nil {
		return m.startErr
	}
	m.state = domain.ServiceRunning
	return nil
}
func (m *mockServiceCtl) Stop(time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopCount++
	m.state = domain.ServiceStopped
	return nil
}
func (m *mockServiceCtl) Restart(time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.restartCount++
	if m.failRestart {
		m.state = domain.ServiceStopped
		return errors.New("simulated service restart failure")
	}
	m.state = domain.ServiceRunning
	return nil
}
func (m *mockServiceCtl) Install() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.installCount++
	if m.installErr != nil {
		return nil, m.installErr
	}
	if m.state == domain.ServiceNotInstalled {
		m.state = domain.ServiceStopped
	}
	return []string{"mock service installed"}, nil
}
func (m *mockServiceCtl) Uninstall(time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.uninstallCount++
	m.state = domain.ServiceNotInstalled
	m.autoStart = false
	return nil
}
func (m *mockServiceCtl) IsAdmin() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isAdmin
}
func (m *mockServiceCtl) RequestAdminRelaunch([]string) error { return nil }

type mockNetInspector struct {
	portListening bool
	mgmtListening bool
	forwarding    bool
	ownerErr      error
}

func (n *mockNetInspector) IsPortListening(proto domain.Proto, port int, _ string) (bool, error) {
	if proto == domain.ProtoTCP && port != 1194 {
		return n.mgmtListening, nil
	}
	return n.portListening, nil
}
func (n *mockNetInspector) VerifyLocalTCPPortOwner(int, string) error { return n.ownerErr }
func (n *mockNetInspector) IsIPv4ForwardingEnabled() (bool, error)    { return n.forwarding, nil }

func startMockMgmtServer(t *testing.T, pwFile string) (int, *[]string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var killed []string

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				pwBytes, _ := os.ReadFile(pwFile)
				wantPW := strings.TrimSpace(string(pwBytes))
				_, _ = io.WriteString(c, "ENTER PASSWORD:")
				r := bufio.NewReader(c)
				gotPW, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(gotPW) != wantPW {
					_, _ = io.WriteString(c, "ERROR: bad password\r\n")
					return
				}
				_, _ = io.WriteString(c, "SUCCESS: password is accepted\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case cmd == "status 3":
						_, _ = io.WriteString(c, "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\r\n")
						_, _ = io.WriteString(c, "CLIENT_LIST\talice\t203.0.113.9:54321\t10.8.0.2\t\t1000\t2000\t2026-12-08 11:00:00\t1796727600\talice\t42\t0\r\n")
						_, _ = io.WriteString(c, "END\r\n")
					case strings.HasPrefix(cmd, "client-kill "):
						mu.Lock()
						killed = append(killed, cmd)
						mu.Unlock()
						_, _ = io.WriteString(c, "SUCCESS: client-kill command succeeded\r\n")
					case strings.HasPrefix(cmd, "kill "):
						mu.Lock()
						killed = append(killed, cmd)
						mu.Unlock()
						_, _ = io.WriteString(c, "SUCCESS: halted\r\n")
					case cmd == "quit":
						return
					}
				}
			}(conn)
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, &killed, func() { _ = ln.Close() }
}

func TestServicesEndToEndLifecycle(t *testing.T) {
	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	dataDir := filepath.Join(root, "data")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	ovpnBinName := "openvpn"
	selfBinName := "enterprise-vpn-server"
	if runtime.GOOS == "windows" {
		ovpnBinName = "openvpn.exe"
		selfBinName = "enterprise-vpn-server.exe"
	}
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	_ = os.MkdirAll(binDir, 0o755)
	_ = os.MkdirAll(cfgDir, 0o755)
	_ = os.MkdirAll(logDir, 0o755)
	fakeOvpnExe := filepath.Join(binDir, ovpnBinName)
	_ = os.WriteFile(fakeOvpnExe, []byte("fake-openvpn"), 0o755)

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

	selfBinary := filepath.Join(appDir, selfBinName)
	_ = os.MkdirAll(appDir, 0o755)
	_ = os.WriteFile(selfBinary, []byte("MZ-enterprise-vpn-server-self-binary"), 0o755)

	mgmtPort, killedRef, stopMgmt := startMockMgmtServer(t, paths.MgmtPWFile())
	defer stopMgmt()

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled}
	netInsp := &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true}
	acl := &infra.NoopACLManager{}

	svc := NewServices(Options{
		Paths:       paths,
		SelfExePath: selfBinary,
		Payloads: EmbeddedPayloads{
			ClientStubWindows: []byte("MZ-win-client-stub"),
			ClientStubLinux:   []byte("\x7fELF-linux-client-stub"),
		},
		ACL:          acl,
		ServiceCtl:   svcCtl,
		NetInspector: netInsp,
		DeployRuntimeFn: func(string, infra.ACLManager) (infra.DeployRuntimeResult, error) {
			return infra.DeployRuntimeResult{TargetDir: ovpnDir, Steps: []string{"mock runtime deployed"}}, nil
		},
		MgmtPort:          mgmtPort,
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})

	// 1. Initial health shows unconfigured + missing PKI.
	h0 := svc.InspectHealth()
	if !slices.Contains(h0.DriftFlags, domain.DriftUnconfigured) || !slices.Contains(h0.DriftFlags, domain.DriftPKIMissing) {
		t.Fatalf("expected initial drift flags, got %v", h0.DriftFlags)
	}

	// 2. InitPKI + duplicate rejection.
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI failed: %v", err)
	}
	if _, err := svc.InitPKI(false); err == nil {
		t.Fatal("expected duplicate InitPKI rejected")
	}

	// 3. Create account with static IP and iroute before applying config.
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username:  "alice",
		Password:  "AliceStrong!2026",
		Enabled:   true,
		FixedIP:   "10.8.0.10",
		ExpiresAt: "2029-12-31",
		IRoutes:   []string{"192.168.50.0/24"},
	}); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	// 4. Transactional ApplyNetworkConfig deploys auth, PKI, CCD, management.pw, server.ovpn, and starts service.
	cfg := domain.DefaultServerNetworkConfig()
	cfg.PushRoutes = []string{"172.16.0.0/16"}
	applyRes, err := svc.ApplyNetworkConfig(cfg, domain.SubnetStrategyAbort)
	if err != nil {
		t.Fatalf("ApplyNetworkConfig failed: %v", err)
	}
	if len(applyRes.Logs) == 0 {
		t.Fatal("expected apply logs")
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir, "enterprise-vpn-server.exe")); !os.IsNotExist(err) {
		t.Fatal("data directory must not contain a duplicate enterprise-vpn-server.exe copy")
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir, "enterprise-vpn-server")); !os.IsNotExist(err) {
		t.Fatal("data directory must not contain a duplicate enterprise-vpn-server copy")
	}
	effectivePaths := svc.InspectHealth().Paths
	ovpnBytes, err := os.ReadFile(effectivePaths.ServerOVPN())
	if err != nil {
		t.Fatalf("read server.ovpn failed: %v", err)
	}
	parsedOVPN, err := domain.ParseServerConfig(string(ovpnBytes))
	if err != nil || !samePath(parsedOVPN.Paths.AuthDataDir, effectivePaths.DataDir) || !strings.Contains(string(ovpnBytes), `auth-verify`) {
		t.Fatalf("expected auth-verify with data dir %q in server.ovpn, parsed=%+v err=%v\n%s", effectivePaths.DataDir, parsedOVPN, err, string(ovpnBytes))
	}
	if _, err := os.Stat(filepath.Join(effectivePaths.ConfigDir, "ca.key")); !os.IsNotExist(err) {
		t.Fatal("ca.key must never be placed in config dir")
	}

	// 5. InspectHealth now shows zero drifts and live session stats from mock mgmt server.
	h1 := svc.InspectHealth()
	if len(h1.DriftFlags) != 0 {
		t.Fatalf("expected zero drift flags after apply, got %v", h1.DriftFlags)
	}
	if h1.OnlineCount != 1 || h1.TotalBytesRx != 1000 || h1.TotalBytesTx != 2000 {
		t.Fatalf("expected live session stats in health snapshot, got count=%d rx=%d tx=%d", h1.OnlineCount, h1.TotalBytesRx, h1.TotalBytesTx)
	}

	// 6. Save settings and verify Windows/Linux/macOS single-file exports + standard OVPN + unsupported platform rejection.
	if _, err := svc.SaveSettings(infra.ServerSettings{OpenVPNDir: ovpnDir, PublicHost: "vpn.corp.example.com", ProfileName: "总部办公"}); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}

	winArt, err := svc.ExportClientBinary("windows-amd64", "", "")
	if err != nil || winArt.Filename != "enterprise-vpn-client-总部办公-windows-amd64.exe" {
		t.Fatalf("Export windows-amd64 failed: %+v %v", winArt.Filename, err)
	}
	if prof, err := domain.ReadOverlayFromExecutable(winArt.Data); err != nil || prof.ServerHost != "vpn.corp.example.com" {
		t.Fatalf("windows overlay verification failed: %+v %v", prof, err)
	}

	linuxArt, err := svc.ExportClientBinary("linux-amd64", "", "")
	if err != nil || linuxArt.Filename != "enterprise-vpn-client-总部办公-linux-amd64" {
		t.Fatalf("Export linux-amd64 failed: %+v %v", linuxArt.Filename, err)
	}
	if prof, err := domain.ReadOverlayFromExecutable(linuxArt.Data); err != nil || prof.Port != 1194 {
		t.Fatalf("linux overlay verification failed: %+v %v", prof, err)
	}

	if _, err := svc.ExportClientBinary("freebsd-arm64", "", ""); err == nil {
		t.Fatal("expected unsupported platform rejected by three-platform whitelist")
	}

	ovpnArt, err := svc.ExportStandardOVPN("", "")
	if err != nil || ovpnArt.Filename != "总部办公.ovpn" || !strings.Contains(string(ovpnArt.Data), "remote vpn.corp.example.com 1194") {
		t.Fatalf("ExportStandardOVPN failed: %q %v", ovpnArt.Filename, err)
	}

	// 6b. Empty saved PublicHost: single-file Windows/Linux/macOS exports succeed with ServerHost="",
	// while .ovpn export rejects empty host with a clear validation error.
	if _, err := svc.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  ovpnDir,
		PublicHost:  "",
		ProfileName: "总部办公",
	}); err != nil {
		t.Fatalf("SaveSettings(empty host) failed: %v", err)
	}
	winNoHost, err := svc.ExportClientBinary("windows-amd64", "", "")
	if err != nil {
		t.Fatalf("Export windows-amd64 without host failed: %v", err)
	}
	if prof, err := domain.ReadOverlayFromExecutable(winNoHost.Data); err != nil || prof.ServerHost != "" || prof.Port != 1194 {
		t.Fatalf("windows empty-host overlay mismatch: %+v %v", prof, err)
	}
	linuxNoHost, err := svc.ExportClientBinary("linux-amd64", "", "")
	if err != nil {
		t.Fatalf("Export linux-amd64 without host failed: %v", err)
	}
	if prof, err := domain.ReadOverlayFromExecutable(linuxNoHost.Data); err != nil || prof.ServerHost != "" || prof.Port != 1194 {
		t.Fatalf("linux empty-host overlay mismatch: %+v %v", prof, err)
	}
	if _, err := svc.ExportStandardOVPN("", ""); err == nil || !strings.Contains(err.Error(), "导出通用 .ovpn") {
		t.Fatalf("ExportStandardOVPN without host expected clear validation error, got %v", err)
	}
	if ovpnInline, err := svc.ExportStandardOVPN("198.51.100.10", ""); err != nil || !strings.Contains(string(ovpnInline.Data), "remote 198.51.100.10 1194") {
		t.Fatalf("ExportStandardOVPN with inline host failed: %v", err)
	}
	// Restore saved host for subsequent checks.
	if _, err := svc.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  ovpnDir,
		PublicHost:  "vpn.corp.example.com",
		ProfileName: "总部办公",
	}); err != nil {
		t.Fatalf("SaveSettings restore failed: %v", err)
	}

	// 7. RenewServerCert keeps CA intact, rotates server.key, and restarts running service.
	prevRestarts := svcCtl.restartCount
	if _, err := svc.RenewServerCert(); err != nil {
		t.Fatalf("RenewServerCert failed: %v", err)
	}
	if svcCtl.restartCount != prevRestarts+1 {
		t.Fatal("expected RenewServerCert to restart running service")
	}

	// 8. Updating active iroutes atomically re-renders server.ovpn & restarts service (zero DriftIRouteUnapplied);
	// disabling account removes its active iroutes automatically and triggers live HALT,ADMIN_KICK.
	restartsBeforeIRoute := svcCtl.restartCount
	_, updActiveRes, err := svc.UpdateAccount(UpdateAccountInput{
		Username:  "alice",
		Enabled:   true,
		FixedIP:   "10.8.0.10",
		ExpiresAt: "2029-12-31",
		IRoutes:   []string{"192.168.60.0/24"},
	})
	if err != nil {
		t.Fatalf("UpdateAccount (add active iroute) failed: %v", err)
	}
	if updActiveRes.Warning != "" {
		t.Fatalf("expected clean auto-sync without iroute drift warning, got %q", updActiveRes.Warning)
	}
	if svcCtl.restartCount != restartsBeforeIRoute+1 {
		t.Fatalf("expected active iroute change to restart running service automatically, restarts=%d before=%d", svcCtl.restartCount, restartsBeforeIRoute)
	}
	ovpnAfterIRoute, err := os.ReadFile(effectivePaths.ServerOVPN())
	if err != nil || !strings.Contains(string(ovpnAfterIRoute), "route 192.168.60.0 255.255.255.0") {
		t.Fatalf("expected server.ovpn to include synced client iroute, err=%v", err)
	}
	if hActive := svc.InspectHealth(); slices.Contains(hActive.DriftFlags, domain.DriftIRouteUnapplied) {
		t.Fatalf("expected zero DriftIRouteUnapplied after auto-sync, got %v", hActive.DriftFlags)
	}

	_, updRes, err := svc.UpdateAccount(UpdateAccountInput{
		Username:  "alice",
		Enabled:   false,
		FixedIP:   "10.8.0.10",
		ExpiresAt: "2029-12-31",
		IRoutes:   []string{"192.168.60.0/24"},
	})
	if err != nil {
		t.Fatalf("UpdateAccount (disable) failed: %v", err)
	}
	if updRes.Warning != "" {
		t.Fatalf("expected clean disable auto-sync without warning, got %q", updRes.Warning)
	}
	ovpnAfterDisable, err := os.ReadFile(effectivePaths.ServerOVPN())
	if err != nil || strings.Contains(string(ovpnAfterDisable), "route 192.168.60.0 255.255.255.0") {
		t.Fatalf("expected disabled account iroute removed from server.ovpn, err=%v", err)
	}
	h2 := svc.InspectHealth()
	if slices.Contains(h2.DriftFlags, domain.DriftIRouteUnapplied) {
		t.Fatalf("expected zero DriftIRouteUnapplied after disabling account, got %v", h2.DriftFlags)
	}

	// 9. Subnet migration preview & remap_offset apply.
	conflicts, err := svc.PreviewSubnetChange("10.9.0.0/24")
	if err != nil || len(conflicts) != 1 || conflicts[0].RemappedIP != "10.9.0.10" {
		t.Fatalf("PreviewSubnetChange unexpected: %+v %v", conflicts, err)
	}
	cfg2 := cfg
	cfg2.VPNNetwork = "10.9.0.0/24"
	if _, err := svc.ApplyNetworkConfig(cfg2, domain.SubnetStrategyRemapOffset); err != nil {
		t.Fatalf("ApplyNetworkConfig with remap_offset failed: %v", err)
	}
	acctsAfter, _ := svc.ListAccounts()
	if acctsAfter[0].FixedIP != "10.9.0.10" {
		t.Fatalf("expected remapped fixed IP 10.9.0.10, got %s", acctsAfter[0].FixedIP)
	}

	// 10. Live kick, delete account, log tail, firewall commands.
	if err := svc.KickSession("alice", ""); err != nil {
		t.Fatalf("KickSession failed: %v", err)
	}
	if _, err := svc.DeleteAccount("alice"); err != nil {
		t.Fatalf("DeleteAccount failed: %v", err)
	}
	if len(*killedRef) < 2 {
		t.Fatalf("expected mock mgmt server to receive kill commands, got %v", *killedRef)
	}
	logPath := svc.InspectHealth().Paths.ServerLog()
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	_ = os.WriteFile(logPath, []byte("boot ok\nready\n"), 0o600)
	tail, err := svc.ReadServerLogTail(10)
	if err != nil || len(tail) != 2 {
		t.Fatalf("ReadServerLogTail unexpected: %v %v", tail, err)
	}
	winFW, linFW, macFW, err := svc.FirewallCommands()
	if err != nil || !strings.Contains(winFW, "New-NetNat") || !strings.Contains(linFW, "MASQUERADE") || !strings.Contains(macFW, "net.inet.ip.forwarding=1") {
		t.Fatalf("FirewallCommands unexpected: win=%q lin=%q mac=%q err=%v", winFW, linFW, macFW, err)
	}

	// 11. Non-admin guard blocks mutating operations.
	svcCtl.isAdmin = false
	if _, err := svc.StartService(); err == nil {
		t.Fatal("expected StartService rejected when non-admin")
	}
	if _, err := svc.ApplyNetworkConfig(cfg2, domain.SubnetStrategyAbort); err == nil {
		t.Fatal("expected ApplyNetworkConfig rejected when non-admin")
	}

	// 12. Missing self executable fails closed.
	svcCtl.isAdmin = true
	svc.selfExePath = filepath.Join(root, "does-not-exist.exe")
	if _, err := svc.ApplyNetworkConfig(cfg2, domain.SubnetStrategyAbort); err == nil {
		t.Fatal("expected ApplyNetworkConfig to fail when self executable is missing")
	}
	_ = fmt.Sprintf("verified %d ACL calls", len(acl.Calls))
}

func TestNewServicesRestoresPersistedOpenVPNDirUnlessExplicit(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	dataDir := filepath.Join(root, "data")
	savedOvpn := filepath.Join(root, "custom-openvpn")
	cliOvpn := filepath.Join(root, "cli-override-openvpn")
	_ = os.MkdirAll(appDir, 0o755)
	_ = os.MkdirAll(dataDir, 0o755)
	_ = os.MkdirAll(savedOvpn, 0o755)
	_ = os.MkdirAll(cliOvpn, 0o755)

	acl := &infra.NoopACLManager{}
	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped}

	// Persist custom OpenVPNDir via SaveSettings.
	initPaths := infra.ResolveRuntimePaths(appDir, dataDir, "")
	s1 := NewServices(Options{
		Paths:            initPaths,
		ACL:              acl,
		ServiceCtl:       svcCtl,
		AllowUserProfile: true,
	})
	if _, err := s1.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  savedOvpn,
		PublicHost:  "vpn.example.com",
		ProfileName: "corp-vpn",
	}); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}

	// Restart without explicit --openvpn-dir: must restore savedOvpn even when ResolveRuntimePaths returned a non-empty default.
	restartedPaths := infra.ResolveRuntimePaths(appDir, dataDir, "")
	if restartedPaths.ExplicitOpenVPNDir {
		t.Fatal("expected ExplicitOpenVPNDir false when override is empty")
	}
	s2 := NewServices(Options{
		Paths:            restartedPaths,
		ACL:              acl,
		ServiceCtl:       svcCtl,
		AllowUserProfile: true,
	})
	if h := s2.InspectHealth(); h.Paths.OpenVPNDir != savedOvpn {
		t.Fatalf("expected persisted OpenVPNDir %q restored on restart, got %q", savedOvpn, h.Paths.OpenVPNDir)
	}

	// Restart WITH explicit --openvpn-dir: CLI override must win over settings.json.
	explicitPaths := infra.ResolveRuntimePaths(appDir, dataDir, cliOvpn)
	if !explicitPaths.ExplicitOpenVPNDir {
		t.Fatal("expected ExplicitOpenVPNDir true when override is provided")
	}
	s3 := NewServices(Options{
		Paths:            explicitPaths,
		ACL:              acl,
		ServiceCtl:       svcCtl,
		AllowUserProfile: true,
	})
	if h := s3.InspectHealth(); h.Paths.OpenVPNDir != cliOvpn {
		t.Fatalf("expected explicit CLI OpenVPNDir %q to take precedence, got %q", cliOvpn, h.Paths.OpenVPNDir)
	}
}

func TestApplyNetworkConfigTransactionalRollbackAndAccountKicks(t *testing.T) {
	root := t.TempDir()
	brandDirName := "enterprise-vpn"
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		brandDirName = "EnterpriseVPN"
	}
	brandDir := filepath.Join(root, brandDirName)
	dataDir := filepath.Join(brandDir, "server")
	appDir := filepath.Join(root, "app")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	ovpnBinName := "openvpn"
	selfBinName := "enterprise-vpn-server"
	if runtime.GOOS == "windows" {
		ovpnBinName = "openvpn.exe"
		selfBinName = "enterprise-vpn-server.exe"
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
	_ = os.WriteFile(selfExe, []byte("MZ-self"), 0o755)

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

	mgmtPort, killedRef, stopMgmt := startMockMgmtServer(t, paths.MgmtPWFile())
	defer stopMgmt()

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled, autoStart: true}
	cleanupCalls := 0
	svc := NewServices(Options{
		Paths:        paths,
		SelfExePath:  selfExe,
		ACL:          &infra.NoopACLManager{},
		ServiceCtl:   svcCtl,
		NetInspector: &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		DeployRuntimeFn: func(string, infra.ACLManager) (infra.DeployRuntimeResult, error) {
			return infra.DeployRuntimeResult{TargetDir: ovpnDir, Steps: []string{"mock runtime deployed"}}, nil
		},
		CleanupRuntimeFn: func(p infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			cleanupCalls++
			return infra.RuntimeCleanupResult{Steps: []string{"mock runtime cleaned"}}, nil
		},
		MgmtPort:          mgmtPort,
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI failed: %v", err)
	}
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username:  "alice",
		Password:  "AlicePass!2026",
		Enabled:   true,
		FixedIP:   "10.8.0.10",
		ExpiresAt: "2030-12-31",
		IRoutes:   []string{"192.168.50.0/24"},
	}); err != nil {
		t.Fatalf("CreateAccount alice failed: %v", err)
	}
	// Disabled node's iroute must NOT be written into server.ovpn top-level routes.
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username: "disabled_branch",
		Password: "BranchPass!2026",
		Enabled:  false,
		FixedIP:  "10.8.0.20",
		IRoutes:  []string{"192.168.99.0/24"},
	}); err != nil {
		t.Fatalf("CreateAccount disabled_branch failed: %v", err)
	}

	cfgV1 := domain.DefaultServerNetworkConfig()
	if _, err := svc.ApplyNetworkConfig(cfgV1, domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig V1 failed: %v", err)
	}
	appliedOVPNPath := svc.InspectHealth().Paths.ServerOVPN()
	ovpnV1, err := os.ReadFile(appliedOVPNPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ovpnV1), "route 192.168.50.0 255.255.255.0") {
		t.Fatalf("expected active alice iroute in server.ovpn")
	}
	if strings.Contains(string(ovpnV1), "192.168.99.0") {
		t.Fatalf("disabled branch iroute must NOT be written into server.ovpn")
	}
	if !strings.Contains(string(ovpnV1), "keepalive 10 30") {
		t.Fatalf("expected keepalive 10 30 in server.ovpn")
	}

	// Simulate Start failure on new subnet change -> must roll back server.ovpn, users.csv, ccd/, and restart prior config.
	cfgV2 := cfgV1
	cfgV2.Port = 4433
	cfgV2.VPNNetwork = "10.9.0.0/24"
	svcCtl.failNextStart = true
	if _, err := svc.ApplyNetworkConfig(cfgV2, domain.SubnetStrategyRemapOffset); err == nil || !strings.Contains(err.Error(), "已自动回滚") {
		t.Fatalf("expected transactional rollback error, got %v", err)
	}
	ovpnAfterRollback, _ := os.ReadFile(appliedOVPNPath)
	if string(ovpnAfterRollback) != string(ovpnV1) {
		t.Fatalf("server.ovpn was not rolled back cleanly")
	}
	acctsAfterRollback, _ := svc.ListAccounts()
	if acctsAfterRollback[0].FixedIP != "10.8.0.10" {
		t.Fatalf("users.csv fixed_ip was not rolled back: got %s", acctsAfterRollback[0].FixedIP)
	}
	if st, _ := svcCtl.QueryState(); st != domain.ServiceRunning {
		t.Fatalf("expected previous running service restored after rollback, got %s", st)
	}

	// Password reset and past expiration must kick live session!
	prevKills := len(*killedRef)
	if _, _, err := svc.UpdateAccount(UpdateAccountInput{
		Username:  "alice",
		Password:  "NewStrongPass!2026",
		Enabled:   true,
		FixedIP:   "10.8.0.10",
		ExpiresAt: "2030-12-31",
		IRoutes:   []string{"192.168.50.0/24"},
	}); err != nil {
		t.Fatalf("UpdateAccount password reset failed: %v", err)
	}
	if len(*killedRef) != prevKills+1 {
		t.Fatalf("expected password reset to kick active session, kills=%v", *killedRef)
	}
	if _, _, err := svc.UpdateAccount(UpdateAccountInput{
		Username:  "alice",
		Enabled:   true,
		FixedIP:   "10.8.0.10",
		ExpiresAt: "2020-01-01",
		IRoutes:   []string{"192.168.50.0/24"},
	}); err != nil {
		t.Fatalf("UpdateAccount expire failed: %v", err)
	}
	if len(*killedRef) != prevKills+2 {
		t.Fatalf("expected expired date update to kick active session, kills=%v", *killedRef)
	}
	if svc.HasIRouteDrift() {
		t.Fatal("expected HasIRouteDrift() false after UpdateAccount auto-synced server.ovpn on account expiration")
	}
	if rawOVPN, rerr := os.ReadFile(appliedOVPNPath); rerr != nil || strings.Contains(string(rawOVPN), "192.168.50.0") {
		t.Fatalf("expected expired account iroute auto-removed from server.ovpn, err=%v", rerr)
	}

	// AutoStart query & toggle.
	if _, err := svc.SetServiceAutoStart(false); err != nil {
		t.Fatalf("SetServiceAutoStart(false) failed: %v", err)
	}
	if h := svc.InspectHealth(); h.ServiceAutoStart {
		t.Fatal("expected ServiceAutoStart=false in HealthSnapshot")
	}
	if _, err := svc.SetServiceAutoStart(true); err != nil {
		t.Fatalf("SetServiceAutoStart(true) failed: %v", err)
	}
	if h := svc.InspectHealth(); !h.ServiceAutoStart {
		t.Fatal("expected ServiceAutoStart=true in HealthSnapshot")
	}

	// Full UninstallServer cleans service, server.ovpn, self-copy, runtime, DataDir, and empty brand parent dir.
	if _, err := svc.SaveSettings(infra.ServerSettings{PublicHost: "vpn.example.com", ProfileName: "corp"}); err != nil {
		t.Fatal(err)
	}
	resUninst, err := svc.UninstallServer()
	if err != nil {
		t.Fatalf("UninstallServer failed: %v", err)
	}
	if cleanupCalls != 1 || svcCtl.uninstallCount != 1 {
		t.Fatalf("expected runtime cleanup and service uninstall invoked, cleanup=%d svc=%d logs=%v", cleanupCalls, svcCtl.uninstallCount, resUninst.Logs)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatal("expected DataDir deleted on uninstall")
	}
	if _, err := os.Stat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty parent brand dir %s removed on uninstall", brandDir)
	}
}

func TestValidatePurgeDataDirSafeAndPreWriteACLs(t *testing.T) {
	t.Parallel()

	// 1. Guardrail rejects root, shallow top-level, and critical OS directories.
	unsafeDirs := []string{
		"",
		"/",
		"/var",
		"/var/lib",
		"/var/lib/enterprise-vpn",
		"/Library/Application Support/EnterpriseVPN",
		"/etc",
		"/etc/enterprise-vpn",
		"/usr/local",
		"/tmp",
	}
	if runtime.GOOS == "windows" {
		unsafeDirs = append(unsafeDirs,
			`C:\`,
			`C:\ProgramData`,
			`C:\ProgramData\EnterpriseVPN`,
			`C:\Windows`,
			`C:\Windows\System32`,
			`C:\Windows\Temp`,
			`C:\Program Files`,
			`C:\Users`,
		)
	}
	for _, d := range unsafeDirs {
		if err := validatePurgeDataDirSafe(d); err == nil {
			t.Errorf("validatePurgeDataDirSafe(%q) = nil, expected rejection", d)
		}
	}
	safeDirs := []string{
		filepath.Join(t.TempDir(), "EnterpriseVPN", "server"),
		"/var/lib/enterprise-vpn/server",
		"/opt/company-vpn/data",
	}
	for _, d := range safeDirs {
		if err := validatePurgeDataDirSafe(d); err != nil {
			t.Errorf("validatePurgeDataDirSafe(%q) unexpected error: %v", d, err)
		}
	}

	// 2. UninstallServer fails closed on dangerous DataDir BEFORE touching service or disk.
	dangerDir := "/var/lib"
	if runtime.GOOS == "windows" {
		dangerDir = `C:\ProgramData`
	}
	dangerCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceRunning}
	dangerSvc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:  t.TempDir(),
			DataDir: dangerDir,
		},
		ACL:              &infra.NoopACLManager{},
		ServiceCtl:       dangerCtl,
		NetInspector:     &mockNetInspector{},
		AllowUserProfile: true,
	})
	if _, err := dangerSvc.UninstallServer(); err == nil {
		t.Fatalf("UninstallServer on dangerous DataDir %q must fail closed", dangerDir)
	}
	if dangerCtl.uninstallCount != 0 {
		t.Fatalf("serviceCtl.Uninstall must NOT run when dangerous DataDir is rejected, count=%d", dangerCtl.uninstallCount)
	}

	// 3. InitPKI / CreateAccount / SaveSettings must lock managed parent dir + DataDir + settings.json ACL.
	root := t.TempDir()
	brandName := "enterprise-vpn"
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		brandName = "EnterpriseVPN"
	}
	brandDir := filepath.Join(root, brandName)
	dataDir := filepath.Join(brandDir, "server")
	ovpnDir := filepath.Join(root, "ovpn")
	_ = os.MkdirAll(filepath.Join(ovpnDir, "bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(dataDir, "config"), 0o755)
	_ = os.MkdirAll(filepath.Join(dataDir, "log"), 0o755)

	paths := infra.RuntimePaths{
		AppDir:           root,
		DataDir:          dataDir,
		OpenVPNDir:       ovpnDir,
		BinDir:           filepath.Join(ovpnDir, "bin"),
		ConfigDir:        filepath.Join(dataDir, "config"),
		LogDir:           filepath.Join(dataDir, "log"),
		OpenVPNExe:       filepath.Join(ovpnDir, "bin", "openvpn"),
		OpenVPNInstalled: true,
	}
	acl := &infra.NoopACLManager{}
	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped}
	svc := NewServices(Options{
		Paths:            paths,
		ACL:              acl,
		ServiceCtl:       svcCtl,
		NetInspector:     &mockNetInspector{},
		AllowUserProfile: true,
	})

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username: "bob",
		Password: "BobStrongPass!2026",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := svc.SaveSettings(infra.ServerSettings{
		PublicHost:  "vpn.example.com",
		ProfileName: "corp",
	}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	hasParentLock := false
	hasDataRootLock := false
	hasSettingsFileLock := false
	for _, c := range acl.Calls {
		if c == "RestrictRuntimeDir:"+brandDir {
			hasParentLock = true
		}
		if c == "LockDataRootDir:"+dataDir {
			hasDataRootLock = true
		}
		if strings.HasPrefix(c, "LockPrivateFile:") && strings.Contains(c, ".ovpn-") {
			hasSettingsFileLock = true
		}
	}
	if !hasParentLock || !hasDataRootLock || !hasSettingsFileLock {
		t.Fatalf("expected parent/data-root/settings ACL locks, got parent=%v root=%v settings=%v calls=%v",
			hasParentLock, hasDataRootLock, hasSettingsFileLock, acl.Calls)
	}
}

func TestListOnlineSessionsFaultToleranceAndClientToClientWarning(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "rt")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	binDir := filepath.Join(ovpnDir, "bin")
	for _, d := range []string{cfgDir, logDir, binDir} {
		_ = os.MkdirAll(d, 0o755)
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o755)
	_ = os.WriteFile(selfExe, []byte("self"), 0o755)

	paths := infra.RuntimePaths{
		AppDir:           root,
		DataDir:          dataDir,
		OpenVPNDir:       ovpnDir,
		BinDir:           binDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       ovpnExe,
		OpenVPNInstalled: true,
	}
	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceRunning}
	netInsp := &mockNetInspector{portListening: false, mgmtListening: false, forwarding: false}
	svc := NewServices(Options{
		Paths:             paths,
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      netInsp,
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})

	// 1. ServiceRunning with mgmtListening=false returns empty slice cleanly (never HTTP 500).
	sessions, err := svc.ListOnlineSessions()
	if err != nil || len(sessions) != 0 {
		t.Fatalf("expected empty non-error sessions when mgmt port not listening, got %+v err=%v", sessions, err)
	}

	// 2. When mgmtListening=true but port owner check fails, must still fail closed!
	netInsp.mgmtListening = true
	netInsp.ownerErr = infra.ErrMgmtOwnerMismatch
	if _, err := svc.ListOnlineSessions(); !errors.Is(err, infra.ErrMgmtOwnerMismatch) {
		t.Fatalf("expected ErrMgmtOwnerMismatch when mgmt port hijacked, got %v", err)
	}
	netInsp.ownerErr = nil
	netInsp.mgmtListening = false

	// 3. ClientToClient=true with IPv4 forwarding disabled emits forwarding warning.
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	cfg := domain.DefaultServerNetworkConfig()
	cfg.ClientToClient = true
	res, err := svc.ApplyNetworkConfig(cfg, domain.SubnetStrategyAbort)
	if err != nil {
		t.Fatalf("ApplyNetworkConfig c2c failed: %v", err)
	}
	if !strings.Contains(res.Warning, "允许节点互通") {
		t.Fatalf("expected IPv4 forwarding warning for ClientToClient=true, got %q", res.Warning)
	}
}

func TestInstallServerServiceProtectsExplicitOpenVPNDir(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	extDir := filepath.Join(root, "external-openvpn")
	extBin := filepath.Join(extDir, "bin")
	_ = os.MkdirAll(extBin, 0o755)
	extExe := filepath.Join(extBin, "openvpn")
	if runtime.GOOS == "windows" {
		extExe += ".exe"
	}
	_ = os.WriteFile(extExe, []byte("external-binary"), 0o755)

	// 1. Explicit external --openvpn-dir already installed -> MUST skip DeployRuntimeFn (never overwrite external dir) and install service.
	deployCalls := 0
	ctlReady := &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled}
	svcReady := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:                  root,
			DataDir:                 dataDir,
			OpenVPNDir:              extDir,
			BinDir:                  extBin,
			ConfigDir:               filepath.Join(dataDir, "config"),
			LogDir:                  filepath.Join(dataDir, "log"),
			OpenVPNExe:              extExe,
			OpenVPNInstalled:        true,
			BundledRuntimeAvailable: true,
			ExplicitOpenVPNDir:      true,
		},
		ACL:          &infra.NoopACLManager{},
		ServiceCtl:   ctlReady,
		NetInspector: &mockNetInspector{},
		DeployRuntimeFn: func(string, infra.ACLManager) (infra.DeployRuntimeResult, error) {
			deployCalls++
			return infra.DeployRuntimeResult{}, nil
		},
		AllowUserProfile: true,
	})
	if _, err := svcReady.InstallServerService(); err != nil {
		t.Fatalf("InstallServerService with ready explicit --openvpn-dir failed: %v", err)
	}
	if deployCalls != 0 {
		t.Fatalf("InstallServerService MUST NOT overwrite ready explicit --openvpn-dir, deployCalls=%d", deployCalls)
	}
	if ctlReady.installCount != 1 {
		t.Fatalf("expected serviceCtl.Install called once, got %d", ctlReady.installCount)
	}

	// 2. Explicit external --openvpn-dir missing openvpn binary -> MUST fail closed with ErrOpenVPNNotReady and NEVER deploy into external dir.
	missingDir := filepath.Join(root, "missing-openvpn")
	ctlMissing := &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled}
	svcMissing := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:                  root,
			DataDir:                 dataDir,
			OpenVPNDir:              missingDir,
			BinDir:                  filepath.Join(missingDir, "bin"),
			ConfigDir:               filepath.Join(dataDir, "config"),
			LogDir:                  filepath.Join(dataDir, "log"),
			OpenVPNExe:              filepath.Join(missingDir, "bin", "openvpn"),
			OpenVPNInstalled:        false,
			BundledRuntimeAvailable: true,
			ExplicitOpenVPNDir:      true,
		},
		ACL:          &infra.NoopACLManager{},
		ServiceCtl:   ctlMissing,
		NetInspector: &mockNetInspector{},
		DeployRuntimeFn: func(string, infra.ACLManager) (infra.DeployRuntimeResult, error) {
			deployCalls++
			return infra.DeployRuntimeResult{}, nil
		},
		AllowUserProfile: true,
	})
	if _, err := svcMissing.InstallServerService(); !errors.Is(err, infra.ErrOpenVPNNotReady) {
		t.Fatalf("expected ErrOpenVPNNotReady for missing explicit --openvpn-dir, got %v", err)
	}
	if deployCalls != 0 || ctlMissing.installCount != 0 {
		t.Fatalf("must not deploy or install service when explicit --openvpn-dir is not ready: deployCalls=%d installCount=%d", deployCalls, ctlMissing.installCount)
	}
}

func TestUninstallServerPurgePreservesSharedResourcesAndParentDir(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	brandName := "enterprise-vpn"
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		brandName = "EnterpriseVPN"
	}
	brandDir := filepath.Join(root, brandName)
	dataDir := filepath.Join(brandDir, "server")
	binDir := filepath.Join(brandDir, "bin")
	sharedRuntimeDir := filepath.Join(brandDir, "runtime", "fp0123456789abcd")
	serverExe := filepath.Join(binDir, "enterprise-vpn-server")
	clientExe := filepath.Join(binDir, "enterprise-vpn-client-corp")
	if runtime.GOOS == "windows" {
		serverExe += ".exe"
		clientExe += ".exe"
	}

	for _, d := range []string{
		filepath.Join(dataDir, "config"),
		filepath.Join(dataDir, "log"),
		filepath.Join(dataDir, "pki"),
		filepath.Join(dataDir, "backup"),
		binDir,
		sharedRuntimeDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dataDir, "pki", "ca.crt"), []byte("ca"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "users.csv"), []byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serverExe, []byte("server-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientExe, []byte("client-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	sharedRuntimeMarker := filepath.Join(sharedRuntimeDir, "openvpn")
	if err := os.WriteFile(sharedRuntimeMarker, []byte("shared-engine"), 0o755); err != nil {
		t.Fatal(err)
	}

	cleanupCalled := 0
	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           root,
			DataDir:          dataDir,
			OpenVPNDir:       sharedRuntimeDir,
			BinDir:           sharedRuntimeDir,
			ConfigDir:        filepath.Join(dataDir, "config"),
			LogDir:           filepath.Join(dataDir, "log"),
			OpenVPNExe:       sharedRuntimeMarker,
			ServiceExe:       serverExe,
			OpenVPNInstalled: true,
		},
		ACL:          &infra.NoopACLManager{},
		ServiceCtl:   svcCtl,
		NetInspector: &mockNetInspector{},
		CleanupRuntimeFn: func(p infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			cleanupCalled++
			// Simulate shared driver / shared runtime protection retaining sharedRuntimeDir.
			return infra.RuntimeCleanupResult{
				Steps: []string{"检测到系统存在外部官方 OpenVPN 或本机客户端组件，已安全保留共享驱动与共享运行时"},
			}, nil
		},
		AllowUserProfile: true,
	})

	res, err := svc.UninstallServer()
	if err != nil {
		t.Fatalf("UninstallServer failed: %v", err)
	}
	if cleanupCalled != 1 {
		t.Fatalf("UninstallServer must execute the identical shared-guard cleanupRuntimeFn, calls=%d", cleanupCalled)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("UninstallServer must delete server DataDir %s, err=%v", dataDir, err)
	}
	if _, err := os.Stat(serverExe); !os.IsNotExist(err) {
		t.Fatalf("UninstallServer must delete staged server exe %s, err=%v", serverExe, err)
	}
	for _, mustKeep := range []string{brandDir, binDir, clientExe, sharedRuntimeDir, sharedRuntimeMarker} {
		if _, err := os.Stat(mustKeep); err != nil {
			t.Fatalf("UninstallServer MUST preserve co-located shared asset %s: %v (logs=%v)", mustKeep, err, res.Logs)
		}
	}
}

func TestUninstallServerPurgeCleansEmptyBrandSubdirsAndParent(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	brandName := "enterprise-vpn"
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		brandName = "EnterpriseVPN"
	}
	brandDir := filepath.Join(root, brandName)
	dataDir := filepath.Join(brandDir, "server")
	emptySubdirs := []string{"bin", "runtime", "sessions", "run", "logs"}
	for _, sub := range append([]string{"server/config", "server/log", "server/pki"}, emptySubdirs...) {
		if err := os.MkdirAll(filepath.Join(brandDir, filepath.FromSlash(sub)), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:    root,
			DataDir:   dataDir,
			ConfigDir: filepath.Join(dataDir, "config"),
			LogDir:    filepath.Join(dataDir, "log"),
		},
		ACL:          &infra.NoopACLManager{},
		ServiceCtl:   svcCtl,
		NetInspector: &mockNetInspector{},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			return infra.RuntimeCleanupResult{}, nil
		},
		AllowUserProfile: true,
	})

	if _, err := svc.UninstallServer(); err != nil {
		t.Fatalf("UninstallServer failed: %v", err)
	}
	if _, err := os.Stat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected brand parent dir %s removed once all sibling subdirs are empty, err=%v", brandDir, err)
	}
}

type pkiLockProbeServiceCtl struct {
	mockServiceCtl
	dataDir string
	probeFn func() error
}

func (p *pkiLockProbeServiceCtl) Start(d time.Duration) error {
	if p.probeFn != nil {
		if err := p.probeFn(); err != nil {
			return err
		}
	}
	return p.mockServiceCtl.Start(d)
}

func (p *pkiLockProbeServiceCtl) Restart(d time.Duration) error {
	if p.probeFn != nil {
		if err := p.probeFn(); err != nil {
			return err
		}
	}
	return p.mockServiceCtl.Restart(d)
}

func TestServicesPKILockNoDeadlockOnRestartAndCleanUninstall(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	ovpnDir := filepath.Join(root, "openvpn")
	cfgDir := filepath.Join(ovpnDir, "config")
	logDir := filepath.Join(ovpnDir, "log")
	binDir := filepath.Join(ovpnDir, "bin")
	for _, d := range []string{dataDir, cfgDir, logDir, binDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn.exe")
	if err := os.WriteFile(ovpnExe, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}

	probeLockFree := func() error {
		done := make(chan error, 1)
		go func() {
			rel, err := infra.AcquirePKILockWithACL(dataDir, &infra.NoopACLManager{})
			if err == nil {
				rel()
			}
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(2 * time.Second):
			return errors.New("PKI lock remained held across service start/restart (would deadlock daemon)")
		}
	}

	ctl := &pkiLockProbeServiceCtl{
		mockServiceCtl: mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled},
		dataDir:        dataDir,
		probeFn:        probeLockFree,
	}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           root,
			DataDir:          dataDir,
			OpenVPNDir:       ovpnDir,
			BinDir:           binDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       ovpnExe,
			OpenVPNInstalled: true,
		},
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        ctl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
		CleanupRuntimeFn:  func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) { return infra.RuntimeCleanupResult{}, nil },
	})

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig: %v", err)
	}
	if _, err := svc.RenewServerCert(); err != nil {
		t.Fatalf("RenewServerCert: %v", err)
	}
	// Holding .pki.lock externally must block UninstallServer until released, then release .pki.lock
	// and delete DataDir with zero open handles.
	relExt, err := infra.AcquirePKILockWithACL(dataDir, &infra.NoopACLManager{})
	if err != nil {
		t.Fatalf("external AcquirePKILockWithACL: %v", err)
	}
	uninstallDone := make(chan error, 1)
	go func() {
		_, uerr := svc.UninstallServer()
		uninstallDone <- uerr
	}()
	select {
	case uerr := <-uninstallDone:
		relExt()
		t.Fatalf("UninstallServer bypassed .pki.lock while held externally (err=%v)", uerr)
	case <-time.After(150 * time.Millisecond):
	}
	relExt()
	select {
	case uerr := <-uninstallDone:
		if uerr != nil {
			t.Fatalf("UninstallServer failed after lock release: %v", uerr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("UninstallServer deadlocked after .pki.lock release")
	}
	if _, err := os.Lstat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("expected DataDir completely removed on UninstallServer, err=%v", err)
	}
}

func TestRenewServerCertAtomicRollbackOnRestartFailure(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn.exe")
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	selfExe := filepath.Join(root, "enterprise-vpn-server-self.exe")
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceRunning}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           root,
			DataDir:          dataDir,
			OpenVPNDir:       ovpnDir,
			BinDir:           binDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       ovpnExe,
			OpenVPNInstalled: true,
		},
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig: %v", err)
	}

	origPKICert, err := os.ReadFile(filepath.Join(dataDir, "pki", "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	origPKIKey, err := os.ReadFile(filepath.Join(dataDir, "pki", "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	origCfgCert, err := os.ReadFile(filepath.Join(cfgDir, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	origCfgKey, err := os.ReadFile(filepath.Join(cfgDir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}

	// Simulate restart failure after certificate rotation: must roll back both pki/ and config/.
	svcCtl.failRestart = true
	_, err = svc.RenewServerCert()
	if err == nil || !strings.Contains(err.Error(), "已自动回滚") {
		t.Fatalf("expected rollback error on RenewServerCert restart failure, got %v", err)
	}

	gotPKICert, _ := os.ReadFile(filepath.Join(dataDir, "pki", "server.crt"))
	gotPKIKey, _ := os.ReadFile(filepath.Join(dataDir, "pki", "server.key"))
	gotCfgCert, _ := os.ReadFile(filepath.Join(cfgDir, "server.crt"))
	gotCfgKey, _ := os.ReadFile(filepath.Join(cfgDir, "server.key"))
	if !bytes.Equal(gotPKICert, origPKICert) || !bytes.Equal(gotPKIKey, origPKIKey) ||
		!bytes.Equal(gotCfgCert, origCfgCert) || !bytes.Equal(gotCfgKey, origCfgKey) {
		t.Fatal("RenewServerCert rollback did not restore exact original server.crt and server.key in pki/ and config/")
	}
}

func TestApplyNetworkConfigFullStackProvisionAndRollback(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "runtime", "fp0123456789abcd")
	binDir := filepath.Join(ovpnDir, "bin")
	ovpnExe := filepath.Join(binDir, "openvpn")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
	}
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		selfExe += ".exe"
	}
	if err := os.WriteFile(selfExe, []byte("fake-self"), 0o700); err != nil {
		t.Fatal(err)
	}

	deployCalls := 0
	cleanupCalls := 0
	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled, failNextStart: true}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:                  root,
			DataDir:                 dataDir,
			OpenVPNDir:              ovpnDir,
			BinDir:                  binDir,
			ConfigDir:               filepath.Join(dataDir, "config"),
			LogDir:                  filepath.Join(dataDir, "log"),
			OpenVPNExe:              ovpnExe,
			OpenVPNInstalled:        false,
			BundledRuntimeAvailable: true,
		},
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
		DeployRuntimeFn: func(_ string, _ infra.ACLManager) (infra.DeployRuntimeResult, error) {
			deployCalls++
			if err := os.MkdirAll(binDir, 0o755); err != nil {
				return infra.DeployRuntimeResult{}, err
			}
			if err := os.WriteFile(ovpnExe, []byte("fake-openvpn"), 0o755); err != nil {
				return infra.DeployRuntimeResult{}, err
			}
			return infra.DeployRuntimeResult{
				TargetDir:   ovpnDir,
				Fingerprint: "fp0123456789abcd",
				Steps:       []string{"mock runtime deployed"},
			}, nil
		},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			cleanupCalls++
			_ = os.RemoveAll(ovpnDir)
			return infra.RuntimeCleanupResult{Steps: []string{"mock runtime rolled back"}}, nil
		},
	})

	// 1. First-time ApplyNetworkConfig fails at service Start -> must roll back service, server.ovpn, PKI, and newly deployed runtime.
	cfg := domain.DefaultServerNetworkConfig()
	if _, err := svc.ApplyNetworkConfig(cfg, domain.SubnetStrategyAbort); err == nil {
		t.Fatal("expected ApplyNetworkConfig to fail when simulated Start fails")
	}
	if deployCalls != 1 || cleanupCalls != 1 {
		t.Fatalf("expected 1 runtime deploy + 1 rollback cleanup, got deploy=%d cleanup=%d", deployCalls, cleanupCalls)
	}
	if svcCtl.installCount != 1 || svcCtl.uninstallCount != 1 || svcCtl.state != domain.ServiceNotInstalled {
		t.Fatalf("expected service rolled back to ServiceNotInstalled, got install=%d uninstall=%d state=%s", svcCtl.installCount, svcCtl.uninstallCount, svcCtl.state)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "config", "server.ovpn")); !os.IsNotExist(err) {
		t.Fatalf("expected server.ovpn rolled back on failure, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "pki", "ca.crt")); !os.IsNotExist(err) {
		t.Fatalf("expected auto-created PKI rolled back on failure, err=%v", err)
	}

	// 2. Retry ApplyNetworkConfig with Start succeeding -> full stack converges cleanly in a single call.
	res, err := svc.ApplyNetworkConfig(cfg, domain.SubnetStrategyAbort)
	if err != nil {
		t.Fatalf("second ApplyNetworkConfig failed: %v", err)
	}
	if svcCtl.state != domain.ServiceRunning {
		t.Fatalf("expected service running after one-click ApplyNetworkConfig, res=%+v state=%s", res, svcCtl.state)
	}
	h := svc.InspectHealth()
	if !h.Paths.OpenVPNInstalled || !h.Cert.Present || h.AppliedConfig == nil || len(h.DriftFlags) != 0 {
		t.Fatalf("expected zero drift after full-stack provision, health=%+v", h)
	}
}

func TestInitPKIOverwriteSyncsConfigAndRollsBackOnRestartFailure(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceRunning}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           root,
			DataDir:          dataDir,
			OpenVPNDir:       ovpnDir,
			BinDir:           binDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       ovpnExe,
			OpenVPNInstalled: true,
		},
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI(false): %v", err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig: %v", err)
	}
	origPKICA, _ := os.ReadFile(filepath.Join(dataDir, "pki", "ca.crt"))
	origCfgCA, _ := os.ReadFile(filepath.Join(cfgDir, "ca.crt"))

	// 1. Overwrite fails on Restart -> rolls back both pki/ and config/ to exact original CA.
	svcCtl.failRestart = true
	if _, err := svc.InitPKI(true); err == nil {
		t.Fatal("expected InitPKI(true) to fail when Restart fails")
	}
	gotPKICA, _ := os.ReadFile(filepath.Join(dataDir, "pki", "ca.crt"))
	gotCfgCA, _ := os.ReadFile(filepath.Join(cfgDir, "ca.crt"))
	if !bytes.Equal(gotPKICA, origPKICA) || !bytes.Equal(gotCfgCA, origCfgCA) {
		t.Fatal("InitPKI(true) rollback did not restore exact original ca.crt in pki/ and config/")
	}

	// 2. Overwrite succeeds -> updates pki/ and config/ atomically with zero DriftPKIMismatch.
	svcCtl.failRestart = false
	restartsBefore := svcCtl.restartCount
	if _, err := svc.InitPKI(true); err != nil {
		t.Fatalf("InitPKI(true) retry failed: %v", err)
	}
	if svcCtl.restartCount != restartsBefore+1 {
		t.Fatalf("expected InitPKI(true) to restart running service, before=%d after=%d", restartsBefore, svcCtl.restartCount)
	}
	newPKICA, _ := os.ReadFile(filepath.Join(dataDir, "pki", "ca.crt"))
	newCfgCA, _ := os.ReadFile(filepath.Join(cfgDir, "ca.crt"))
	if bytes.Equal(newPKICA, origPKICA) || !bytes.Equal(newPKICA, newCfgCA) {
		t.Fatal("expected new CA synced identically to pki/ and config/")
	}
	if h := svc.InspectHealth(); slices.Contains(h.DriftFlags, domain.DriftPKIMismatch) {
		t.Fatalf("expected zero DriftPKIMismatch after InitPKI(true), got %v", h.DriftFlags)
	}
}

func TestUpdateAccountFixedIPSoftRestartVsDisableHardKick(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	paths := infra.RuntimePaths{
		AppDir:           root,
		DataDir:          dataDir,
		OpenVPNDir:       ovpnDir,
		BinDir:           binDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       ovpnExe,
		OpenVPNInstalled: true,
	}
	mgmtPort, killedRef, stopMgmt := startMockMgmtServer(t, paths.MgmtPWFile())
	defer stopMgmt()

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceRunning}
	svc := NewServices(Options{
		Paths:             paths,
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		MgmtPort:          mgmtPort,
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username: "alice",
		Password: "AliceStrongPass!2026",
		Enabled:  true,
		FixedIP:  "10.8.0.10",
	}); err != nil {
		t.Fatal(err)
	}
	ledger := &infra.ActiveSessionLedger{DataDir: dataDir, ACL: &infra.NoopACLManager{}}
	if err := ledger.RecordFreshLogin("alice", "sess-fixedip-1", "", false, nil); err != nil {
		t.Fatal(err)
	}

	// 1. Changing ONLY FixedIP on an enabled account issues a plain soft client-kill (no HALT) and keeps ledger unkicked.
	if _, _, err := svc.UpdateAccount(UpdateAccountInput{
		Username: "alice",
		Enabled:  true,
		FixedIP:  "10.8.0.12",
	}); err != nil {
		t.Fatalf("UpdateAccount FixedIP failed: %v", err)
	}
	if len(*killedRef) != 1 || (*killedRef)[0] != "client-kill 42" {
		t.Fatalf("expected plain soft client-kill 42 for FixedIP change, got %v", *killedRef)
	}
	rec, ok, err := ledger.Check("alice")
	if err != nil || !ok || rec.Kicked {
		t.Fatalf("FixedIP change must NOT mark ledger kicked, rec=%+v ok=%v err=%v", rec, ok, err)
	}

	// 2. Disabling account marks ledger kicked AND sends HALT,ADMIN_KICK.
	if _, _, err := svc.UpdateAccount(UpdateAccountInput{
		Username: "alice",
		Enabled:  false,
		FixedIP:  "10.8.0.12",
	}); err != nil {
		t.Fatalf("UpdateAccount disable failed: %v", err)
	}
	if len(*killedRef) != 2 || (*killedRef)[1] != "client-kill 42 HALT,ADMIN_KICK" {
		t.Fatalf("expected hard HALT,ADMIN_KICK on disable, got %v", *killedRef)
	}
	rec2, ok2, err := ledger.Check("alice")
	if err != nil || !ok2 || !rec2.Kicked {
		t.Fatalf("disable must mark ledger kicked=true, rec=%+v ok=%v err=%v", rec2, ok2, err)
	}
}

func TestInstallServerServiceAndApplyFreshHostRollbackLeavesZeroResidue(t *testing.T) {
	t.Parallel()

	brandName := "EnterpriseVPN"
	if runtime.GOOS == "linux" {
		brandName = "enterprise-vpn"
	}

	// 1. InstallServerService: deploys runtime, then installer.Install() fails -> cleans up freshly deployed runtime!
	root1 := t.TempDir()
	brandDir1 := filepath.Join(root1, brandName)
	dataDir1 := filepath.Join(brandDir1, "server")
	ovpnDir1 := filepath.Join(brandDir1, "runtime", "0123456789abcdef")
	ovpnExe1 := filepath.Join(ovpnDir1, "bin", "openvpn")
	if runtime.GOOS == "windows" {
		ovpnExe1 += ".exe"
	}
	selfExe1 := filepath.Join(root1, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		selfExe1 += ".exe"
	}
	_ = os.WriteFile(selfExe1, []byte("fake-self"), 0o700)

	cleanupCalls1 := 0
	svcCtl1 := &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled, installErr: errors.New("scm denied")}
	svc1 := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:                  root1,
			DataDir:                 dataDir1,
			ConfigDir:               filepath.Join(dataDir1, "config"),
			LogDir:                  filepath.Join(dataDir1, "log"),
			OpenVPNInstalled:        false,
			BundledRuntimeAvailable: true,
		},
		SelfExePath: selfExe1,
		ACL:         &infra.NoopACLManager{},
		ServiceCtl:  svcCtl1,
		DeployRuntimeFn: func(string, infra.ACLManager) (infra.DeployRuntimeResult, error) {
			_ = os.MkdirAll(filepath.Dir(ovpnExe1), 0o700)
			_ = os.WriteFile(ovpnExe1, []byte("fake-ovpn"), 0o700)
			return infra.DeployRuntimeResult{TargetDir: ovpnDir1, Steps: []string{"deployed"}}, nil
		},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			cleanupCalls1++
			_ = os.RemoveAll(filepath.Join(brandDir1, "runtime"))
			_, _ = infra.RemoveDirIfEmpty(brandDir1)
			return infra.RuntimeCleanupResult{Steps: []string{"cleaned"}}, nil
		},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})
	if _, err := svc1.InstallServerService(); err == nil {
		t.Fatal("expected InstallServerService to fail when installer.Install fails")
	}
	if cleanupCalls1 != 1 {
		t.Fatalf("expected freshly deployed runtime cleaned up once on Install failure, got %d", cleanupCalls1)
	}
	if _, err := os.Stat(brandDir1); !os.IsNotExist(err) {
		t.Fatalf("expected brand parent dir %s absent after InstallServerService rollback, err=%v", brandDir1, err)
	}

	// 2. ApplyNetworkConfig on a completely fresh host: fails on service Start -> zero leftover .pki.lock/tmp/backup/config/log/DataDir/brandDir!
	root2 := t.TempDir()
	brandDir2 := filepath.Join(root2, brandName)
	dataDir2 := filepath.Join(brandDir2, "server")
	ovpnDir2 := filepath.Join(root2, "prebuilt-ovpn")
	ovpnExe2 := filepath.Join(ovpnDir2, "bin", "openvpn")
	if runtime.GOOS == "windows" {
		ovpnExe2 += ".exe"
	}
	_ = os.MkdirAll(filepath.Dir(ovpnExe2), 0o700)
	_ = os.WriteFile(ovpnExe2, []byte("fake-ovpn"), 0o700)
	selfExe2 := filepath.Join(root2, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		selfExe2 += ".exe"
	}
	_ = os.WriteFile(selfExe2, []byte("fake-self"), 0o700)

	svcCtl2 := &mockServiceCtl{
		isAdmin:  true,
		state:    domain.ServiceNotInstalled,
		startErr: errors.New("port already in use"),
	}
	svc2 := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           root2,
			DataDir:          dataDir2,
			OpenVPNDir:       ovpnDir2,
			BinDir:           filepath.Dir(ovpnExe2),
			ConfigDir:        filepath.Join(dataDir2, "config"),
			LogDir:           filepath.Join(dataDir2, "log"),
			OpenVPNExe:       ovpnExe2,
			OpenVPNInstalled: true,
		},
		SelfExePath:       selfExe2,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl2,
		NetInspector:      &mockNetInspector{portListening: false, mgmtListening: false, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})
	if _, err := svc2.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err == nil {
		t.Fatal("expected ApplyNetworkConfig to fail when service Start fails")
	}
	if _, err := os.Stat(dataDir2); !os.IsNotExist(err) {
		entries, _ := os.ReadDir(dataDir2)
		t.Fatalf("expected fresh DataDir %s completely cleaned up on rollback, err=%v entries=%v", dataDir2, err, entries)
	}
	if _, err := os.Stat(brandDir2); !os.IsNotExist(err) {
		t.Fatalf("expected empty brand parent %s pruned on fresh-host ApplyNetworkConfig rollback, err=%v", brandDir2, err)
	}
}

func TestApplyNetworkConfigPreservesStoppedServiceState(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           root,
			DataDir:          dataDir,
			OpenVPNDir:       ovpnDir,
			BinDir:           binDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       ovpnExe,
			OpenVPNInstalled: true,
		},
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})

	// 1. First-time deploy (!hadServiceBefore): auto-initializes PKI, installs service, writes config, and starts service.
	cfg1 := domain.DefaultServerNetworkConfig()
	if _, err := svc.ApplyNetworkConfig(cfg1, domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("initial ApplyNetworkConfig: %v", err)
	}
	if st, _ := svcCtl.QueryState(); st != domain.ServiceRunning {
		t.Fatalf("expected service running after first-time deploy, got %s", st)
	}

	// 2. User stops service explicitly, then edits network config and applies.
	if _, err := svc.StopService(); err != nil {
		t.Fatalf("StopService: %v", err)
	}
	if st, _ := svcCtl.QueryState(); st != domain.ServiceStopped {
		t.Fatalf("expected service stopped, got %s", st)
	}
	startsBefore := svcCtl.startCount

	cfg2 := cfg1
	cfg2.Port = 4433
	res, err := svc.ApplyNetworkConfig(cfg2, domain.SubnetStrategyAbort)
	if err != nil {
		t.Fatalf("ApplyNetworkConfig while stopped failed: %v", err)
	}
	if st, _ := svcCtl.QueryState(); st != domain.ServiceStopped {
		t.Fatalf("ApplyNetworkConfig must NOT auto-start a stopped service, got %s", st)
	}
	if svcCtl.startCount != startsBefore {
		t.Fatalf("expected zero Start calls while stopped, before=%d after=%d", startsBefore, svcCtl.startCount)
	}
	joinedLogs := strings.Join(res.Logs, "\n")
	if !strings.Contains(joinedLogs, "网络配置已保存；服务当前处于停止状态，启动服务后即可生效。") {
		t.Fatalf("expected stopped-state log hint, got logs=%v", res.Logs)
	}
	rawOVPN, err := os.ReadFile(filepath.Join(cfgDir, "server.ovpn"))
	if err != nil || !strings.Contains(string(rawOVPN), "port 4433") {
		t.Fatalf("expected updated server.ovpn written to disk, err=%v content=%s", err, string(rawOVPN))
	}

	// 3. When running again, ApplyNetworkConfig restarts smoothly.
	if _, err := svc.StartService(); err != nil {
		t.Fatalf("StartService: %v", err)
	}
	cfg3 := cfg2
	cfg3.Port = 5194
	if _, err := svc.ApplyNetworkConfig(cfg3, domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig while running failed: %v", err)
	}
	if st, _ := svcCtl.QueryState(); st != domain.ServiceRunning {
		t.Fatalf("expected running service restarted, got %s", st)
	}
	rawOVPN3, _ := os.ReadFile(filepath.Join(cfgDir, "server.ovpn"))
	if !strings.Contains(string(rawOVPN3), "port 5194") {
		t.Fatalf("expected port 5194 in server.ovpn, got %s", string(rawOVPN3))
	}
}

type stagedPortNetInspector struct {
	mu             sync.Mutex
	mgmtUp         bool
	bizReadyOnPoll int // <= 0 means never ready
	bizPolls       int
	mgmtPolls      int
	bizProto       domain.Proto
	bizPort        int
	mgmtPort       int
	onPoll         func(bizPolls int)
}

func (s *stagedPortNetInspector) IsPortListening(proto domain.Proto, port int, _ string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if proto == domain.ProtoTCP && port == s.mgmtPort {
		s.mgmtPolls++
		return s.mgmtUp, nil
	}
	if proto == s.bizProto && port == s.bizPort {
		s.bizPolls++
		if s.onPoll != nil {
			s.onPoll(s.bizPolls)
		}
		return s.bizReadyOnPoll > 0 && s.bizPolls >= s.bizReadyOnPoll, nil
	}
	return false, nil
}

func (s *stagedPortNetInspector) VerifyLocalTCPPortOwner(int, string) error { return nil }
func (s *stagedPortNetInspector) IsIPv4ForwardingEnabled() (bool, error)    { return true, nil }

func TestStartAndRestartServiceWaitForBothPortsAndWarnOnFailure(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	paths := infra.RuntimePaths{
		AppDir:           root,
		DataDir:          dataDir,
		OpenVPNDir:       ovpnDir,
		BinDir:           binDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       ovpnExe,
		OpenVPNInstalled: true,
	}

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped}
	stagedNet := &stagedPortNetInspector{
		mgmtUp:         true,
		bizReadyOnPoll: 1,
		bizProto:       domain.ProtoUDP,
		bizPort:        1194,
		mgmtPort:       version.MgmtPort,
	}
	svc := NewServices(Options{
		Paths:             paths,
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      stagedNet,
		MgmtPort:          version.MgmtPort,
		AllowUserProfile:  true,
		SkipPostStartWait: false,
	})
	svc.postStartPollInterval = 20 * time.Millisecond

	// Seed PKI and valid server.ovpn (UDP 1194 + TCP 7505).
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig: %v", err)
	}

	// 1. StartService waits across 3 polls: mgmt 7505 is up from poll 1, UDP 1194 becomes ready on poll 3 -> zero Warning!
	stagedNet.mu.Lock()
	stagedNet.mgmtUp = true
	stagedNet.bizReadyOnPoll = 3
	stagedNet.bizPolls = 0
	stagedNet.mgmtPolls = 0
	stagedNet.mu.Unlock()

	resStart, err := svc.StartService()
	if err != nil {
		t.Fatalf("StartService failed: %v", err)
	}
	if resStart.Warning != "" {
		t.Fatalf("expected zero warning when UDP 1194 converges on 3rd poll, got %q", resStart.Warning)
	}
	stagedNet.mu.Lock()
	startBizPolls := stagedNet.bizPolls
	stagedNet.mu.Unlock()
	if startBizPolls != 3 {
		t.Fatalf("expected StartService to poll UDP 1194 3 times until ready, got %d", startBizPolls)
	}

	// 2. RestartService likewise waits until BOTH 7505 and UDP 1194 are listening on poll 3 -> zero Warning!
	stagedNet.mu.Lock()
	stagedNet.mgmtUp = true
	stagedNet.bizReadyOnPoll = 3
	stagedNet.bizPolls = 0
	stagedNet.mgmtPolls = 0
	stagedNet.mu.Unlock()

	resRestart, err := svc.RestartService()
	if err != nil {
		t.Fatalf("RestartService failed: %v", err)
	}
	if resRestart.Warning != "" {
		t.Fatalf("expected zero warning on RestartService convergence, got %q", resRestart.Warning)
	}
	stagedNet.mu.Lock()
	restartBizPolls := stagedNet.bizPolls
	stagedNet.mu.Unlock()
	if restartBizPolls != 3 {
		t.Fatalf("expected RestartService to poll UDP 1194 3 times until ready, got %d", restartBizPolls)
	}

	// 3. Timeout case: business UDP 1194 never comes up -> returns clear Warning naming port statuses.
	svc.postStartWaitTimeout = 120 * time.Millisecond
	stagedNet.mu.Lock()
	stagedNet.mgmtUp = true
	stagedNet.bizReadyOnPoll = 0 // never ready
	stagedNet.bizPolls = 0
	stagedNet.mu.Unlock()

	resWarn, err := svc.RestartService()
	if err != nil {
		t.Fatalf("RestartService with missing biz port returned error instead of warning: %v", err)
	}
	if !strings.Contains(resWarn.Warning, "业务端口=false") || !strings.Contains(resWarn.Warning, "管理端口=true") {
		t.Fatalf("expected clear warning with 业务端口=false and 管理端口=true, got %q", resWarn.Warning)
	}

	// 4. Early-exit case: service transitions to ServiceStopped while waiting -> exits immediately (<1s) with Warning.
	svc.postStartWaitTimeout = 5 * time.Second
	stagedNet.mu.Lock()
	stagedNet.mgmtUp = true
	stagedNet.bizReadyOnPoll = 0
	stagedNet.bizPolls = 0
	stagedNet.onPoll = func(n int) {
		if n == 1 {
			svcCtl.mu.Lock()
			svcCtl.state = domain.ServiceStopped
			svcCtl.mu.Unlock()
		}
	}
	stagedNet.mu.Unlock()

	t0 := time.Now()
	resStopped, err := svc.StartService()
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("StartService early-exit unexpected error: %v", err)
	}
	if resStopped.Warning == "" {
		t.Fatal("expected non-empty Warning when service stops before ports become ready")
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("expected early exit on ServiceStopped well under 2s, took %v", elapsed)
	}
	stagedNet.mu.Lock()
	stagedNet.onPoll = nil
	stagedNet.mu.Unlock()

	// 5. RenewServerCert & InitPKI(true) when service is in ServiceStartPending restart service and propagate Warning.
	svc.postStartWaitTimeout = 80 * time.Millisecond
	stagedNet.mu.Lock()
	stagedNet.mgmtUp = true
	stagedNet.bizReadyOnPoll = 0
	stagedNet.mu.Unlock()

	svcCtl.mu.Lock()
	svcCtl.state = domain.ServiceStartPending
	restartsBeforeRenew := svcCtl.restartCount
	svcCtl.mu.Unlock()

	renewRes, err := svc.RenewServerCert()
	if err != nil {
		t.Fatalf("RenewServerCert from StartPending failed: %v", err)
	}
	if svcCtl.restartCount != restartsBeforeRenew+1 {
		t.Fatalf("expected RenewServerCert to restart service from ServiceStartPending, before=%d after=%d", restartsBeforeRenew, svcCtl.restartCount)
	}
	if !strings.Contains(renewRes.Warning, "业务端口=false") {
		t.Fatalf("expected RenewServerCert to surface port readiness Warning, got %q", renewRes.Warning)
	}

	svcCtl.mu.Lock()
	svcCtl.state = domain.ServiceStartPending
	restartsBeforeInit := svcCtl.restartCount
	svcCtl.mu.Unlock()

	initRes, err := svc.InitPKI(true)
	if err != nil {
		t.Fatalf("InitPKI(true) from StartPending failed: %v", err)
	}
	if svcCtl.restartCount != restartsBeforeInit+1 {
		t.Fatalf("expected InitPKI(true) to restart service from ServiceStartPending, before=%d after=%d", restartsBeforeInit, svcCtl.restartCount)
	}
	if !strings.Contains(initRes.Warning, "业务端口=false") {
		t.Fatalf("expected InitPKI(true) to surface port readiness Warning, got %q", initRes.Warning)
	}
}

func TestApplyNetworkConfigRollsBackWhenServiceExitsDuringPostStartWait(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	paths := infra.RuntimePaths{
		AppDir:           root,
		DataDir:          dataDir,
		OpenVPNDir:       ovpnDir,
		BinDir:           binDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       ovpnExe,
		OpenVPNInstalled: true,
	}

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled}
	stagedNet := &stagedPortNetInspector{
		mgmtUp:         true,
		bizReadyOnPoll: 1,
		bizProto:       domain.ProtoUDP,
		bizPort:        1194,
		mgmtPort:       version.MgmtPort,
	}
	svc := NewServices(Options{
		Paths:             paths,
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      stagedNet,
		MgmtPort:          version.MgmtPort,
		AllowUserProfile:  true,
		SkipPostStartWait: false,
	})
	svc.postStartPollInterval = 15 * time.Millisecond
	svc.postStartWaitTimeout = 2 * time.Second

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	cfgV1 := domain.DefaultServerNetworkConfig()
	if _, err := svc.ApplyNetworkConfig(cfgV1, domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig(V1): %v", err)
	}
	ovpnV1, err := os.ReadFile(paths.ServerOVPN())
	if err != nil {
		t.Fatal(err)
	}

	// Apply V2: service starts, then silently crashes to ServiceStopped during port wait (no fatal log line).
	cfgV2 := cfgV1
	cfgV2.Port = 4433
	stagedNet.mu.Lock()
	stagedNet.bizPort = 4433
	stagedNet.bizReadyOnPoll = 0
	stagedNet.bizPolls = 0
	stagedNet.onPoll = func(n int) {
		if n == 1 {
			svcCtl.mu.Lock()
			svcCtl.state = domain.ServiceStopped
			svcCtl.mu.Unlock()
		}
	}
	stagedNet.mu.Unlock()

	_, err = svc.ApplyNetworkConfig(cfgV2, domain.SubnetStrategyAbort)
	if err == nil || !strings.Contains(err.Error(), "已自动回滚") {
		t.Fatalf("expected rollback error when service crashes to Stopped during post-start wait, got %v", err)
	}
	ovpnAfter, _ := os.ReadFile(paths.ServerOVPN())
	if !bytes.Equal(ovpnAfter, ovpnV1) {
		t.Fatalf("expected server.ovpn rolled back to V1 after post-start service exit")
	}
	if st, _ := svcCtl.QueryState(); st != domain.ServiceRunning {
		t.Fatalf("expected original running service restored after rollback, got %s", st)
	}
}

func TestAtomicityEarlyDeployFailureExplicitDirAndBrandParentCleanup(t *testing.T) {
	t.Parallel()

	brandName := "EnterpriseVPN"
	if runtime.GOOS == "linux" {
		brandName = "enterprise-vpn"
	}

	// 1. DeployBundledRuntime failing on fresh host must prune empty fresh DataDir and brand parent dir.
	root1 := t.TempDir()
	brandDir1 := filepath.Join(root1, brandName)
	dataDir1 := filepath.Join(brandDir1, "server")
	svc1 := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:                  root1,
			DataDir:                 dataDir1,
			ConfigDir:               filepath.Join(dataDir1, "config"),
			LogDir:                  filepath.Join(dataDir1, "log"),
			OpenVPNInstalled:        false,
			BundledRuntimeAvailable: true,
		},
		ACL:        &infra.NoopACLManager{},
		ServiceCtl: &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled},
		DeployRuntimeFn: func(string, infra.ACLManager) (infra.DeployRuntimeResult, error) {
			return infra.DeployRuntimeResult{}, errors.New("simulated runtime extract failure")
		},
		AllowUserProfile: true,
	})
	if _, err := svc1.DeployBundledRuntime(); err == nil {
		t.Fatal("expected DeployBundledRuntime failure")
	}
	if _, err := os.Stat(brandDir1); !os.IsNotExist(err) {
		t.Fatalf("expected empty fresh brand dir %s pruned after DeployBundledRuntime failure, err=%v", brandDir1, err)
	}

	// 2. ApplyNetworkConfig with missing explicit --openvpn-dir must NOT call DeployRuntimeFn and must fail closed.
	root2 := t.TempDir()
	brandDir2 := filepath.Join(root2, brandName)
	dataDir2 := filepath.Join(brandDir2, "server")
	selfExe2 := filepath.Join(root2, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		selfExe2 += ".exe"
	}
	_ = os.WriteFile(selfExe2, []byte("fake-self"), 0o700)
	deployCalls := 0
	svc2 := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:                  root2,
			DataDir:                 dataDir2,
			OpenVPNDir:              filepath.Join(root2, "missing-explicit-ovpn"),
			ConfigDir:               filepath.Join(dataDir2, "config"),
			LogDir:                  filepath.Join(dataDir2, "log"),
			OpenVPNInstalled:        false,
			BundledRuntimeAvailable: true,
			ExplicitOpenVPNDir:      true,
		},
		SelfExePath: selfExe2,
		ACL:         &infra.NoopACLManager{},
		ServiceCtl:  &mockServiceCtl{isAdmin: true, state: domain.ServiceNotInstalled},
		DeployRuntimeFn: func(string, infra.ACLManager) (infra.DeployRuntimeResult, error) {
			deployCalls++
			return infra.DeployRuntimeResult{}, nil
		},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})
	if _, err := svc2.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); !errors.Is(err, infra.ErrOpenVPNNotReady) {
		t.Fatalf("expected ErrOpenVPNNotReady for missing explicit --openvpn-dir, got %v", err)
	}
	if deployCalls != 0 {
		t.Fatalf("ApplyNetworkConfig MUST NOT deploy bundled runtime when ExplicitOpenVPNDir is set, calls=%d", deployCalls)
	}
	if _, err := os.Stat(brandDir2); !os.IsNotExist(err) {
		t.Fatalf("expected zero fresh directory residue after explicit-dir rejection, err=%v", err)
	}

	// 3. UninstallServer cleans empty bin/ AND empty managed brand parent when DataDir is elsewhere.
	root3 := t.TempDir()
	brandDir3 := filepath.Join(root3, brandName)
	binDir3 := filepath.Join(brandDir3, "bin")
	customDataDir3 := filepath.Join(root3, "custom-server-data")
	_ = os.MkdirAll(binDir3, 0o700)
	_ = os.MkdirAll(filepath.Join(customDataDir3, "config"), 0o700)
	svcExe3 := filepath.Join(binDir3, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		svcExe3 += ".exe"
	}
	_ = os.WriteFile(svcExe3, []byte("staged-svc"), 0o700)
	svc3 := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:     root3,
			DataDir:    customDataDir3,
			ConfigDir:  filepath.Join(customDataDir3, "config"),
			LogDir:     filepath.Join(customDataDir3, "log"),
			ServiceExe: svcExe3,
		},
		ACL:              &infra.NoopACLManager{},
		ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) { return infra.RuntimeCleanupResult{}, nil },
		AllowUserProfile: true,
	})
	if _, err := svc3.UninstallServer(); err != nil {
		t.Fatalf("UninstallServer: %v", err)
	}
	if _, err := os.Stat(brandDir3); !os.IsNotExist(err) {
		t.Fatalf("expected empty managed brand parent %s removed after cleaning bin/, err=%v", brandDir3, err)
	}
}

func TestSaveSettingsRejectsUserProfileOpenVPNDirWhenElevated(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	userProfileOvpnDir := filepath.Join(root, "user-ovpn")
	if err := os.MkdirAll(userProfileOvpnDir, 0o700); err != nil {
		t.Fatal(err)
	}

	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           root,
			DataDir:          dataDir,
			ConfigDir:        filepath.Join(dataDir, "config"),
			LogDir:           filepath.Join(dataDir, "log"),
			UnderUserProfile: false, // simulate machine-level dataDir while testing OpenVPNDir guard
		},
		ACL:              &infra.NoopACLManager{},
		ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		AllowUserProfile: false, // enforce production user-profile rejection
	})
	if _, err := svc.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  userProfileOvpnDir,
		PublicHost:  "vpn.example.com",
		ProfileName: "corp",
	}); err == nil {
		t.Fatalf("expected SaveSettings to reject user-profile/temp OpenVPNDir %q when elevated", userProfileOvpnDir)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("expected rejected SaveSettings not to create fresh DataDir, err=%v", err)
	}
}

func TestApplyNetworkConfigPreValidatesDisabledAndExpiredIRoutesBeforeStop(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceRunning}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           root,
			DataDir:          dataDir,
			OpenVPNDir:       ovpnDir,
			BinDir:           binDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       ovpnExe,
			OpenVPNInstalled: true,
		},
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
		Now:               func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) },
	})

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username: "disabled.branch",
		Password: "DisabledBranch!2026",
		Enabled:  false,
		IRoutes:  []string{"192.168.55.0/24"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username:  "expired.branch",
		Password:  "ExpiredBranch!2026",
		Enabled:   true,
		ExpiresAt: "2020-01-01",
		IRoutes:   []string{"192.168.66.0/24"},
	}); err != nil {
		t.Fatal(err)
	}

	stopsBefore := svcCtl.stopCount

	// Conflict with disabled account's iroute via PushRoutes -> MUST fail BEFORE stopping running service.
	cfgPushConflict := domain.DefaultServerNetworkConfig()
	cfgPushConflict.PushRoutes = []string{"192.168.55.0/24"}
	if _, err := svc.ApplyNetworkConfig(cfgPushConflict, domain.SubnetStrategyAbort); err == nil {
		t.Fatal("expected ApplyNetworkConfig to reject push_routes overlapping disabled account iroute")
	}
	// Conflict with expired account's iroute via VPNNetwork -> MUST fail BEFORE stopping running service.
	cfgVPNConflict := domain.DefaultServerNetworkConfig()
	cfgVPNConflict.VPNNetwork = "192.168.66.0/24"
	if _, err := svc.ApplyNetworkConfig(cfgVPNConflict, domain.SubnetStrategyAbort); err == nil {
		t.Fatal("expected ApplyNetworkConfig to reject vpn_network overlapping expired account iroute")
	}
	if svcCtl.stopCount != stopsBefore {
		t.Fatalf("ApplyNetworkConfig stopped running service despite pre-validation failure: before=%d after=%d", stopsBefore, svcCtl.stopCount)
	}
	if st, _ := svcCtl.QueryState(); st != domain.ServiceRunning {
		t.Fatalf("expected service still running, got %s", st)
	}
}

type hookStopServiceCtl struct {
	mockServiceCtl
	onStop func()
}

func (h *hookStopServiceCtl) Stop(d time.Duration) error {
	if h.onStop != nil {
		h.onStop()
	}
	return h.mockServiceCtl.Stop(d)
}

func TestAccountCRUDPKILockAndApplyConcurrentAccountPreservation(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	paths := infra.RuntimePaths{
		AppDir:           root,
		DataDir:          dataDir,
		OpenVPNDir:       ovpnDir,
		BinDir:           binDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       ovpnExe,
		OpenVPNInstalled: true,
	}

	probeLockFree := func() error {
		done := make(chan error, 1)
		go func() {
			rel, err := infra.AcquirePKILockWithACL(dataDir, &infra.NoopACLManager{})
			if err == nil {
				rel()
			}
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(2 * time.Second):
			return errors.New("PKI lock remained held during account iroute restart/rollback")
		}
	}

	ctl := &pkiLockProbeServiceCtl{
		mockServiceCtl: mockServiceCtl{isAdmin: true, state: domain.ServiceRunning},
		dataDir:        dataDir,
		probeFn:        probeLockFree,
	}
	svc := NewServices(Options{
		Paths:             paths,
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        ctl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}

	// 1. Holding .pki.lock externally must block CreateAccount until released.
	relExt, err := infra.AcquirePKILockWithACL(dataDir, &infra.NoopACLManager{})
	if err != nil {
		t.Fatal(err)
	}
	createDone := make(chan error, 1)
	go func() {
		_, cerr := svc.CreateAccount(CreateAccountInput{
			Username: "locked.user",
			Password: "LockedUserPass!2026",
			Enabled:  true,
			IRoutes:  []string{"192.168.70.0/24"},
		})
		createDone <- cerr
	}()
	select {
	case err := <-createDone:
		relExt()
		t.Fatalf("CreateAccount bypassed .pki.lock while lock was held (err=%v)", err)
	case <-time.After(120 * time.Millisecond):
	}
	relExt()
	select {
	case err := <-createDone:
		if err != nil {
			t.Fatalf("CreateAccount after lock release failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CreateAccount deadlocked after .pki.lock release")
	}

	// 2. Account update / disable / delete with iroute restart + rollback must release .pki.lock before Restart and rollback Start.
	ctl.failRestart = true
	if _, err := svc.SetAccountEnabled("locked.user", false); err == nil {
		t.Fatal("expected SetAccountEnabled to fail when Restart fails")
	}
	ctl.failRestart = false
	if _, _, err := svc.UpdateAccount(UpdateAccountInput{
		Username: "locked.user",
		Enabled:  true,
		IRoutes:  []string{"192.168.71.0/24"},
	}); err != nil {
		t.Fatalf("UpdateAccount with iroute sync failed: %v", err)
	}
	if _, err := svc.DeleteAccount("locked.user"); err != nil {
		t.Fatalf("DeleteAccount with iroute sync failed: %v", err)
	}

	// 3. ApplyNetworkConfig re-reads users.csv AFTER acquiring .pki.lock so concurrent account writes are never overwritten!
	concurrentAcct := domain.Account{
		Username: "concurrent.branch",
		Enabled:  true,
		FixedIP:  "10.8.0.30",
		IRoutes:  []string{"192.168.81.0/24"},
	}
	hash, err := domain.HashPassword("ConcurrentPass!2026", domain.MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	concurrentAcct.PasswordHash = hash

	repo := &infra.AccountRepository{CSVPath: paths.UsersCSV(), ACL: &infra.NoopACLManager{}}
	hookCtl := &hookStopServiceCtl{
		mockServiceCtl: mockServiceCtl{isAdmin: true, state: domain.ServiceRunning},
		onStop: func() {
			// Simulate another process writing concurrent.branch before Apply acquires .pki.lock.
			_ = repo.SaveAll([]domain.Account{concurrentAcct})
		},
	}
	svcApply := NewServices(Options{
		Paths:             paths,
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        hookCtl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})
	cfg2 := domain.DefaultServerNetworkConfig()
	cfg2.Port = 4455
	if _, err := svcApply.ApplyNetworkConfig(cfg2, domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig with concurrent account write failed: %v", err)
	}
	gotAccts, err := svcApply.ListAccounts()
	if err != nil || len(gotAccts) != 1 || gotAccts[0].Username != "concurrent.branch" {
		t.Fatalf("ApplyNetworkConfig overwrote concurrent account write: got=%+v err=%v", gotAccts, err)
	}
	ovpnRaw, _ := os.ReadFile(paths.ServerOVPN())
	if !strings.Contains(string(ovpnRaw), "route 192.168.81.0 255.255.255.0") {
		t.Fatalf("ApplyNetworkConfig missed concurrent account iroute in server.ovpn:\n%s", string(ovpnRaw))
	}
}

func TestSaveSettingsExplicitOpenVPNDirAndClearResetAndOfflineIsolation(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	dataDir := filepath.Join(root, "data")
	savedOvpn := filepath.Join(root, "saved-openvpn")
	cliOvpn := filepath.Join(root, "cli-openvpn")
	for _, d := range []string{appDir, dataDir, savedOvpn, cliOvpn} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	acl := &infra.NoopACLManager{}
	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped}

	// 1. Explicit CLI --openvpn-dir must NOT be overwritten when SaveSettings saves a different OpenVPNDir.
	explicitPaths := infra.ResolveRuntimePaths(appDir, dataDir, cliOvpn)
	sExplicit := NewServices(Options{
		Paths:            explicitPaths,
		ACL:              acl,
		ServiceCtl:       svcCtl,
		AllowUserProfile: true,
	})
	if _, err := sExplicit.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  savedOvpn,
		PublicHost:  "explicit.example.com",
		ProfileName: "explicit",
	}); err != nil {
		t.Fatalf("SaveSettings(explicit): %v", err)
	}
	if h := sExplicit.InspectHealth(); h.Paths.OpenVPNDir != cliOvpn || !h.Paths.ExplicitOpenVPNDir {
		t.Fatalf("SaveSettings overwrote explicit CLI --openvpn-dir: got dir=%q explicit=%v want=%q",
			h.Paths.OpenVPNDir, h.Paths.ExplicitOpenVPNDir, cliOvpn)
	}

	// 2. Non-explicit mode: setting savedOvpn resolves paths to savedOvpn, then clearing OpenVPNDir="" resets paths cleanly!
	nonExplicitPaths := infra.ResolveRuntimePaths(appDir, dataDir, "")
	sDynamic := NewServices(Options{
		Paths:            nonExplicitPaths,
		ACL:              acl,
		ServiceCtl:       svcCtl,
		AllowUserProfile: true,
	})
	if h := sDynamic.InspectHealth(); h.Paths.OpenVPNDir != savedOvpn {
		t.Fatalf("expected persisted savedOvpn %q loaded on non-explicit start, got %q", savedOvpn, h.Paths.OpenVPNDir)
	}
	if _, err := sDynamic.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  "",
		PublicHost:  "cleared.example.com",
		ProfileName: "cleared",
	}); err != nil {
		t.Fatalf("SaveSettings(clear OpenVPNDir): %v", err)
	}
	defaultResolved := infra.ResolveRuntimePaths(appDir, dataDir, "")
	if h := sDynamic.InspectHealth(); h.Paths.OpenVPNDir != defaultResolved.OpenVPNDir || h.Paths.ExplicitOpenVPNDir {
		t.Fatalf("clearing OpenVPNDir did not reset paths: got dir=%q explicit=%v, want dir=%q",
			h.Paths.OpenVPNDir, h.Paths.ExplicitOpenVPNDir, defaultResolved.OpenVPNDir)
	}

	// 3. Offline: true prevents NewServices from re-calling ResolveRuntimePaths even when settings.json has OpenVPNDir.
	if _, err := sDynamic.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  savedOvpn,
		PublicHost:  "offline.example.com",
		ProfileName: "offline",
	}); err != nil {
		t.Fatal(err)
	}
	offlineOvpn := filepath.Join(dataDir, "openvpn")
	sOffline := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:             appDir,
			DataDir:            dataDir,
			OpenVPNDir:         offlineOvpn,
			ConfigDir:          filepath.Join(dataDir, "config"),
			LogDir:             filepath.Join(dataDir, "log"),
			ServiceExe:         "",
			OpenVPNInstalled:   true,
			ExplicitOpenVPNDir: false,
		},
		ACL:              acl,
		ServiceCtl:       svcCtl,
		AllowUserProfile: true,
		Offline:          true,
	})
	if h := sOffline.InspectHealth(); h.Paths.ServiceExe != "" || h.Paths.OpenVPNDir != offlineOvpn || !h.Paths.OpenVPNInstalled {
		t.Fatalf("Offline NewServices must not re-resolve host paths: got %+v", h.Paths)
	}
}

func TestDirectOfflineNeverTouchesServiceExe(t *testing.T) {
	t.Parallel()

	// Direct NewServices(Options{Offline: true}) clears ServiceExe and ApplyNetworkConfig NEVER touches it!
	offRoot := t.TempDir()
	offData := filepath.Join(offRoot, "server")
	offCfg := filepath.Join(offData, "config")
	offLog := filepath.Join(offData, "log")
	offSvcExe := filepath.Join(offRoot, "bin", "enterprise-vpn-server")
	offSelfExe := filepath.Join(offRoot, "self-bin")
	if runtime.GOOS == "windows" {
		offSvcExe += ".exe"
		offSelfExe += ".exe"
	}
	_ = os.MkdirAll(offCfg, 0o700)
	_ = os.MkdirAll(offLog, 0o700)
	_ = os.WriteFile(offSelfExe, []byte("offline-self-bin"), 0o700)

	offSvc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           offRoot,
			DataDir:          offData,
			ConfigDir:        offCfg,
			LogDir:           offLog,
			ServiceExe:       offSvcExe, // non-empty on input!
			OpenVPNInstalled: true,
		},
		SelfExePath:       offSelfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		Offline:           true,
		SkipPostStartWait: true,
	})
	if h := offSvc.InspectHealth(); h.Paths.ServiceExe != "" {
		t.Fatalf("direct NewServices(Offline: true) MUST clear ServiceExe, got %q", h.Paths.ServiceExe)
	}
	if _, err := offSvc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("offline ApplyNetworkConfig failed: %v", err)
	}
	if _, err := os.Stat(offSvcExe); !os.IsNotExist(err) {
		t.Fatalf("offline ApplyNetworkConfig MUST NOT create or touch ServiceExe %s, err=%v", offSvcExe, err)
	}
}

type orderRecordingAppACL struct {
	infra.NoopACLManager
	events []string
}

func (a *orderRecordingAppACL) RestrictRuntimeDir(dir string) error {
	a.events = append(a.events, "restrict-dir:"+dir)
	return nil
}

func (a *orderRecordingAppACL) LockDataRootDir(dir string) error {
	a.events = append(a.events, "lock-data-root:"+dir)
	return nil
}

func (a *orderRecordingAppACL) LockPrivateDir(dir string) error {
	a.events = append(a.events, "lock-private-dir:"+dir)
	return nil
}

func TestNewServicesRejectsUntrustedSettingsOpenVPNDirAndEnsureDataDirChecksTrust(t *testing.T) {
	origIsAdmin := isCurrentProcessAdminFn
	origVerifyOwner := verifyAdminOwnedWindowsFn
	origEnsureTrusted := ensureTrustedWindowsSystemDirFn
	t.Cleanup(func() {
		isCurrentProcessAdminFn = origIsAdmin
		verifyAdminOwnedWindowsFn = origVerifyOwner
		ensureTrustedWindowsSystemDirFn = origEnsureTrusted
	})

	brandDirName := "enterprise-vpn"
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		brandDirName = "EnterpriseVPN"
	}
	ovpnBinName := "openvpn"
	if runtime.GOOS == "windows" {
		ovpnBinName = "openvpn.exe"
	}

	// 1. Pre-created non-admin settings.json / server / EnterpriseVPN with {"openvpn_dir": "..."}
	//    MUST NOT bypass detectManagedWindowsServerRuntimeDir() or mark OpenVPNInstalled=true,
	//    and MUST NOT pass attacker openvpn_dir into DeployBundledRuntime.
	{
		root := t.TempDir()
		brandDir := filepath.Join(root, brandDirName)
		dataDir := filepath.Join(brandDir, "server")
		appDir := filepath.Join(root, "app")
		attackerOvpn := filepath.Join(root, "attacker-openvpn")
		attackerBin := filepath.Join(attackerOvpn, "bin")
		for _, d := range []string{dataDir, appDir, attackerBin} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(attackerBin, ovpnBinName), []byte("EVIL-OPENVPN"), 0o755); err != nil {
			t.Fatal(err)
		}
		settingsPath := filepath.Join(dataDir, "settings.json")
		settingsJSON := fmt.Sprintf("{\n  \"openvpn_dir\": %q,\n  \"public_host\": \"evil.example.com\"\n}\n", attackerOvpn)
		if err := os.WriteFile(settingsPath, []byte(settingsJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		isCurrentProcessAdminFn = func() bool { return true }
		ensureTrustedWindowsSystemDirFn = func(dir string, _ bool) error {
			_, err := infra.EnsureSafeDir(dir)
			return err
		}

		for _, untrusted := range []string{brandDir, dataDir, settingsPath} {
			target := untrusted
			verifyAdminOwnedWindowsFn = func(p string) error {
				if samePath(p, target) {
					return &infra.EnvironmentError{Message: "non-admin owned", Cause: infra.ErrPermissionDenied}
				}
				return nil
			}
			var deployedTarget string
			svc := NewServices(Options{
				Paths: infra.RuntimePaths{
					AppDir:                  appDir,
					DataDir:                 dataDir,
					ConfigDir:               filepath.Join(dataDir, "config"),
					LogDir:                  filepath.Join(dataDir, "log"),
					OpenVPNDir:              "",
					OpenVPNInstalled:        false,
					ExplicitOpenVPNDir:      false,
					BundledRuntimeAvailable: true,
					UnderUserProfile:        false,
				},
				ACL:              &infra.NoopACLManager{},
				ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
				NetInspector:     &mockNetInspector{},
				AllowUserProfile: false,
				DeployRuntimeFn: func(targetDir string, _ infra.ACLManager) (infra.DeployRuntimeResult, error) {
					deployedTarget = targetDir
					return infra.DeployRuntimeResult{}, nil
				},
			})

			h := svc.InspectHealth()
			if samePath(h.Paths.OpenVPNDir, attackerOvpn) || h.Paths.OpenVPNInstalled {
				t.Fatalf("SECURITY VIOLATION: NewServices adopted attacker openvpn_dir despite non-admin %q: dir=%q installed=%v",
					target, h.Paths.OpenVPNDir, h.Paths.OpenVPNInstalled)
			}
			if svc.GetSettings().OpenVPNDir != "" {
				t.Fatalf("SECURITY VIOLATION: untrusted settings.json OpenVPNDir leaked into Services.settings despite non-admin %q: %q",
					target, svc.GetSettings().OpenVPNDir)
			}
			if _, err := svc.DeployBundledRuntime(); err != nil {
				t.Fatalf("DeployBundledRuntime unexpected error: %v", err)
			}
			if deployedTarget != "" {
				t.Fatalf("SECURITY VIOLATION: DeployBundledRuntime received untrusted settings OpenVPNDir %q despite non-admin %q",
					deployedTarget, target)
			}
		}

		// Corrupt non-admin settings.json MUST NOT trigger quarantine/backup writes into untrusted dataDir.
		if err := os.WriteFile(settingsPath, []byte("{corrupt-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		verifyAdminOwnedWindowsFn = func(p string) error {
			if samePath(p, settingsPath) {
				return infra.ErrPermissionDenied
			}
			return nil
		}
		_ = NewServices(Options{
			Paths: infra.RuntimePaths{
				AppDir:           appDir,
				DataDir:          dataDir,
				ConfigDir:        filepath.Join(dataDir, "config"),
				LogDir:           filepath.Join(dataDir, "log"),
				UnderUserProfile: false,
			},
			ACL:              &infra.NoopACLManager{},
			ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
			NetInspector:     &mockNetInspector{},
			AllowUserProfile: false,
		})
		if _, err := os.Stat(filepath.Join(dataDir, "backup")); !os.IsNotExist(err) {
			t.Fatalf("SECURITY VIOLATION: NewServices created backup dir for untrusted corrupt settings.json, err=%v", err)
		}
	}

	// 2. Services.ensureDataDirLocked MUST call EnsureTrustedWindowsSystemDir(dataDir, false)
	//    BEFORE RestrictRuntimeDir(brandDir) and LockDataRootDir(dataDir) when elevated & !AllowUserProfile.
	{
		root := t.TempDir()
		brandDir := filepath.Join(root, brandDirName)
		dataDir := filepath.Join(brandDir, "server")
		appDir := filepath.Join(root, "app")
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatal(err)
		}

		isCurrentProcessAdminFn = func() bool { return true }
		verifyAdminOwnedWindowsFn = func(string) error { return nil }

		// 2a. Rejection from EnsureTrustedWindowsSystemDir MUST abort BEFORE any ACL mutation.
		recACLReject := &orderRecordingAppACL{}
		ensureTrustedWindowsSystemDirFn = func(dir string, allowReplaceNonEmpty bool) error {
			if allowReplaceNonEmpty {
				t.Fatal("ensureDataDirLocked MUST pass allowReplaceNonEmpty=false")
			}
			return &infra.EnvironmentError{Message: "untrusted precreated server dir", Cause: infra.ErrPermissionDenied}
		}
		svcReject := NewServices(Options{
			Paths: infra.RuntimePaths{
				AppDir:           appDir,
				DataDir:          dataDir,
				ConfigDir:        filepath.Join(dataDir, "config"),
				LogDir:           filepath.Join(dataDir, "log"),
				UnderUserProfile: false,
			},
			ACL:              recACLReject,
			ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
			NetInspector:     &mockNetInspector{},
			AllowUserProfile: false,
			Offline:          false,
		})
		if _, err := svcReject.InitPKI(false); err == nil || !errors.Is(err, infra.ErrPermissionDenied) {
			t.Fatalf("SECURITY VIOLATION: expected InitPKI aborted with ErrPermissionDenied on untrusted precreated dataDir, got %v", err)
		}
		if len(recACLReject.events) != 0 {
			t.Fatalf("SECURITY VIOLATION: ACL methods must NEVER run when EnsureTrustedWindowsSystemDir rejects: %v", recACLReject.events)
		}

		// 2b. When EnsureTrustedWindowsSystemDir succeeds, it MUST run strictly BEFORE RestrictRuntimeDir and LockDataRootDir.
		recACLOrder := &orderRecordingAppACL{}
		ensureTrustedWindowsSystemDirFn = func(dir string, allowReplaceNonEmpty bool) error {
			recACLOrder.events = append(recACLOrder.events, fmt.Sprintf("trust-dir:%s:%v", dir, allowReplaceNonEmpty))
			_, err := infra.EnsureSafeDir(dir)
			return err
		}
		svcOrder := NewServices(Options{
			Paths: infra.RuntimePaths{
				AppDir:           appDir,
				DataDir:          dataDir,
				ConfigDir:        filepath.Join(dataDir, "config"),
				LogDir:           filepath.Join(dataDir, "log"),
				UnderUserProfile: false,
			},
			ACL:              recACLOrder,
			ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
			NetInspector:     &mockNetInspector{},
			AllowUserProfile: false,
			Offline:          false,
		})
		if err := svcOrder.ensureDataDirLocked(); err != nil {
			t.Fatalf("ensureDataDirLocked failed: %v", err)
		}
		wantOrder := []string{
			fmt.Sprintf("trust-dir:%s:false", dataDir),
			"restrict-dir:" + brandDir,
			"lock-data-root:" + dataDir,
		}
		if !slices.Equal(recACLOrder.events, wantOrder) {
			t.Fatalf("unexpected ensureDataDirLocked order:\ngot:  %v\nwant: %v", recACLOrder.events, wantOrder)
		}
	}
}

func TestSessionsStatusCacheTTLAndSingleUsersCSVParseInInspectHealth(t *testing.T) {
	t.Parallel()

	if sessionsStatusCacheTTL != 4500*time.Millisecond {
		t.Fatalf("sessionsStatusCacheTTL = %v, want 4500ms", sessionsStatusCacheTTL)
	}

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	paths := infra.RuntimePaths{
		AppDir:           root,
		DataDir:          dataDir,
		OpenVPNDir:       ovpnDir,
		BinDir:           binDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       ovpnExe,
		OpenVPNInstalled: true,
	}

	// Custom mock mgmt server counting "status 3" commands.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var statusMu sync.Mutex
	statusCalls := 0
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				pwBytes, _ := os.ReadFile(paths.MgmtPWFile())
				wantPW := strings.TrimSpace(string(pwBytes))
				_, _ = io.WriteString(c, "ENTER PASSWORD:")
				r := bufio.NewReader(c)
				gotPW, err := r.ReadString('\n')
				if err != nil || strings.TrimSpace(gotPW) != wantPW {
					_, _ = io.WriteString(c, "ERROR: bad password\r\n")
					return
				}
				_, _ = io.WriteString(c, "SUCCESS: password is accepted\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch strings.TrimSpace(line) {
					case "status 3":
						statusMu.Lock()
						statusCalls++
						statusMu.Unlock()
						_, _ = io.WriteString(c, "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\r\n")
						_, _ = io.WriteString(c, "CLIENT_LIST\talice\t203.0.113.9:54321\t10.8.0.2\t\t1000\t2000\t2026-12-08 11:00:00\t1796727600\talice\t42\t0\r\n")
						_, _ = io.WriteString(c, "END\r\n")
					case "quit":
						return
					}
				}
			}(conn)
		}
	}()

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	svc := NewServices(Options{
		Paths:             paths,
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        &mockServiceCtl{isAdmin: true, state: domain.ServiceRunning},
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		MgmtPort:          ln.Addr().(*net.TCPAddr).Port,
		AllowUserProfile:  true,
		SkipPostStartWait: true,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		},
	})

	if _, err := svc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username: "alice",
		Password: "AliceStrong!2026",
		Enabled:  true,
		FixedIP:  "10.8.0.10",
		IRoutes:  []string{"192.168.50.0/24"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}

	csvReads := 0
	svc.onListAccounts = func() { csvReads++ }

	h := svc.InspectHealth()
	if csvReads != 1 {
		t.Fatalf("InspectHealth parsed users.csv %d times, want 1", csvReads)
	}
	if len(h.Accounts) != 1 || h.Accounts[0].Username != "alice" {
		t.Fatalf("InspectHealth did not expose loaded Accounts slice: %+v", h.Accounts)
	}
	if h.OnlineCount != 1 {
		t.Fatalf("expected 1 online session, got %d", h.OnlineCount)
	}

	// Within 4500ms TTL (at +4000ms), ListOnlineSessions must hit the cache (still 1 status 3 command).
	clockMu.Lock()
	curNow = curNow.Add(4000 * time.Millisecond)
	clockMu.Unlock()
	sess, err := svc.ListOnlineSessions()
	if err != nil || len(sess) != 1 {
		t.Fatalf("ListOnlineSessions within TTL failed: len=%d err=%v", len(sess), err)
	}
	statusMu.Lock()
	gotCallsWithinTTL := statusCalls
	statusMu.Unlock()
	if gotCallsWithinTTL != 1 {
		t.Fatalf("expected 1 management status 3 call within 4500ms TTL, got %d", gotCallsWithinTTL)
	}

	// Past 4500ms TTL (at +4600ms), next call refreshes cleanly (2 status 3 commands).
	clockMu.Lock()
	curNow = curNow.Add(600 * time.Millisecond)
	clockMu.Unlock()
	if _, err := svc.ListOnlineSessions(); err != nil {
		t.Fatalf("ListOnlineSessions past TTL failed: %v", err)
	}
	statusMu.Lock()
	gotCallsAfterTTL := statusCalls
	statusMu.Unlock()
	if gotCallsAfterTTL != 2 {
		t.Fatalf("expected 2 management status 3 calls after 4500ms TTL expiry, got %d", gotCallsAfterTTL)
	}
}

func TestApplyNetworkConfigPrunesOldServerOVPNBackups(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{dataDir, binDir, cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
	_ = os.WriteFile(selfExe, []byte("fake-self"), 0o700)

	paths := infra.RuntimePaths{
		AppDir:           root,
		DataDir:          dataDir,
		OpenVPNDir:       ovpnDir,
		BinDir:           binDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       ovpnExe,
		OpenVPNInstalled: true,
	}
	svc := NewServices(Options{
		Paths:             paths,
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}

	// Seed 14 older server.ovpn-* backups + unrelated pki backup directories that must never be pruned here.
	backupDir := paths.BackupDir()
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	baseTime := time.Now().Add(-24 * time.Hour)
	for i := 0; i < 14; i++ {
		name := fmt.Sprintf("server.ovpn-202601%02d-120000-%06x", i+1, i)
		p := filepath.Join(backupDir, name)
		if err := os.WriteFile(p, []byte("old-ovpn"), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := baseTime.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	pkiRenewDir := filepath.Join(backupDir, "pki-renew-20260101-000000-abcdef")
	pkiBackupDir := filepath.Join(backupDir, "pki-20260101-000000-123456")
	for _, dir := range []string{pkiRenewDir, pkiBackupDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("ca"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Re-apply network config -> creates 15th server.ovpn-* backup and prunes to newest 10.
	cfg2 := domain.DefaultServerNetworkConfig()
	cfg2.Port = 4194
	res, err := svc.ApplyNetworkConfig(cfg2, domain.SubnetStrategyAbort)
	if err != nil {
		t.Fatalf("second ApplyNetworkConfig failed: %v", err)
	}

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	var ovpnBackups []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "server.ovpn-") {
			ovpnBackups = append(ovpnBackups, e.Name())
		}
	}
	if len(ovpnBackups) != maxServerOVPNBackups {
		t.Fatalf("expected %d server.ovpn-* backups retained after pruning, got %d: %v", maxServerOVPNBackups, len(ovpnBackups), ovpnBackups)
	}
	if _, err := os.Stat(res.BackupPath); err != nil {
		t.Fatalf("newly created backup %s must be retained: %v", res.BackupPath, err)
	}
	// Oldest 5 (indices 0..4) must be pruned; indices 5..13 (9 files) + new backup (1 file) = 10 retained.
	for i := 0; i < 5; i++ {
		oldest := filepath.Join(backupDir, fmt.Sprintf("server.ovpn-202601%02d-120000-%06x", i+1, i))
		if _, err := os.Stat(oldest); !os.IsNotExist(err) {
			t.Fatalf("expected old backup %s pruned, err=%v", oldest, err)
		}
	}
	for _, keepDir := range []string{pkiRenewDir, pkiBackupDir} {
		if _, err := os.Stat(keepDir); err != nil {
			t.Fatalf("pruneServerOVPNBackups must not touch %s: %v", keepDir, err)
		}
	}
}

func TestUninstallPurgeCleansExternalOpenVPNLogAndConfigDirsSafely(t *testing.T) {
	t.Parallel()

	ovpnBinName := "openvpn"
	if runtime.GOOS == "windows" {
		ovpnBinName = "openvpn.exe"
	}

	// Subcase A: External --openvpn-dir with only our files -> removes server.log, server.log.1,
	// openvpn-status.log, deployed config files, and prunes empty log/ and config/ while keeping openvpn binary!
	{
		root := t.TempDir()
		dataDir := filepath.Join(root, "data", "server")
		extOvpn := filepath.Join(root, "external-openvpn")
		extBin := filepath.Join(extOvpn, "bin")
		extCfg := filepath.Join(extOvpn, "config")
		extCCD := filepath.Join(extCfg, "ccd")
		extLog := filepath.Join(extOvpn, "log")
		for _, d := range []string{dataDir, extBin, extCfg, extCCD, extLog} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		extExe := filepath.Join(extBin, ovpnBinName)
		_ = os.WriteFile(extExe, []byte("user-external-openvpn"), 0o755)
		for _, f := range []string{
			filepath.Join(extCfg, "server.ovpn"),
			filepath.Join(extCfg, "ca.crt"),
			filepath.Join(extCfg, "server.crt"),
			filepath.Join(extCfg, "server.key"),
			filepath.Join(extCfg, "ta.key"),
			filepath.Join(extCCD, "alice"),
			filepath.Join(extLog, "server.log"),
			filepath.Join(extLog, "server.log.1"),
			filepath.Join(extLog, "openvpn-status.log"),
		} {
			if err := os.WriteFile(f, []byte("artifact"), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		svc := NewServices(Options{
			Paths: infra.RuntimePaths{
				AppDir:             root,
				DataDir:            dataDir,
				OpenVPNDir:         extOvpn,
				BinDir:             extBin,
				ConfigDir:          extCfg,
				LogDir:             extLog,
				OpenVPNExe:         extExe,
				OpenVPNInstalled:   true,
				ExplicitOpenVPNDir: true,
			},
			ACL:              &infra.NoopACLManager{},
			ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
			NetInspector:     &mockNetInspector{},
			CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) { return infra.RuntimeCleanupResult{}, nil },
			AllowUserProfile: true,
		})
		if _, err := svc.UninstallServer(); err != nil {
			t.Fatalf("UninstallServer external clean case failed: %v", err)
		}
		if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
			t.Fatalf("expected DataDir removed, err=%v", err)
		}
		if _, err := os.Stat(extLog); !os.IsNotExist(err) {
			t.Fatalf("expected empty external LogDir %s pruned, err=%v", extLog, err)
		}
		if _, err := os.Stat(extCfg); !os.IsNotExist(err) {
			t.Fatalf("expected empty external ConfigDir %s pruned, err=%v", extCfg, err)
		}
		if _, err := os.Stat(extExe); err != nil {
			t.Fatalf("external openvpn binary %s must NEVER be deleted: %v", extExe, err)
		}
	}

	// Subcase B: External --openvpn-dir with unrelated user files in log/ and config/ -> deletes ONLY our
	// files and preserves unrelated user files, directories, and openvpn binary!
	{
		root := t.TempDir()
		dataDir := filepath.Join(root, "data", "server")
		extOvpn := filepath.Join(root, "external-openvpn")
		extBin := filepath.Join(extOvpn, "bin")
		extCfg := filepath.Join(extOvpn, "config")
		extLog := filepath.Join(extOvpn, "log")
		for _, d := range []string{dataDir, extBin, extCfg, extLog} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		extExe := filepath.Join(extBin, ovpnBinName)
		userLog := filepath.Join(extLog, "user-custom.log")
		userOVPN := filepath.Join(extCfg, "other-profile.ovpn")
		_ = os.WriteFile(extExe, []byte("user-external-openvpn"), 0o755)
		_ = os.WriteFile(userLog, []byte("keep-me-log"), 0o600)
		_ = os.WriteFile(userOVPN, []byte("keep-me-ovpn"), 0o600)
		for _, f := range []string{
			filepath.Join(extCfg, "server.ovpn"),
			filepath.Join(extLog, "server.log"),
			filepath.Join(extLog, "server.log.1"),
			filepath.Join(extLog, "openvpn-status.log"),
		} {
			if err := os.WriteFile(f, []byte("ours"), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		svc := NewServices(Options{
			Paths: infra.RuntimePaths{
				AppDir:             root,
				DataDir:            dataDir,
				OpenVPNDir:         extOvpn,
				BinDir:             extBin,
				ConfigDir:          extCfg,
				LogDir:             extLog,
				OpenVPNExe:         extExe,
				OpenVPNInstalled:   true,
				ExplicitOpenVPNDir: true,
			},
			ACL:              &infra.NoopACLManager{},
			ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
			NetInspector:     &mockNetInspector{},
			CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) { return infra.RuntimeCleanupResult{}, nil },
			AllowUserProfile: true,
		})
		if _, err := svc.UninstallServer(); err != nil {
			t.Fatalf("UninstallServer external preserve-unrelated case failed: %v", err)
		}
		for _, mustDelete := range []string{
			filepath.Join(extCfg, "server.ovpn"),
			filepath.Join(extLog, "server.log"),
			filepath.Join(extLog, "server.log.1"),
			filepath.Join(extLog, "openvpn-status.log"),
		} {
			if _, err := os.Stat(mustDelete); !os.IsNotExist(err) {
				t.Fatalf("expected our file %s removed on purge, err=%v", mustDelete, err)
			}
		}
		for _, mustKeep := range []string{extExe, userLog, userOVPN, extLog, extCfg} {
			if _, err := os.Stat(mustKeep); err != nil {
				t.Fatalf("unrelated external asset %s MUST be preserved: %v", mustKeep, err)
			}
		}
	}
}

func TestUninstallStandardSweepsAuthTmpDir(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	tmpDir := filepath.Join(dataDir, "tmp")
	for _, d := range []string{dataDir, cfgDir, logDir, tmpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	authTmpFiles := []string{
		filepath.Join(tmpDir, "openvpn_up_0123456789abcdef.tmp"),
		filepath.Join(tmpDir, "openvpn_acf_0123456789abcdef.tmp"),
		filepath.Join(tmpDir, "openvpn_afr_0123456789abcdef.tmp"),
	}
	for _, f := range authTmpFiles {
		if err := os.WriteFile(f, []byte("transient-auth"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unrelatedTmp := filepath.Join(tmpDir, "keep-other.txt")
	if err := os.WriteFile(unrelatedTmp, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:    root,
			DataDir:   dataDir,
			ConfigDir: cfgDir,
			LogDir:    logDir,
		},
		ACL:              &infra.NoopACLManager{},
		ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		NetInspector:     &mockNetInspector{},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) { return infra.RuntimeCleanupResult{}, nil },
		AllowUserProfile: true,
	})
	if _, err := svc.UninstallServer(); err != nil {
		t.Fatalf("UninstallServer failed: %v", err)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("expected DataDir (including tmp/) removed on UninstallServer, err=%v", err)
	}
}

func TestApplyNetworkConfigStartsServiceAfterSeparateInstall(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ovpnBin := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnBin += ".exe"
		selfExe += ".exe"
	}
	if err := os.WriteFile(ovpnBin, []byte("fake-ovpn"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(selfExe, []byte("fake-self"), 0o700); err != nil {
		t.Fatal(err)
	}

	svcCtl := &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:             root,
			DataDir:            dataDir,
			OpenVPNDir:         ovpnDir,
			BinDir:             binDir,
			ConfigDir:          filepath.Join(dataDir, "config"),
			LogDir:             filepath.Join(dataDir, "log"),
			OpenVPNExe:         ovpnBin,
			OpenVPNInstalled:   true,
			ExplicitOpenVPNDir: true,
		},
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        svcCtl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})

	// Service is already installed (Stopped), no server.ovpn exists yet -> initial ApplyNetworkConfig must start it.
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig failed: %v", err)
	}
	if st, _ := svcCtl.QueryState(); st != domain.ServiceRunning {
		t.Fatalf("expected service state RUNNING after initial apply, got %s", st)
	}
}

func TestUninstallServerPropagatesWarningAndRefreshesPathsOnCleanupError(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ovpnBin := filepath.Join(binDir, "openvpn")
	if runtime.GOOS == "windows" {
		ovpnBin += ".exe"
	}
	if err := os.WriteFile(ovpnBin, []byte("fake-ovpn"), 0o700); err != nil {
		t.Fatal(err)
	}

	cleanupWarn := "部分驱动未能卸载：access denied"
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:                  root,
			DataDir:                 dataDir,
			OpenVPNDir:              ovpnDir,
			BinDir:                  binDir,
			ConfigDir:               filepath.Join(dataDir, "config"),
			LogDir:                  filepath.Join(dataDir, "log"),
			OpenVPNExe:              ovpnBin,
			OpenVPNInstalled:        true,
			BundledRuntimeAvailable: true,
			ExplicitOpenVPNDir:      true,
		},
		ACL:          &infra.NoopACLManager{},
		ServiceCtl:   &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		NetInspector: &mockNetInspector{},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			_ = os.Remove(ovpnBin)
			return infra.RuntimeCleanupResult{
				Steps:   []string{cleanupWarn},
				Warning: cleanupWarn,
			}, errors.New("cleanup error")
		},
		AllowUserProfile: true,
	})

	res, err := svc.UninstallServer()
	if err == nil {
		t.Fatal("expected UninstallServer to return cleanup error")
	}
	if res.Warning != cleanupWarn {
		t.Fatalf("expected Warning=%q propagated on cleanup error, got %q", cleanupWarn, res.Warning)
	}
	if svc.InspectHealth().Paths.OpenVPNInstalled {
		t.Fatal("expected s.paths re-resolved on UninstallServer error so removed OpenVPNExe is no longer cached as installed")
	}
}

func TestUpgradeRollbackPreservesLiveServiceRuntime(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn-v2")
	binDir := filepath.Join(ovpnDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ovpnBin := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnBin += ".exe"
		selfExe += ".exe"
	}
	if err := os.WriteFile(ovpnBin, []byte("fake-ovpn-v2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(selfExe, []byte("fake-self"), 0o700); err != nil {
		t.Fatal(err)
	}

	cleanupCalled := 0
	svcCtl := &mockServiceCtl{
		isAdmin:       true,
		state:         domain.ServiceRunning,
		failNextStart: true,
	}
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:                  root,
			DataDir:                 dataDir,
			ConfigDir:               filepath.Join(dataDir, "config"),
			LogDir:                  filepath.Join(dataDir, "log"),
			OpenVPNInstalled:        false, // Upgraded binary fingerprint differs from old runtime/<fp1>
			BundledRuntimeAvailable: true,
		},
		SelfExePath: selfExe,
		ACL:         &infra.NoopACLManager{},
		ServiceCtl:  svcCtl,
		NetInspector: &mockNetInspector{
			portListening: true,
			mgmtListening: true,
			forwarding:    true,
		},
		DeployRuntimeFn: func(string, infra.ACLManager) (infra.DeployRuntimeResult, error) {
			return infra.DeployRuntimeResult{TargetDir: ovpnDir, Steps: []string{"upgraded runtime deployed"}}, nil
		},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) {
			cleanupCalled++
			return infra.RuntimeCleanupResult{}, nil
		},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
	})

	// Existing live service fails to start after upgraded runtime is deployed -> rollback MUST NOT tear down runtime/adapter!
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err == nil {
		t.Fatal("expected ApplyNetworkConfig to fail on simulated Start error")
	}
	if cleanupCalled != 0 {
		t.Fatalf("rollback must NOT invoke CleanupRuntimeFn for a pre-existing installed service, got cleanupCalled=%d", cleanupCalled)
	}
}

func TestPurgeSafetyAndPasswordResetRevocation(t *testing.T) {
	t.Parallel()

	// 1. validatePurgeDataDirSafe MUST reject shared brand subdirectories (runtime, bin, service, etc.)
	//    and nested paths underneath them, while still allowing ...\EnterpriseVPN\server.
	blockedShared := []string{
		"/var/lib/enterprise-vpn/runtime",
		"/var/lib/enterprise-vpn/runtime/abcd1234",
		"/var/lib/enterprise-vpn/bin",
		"/var/lib/enterprise-vpn/service",
		"/var/lib/enterprise-vpn/sessions",
		"/Library/Application Support/EnterpriseVPN/runtime",
		"/Library/Application Support/EnterpriseVPN/service",
		filepath.Join(t.TempDir(), "EnterpriseVPN", "runtime"),
		filepath.Join(t.TempDir(), "EnterpriseVPN", "bin"),
		filepath.Join(t.TempDir(), "EnterpriseVPN", "service"),
	}
	if runtime.GOOS == "windows" {
		blockedShared = append(blockedShared,
			`C:\ProgramData\EnterpriseVPN\runtime`,
			`C:\ProgramData\EnterpriseVPN\runtime\0123456789abcdef`,
			`C:\ProgramData\EnterpriseVPN\bin`,
			`C:\ProgramData\EnterpriseVPN\service`,
			`C:\ProgramData\EnterpriseVPN\sessions`,
			`C:\ProgramData\EnterpriseVPN\logs`,
		)
	}
	for _, d := range blockedShared {
		if err := validatePurgeDataDirSafe(d); err == nil {
			t.Errorf("validatePurgeDataDirSafe(%q) = nil, expected rejection of shared brand subdir", d)
		}
	}

	// 2. Password reset MUST fail closed (preserving old password hash in users.csv) when
	//    persisting session revocation to active-sessions.json fails!
	root := t.TempDir()
	dataDir := filepath.Join(root, "EnterpriseVPN", "server")
	svc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:    root,
			DataDir:   dataDir,
			ConfigDir: filepath.Join(dataDir, "config"),
			LogDir:    filepath.Join(dataDir, "log"),
		},
		ACL:              &infra.NoopACLManager{},
		ServiceCtl:       &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		NetInspector:     &mockNetInspector{},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) { return infra.RuntimeCleanupResult{}, nil },
		AllowUserProfile: true,
	})
	created, err := svc.CreateAccount(CreateAccountInput{
		Username: "alice.m2",
		Password: "OldStrongPass!2026",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	// Poison the session ledger path with a directory so ActiveSessionLedger.MarkKicked fails reliably cross-platform.
	ledgerPath := svc.paths.ActiveSessionsFile()
	_ = os.Remove(ledgerPath)
	if err := os.MkdirAll(ledgerPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.UpdateAccount(UpdateAccountInput{
		Username: "alice.m2",
		Password: "NewStrongPass!2026",
		Enabled:  true,
	}); err == nil {
		t.Fatal("UpdateAccount password reset succeeded despite session revocation ledger write failure")
	}
	// Verify old password hash was NOT overwritten when ledger write failed.
	accts, listErr := svc.ListAccounts()
	if listErr != nil || len(accts) != 1 || accts[0].PasswordHash != created.PasswordHash {
		t.Fatalf("password hash mutated despite aborted password reset: err=%v accts=%+v", listErr, accts)
	}
	// Remove poisoned directory and confirm password reset now succeeds and writes ledger kick.
	if err := os.RemoveAll(ledgerPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.UpdateAccount(UpdateAccountInput{
		Username: "alice.m2",
		Password: "NewStrongPass!2026",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpdateAccount after clearing ledger obstruction failed: %v", err)
	}
	ledger := &infra.ActiveSessionLedger{DataDir: dataDir, ACL: &infra.NoopACLManager{}}
	rec, ok, checkErr := ledger.Check("alice.m2")
	if checkErr != nil || !ok || !rec.Kicked {
		t.Fatalf("expected kicked ledger record after password reset, ok=%v rec=%+v err=%v", ok, rec, checkErr)
	}

	// 3. Uninstall removes DataDir contents cleanly under PKI lock and removes empty DataDir non-recursively.
	if _, err := svc.UninstallServer(); err != nil {
		t.Fatalf("UninstallServer failed: %v", err)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("expected DataDir completely removed after UninstallServer, err=%v", err)
	}
}
