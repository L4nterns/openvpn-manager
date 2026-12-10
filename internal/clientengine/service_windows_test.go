//go:build windows

package clientengine

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
)

type fakeWinSCM struct {
	services     map[string]*fakeWinService
	createCalls  int
	createExeArg string
	nextStartErr error
	lastCreated  *fakeWinService
}

func newFakeWinSCM() *fakeWinSCM {
	return &fakeWinSCM{services: map[string]*fakeWinService{}}
}

func (f *fakeWinSCM) OpenService(name string) (windowsSCMService, error) {
	s, ok := f.services[name]
	if !ok {
		return nil, errors.New("service does not exist")
	}
	return &fakeWinServiceHandle{svc: s}, nil
}

func (f *fakeWinSCM) CreateService(name, exepath string, c mgr.Config, args ...string) (windowsSCMService, error) {
	f.createCalls++
	f.createExeArg = exepath
	c.BinaryPathName = buildWindowsServiceBinaryPath(exepath, args...)
	s := &fakeWinService{
		scm:      f,
		name:     name,
		cfg:      c,
		state:    svc.Stopped,
		startErr: f.nextStartErr,
	}
	f.services[name] = s
	f.lastCreated = s
	return &fakeWinServiceHandle{svc: s}, nil
}

func (f *fakeWinSCM) Disconnect() error { return nil }

type fakeWinService struct {
	scm                  *fakeWinSCM
	name                 string
	cfg                  mgr.Config
	state                svc.State
	startErr             error
	updateErr            error
	onStart              func(s *fakeWinService) error
	onControl            func(s *fakeWinService, c svc.Cmd) (svc.Status, error)
	onQuery              func(s *fakeWinService) (svc.Status, error)
	closed               bool
	events               []string
	updateCalls          int
	deleteCalls          int
	startCalls           int
	stopCalls            int
	recoveryCall         int
	recoveryNonCrashCall int
	recoveryNonCrashFlag bool
}

type fakeWinServiceHandle struct {
	svc    *fakeWinService
	closed bool
}

func (h *fakeWinServiceHandle) Config() (mgr.Config, error) {
	if h.closed {
		return mgr.Config{}, errors.New("invalid closed service handle")
	}
	return h.svc.cfg, nil
}
func (h *fakeWinServiceHandle) UpdateConfig(c mgr.Config) error {
	if h.closed {
		return errors.New("invalid closed service handle")
	}
	h.svc.updateCalls++
	if h.svc.updateErr != nil {
		return h.svc.updateErr
	}
	h.svc.cfg = c
	return nil
}
func (h *fakeWinServiceHandle) SetRecoveryActions(_ []mgr.RecoveryAction, _ uint32) error {
	if h.closed {
		return errors.New("invalid closed service handle")
	}
	h.svc.recoveryCall++
	return nil
}
func (h *fakeWinServiceHandle) SetRecoveryActionsOnNonCrashFailures(flag bool) error {
	if h.closed {
		return errors.New("invalid closed service handle")
	}
	h.svc.recoveryNonCrashCall++
	h.svc.recoveryNonCrashFlag = flag
	return nil
}
func (h *fakeWinServiceHandle) Start(_ ...string) error {
	if h.closed {
		return errors.New("invalid closed service handle")
	}
	h.svc.startCalls++
	h.svc.events = append(h.svc.events, "start")
	if h.svc.onStart != nil {
		return h.svc.onStart(h.svc)
	}
	if h.svc.startErr != nil {
		return h.svc.startErr
	}
	h.svc.state = svc.Running
	return nil
}
func (h *fakeWinServiceHandle) Control(c svc.Cmd) (svc.Status, error) {
	if h.closed {
		return svc.Status{}, errors.New("invalid closed service handle")
	}
	if h.svc.onControl != nil {
		return h.svc.onControl(h.svc, c)
	}
	if c == svc.Stop {
		h.svc.stopCalls++
		h.svc.state = svc.Stopped
	}
	return svc.Status{State: h.svc.state}, nil
}
func (h *fakeWinServiceHandle) Query() (svc.Status, error) {
	if h.closed {
		return svc.Status{}, errors.New("invalid closed service handle")
	}
	if h.svc.onQuery != nil {
		return h.svc.onQuery(h.svc)
	}
	return svc.Status{State: h.svc.state}, nil
}
func (h *fakeWinServiceHandle) Delete() error {
	if h.closed {
		return errors.New("Delete called on already-closed service handle")
	}
	h.svc.deleteCalls++
	h.svc.events = append(h.svc.events, "delete")
	delete(h.svc.scm.services, h.svc.name)
	return nil
}
func (h *fakeWinServiceHandle) Close() error {
	h.closed = true
	h.svc.closed = true
	h.svc.events = append(h.svc.events, "close")
	return nil
}

func makeBoundOverlayExeWindowsTest(t *testing.T, dir string) (string, LoadedProfile) {
	t.Helper()
	prof := makeTestProfile(t)
	exeBytes, err := domain.AppendOverlayToExecutable([]byte("MZ-FAKE-PE-PAYLOAD"), prof)
	if err != nil {
		t.Fatalf("AppendOverlayToExecutable: %v", err)
	}
	srcExe := filepath.Join(dir, "enterprise-vpn-client-user-download.exe")
	if err := os.WriteFile(srcExe, exeBytes, 0o755); err != nil {
		t.Fatalf("write fake exe: %v", err)
	}
	loaded, err := VerifyProfileFromPath(srcExe)
	if err != nil {
		t.Fatalf("VerifyProfileFromPath: %v", err)
	}
	return srcExe, *loaded
}

func TestWindowsServiceInstallSelfCopyACLUpdateConfigAndUninstall(t *testing.T) {
	tmp := t.TempDir()
	userDownloads := filepath.Join(tmp, "Users", "alice", "Downloads")
	if err := os.MkdirAll(userDownloads, 0o755); err != nil {
		t.Fatal(err)
	}
	srcExe, loaded := makeBoundOverlayExeWindowsTest(t, userDownloads)

	enterpriseRoot := filepath.Join(tmp, "ProgramData", "EnterpriseVPN")
	binDir := filepath.Join(enterpriseRoot, "bin")
	credDir := filepath.Join(enterpriseRoot, "service")

	fakeSCM := newFakeWinSCM()
	var icaclsCalls [][]string
	var binExistedWhenBinDirLocked bool

	svcMgr := &WindowsServiceManager{
		ServiceCredDir: credDir,
		ServiceBinDir:  binDir,
		IsElevatedFn:   func() bool { return true },
		OpenSCMFn:      func() (windowsSCM, error) { return fakeSCM, nil },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			icaclsCalls = append(icaclsCalls, append([]string{name}, args...))
			if len(args) > 0 && args[0] == binDir {
				entries, _ := os.ReadDir(binDir)
				if len(entries) > 0 {
					binExistedWhenBinDirLocked = true
				}
			}
			return []byte("ok"), 0, nil
		},
	}

	// 1. Fresh Install stages managed binary inside ProgramData\EnterpriseVPN\bin, locks ACLs, and points SCM there.
	err := svcMgr.Install(context.Background(), ServiceInstallOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
		Username:       "svc-node",
		Password:       "StrongPass#2026",
	})
	if err != nil {
		t.Fatalf("fresh Install failed: %v", err)
	}
	if binExistedWhenBinDirLocked {
		t.Fatalf("managed binary was written BEFORE bin directory ACL was locked")
	}

	managedExe := svcMgr.ManagedBinaryPath(loaded)
	if !strings.HasPrefix(managedExe, binDir) || !strings.HasPrefix(filepath.Base(managedExe), "enterprise-vpn-client-") || !strings.HasSuffix(managedExe, ".exe") {
		t.Fatalf("unexpected managed binary path: %s", managedExe)
	}
	if svcName := svcMgr.ServiceName(loaded); !strings.HasPrefix(svcName, "EnterpriseVPN-Client-") {
		t.Fatalf("unexpected Windows client SCM service name: %q", svcName)
	}
	if logBase := filepath.Base(svcMgr.ServiceLogPath(loaded)); !strings.HasPrefix(logBase, "enterprise-vpn-client-") || !strings.HasSuffix(logBase, ".log") {
		t.Fatalf("unexpected Windows client service log path: %q", svcMgr.ServiceLogPath(loaded))
	}
	if _, err := os.Stat(managedExe); err != nil {
		t.Fatalf("managed binary not staged at %s: %v", managedExe, err)
	}
	verified, err := VerifyProfileFromPath(managedExe)
	if err != nil || verified.ProfileHash != loaded.ProfileHash || verified.Source != domain.ProfileSourceOverlay {
		t.Fatalf("managed binary overlay verification failed: loaded=%+v err=%v", verified, err)
	}
	if fakeSCM.createCalls != 1 || fakeSCM.createExeArg != managedExe {
		t.Fatalf("SCM CreateService must point to managed binary %q, got calls=%d exe=%q", managedExe, fakeSCM.createCalls, fakeSCM.createExeArg)
	}

	// Verify shared bin dir & binary ACLs grant Administrators:F, SYSTEM:F, Users:RX (shared with desktop autostart, no /T).
	foundBinDirLock := false
	foundBinFileLock := false
	for _, call := range icaclsCalls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, " /T") {
			t.Fatalf("icacls must never use /T: %s", joined)
		}
		if len(call) > 1 && call[1] == binDir {
			foundBinDirLock = true
			if !strings.Contains(joined, "*S-1-5-32-544:(OI)(CI)F") || !strings.Contains(joined, "*S-1-5-18:(OI)(CI)F") || !strings.Contains(joined, "*S-1-5-32-545:(OI)(CI)RX") {
				t.Fatalf("unexpected bin dir ACL: %s", joined)
			}
		}
		if len(call) > 1 && strings.EqualFold(filepath.Dir(call[1]), binDir) &&
			strings.HasPrefix(filepath.Base(call[1]), ".ovpn-bin-") && strings.HasSuffix(call[1], ".tmp") {
			foundBinFileLock = true
			if !strings.Contains(joined, "*S-1-5-32-544:F") || !strings.Contains(joined, "*S-1-5-18:F") || !strings.Contains(joined, "*S-1-5-32-545:RX") {
				t.Fatalf("unexpected staged binary file ACL: %s", joined)
			}
		}
	}
	if !foundBinDirLock || !foundBinFileLock {
		t.Fatalf("expected icacls lock on both binDir (%v) and managedExe (%v)", foundBinDirLock, foundBinFileLock)
	}

	// 2. Re-installing an already-running service MUST stop it, update managed binary, and call UpdateConfig (NOT Delete+Create).
	svcName := svcMgr.ServiceName(loaded)
	svcObj := fakeSCM.services[svcName]
	if svcObj == nil || svcObj.state != svc.Running {
		t.Fatalf("expected service running after fresh install")
	}

	err = svcMgr.Install(context.Background(), ServiceInstallOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
		Username:       "svc-node-2",
		Password:       "UpdatedPass#2026",
	})
	if err != nil {
		t.Fatalf("re-install UpdateConfig failed: %v", err)
	}
	if fakeSCM.createCalls != 1 || svcObj.deleteCalls != 0 || svcObj.updateCalls != 1 || svcObj.stopCalls != 1 {
		t.Fatalf("re-install must use stop + UpdateConfig without Delete+Create: create=%d del=%d upd=%d stop=%d",
			fakeSCM.createCalls, svcObj.deleteCalls, svcObj.updateCalls, svcObj.stopCalls)
	}
	if !strings.Contains(svcObj.cfg.BinaryPathName, managedExe) || !strings.Contains(svcObj.cfg.BinaryPathName, "service run") {
		t.Fatalf("unexpected updated BinaryPathName: %q", svcObj.cfg.BinaryPathName)
	}

	// 3. Uninstall stops/deletes service, removes creds AND removes managed binary copy.
	if err := svcMgr.Uninstall(context.Background(), loaded); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if svcObj.deleteCalls != 1 {
		t.Fatalf("expected SCM Delete called on Uninstall")
	}
	if _, err := os.Stat(managedExe); !os.IsNotExist(err) {
		t.Fatalf("expected managed binary removed on Uninstall, err=%v", err)
	}
	credPath, _ := svcMgr.CredFilePath(loaded.ProfileHash)
	if _, err := os.Stat(credPath); !os.IsNotExist(err) {
		t.Fatalf("expected service cred removed on Uninstall, err=%v", err)
	}
}

func TestWindowsEnvironmentInspectAndSafeCleanupMocked(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	progData := filepath.Join(tmp, "ProgramData")
	driverStore := filepath.Join(tmp, "DriverStore")
	vaultDir := filepath.Join(tmp, "Vault")
	srcExeDir := filepath.Join(tmp, "Src")
	_ = os.MkdirAll(srcExeDir, 0o755)
	srcExe, loaded := makeBoundOverlayExeWindowsTest(t, srcExeDir)

	fakeZip, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("fake-openvpn")},
		{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("fake-tapctl")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("inf")},
		{RelPath: bundled.RelDriverSys, Role: "driver", Data: []byte("sys")},
		{RelPath: bundled.RelDriverCat, Role: "driver", Data: []byte("cat")},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeBundle, err := bundled.OpenSingleArchive(fakeZip)
	if err != nil {
		t.Fatal(err)
	}

	// Case A: Clean machine (no service/adapter/driver/runtime) with user Vault only -> Purge succeeds without admin.
	vault := NewVaultStore(vaultDir)
	if err := vault.Save(loaded.ProfileHash, VaultData{
		RememberPassword: true,
		Username:         "alice",
		Password:         "Pass!1234",
		OverrideHost:     "198.51.100.10",
		OverridePort:     443,
	}); err != nil {
		t.Fatal(err)
	}

	fakeSCM := newFakeWinSCM()
	rtClean := &WindowsRuntime{
		ProgramDataDir: progData,
		DriverStoreDir: driverStore,
		IsElevatedFn:   func() bool { return false },
		BundleFn:       func() (*bundled.Bundle, error) { return fakeBundle, nil },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			base := strings.ToLower(filepath.Base(name))
			if base == "pnputil.exe" {
				return []byte("发布名称: oem1.inf\n原始名称: other.inf\n"), 0, nil
			}
			if base == "netsh.exe" {
				return []byte("Admin State    State          Type             Interface Name\r\n-------------------------------------------------------------------------\r\nEnabled        Connected      Dedicated        Ethernet\r\nEnabled        Disconnected   Dedicated        OpenVPN Data Channel Offload #2\r\n"), 0, nil
			}
			return []byte(""), 0, nil
		},
	}
	svcClean := &WindowsServiceManager{
		ServiceCredDir: filepath.Join(progData, "EnterpriseVPN", "service"),
		ServiceBinDir:  filepath.Join(progData, "EnterpriseVPN", "bin"),
		IsElevatedFn:   func() bool { return false },
		OpenSCMFn:      func() (windowsSCM, error) { return fakeSCM, nil },
		RunCmdFn:       rtClean.RunCmdFn,
	}
	envClean := &WindowsEnvironmentManager{
		Runtime:            rtClean,
		ServiceManager:     svcClean,
		HasServerServiceFn: func() bool { return false },
	}

	fpClean := envClean.Inspect(ctx, loaded, vault)
	if fpClean.ServiceInstalled || fpClean.AdapterInstalled || fpClean.DriverInstalled || fpClean.HasSystemFootprint || fpClean.NeedsElevationForSystemCleanup {
		t.Fatalf("expected completely clean system footprint, got %+v", fpClean)
	}
	if !strings.Contains(fpClean.ServiceSummary, "未安装（关闭客户端后不保留后台进程）") {
		t.Fatalf("unexpected clean service summary: %q", fpClean.ServiceSummary)
	}
	if !fpClean.VaultHasData || !fpClean.VaultHasCredentials || !fpClean.VaultHasGatewayOverride {
		t.Fatalf("expected vault footprint detected, got %+v", fpClean)
	}

	resPurgeNoAdmin, err := envClean.Cleanup(ctx, CleanupOptions{
		Profile:       loaded,
		Vault:         vault,
		PurgeUserData: true,
	})
	if err != nil {
		t.Fatalf("PurgeUserData on clean host must succeed without admin elevation, got err=%v", err)
	}
	if resPurgeNoAdmin.FinalNotice != FinalCleanupNotice || resPurgeNoAdmin.Environment.VaultHasData {
		t.Fatalf("expected vault cleared and final notice returned, got %+v", resPurgeNoAdmin)
	}

	// Case B & C: Full client footprint (service + EnterpriseVPN-Client adapter + Chinese pnputil ovpn-dco driver + runtime/sessions).
	rtDir := filepath.Join(progData, "EnterpriseVPN", "runtime", fakeBundle.Fingerprint())
	if err := fakeBundle.ExtractToDir(rtDir); err != nil {
		t.Fatal(err)
	}
	sessDir := filepath.Join(progData, "EnterpriseVPN", "sessions", "ovpn-sess-test")
	_ = os.MkdirAll(sessDir, 0o755)
	_ = os.WriteFile(filepath.Join(sessDir, "session.pid"), []byte("999999\n"), 0o600)

	// Install client service via fakeSCM.
	svcClean.IsElevatedFn = func() bool { return true }
	if err := svcClean.Install(ctx, ServiceInstallOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
		Username:       "node01",
		Password:       "NodePass!123",
	}); err != nil {
		t.Fatalf("setup service install: %v", err)
	}

	var tapctlDeleted []string
	var pnputilDeleted []string
	adapterStillPresent := true
	driverStillPresent := true
	serverAdapterPresent := false

	elevatedFlag := false
	rtFull := &WindowsRuntime{
		ProgramDataDir:       progData,
		DriverStoreDir:       driverStore,
		IsElevatedFn:         func() bool { return elevatedFlag },
		VerifyAncestorDACLFn: func(string) error { return nil },
		BundleFn:             func() (*bundled.Bundle, error) { return fakeBundle, nil },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			base := strings.ToLower(filepath.Base(name))
			switch {
			case base == "netsh.exe":
				var lines []string
				lines = append(lines, "Admin State    State          Type             Interface Name", "-------------------------------------------------------------------------", "Enabled        Connected      Dedicated        Ethernet")
				if adapterStillPresent {
					lines = append(lines, "Enabled        Connected      Dedicated        EnterpriseVPN-Client")
				}
				if serverAdapterPresent {
					lines = append(lines, "Enabled        Connected      Dedicated        EnterpriseVPN-Server")
				}
				return []byte(strings.Join(lines, "\r\n") + "\r\n"), 0, nil
			case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
				var lines []string
				if adapterStillPresent {
					lines = append(lines, "{AAAA-BBBB-CCCC}\tEnterpriseVPN-Client\tovpn-dco")
				}
				if serverAdapterPresent {
					lines = append(lines, "{SSSS-SSSS-SSSS}\tEnterpriseVPN-Server\tovpn-dco")
				}
				return []byte(strings.Join(lines, "\n") + "\n"), 0, nil
			case base == "tapctl.exe" && len(args) >= 2 && args[0] == "delete":
				tapctlDeleted = append(tapctlDeleted, args[1])
				if args[1] == "{AAAA-BBBB-CCCC}" {
					adapterStillPresent = false
				}
				return []byte("deleted"), 0, nil
			case base == "openvpn.exe" && len(args) > 0 && args[0] == "--show-adapters":
				if adapterStillPresent {
					return []byte("'EnterpriseVPN-Client' {AAAA-BBBB-CCCC} ovpn-dco\n"), 0, nil
				}
				return []byte("Available adapters:\n"), 0, nil
			case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
				if driverStillPresent {
					return []byte("Microsoft PnP 实用程序\r\n\r\n发布名称:     oem42.inf\r\n原始名称:     ovpn-dco.inf\r\n提供程序名称: OpenVPN, Inc.\r\n"), 0, nil
				}
				return []byte("Microsoft PnP 实用程序\r\n"), 0, nil
			case base == "pnputil.exe" && len(args) >= 3 && args[0] == "/enum-devices":
				var blocks []string
				if adapterStillPresent {
					blocks = append(blocks, "Instance ID: ROOT\\NET\\0001\r\nDevice Description: OpenVPN Data Channel Offload\r\nDriver Name: oem42.inf")
				}
				if serverAdapterPresent {
					blocks = append(blocks, "Instance ID: ROOT\\NET\\0002\r\nDevice Description: OpenVPN Data Channel Offload\r\nDriver Name: oem42.inf")
				}
				return []byte(strings.Join(blocks, "\r\n\r\n") + "\r\n"), 0, nil
			case base == "pnputil.exe" && len(args) >= 2 && args[0] == "/delete-driver":
				pnputilDeleted = append(pnputilDeleted, args[1])
				driverStillPresent = false
				return []byte("Driver package deleted successfully."), 0, nil
			default:
				return []byte("ok"), 0, nil
			}
		},
	}
	svcFull := &WindowsServiceManager{
		ServiceCredDir: filepath.Join(progData, "EnterpriseVPN", "service"),
		ServiceBinDir:  filepath.Join(progData, "EnterpriseVPN", "bin"),
		IsElevatedFn:   func() bool { return elevatedFlag },
		OpenSCMFn:      func() (windowsSCM, error) { return fakeSCM, nil },
		RunCmdFn:       rtFull.RunCmdFn,
	}
	envFull := &WindowsEnvironmentManager{
		Runtime:        rtFull,
		ServiceManager: svcFull,
	}

	// Non-elevated cleanup MUST fail closed with ErrElevationRequired and execute zero destructive commands.
	if _, err := envFull.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: vault}); !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired when non-elevated with system footprint, got %v", err)
	}
	if len(tapctlDeleted) != 0 || len(pnputilDeleted) != 0 {
		t.Fatalf("non-elevated cleanup must not call tapctl/pnputil")
	}

	// Case D: Elevated cleanup with co-located EnterpriseVPN-Server adapter + binary present -> keeps shared ovpn-dco driver, runtime\, and server dir.
	elevatedFlag = true
	serverAdapterPresent = true
	serverDir := filepath.Join(progData, "EnterpriseVPN", "server")
	_ = os.MkdirAll(serverDir, 0o755)
	_ = os.WriteFile(filepath.Join(serverDir, "server.ovpn"), []byte("port 1194\n"), 0o600)
	serverBin := filepath.Join(progData, "EnterpriseVPN", "bin", "enterprise-vpn-server.exe")
	_ = os.MkdirAll(filepath.Dir(serverBin), 0o755)
	_ = os.WriteFile(serverBin, []byte("server-exe"), 0o755)

	fpCoLocated := envFull.Inspect(ctx, loaded, vault)
	if !fpCoLocated.DriverInstalled || fpCoLocated.DriverSummary != "ovpn-dco（系统驱动库托管）" {
		t.Fatalf("expected OS-managed driver summary, got %+v", fpCoLocated)
	}

	_, err = envFull.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: vault, PurgeUserData: false})
	if err != nil {
		t.Fatalf("shared cleanup failed: %v", err)
	}
	if len(tapctlDeleted) != 1 || tapctlDeleted[0] != "{AAAA-BBBB-CCCC}" {
		t.Fatalf("expected EnterpriseVPN-Client adapter deleted, got %v", tapctlDeleted)
	}
	if len(pnputilDeleted) != 0 {
		t.Fatalf("MUST NOT delete Windows DriverStore driver, got %v", pnputilDeleted)
	}
	if _, err := os.Stat(filepath.Join(serverDir, "server.ovpn")); err != nil {
		t.Fatalf("server directory must be preserved during client cleanup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(progData, "EnterpriseVPN", "runtime")); err != nil {
		t.Fatalf("shared runtime dir MUST be preserved when co-located server binary/adapter exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(progData, "EnterpriseVPN", "sessions")); !os.IsNotExist(err) {
		t.Fatalf("client sessions dir should be removed")
	}

	// Case D2 (Regression): Preserved ProgramData\EnterpriseVPN\server data directory ONLY
	// (no EnterpriseVPN-Server adapter, no bin\enterprise-vpn-server.exe) ->
	// Cleanup() MUST remove runtime\ while preserving server\ data directory intact and NEVER calling pnputil /delete-driver!
	serverAdapterPresent = false
	_ = os.Remove(serverBin)

	fpServerDataOnly := envFull.Inspect(ctx, loaded, vault)
	if !fpServerDataOnly.DriverInstalled || fpServerDataOnly.DriverSummary != "ovpn-dco（系统驱动库托管）" {
		t.Fatalf("unexpected driver status with preserved server/ dir: got %+v", fpServerDataOnly)
	}

	resServerDataOnly, err := envFull.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: vault, PurgeUserData: true})
	if err != nil {
		t.Fatalf("cleanup with preserved server/ dir failed: %v", err)
	}
	if len(pnputilDeleted) != 0 {
		t.Fatalf("Cleanup MUST NOT call pnputil /delete-driver, got %v", pnputilDeleted)
	}
	if _, err := os.Stat(filepath.Join(progData, "EnterpriseVPN", "runtime")); !os.IsNotExist(err) {
		t.Fatalf("expected runtime dir removed when server binary & adapter absent, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(serverDir, "server.ovpn")); err != nil {
		t.Fatalf("preserved server/ data dir MUST stay intact during client cleanup: %v", err)
	}
	if resServerDataOnly.Environment.HasSystemFootprint || resServerDataOnly.Environment.HasRemovableSystemComponents {
		t.Fatalf("expected clean client footprint after removing runtime while preserving server/, got %+v", resServerDataOnly.Environment)
	}

	// Case E: Clean host with server/ also removed -> empty EnterpriseVPN root removed.
	_ = os.RemoveAll(serverDir)
	resFull, err := envFull.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: vault, PurgeUserData: true})
	if err != nil {
		t.Fatalf("full cleanup failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(progData, "EnterpriseVPN")); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN root removed when server absent, err=%v", err)
	}
	if resFull.FinalNotice != FinalCleanupNotice {
		t.Fatalf("unexpected final notice: %q", resFull.FinalNotice)
	}
}

func TestWindowsOwnerBeforeIcaclsAndOtherClientPreservesSharedResources(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	progData := filepath.Join(tmp, "ProgramData")
	enterpriseRoot := filepath.Join(progData, "EnterpriseVPN")
	binDir := filepath.Join(enterpriseRoot, "bin")
	credDir := filepath.Join(enterpriseRoot, "service")
	srcDir := filepath.Join(tmp, "Src")
	_ = os.MkdirAll(srcDir, 0o755)
	srcExe, loaded := makeBoundOverlayExeWindowsTest(t, srcDir)

	fakeZip, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("fake-openvpn")},
		{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("fake-tapctl")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("inf")},
		{RelPath: bundled.RelDriverSys, Role: "driver", Data: []byte("sys")},
		{RelPath: bundled.RelDriverCat, Role: "driver", Data: []byte("cat")},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeBundle, err := bundled.OpenSingleArchive(fakeZip)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verify EnsureAdminOwnerFn runs strictly BEFORE icacls for WindowsServiceManager.
	var seq []string
	fakeSCM := newFakeWinSCM()
	svcMgr := &WindowsServiceManager{
		ServiceCredDir: credDir,
		ServiceBinDir:  binDir,
		IsElevatedFn:   func() bool { return true },
		OpenSCMFn:      func() (windowsSCM, error) { return fakeSCM, nil },
		EnsureAdminOwnerFn: func(target string) error {
			seq = append(seq, "owner:"+target)
			return nil
		},
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			if strings.EqualFold(filepath.Base(name), "icacls.exe") && len(args) > 0 {
				seq = append(seq, "icacls:"+args[0])
			}
			return []byte("ok"), 0, nil
		},
	}
	if err := svcMgr.Install(ctx, ServiceInstallOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
		Username:       "node01",
		Password:       "NodePass!123",
	}); err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if len(seq) < 2 || seq[0] != "owner:"+enterpriseRoot || seq[1] != "icacls:"+enterpriseRoot {
		t.Fatalf("expected owner takeover strictly before icacls on EnterpriseVPN root, got %v", seq)
	}

	// 2. Stage another client service binary + shared runtime/sessions; cleanup MUST preserve
	//    shared EnterpriseVPN-Client adapter, ovpn-dco driver, runtime/, and sessions/.
	otherClientExe := filepath.Join(binDir, "enterprise-vpn-client-other-branch.exe")
	if err := os.WriteFile(otherClientExe, []byte("other-client"), 0o755); err != nil {
		t.Fatal(err)
	}
	rtDir := filepath.Join(enterpriseRoot, "runtime", fakeBundle.Fingerprint())
	if err := fakeBundle.ExtractToDir(rtDir); err != nil {
		t.Fatal(err)
	}
	sessFile := filepath.Join(enterpriseRoot, "sessions", "other-sess", "session.pid")
	_ = os.MkdirAll(filepath.Dir(sessFile), 0o755)
	_ = os.WriteFile(sessFile, []byte("12345\n"), 0o600)

	tapctlDeleteCalled := false
	pnputilDeleteCalled := false
	rt := &WindowsRuntime{
		ProgramDataDir:       progData,
		DriverStoreDir:       filepath.Join(tmp, "EmptyDriverStore"),
		IsElevatedFn:         func() bool { return true },
		VerifyAncestorDACLFn: func(string) error { return nil },
		BundleFn:             func() (*bundled.Bundle, error) { return fakeBundle, nil },
		EnsureAdminOwnerFn: func(target string) error {
			return nil
		},
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			base := strings.ToLower(filepath.Base(name))
			switch {
			case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
				return []byte("{AAAA-BBBB}\tEnterpriseVPN-Client\tovpn-dco\n"), 0, nil
			case base == "tapctl.exe" && len(args) > 0 && args[0] == "delete":
				tapctlDeleteCalled = true
				return []byte("deleted"), 0, nil
			case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
				return []byte("Published Name: oem9.inf\nOriginal Name: ovpn-dco.inf\n"), 0, nil
			case base == "pnputil.exe" && len(args) > 0 && args[0] == "/delete-driver":
				pnputilDeleteCalled = true
				return []byte("deleted"), 0, nil
			default:
				return []byte("ok"), 0, nil
			}
		},
	}
	envMgr := &WindowsEnvironmentManager{
		Runtime:            rt,
		ServiceManager:     svcMgr,
		HasServerServiceFn: func() bool { return false },
	}
	vault := NewVaultStore(filepath.Join(tmp, "Vault"))
	res, err := envMgr.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: vault})
	if err != nil {
		t.Fatalf("Cleanup with other client failed: %v", err)
	}
	if tapctlDeleteCalled {
		t.Fatal("must NOT delete shared EnterpriseVPN-Client adapter while another client service exists")
	}
	if pnputilDeleteCalled {
		t.Fatal("must NOT delete shared ovpn-dco driver while another client service exists")
	}
	if _, err := os.Stat(rtDir); err != nil {
		t.Fatalf("must preserve shared runtime dir while another client exists: %v", err)
	}
	if _, err := os.Stat(sessFile); err != nil {
		t.Fatalf("must preserve shared sessions dir while another client exists: %v", err)
	}
	if _, err := os.Stat(otherClientExe); err != nil {
		t.Fatalf("must preserve other client binary: %v", err)
	}
	if _, err := os.Stat(svcMgr.ManagedBinaryPath(loaded)); !os.IsNotExist(err) {
		t.Fatalf("current profile managed binary should be removed, err=%v", err)
	}
	if !strings.Contains(strings.Join(res.Steps, "\n"), "其他客户端托管副本") {
		t.Fatalf("expected cleanup steps to note preserved shared adapter for other client, got %v", res.Steps)
	}

	// 3. Verify ProgramData\EnterpriseVPN\tmp and %TEMP% are NEVER used:
	//    (a) when runtime exists, resolveTapctlForCleanup returns runtime\<fp16>\bin\tapctl.exe directly;
	//    (b) when runtime is absent, fallback stages strictly inside admin-locked runtime\.cleanup-<pid>-<rand>
	//        (SYSTEM + Administrators ONLY), locks before extracting, and removes staging + empty runtime\ on cleanupTap.
	directTap, directCleanup := envMgr.resolveTapctlForCleanup(ctx)
	if !strings.HasPrefix(strings.ToLower(directTap), strings.ToLower(filepath.Join(enterpriseRoot, "runtime")+string(filepath.Separator))) {
		t.Fatalf("expected direct tapctl inside runtime\\, got %s", directTap)
	}
	directCleanup()

	_ = os.RemoveAll(filepath.Join(enterpriseRoot, "runtime"))
	var cleanupIcacls [][]string
	origRunCmd := rt.RunCmdFn
	rt.RunCmdFn = func(c context.Context, name string, args ...string) ([]byte, int, error) {
		if strings.EqualFold(filepath.Base(name), "icacls.exe") {
			cleanupIcacls = append(cleanupIcacls, append([]string{name}, args...))
		}
		return origRunCmd(c, name, args...)
	}
	tapExe, cleanupTap := envMgr.resolveTapctlForCleanup(ctx)
	rt.RunCmdFn = origRunCmd
	if tapExe == "" {
		t.Fatal("expected resolveTapctlForCleanup fallback to extract tapctl.exe")
	}
	runtimeRoot := filepath.Join(enterpriseRoot, "runtime")
	runtimePrefix := strings.ToLower(runtimeRoot + string(filepath.Separator))
	if !strings.HasPrefix(strings.ToLower(tapExe), runtimePrefix) || !strings.Contains(strings.ToLower(tapExe), `\.cleanup-`) {
		t.Fatalf("resolveTapctlForCleanup fallback must extract under runtime\\.cleanup-*, got %s", tapExe)
	}
	if strings.EqualFold(filepath.Clean(filepath.Dir(filepath.Dir(filepath.Dir(tapExe)))), filepath.Clean(os.TempDir())) {
		t.Fatalf("resolveTapctlForCleanup must NEVER stage directly under os.TempDir(): %s", tapExe)
	}
	if _, err := os.Stat(filepath.Join(enterpriseRoot, "tmp")); !os.IsNotExist(err) {
		t.Fatalf("ProgramData\\EnterpriseVPN\\tmp must never be created, err=%v", err)
	}
	foundAdminOnlyStagingLock := false
	for _, call := range cleanupIcacls {
		joined := strings.Join(call, " ")
		if strings.Contains(strings.ToLower(joined), `\.cleanup-`) {
			if strings.Contains(joined, "*S-1-5-32-545") {
				t.Fatalf(".cleanup-* staging tree must NOT grant Users access: %s", joined)
			}
			if strings.Contains(joined, "*S-1-5-32-544") && strings.Contains(joined, "*S-1-5-18") {
				foundAdminOnlyStagingLock = true
			}
		}
	}
	if !foundAdminOnlyStagingLock {
		t.Fatalf("expected icacls SYSTEM+Administrators lock on .cleanup-* staging tree, got %v", cleanupIcacls)
	}
	cleanupTap()
	if _, err := os.Stat(filepath.Join(enterpriseRoot, "runtime")); !os.IsNotExist(err) {
		t.Fatalf("expected fallback staging dir and empty runtime\\ pruned after cleanupTap, err=%v", err)
	}
}

func TestQueryRealWindowsServiceReadOnlyAndTCPTable(t *testing.T) {
	installed, state, err := queryRealWindowsServiceReadOnly("EventLog")
	if err != nil {
		t.Fatalf("queryRealWindowsServiceReadOnly(EventLog) failed: %v", err)
	}
	if !installed || state == domain.ServiceNotInstalled || state == domain.ServiceUnknown {
		t.Fatalf("expected EventLog installed and active, got installed=%v state=%s", installed, state)
	}

	installed, state, err = queryRealWindowsServiceReadOnly("EnterpriseVPN_NonExistent_Client_Probe")
	if err != nil || installed || state != domain.ServiceNotInstalled {
		t.Fatalf("expected nonexistent service NotInstalled, got installed=%v state=%s err=%v", installed, state, err)
	}

	if _, err := queryWinTCPv4Table(tcpTableOwnerPIDAll); err != nil {
		t.Fatalf("queryWinTCPv4Table failed: %v", err)
	}
}

func TestWindowsPurgeCleanupPreservesSharedDriverUnderAllCoexistenceModes(t *testing.T) {
	ctx := context.Background()

	fakeZip, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("fake-openvpn")},
		{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("fake-tapctl")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("inf")},
		{RelPath: bundled.RelDriverSys, Role: "driver", Data: []byte("sys")},
		{RelPath: bundled.RelDriverCat, Role: "driver", Data: []byte("cat")},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeBundle, err := bundled.OpenSingleArchive(fakeZip)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name              string
		serverDataOnly    bool
		serverAdapter     bool
		serverBinary      bool
		otherClientBinary bool
		otherDCOAdapter   bool
		wantAdapterDel    bool
		wantRuntimeKept   bool
	}{
		{
			name:            "colocated_server_adapter_with_purge",
			serverDataOnly:  true,
			serverAdapter:   true,
			serverBinary:    true,
			wantAdapterDel:  true,
			wantRuntimeKept: true,
		},
		{
			name:              "colocated_other_client_with_purge",
			otherClientBinary: true,
			wantAdapterDel:    false,
			wantRuntimeKept:   true,
		},
		{
			name:            "third_party_other_dco_adapter_with_purge",
			otherDCOAdapter: true,
			wantAdapterDel:  true,
			wantRuntimeKept: false,
		},
		{
			name:            "preserved_server_data_dir_only_removes_runtime",
			serverDataOnly:  true,
			wantAdapterDel:  true,
			wantRuntimeKept: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			progData := filepath.Join(tmp, "ProgramData")
			enterpriseRoot := filepath.Join(progData, "EnterpriseVPN")
			driverStore := filepath.Join(tmp, "DriverStore")
			vaultDir := filepath.Join(tmp, "Vault")
			srcDir := filepath.Join(tmp, "Src")
			_ = os.MkdirAll(srcDir, 0o755)
			_, loaded := makeBoundOverlayExeWindowsTest(t, srcDir)

			rtDir := filepath.Join(enterpriseRoot, "runtime", fakeBundle.Fingerprint())
			if err := fakeBundle.ExtractToDir(rtDir); err != nil {
				t.Fatal(err)
			}
			var serverMarker string
			if tc.serverDataOnly {
				serverMarker = filepath.Join(enterpriseRoot, "server", "server.ovpn")
				_ = os.MkdirAll(filepath.Dir(serverMarker), 0o755)
				_ = os.WriteFile(serverMarker, []byte("port 1194\n"), 0o600)
			}
			if tc.serverBinary {
				srvExe := filepath.Join(enterpriseRoot, "bin", "enterprise-vpn-server.exe")
				_ = os.MkdirAll(filepath.Dir(srvExe), 0o755)
				_ = os.WriteFile(srvExe, []byte("server-bin"), 0o755)
			}
			var otherClientExe string
			if tc.otherClientBinary {
				otherClientExe = filepath.Join(enterpriseRoot, "bin", "enterprise-vpn-client-peer.exe")
				_ = os.MkdirAll(filepath.Dir(otherClientExe), 0o755)
				_ = os.WriteFile(otherClientExe, []byte("peer-client"), 0o755)
			}

			vault := NewVaultStore(vaultDir)
			if err := vault.Save(loaded.ProfileHash, VaultData{
				RememberPassword: true,
				Username:         "alice",
				Password:         "TopSecret!2026",
				OverrideHost:     "198.51.100.77",
				OverridePort:     1194,
			}); err != nil {
				t.Fatal(err)
			}

			var tapctlDeleted []string
			var pnputilDeleted []string
			clientAdapterPresent := true
			driverPresent := true
			fakeSCM := newFakeWinSCM()
			rt := &WindowsRuntime{
				ProgramDataDir: progData,
				DriverStoreDir: driverStore,
				IsElevatedFn:   func() bool { return true },
				BundleFn:       func() (*bundled.Bundle, error) { return fakeBundle, nil },
				RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
					base := strings.ToLower(filepath.Base(name))
					switch {
					case base == "netsh.exe":
						var lines []string
						lines = append(lines, "Admin State    State          Type             Interface Name", "-------------------------------------------------------------------------", "Enabled        Connected      Dedicated        Ethernet")
						if clientAdapterPresent {
							lines = append(lines, "Enabled        Connected      Dedicated        EnterpriseVPN-Client")
						}
						if tc.serverAdapter {
							lines = append(lines, "Enabled        Connected      Dedicated        EnterpriseVPN-Server")
						}
						return []byte(strings.Join(lines, "\r\n") + "\r\n"), 0, nil
					case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
						var lines []string
						if clientAdapterPresent {
							lines = append(lines, "{AAAA-1111}\tEnterpriseVPN-Client\tovpn-dco")
						}
						if tc.serverAdapter {
							lines = append(lines, "{SSSS-3333}\tEnterpriseVPN-Server\tovpn-dco")
						}
						if tc.otherDCOAdapter {
							lines = append(lines, "{BBBB-2222}\tOfficialOpenVPN\tovpn-dco")
						}
						return []byte(strings.Join(lines, "\n") + "\n"), 0, nil
					case base == "tapctl.exe" && len(args) >= 2 && args[0] == "delete":
						tapctlDeleted = append(tapctlDeleted, args[1])
						if args[1] == "{AAAA-1111}" {
							clientAdapterPresent = false
						}
						return []byte("deleted"), 0, nil
					case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
						if driverPresent {
							return []byte("Published Name: oem88.inf\r\nOriginal Name: ovpn-dco.inf\r\n"), 0, nil
						}
						return []byte(""), 0, nil
					case base == "pnputil.exe" && len(args) >= 3 && args[0] == "/enum-devices":
						var blocks []string
						if clientAdapterPresent {
							blocks = append(blocks, "Instance ID: ROOT\\NET\\0001\r\nDriver Name: oem88.inf")
						}
						if tc.serverAdapter {
							blocks = append(blocks, "Instance ID: ROOT\\NET\\0002\r\nDriver Name: oem88.inf")
						}
						if tc.otherDCOAdapter {
							blocks = append(blocks, "Instance ID: ROOT\\NET\\0003\r\nDriver Name: oem88.inf")
						}
						return []byte(strings.Join(blocks, "\r\n\r\n") + "\r\n"), 0, nil
					case base == "pnputil.exe" && len(args) >= 2 && args[0] == "/delete-driver":
						pnputilDeleted = append(pnputilDeleted, args[1])
						driverPresent = false
						return []byte("deleted"), 0, nil
					default:
						return []byte("ok"), 0, nil
					}
				},
			}
			svcMgr := &WindowsServiceManager{
				ServiceCredDir: filepath.Join(enterpriseRoot, "service"),
				ServiceBinDir:  filepath.Join(enterpriseRoot, "bin"),
				IsElevatedFn:   func() bool { return true },
				OpenSCMFn:      func() (windowsSCM, error) { return fakeSCM, nil },
				RunCmdFn:       rt.RunCmdFn,
			}
			envMgr := &WindowsEnvironmentManager{
				Runtime:        rt,
				ServiceManager: svcMgr,
			}

			fpBefore := envMgr.Inspect(ctx, loaded, vault)
			if !fpBefore.DriverInstalled || fpBefore.DriverSummary != "ovpn-dco（系统驱动库托管）" {
				t.Fatalf("Inspect unexpected driver state: %+v", fpBefore)
			}

			res, err := envMgr.Cleanup(ctx, CleanupOptions{
				Profile:       loaded,
				Vault:         vault,
				PurgeUserData: true,
			})
			if err != nil {
				t.Fatalf("Cleanup(PurgeUserData=true) failed: %v", err)
			}
			if !res.OK {
				t.Fatalf("expected OK=true, got %+v", res)
			}
			if res.Environment.VaultHasData {
				t.Fatal("PurgeUserData=true MUST clear user vault")
			}
			if len(pnputilDeleted) != 0 {
				t.Fatalf("PurgeUserData=true MUST NEVER call pnputil /delete-driver, got %v", pnputilDeleted)
			}
			if tc.wantAdapterDel {
				if len(tapctlDeleted) != 1 || tapctlDeleted[0] != "{AAAA-1111}" {
					t.Fatalf("expected only client EnterpriseVPN-Client adapter deleted, got %v", tapctlDeleted)
				}
			} else if len(tapctlDeleted) != 0 {
				t.Fatalf("expected shared EnterpriseVPN-Client adapter preserved when other client exists, got %v", tapctlDeleted)
			}
			if tc.wantRuntimeKept {
				if _, err := os.Stat(rtDir); err != nil {
					t.Fatalf("expected shared runtime dir preserved: %v", err)
				}
			} else {
				if _, err := os.Stat(filepath.Join(enterpriseRoot, "runtime")); !os.IsNotExist(err) {
					t.Fatalf("expected runtime dir removed, stat err=%v", err)
				}
			}
			if serverMarker != "" {
				if _, err := os.Stat(serverMarker); err != nil {
					t.Fatalf("PurgeUserData=true MUST preserve server dir: %v", err)
				}
			}
			if otherClientExe != "" {
				if _, err := os.Stat(otherClientExe); err != nil {
					t.Fatalf("PurgeUserData=true MUST preserve other client binary: %v", err)
				}
			}
		})
	}
}

func TestWindowsCleanupNoOpenVPNSpawnAndReadOnlyRetry(t *testing.T) {
	ctx := context.Background()

	// 1. removeWindowsPathWithRetry must clear read-only attributes and remove files cleanly.
	roDir := t.TempDir()
	roFile := filepath.Join(roDir, "libcrypto-3-x64.dll")
	if err := os.WriteFile(roFile, []byte("dll-bytes"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roFile, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := removeWindowsPathWithRetry(roFile, os.Remove, os.Chmod, func(time.Duration) {}); err != nil {
		t.Fatalf("removeWindowsPathWithRetry failed on read-only file: %v", err)
	}
	if _, err := os.Stat(roFile); !os.IsNotExist(err) {
		t.Fatalf("expected read-only file removed, stat err=%v", err)
	}

	// 1b. Transient ERROR_ACCESS_DENIED must retry and succeed once lock clears, NEVER calling path-based chmodFn.
	attempts := 0
	chmodCalls := 0
	if err := removeWindowsPathWithRetry(
		"fake.dll",
		func(string) error {
			attempts++
			if attempts < 3 {
				return &os.PathError{Op: "remove", Path: "fake.dll", Err: syscall.ERROR_ACCESS_DENIED}
			}
			return nil
		},
		func(string, os.FileMode) error {
			chmodCalls++
			return nil
		},
		func(time.Duration) {},
	); err != nil {
		t.Fatalf("expected transient access-denied retry to succeed, got %v", err)
	}
	if attempts != 3 || chmodCalls != 0 {
		t.Fatalf("expected 3 attempts and 0 path-based chmod calls, got attempts=%d chmodCalls=%d", attempts, chmodCalls)
	}

	// 2. Retry classifier must recognize transient Windows sharing/access errors.
	if !isRetryableWindowsRemoveErr(&os.PathError{Op: "remove", Path: roFile, Err: syscall.ERROR_ACCESS_DENIED}) {
		t.Fatal("expected ERROR_ACCESS_DENIED to be retryable")
	}
	if isRetryableWindowsRemoveErr(&os.PathError{Op: "remove", Path: roFile, Err: syscall.ERROR_FILE_NOT_FOUND}) {
		t.Fatal("expected ERROR_FILE_NOT_FOUND not to be retryable")
	}

	// 3. Neither WindowsRuntime.Inspect nor WindowsEnvironmentManager.Cleanup may spawn openvpn.exe,
	// and tapctl.exe used during Cleanup must be staged outside runtime\.
	root := t.TempDir()
	progData := filepath.Join(root, "ProgramData")
	driverStore := filepath.Join(root, "DriverStore")
	vaultDir := filepath.Join(root, "vault")
	srcExeDir := filepath.Join(root, "src")
	_ = os.MkdirAll(progData, 0o755)
	_ = os.MkdirAll(driverStore, 0o755)
	_ = os.MkdirAll(srcExeDir, 0o755)
	_, loaded := makeBoundOverlayExeWindowsTest(t, srcExeDir)

	fakeZip, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("fake-openvpn")},
		{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("fake-tapctl")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("inf")},
		{RelPath: bundled.RelDriverSys, Role: "driver", Data: []byte("sys")},
		{RelPath: bundled.RelDriverCat, Role: "driver", Data: []byte("cat")},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeBundle, err := bundled.OpenSingleArchive(fakeZip)
	if err != nil {
		t.Fatal(err)
	}
	rtDir := filepath.Join(progData, "EnterpriseVPN", "runtime", fakeBundle.Fingerprint())
	if err := fakeBundle.ExtractToDir(rtDir); err != nil {
		t.Fatal(err)
	}
	// Mark extracted DLL read-only to prove cleanup removes runtime\ cleanly.
	dllPath := filepath.Join(rtDir, "bin", "libcrypto-3-x64.dll")
	if err := os.WriteFile(dllPath, []byte("readonly-dll"), 0o444); err != nil {
		t.Fatal(err)
	}

	var openvpnCalls int
	var tapctlPaths []string
	rt := &WindowsRuntime{
		ProgramDataDir: progData,
		DriverStoreDir: driverStore,
		IsElevatedFn:   func() bool { return true },
		BundleFn:       func() (*bundled.Bundle, error) { return fakeBundle, nil },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			base := strings.ToLower(filepath.Base(name))
			if base == "openvpn.exe" {
				openvpnCalls++
			}
			if base == "tapctl.exe" {
				tapctlPaths = append(tapctlPaths, name)
				return []byte(""), 0, nil
			}
			if base == "netsh.exe" {
				return []byte("Admin State    State          Type             Interface Name\r\n-------------------------------------------------------------------------\r\nEnabled        Connected      Dedicated        Ethernet\r\nEnabled        Disconnected   Dedicated        OpenVPN Data Channel Offload #2\r\n"), 0, nil
			}
			if base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers" {
				return []byte("Published Name: oem42.inf\r\nOriginal Name: ovpn-dco.inf\r\n"), 0, nil
			}
			if base == "pnputil.exe" && len(args) >= 3 && args[0] == "/enum-devices" {
				return []byte("Instance ID: ROOT\\NET\\0002\r\nDevice Description: OpenVPN Data Channel Offload #2\r\nDriver Name: oem42.inf\r\n"), 0, nil
			}
			return []byte(""), 0, nil
		},
	}
	fakeSCM := newFakeWinSCM()
	svcMgr := &WindowsServiceManager{
		ServiceCredDir: filepath.Join(progData, "EnterpriseVPN", "service"),
		ServiceBinDir:  filepath.Join(progData, "EnterpriseVPN", "bin"),
		IsElevatedFn:   func() bool { return true },
		OpenSCMFn:      func() (windowsSCM, error) { return fakeSCM, nil },
		RunCmdFn:       rt.RunCmdFn,
	}
	envMgr := &WindowsEnvironmentManager{
		Runtime:            rt,
		ServiceManager:     svcMgr,
		HasServerServiceFn: func() bool { return false },
	}
	vault := NewVaultStore(vaultDir)

	_ = rt.Inspect()
	fpBefore := envMgr.Inspect(ctx, loaded, vault)
	if !strings.Contains(fpBefore.AdapterSummary, "待创建") {
		t.Fatalf("expected on-demand adapter summary containing '待创建', got %q", fpBefore.AdapterSummary)
	}
	if !fpBefore.HasRemovableSystemComponents {
		t.Fatalf("expected HasRemovableSystemComponents=true when runtime files are present, got %+v", fpBefore)
	}

	res, err := envMgr.Cleanup(ctx, CleanupOptions{
		Profile:       loaded,
		Vault:         vault,
		PurgeUserData: false,
	})
	if err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if openvpnCalls != 0 {
		t.Fatalf("Inspect/Cleanup must NEVER spawn openvpn.exe (locks libcrypto DLL), got %d calls", openvpnCalls)
	}
	_ = tapctlPaths
	if res.Environment.HasRemovableSystemComponents {
		t.Fatalf("after cleanup with only shared external driver remaining, HasRemovableSystemComponents must be false, got %+v", res.Environment)
	}
	if _, err := os.Stat(filepath.Join(progData, "EnterpriseVPN", "runtime")); !os.IsNotExist(err) {
		t.Fatalf("runtime dir with read-only DLL should be completely removed, stat err=%v", err)
	}
}

func TestWindowsManagedBinaryRenameAndUninstallRetry(t *testing.T) {
	ctx := context.Background()

	// 1. renameWindowsPathWithRetry clears read-only attribute on destination and retries transient sharing violation.
	tmpDir := t.TempDir()
	src := filepath.Join(tmpDir, "new.tmp")
	dst := filepath.Join(tmpDir, "enterprise-vpn-client-demo.exe")
	if err := os.WriteFile(src, []byte("new-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old-payload"), 0o444); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dst, 0o444)

	renameAttempts := 0
	chmodAttempts := 0
	err := renameWindowsPathWithRetry(
		src,
		dst,
		func(s, d string) error {
			renameAttempts++
			if renameAttempts < 3 {
				return &os.PathError{Op: "rename", Path: d, Err: windows.ERROR_SHARING_VIOLATION}
			}
			return os.Rename(s, d)
		},
		func(p string, m os.FileMode) error {
			chmodAttempts++
			return os.Chmod(p, m)
		},
		func(time.Duration) {},
	)
	if err != nil {
		t.Fatalf("renameWindowsPathWithRetry failed: %v", err)
	}
	if renameAttempts != 3 || chmodAttempts != 0 {
		t.Fatalf("expected 3 rename attempts & 0 path-based chmod retries, got rename=%d chmod=%d", renameAttempts, chmodAttempts)
	}
	gotBytes, _ := os.ReadFile(dst)
	if string(gotBytes) != "new-payload" {
		t.Fatalf("unexpected replaced content: %q", string(gotBytes))
	}

	// 2. Uninstall retries transient sharing violation on binPath and succeeds.
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	_ = os.MkdirAll(srcDir, 0o755)
	_, loaded := makeBoundOverlayExeWindowsTest(t, srcDir)

	fakeSCM := newFakeWinSCM()
	binDir := filepath.Join(root, "ProgramData", "EnterpriseVPN", "bin")
	credDir := filepath.Join(root, "ProgramData", "EnterpriseVPN", "service")
	_ = os.MkdirAll(binDir, 0o700)
	_ = os.MkdirAll(credDir, 0o700)

	svcMgr := &WindowsServiceManager{
		ServiceCredDir:     credDir,
		ServiceBinDir:      binDir,
		IsElevatedFn:       func() bool { return true },
		OpenSCMFn:          func() (windowsSCM, error) { return fakeSCM, nil },
		EnsureAdminOwnerFn: func(string) error { return nil },
		retrySleepFn:       func(time.Duration) {},
	}
	binPath := svcMgr.ManagedBinaryPath(loaded)
	if err := os.WriteFile(binPath, []byte("managed-exe"), 0o600); err != nil {
		t.Fatal(err)
	}
	var rmCalls int
	svcMgr.removePathFn = func(p string) error {
		if strings.EqualFold(p, binPath) {
			rmCalls++
			if rmCalls < 4 {
				return &os.PathError{Op: "remove", Path: p, Err: windows.ERROR_SHARING_VIOLATION}
			}
		}
		return os.Remove(p)
	}
	if err := svcMgr.Uninstall(ctx, loaded); err != nil {
		t.Fatalf("Uninstall should succeed after transient lock clears: %v", err)
	}
	if rmCalls != 4 {
		t.Fatalf("expected 4 remove attempts on binPath, got %d", rmCalls)
	}
	if _, err := os.Stat(binPath); !os.IsNotExist(err) {
		t.Fatalf("expected binPath removed, stat err=%v", err)
	}

	// 3a. When !selfRunning and removePathFn hits ERROR_SHARING_VIOLATION (another process running binPath),
	//     Uninstall falls back cleanly to same-dir .old-<pid>-<tok>.tmp rename + reboot delete!
	_ = os.MkdirAll(binDir, 0o700)
	if err := os.WriteFile(binPath, []byte("running-by-other-proc"), 0o600); err != nil {
		t.Fatal(err)
	}
	rmCalls = 0
	var fallbackRetiredDst string
	svcMgr.SelfExePathFn = func() (string, error) { return filepath.Join(root, "other-caller.exe"), nil }
	svcMgr.removePathFn = func(p string) error {
		if strings.EqualFold(p, binPath) {
			rmCalls++
			return &os.PathError{Op: "remove", Path: p, Err: windows.ERROR_SHARING_VIOLATION}
		}
		return os.Remove(p)
	}
	svcMgr.renamePathFn = func(s, d string) error {
		fallbackRetiredDst = d
		return os.Rename(s, d)
	}
	if err := svcMgr.Uninstall(ctx, loaded); err != nil {
		t.Fatalf("Uninstall should fall back to same-dir retire on sharing violation even when !selfRunning, got %v", err)
	}
	if rmCalls != len(windowsRemoveRetryBackoffs)+1 {
		t.Fatalf("expected %d remove attempts before retire fallback, got %d", len(windowsRemoveRetryBackoffs)+1, rmCalls)
	}
	if fallbackRetiredDst == "" || !strings.HasPrefix(filepath.Base(fallbackRetiredDst), ".old-") || !strings.EqualFold(filepath.Dir(fallbackRetiredDst), binDir) {
		t.Fatalf("expected same-dir .old-* fallback retire, got %q", fallbackRetiredDst)
	}

	// 3b. Uninstall MUST return an explicit error (never silently swallow) if BOTH remove and retire rename fail.
	_ = os.MkdirAll(binDir, 0o700)
	if err := os.WriteFile(binPath, []byte("locked-exe"), 0o600); err != nil {
		t.Fatal(err)
	}
	rmCalls = 0
	svcMgr.renamePathFn = func(_, d string) error {
		return &os.PathError{Op: "rename", Path: d, Err: windows.ERROR_SHARING_VIOLATION}
	}
	if err := svcMgr.Uninstall(ctx, loaded); err == nil || !strings.Contains(err.Error(), "清理系统托管客户端副本") {
		t.Fatalf("expected explicit Uninstall error when both remove and retire fail, got %v", err)
	}
	if rmCalls != len(windowsRemoveRetryBackoffs)+1 {
		t.Fatalf("expected %d retry attempts, got %d", len(windowsRemoveRetryBackoffs)+1, rmCalls)
	}
	svcMgr.renamePathFn = nil

	// 4. Cleanup with PurgeUserData=true removes empty vault.BaseDir and empty EnterpriseVPN parent dir.
	localAppData := filepath.Join(root, "LocalAppData")
	vaultBase := filepath.Join(localAppData, "EnterpriseVPN", "client")
	vault := NewVaultStore(vaultBase)
	if err := vault.Save(loaded.ProfileHash, VaultData{OverrideHost: "198.51.100.10", OverridePort: 1194}); err != nil {
		t.Fatal(err)
	}
	rt := &WindowsRuntime{
		ProgramDataDir: filepath.Join(root, "EmptyProgData"),
		DriverStoreDir: filepath.Join(root, "EmptyDriverStore"),
		IsElevatedFn:   func() bool { return true },
		RunCmdFn: func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
			return []byte("Admin State    State          Type             Interface Name\n-------------------------------------------------------------------------\n"), 0, nil
		},
	}
	cleanMgr := &WindowsEnvironmentManager{
		Runtime:            rt,
		ServiceManager:     &WindowsServiceManager{ServiceCredDir: filepath.Join(rt.ProgramDataDir, "EnterpriseVPN", "service"), ServiceBinDir: filepath.Join(rt.ProgramDataDir, "EnterpriseVPN", "bin"), IsElevatedFn: func() bool { return true }, OpenSCMFn: func() (windowsSCM, error) { return newFakeWinSCM(), nil }, retrySleepFn: func(time.Duration) {}},
		HasServerServiceFn: func() bool { return false },
	}
	if _, err := cleanMgr.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: vault, PurgeUserData: true}); err != nil {
		t.Fatalf("Cleanup(PurgeUserData=true) failed: %v", err)
	}
	if _, err := os.Stat(vaultBase); !os.IsNotExist(err) {
		t.Fatalf("expected empty vault dir %s removed, stat err=%v", vaultBase, err)
	}
	if _, err := os.Stat(filepath.Join(localAppData, "EnterpriseVPN")); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN parent dir removed, stat err=%v", err)
	}
}

func TestWindowsServiceInstallStartFailureDeletesBeforeClose(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcExe, loaded := makeBoundOverlayExeWindowsTest(t, srcDir)

	entRoot := filepath.Join(tmp, "EnterpriseVPN")
	binDir := filepath.Join(entRoot, "bin")
	credDir := filepath.Join(entRoot, "service")

	fakeSCM := newFakeWinSCM()
	fakeSCM.nextStartErr = errors.New("simulated service start failure")

	svcMgr := &WindowsServiceManager{
		ServiceBinDir:      binDir,
		ServiceCredDir:     credDir,
		IsElevatedFn:       func() bool { return true },
		EnsureAdminOwnerFn: func(string) error { return nil },
		PrepareRuntimeFn:   func(context.Context) error { return nil },
		RunCmdFn: func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
			return []byte("ok"), 0, nil
		},
		OpenSCMFn:    func() (windowsSCM, error) { return fakeSCM, nil },
		retrySleepFn: func(time.Duration) {},
	}

	err := svcMgr.Install(context.Background(), ServiceInstallOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
		Username:       "svc-fail",
		Password:       "StartFail#2026",
	})
	if err == nil {
		t.Fatal("expected Install to fail when Start() fails")
	}

	created := fakeSCM.lastCreated
	if created == nil {
		t.Fatal("expected CreateService called")
	}
	if created.deleteCalls != 1 {
		t.Fatalf("expected rollback Delete() called once while handle open, got %d (events=%v)", created.deleteCalls, created.events)
	}
	if !created.closed {
		t.Fatalf("expected created service handle closed after Delete(), events=%v", created.events)
	}
	// Verify strict order: start -> delete -> close!
	wantOrder := []string{"start", "delete", "close"}
	if strings.Join(created.events, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("service lifecycle order = %v, want %v (Delete MUST execute before Close)", created.events, wantOrder)
	}
	if len(fakeSCM.services) != 0 {
		t.Fatalf("expected rolled-back service removed from SCM, remaining=%d", len(fakeSCM.services))
	}
	if _, err := os.Stat(entRoot); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN parent pruned after Install rollback, err=%v", err)
	}
}

func TestWindowsCleanupPnputilEnumDevicesFailClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	progData := filepath.Join(tmp, "ProgramData")
	srcDir := filepath.Join(tmp, "src")
	_ = os.MkdirAll(srcDir, 0o755)
	_, loaded := makeBoundOverlayExeWindowsTest(t, srcDir)

	fakeZip, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("fake-openvpn")},
		{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("fake-tapctl")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("inf")},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeBundle, err := bundled.OpenSingleArchive(fakeZip)
	if err != nil {
		t.Fatal(err)
	}

	var deleteDriverCalled bool
	rt := &WindowsRuntime{
		ProgramDataDir:     progData,
		DriverStoreDir:     filepath.Join(tmp, "EmptyDriverStore"),
		IsElevatedFn:       func() bool { return true },
		EnsureAdminOwnerFn: func(string) error { return nil },
		BundleFn:           func() (*bundled.Bundle, error) { return fakeBundle, nil },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			base := strings.ToLower(filepath.Base(name))
			switch {
			case base == "netsh.exe":
				return []byte("Admin State    State          Type             Interface Name\r\n-------------------------------------------------------------------------\r\nEnabled        Connected      Dedicated        Ethernet\r\n"), 0, nil
			case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
				return []byte("Published Name: oem55.inf\r\nOriginal Name: ovpn-dco.inf\r\n"), 0, nil
			case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-devices":
				return []byte("ERROR: PnP service unavailable"), 1, errors.New("exit status 1")
			case base == "pnputil.exe" && len(args) > 0 && args[0] == "/delete-driver":
				deleteDriverCalled = true
				return []byte("deleted"), 0, nil
			default:
				return []byte("ok"), 0, nil
			}
		},
	}
	svcMgr := &WindowsServiceManager{
		ServiceCredDir: filepath.Join(progData, "EnterpriseVPN", "service"),
		ServiceBinDir:  filepath.Join(progData, "EnterpriseVPN", "bin"),
		IsElevatedFn:   func() bool { return true },
		OpenSCMFn:      func() (windowsSCM, error) { return newFakeWinSCM(), nil },
		RunCmdFn:       rt.RunCmdFn,
	}
	envMgr := &WindowsEnvironmentManager{
		Runtime:            rt,
		ServiceManager:     svcMgr,
		HasServerServiceFn: func() bool { return false },
	}
	res, err := envMgr.Cleanup(ctx, CleanupOptions{
		Profile: loaded,
		Vault:   NewVaultStore(filepath.Join(tmp, "vault")),
	})
	if err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if deleteDriverCalled {
		t.Fatal("Cleanup MUST NEVER call pnputil /delete-driver")
	}
	if !res.OK {
		t.Fatalf("expected OK=true, got %+v", res)
	}
}

func TestWindowsCleanupCrossAccountWebViewPreservesLiveSibling(t *testing.T) {
	tmp := t.TempDir()
	desktopLocal := filepath.Join(tmp, "DesktopUser", "AppData", "Local")
	evpnRoot := filepath.Join(desktopLocal, "EnterpriseVPN")
	wvDir := filepath.Join(evpnRoot, "webview2-client")
	liveRun := filepath.Join(wvDir, "run-4242-live")
	deadRun := filepath.Join(wvDir, "run-999999-dead")

	for _, d := range []string{liveRun, deadRun} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(liveRun, "state.db"), []byte("live"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deadRun, "stale.db"), []byte("dead"), 0o600); err != nil {
		t.Fatal(err)
	}

	origAlive := windowsWebViewProcessAliveFn
	liveFlag := true
	windowsWebViewProcessAliveFn = func(pid int) bool {
		return liveFlag && pid == 4242
	}
	t.Cleanup(func() { windowsWebViewProcessAliveFn = origAlive })

	prof := LoadedProfile{Bound: true, ProfileHash: "0123456789abcdef0123456789abcdef"}
	cleanupWindowsCrossAccountUserDirs("", prof, false, []string{desktopLocal})

	if _, err := os.Stat(deadRun); !os.IsNotExist(err) {
		t.Fatalf("expected dead sibling %s removed, err=%v", deadRun, err)
	}
	if _, err := os.Stat(filepath.Join(liveRun, "state.db")); err != nil {
		t.Fatalf("live sibling %s MUST be preserved: %v", liveRun, err)
	}

	// Once sibling exits, cleanup sweeps remaining dirs and prunes webview2-client & EnterpriseVPN.
	liveFlag = false
	cleanupWindowsCrossAccountUserDirs("", prof, false, []string{desktopLocal})
	for _, gone := range []string{liveRun, wvDir, evpnRoot} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s pruned once no live sibling remains, err=%v", gone, err)
		}
	}
}

func TestWindowsRetireManagedBinaryNeverUsesTempDir(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "ProgramData", "EnterpriseVPN", "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "enterprise-vpn-client-demo.exe")
	if err := os.WriteFile(binPath, []byte("exe-bytes"), 0o700); err != nil {
		t.Fatal(err)
	}

	var retiredDst string
	err := removeOrRetireWindowsManagedBinary(
		binPath,
		func() (string, error) { return binPath, nil },
		os.Remove,
		func(src, dst string) error {
			retiredDst = dst
			return os.Rename(src, dst)
		},
		os.Chmod,
		func(time.Duration) {},
	)
	if err != nil {
		t.Fatalf("removeOrRetireWindowsManagedBinary failed: %v", err)
	}
	if retiredDst == "" {
		t.Fatal("expected binary to be retired via rename")
	}
	if !strings.EqualFold(filepath.Clean(filepath.Dir(retiredDst)), filepath.Clean(binDir)) {
		t.Fatalf("retired binary MUST remain inside admin-locked binDir %q, got %q", binDir, retiredDst)
	}
	if strings.HasPrefix(strings.ToLower(retiredDst), strings.ToLower(filepath.Clean(os.TempDir())+string(filepath.Separator))) &&
		!strings.HasPrefix(strings.ToLower(binDir), strings.ToLower(filepath.Clean(os.TempDir())+string(filepath.Separator))) {
		t.Fatalf("retired binary MUST NEVER be moved into os.TempDir(): %q", retiredDst)
	}
	if !strings.HasPrefix(filepath.Base(retiredDst), ".old-") || !strings.HasSuffix(retiredDst, ".tmp") {
		t.Fatalf("expected .old-<pid>-<rand>.tmp suffix, got %q", filepath.Base(retiredDst))
	}
}

func TestWindowsServiceStopStartStateTransitionsAndMapState(t *testing.T) {
	t.Parallel()

	// 1. mapWindowsSvcState covers PausePending & ContinuePending.
	if got := mapWindowsSvcState(svc.PausePending); got != domain.ServicePaused {
		t.Fatalf("PausePending mapped to %s, want Paused", got)
	}
	if got := mapWindowsSvcState(svc.ContinuePending); got != domain.ServicePaused {
		t.Fatalf("ContinuePending mapped to %s, want Paused", got)
	}

	// 2. stopWindowsServiceHandleWithTiming handles StopPending without calling Control(svc.Stop).
	{
		queries := 0
		s := &fakeWinService{
			state: svc.StopPending,
			onQuery: func(s *fakeWinService) (svc.Status, error) {
				queries++
				if queries >= 2 {
					s.state = svc.Stopped
				}
				return svc.Status{State: s.state}, nil
			},
		}
		if err := stopWindowsServiceHandleWithTiming(&fakeWinServiceHandle{svc: s}, time.Second, time.Millisecond); err != nil {
			t.Fatalf("stop on StopPending failed: %v", err)
		}
		if s.stopCalls != 0 {
			t.Fatalf("expected 0 Control(svc.Stop) calls when already StopPending, got %d", s.stopCalls)
		}
	}

	// 3. stopWindowsServiceHandleWithTiming waits through StartPending, retries CANNOT_ACCEPT_CTRL, and succeeds.
	{
		queries := 0
		ctrlCalls := 0
		s := &fakeWinService{
			state: svc.StartPending,
			onQuery: func(s *fakeWinService) (svc.Status, error) {
				queries++
				if queries == 2 && s.state == svc.StartPending {
					s.state = svc.Running
				}
				return svc.Status{State: s.state}, nil
			},
			onControl: func(s *fakeWinService, c svc.Cmd) (svc.Status, error) {
				ctrlCalls++
				if ctrlCalls == 1 {
					return svc.Status{State: svc.StartPending}, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL
				}
				s.stopCalls++
				s.state = svc.Stopped
				return svc.Status{State: svc.Stopped}, nil
			},
		}
		if err := stopWindowsServiceHandleWithTiming(&fakeWinServiceHandle{svc: s}, time.Second, time.Millisecond); err != nil {
			t.Fatalf("stop on StartPending+retry failed: %v", err)
		}
		if ctrlCalls != 2 || s.state != svc.Stopped {
			t.Fatalf("expected 2 Control attempts and Stopped state, got ctrlCalls=%d state=%v", ctrlCalls, s.state)
		}
	}

	// 4. stopWindowsServiceHandleWithTiming ignores ERROR_SERVICE_NOT_ACTIVE.
	{
		s := &fakeWinService{
			state: svc.Running,
			onControl: func(s *fakeWinService, _ svc.Cmd) (svc.Status, error) {
				s.state = svc.Stopped
				return svc.Status{State: svc.Stopped}, windows.ERROR_SERVICE_NOT_ACTIVE
			},
		}
		if err := stopWindowsServiceHandleWithTiming(&fakeWinServiceHandle{svc: s}, time.Second, time.Millisecond); err != nil {
			t.Fatalf("expected ERROR_SERVICE_NOT_ACTIVE ignored, got %v", err)
		}
	}

	// 5. Start handles Running, StartPending, StopPending, and fails when service crashes to Stopped.
	{
		// Already Running -> no s.Start call.
		sRun := &fakeWinService{state: svc.Running}
		if err := startWindowsServiceHandleWithTiming(&fakeWinServiceHandle{svc: sRun}, time.Second, time.Millisecond); err != nil {
			t.Fatalf("start on Running failed: %v", err)
		}
		if sRun.startCalls != 0 {
			t.Fatalf("expected 0 Start() calls when already Running, got %d", sRun.startCalls)
		}

		// StartPending -> waits until Running without calling s.Start().
		q := 0
		sPending := &fakeWinService{
			state: svc.StartPending,
			onQuery: func(s *fakeWinService) (svc.Status, error) {
				q++
				if q >= 3 {
					s.state = svc.Running
				}
				return svc.Status{State: s.state}, nil
			},
		}
		if err := startWindowsServiceHandleWithTiming(&fakeWinServiceHandle{svc: sPending}, time.Second, time.Millisecond); err != nil {
			t.Fatalf("start on StartPending failed: %v", err)
		}
		if sPending.startCalls != 0 {
			t.Fatalf("expected 0 Start() calls when StartPending, got %d", sPending.startCalls)
		}

		// StopPending -> waits for Stopped then starts and waits for Running.
		sq := 0
		sStopPend := &fakeWinService{
			state: svc.StopPending,
			onQuery: func(s *fakeWinService) (svc.Status, error) {
				sq++
				if sq >= 2 && s.state == svc.StopPending {
					s.state = svc.Stopped
				}
				return svc.Status{State: s.state}, nil
			},
		}
		if err := startWindowsServiceHandleWithTiming(&fakeWinServiceHandle{svc: sStopPend}, time.Second, time.Millisecond); err != nil {
			t.Fatalf("start on StopPending failed: %v", err)
		}
		if sStopPend.startCalls != 1 || sStopPend.state != svc.Running {
			t.Fatalf("expected Start called once after StopPending drained, calls=%d state=%v", sStopPend.startCalls, sStopPend.state)
		}

		// Crash after StartPending -> fails immediately with Win32 exit code.
		cq := 0
		sCrash := &fakeWinService{
			state: svc.Stopped,
			onStart: func(s *fakeWinService) error {
				s.state = svc.StartPending
				return nil
			},
			onQuery: func(s *fakeWinService) (svc.Status, error) {
				if s.state == svc.StartPending {
					cq++
					if cq >= 2 {
						s.state = svc.Stopped
						return svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_GEN_FAILURE)}, nil
					}
				}
				return svc.Status{State: s.state}, nil
			},
		}
		if err := startWindowsServiceHandleWithTiming(&fakeWinServiceHandle{svc: sCrash}, time.Second, time.Millisecond); err == nil || !strings.Contains(err.Error(), "意外退出") {
			t.Fatalf("expected crash-on-start error, got %v", err)
		}
	}
}

func TestWindowsSvcHandlerExecuteWaitHintsCredCheckAndErrorExitCode(t *testing.T) {
	t.Parallel()
	prof := makeTestProfile(t)

	// 1. Failing loadCreds BEFORE svc.Running must NOT report Running and must return ERROR_GEN_FAILURE.
	{
		h := &windowsSvcHandler{
			profile: prof,
			loadCreds: func() (ServiceCredentials, error) {
				return ServiceCredentials{}, errors.New("corrupt dpapi cred")
			},
		}
		reqCh := make(chan svc.ChangeRequest, 1)
		chgCh := make(chan svc.Status, 8)
		ssec, code := h.Execute(nil, reqCh, chgCh)
		close(chgCh)
		if ssec || code != uint32(windows.ERROR_GEN_FAILURE) {
			t.Fatalf("expected (false, ERROR_GEN_FAILURE) on loadCreds failure, got (%v, %d)", ssec, code)
		}
		var states []svc.Status
		for st := range chgCh {
			states = append(states, st)
		}
		if len(states) != 2 || states[0].State != svc.StartPending || states[0].WaitHint == 0 || states[1].State != svc.Stopped {
			t.Fatalf("unexpected state sequence on pre-start cred failure: %+v", states)
		}
	}

	// 2. Non-nil daemon error must return ERROR_GEN_FAILURE so Windows SCM triggers RecoveryActions.
	{
		h := &windowsSvcHandler{
			profile: prof,
			loadCreds: func() (ServiceCredentials, error) {
				return ServiceCredentials{Username: "u", Password: "p"}, nil
			},
			runDaemon: func(context.Context) error {
				return errors.New("fatal daemon error")
			},
		}
		reqCh := make(chan svc.ChangeRequest, 1)
		chgCh := make(chan svc.Status, 8)
		ssec, code := h.Execute(nil, reqCh, chgCh)
		close(chgCh)
		if ssec || code != uint32(windows.ERROR_GEN_FAILURE) {
			t.Fatalf("expected (false, ERROR_GEN_FAILURE) on daemon error, got (%v, %d)", ssec, code)
		}
	}

	// 3. Clean SCM Stop sets StopPending WaitHint and returns (false, 0).
	{
		h := &windowsSvcHandler{
			profile: prof,
			loadCreds: func() (ServiceCredentials, error) {
				return ServiceCredentials{Username: "u", Password: "p"}, nil
			},
			runDaemon: func(ctx context.Context) error {
				<-ctx.Done()
				return nil
			},
		}
		reqCh := make(chan svc.ChangeRequest, 1)
		chgCh := make(chan svc.Status, 8)
		done := make(chan uint32, 1)
		go func() {
			_, code := h.Execute(nil, reqCh, chgCh)
			done <- code
		}()
		st1 := <-chgCh
		st2 := <-chgCh
		if st1.State != svc.StartPending || st1.WaitHint == 0 || st2.State != svc.Running {
			t.Fatalf("unexpected startup states: st1=%+v st2=%+v", st1, st2)
		}
		reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
		st3 := <-chgCh
		st4 := <-chgCh
		code := <-done
		if st3.State != svc.StopPending || st3.WaitHint == 0 || st4.State != svc.Stopped || code != 0 {
			t.Fatalf("unexpected stop sequence: st3=%+v st4=%+v code=%d", st3, st4, code)
		}
	}
}

func TestWindowsServiceInstallUpgradeRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Build two distinct valid bound binaries (v1 and v2) for the same profile.
	prof := makeTestProfile(t)
	v1Bytes, err := domain.AppendOverlayToExecutable([]byte("MZ-FAKE-PE-V1-BINARY"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, err := domain.AppendOverlayToExecutable([]byte("MZ-FAKE-PE-V2-NEW-BINARY"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v1Exe := filepath.Join(srcDir, "client-v1.exe")
	v2Exe := filepath.Join(srcDir, "client-v2.exe")
	if err := os.WriteFile(v1Exe, v1Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2Exe, v2Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err := VerifyProfileFromPath(v1Exe)
	if err != nil {
		t.Fatal(err)
	}

	entRoot := filepath.Join(tmp, "ProgramData", "EnterpriseVPN")
	binDir := filepath.Join(entRoot, "bin")
	credDir := filepath.Join(entRoot, "service")

	fakeSCM := newFakeWinSCM()
	svcMgr := &WindowsServiceManager{
		ServiceBinDir:      binDir,
		ServiceCredDir:     credDir,
		IsElevatedFn:       func() bool { return true },
		EnsureAdminOwnerFn: func(string) error { return nil },
		PrepareRuntimeFn:   func(context.Context) error { return nil },
		OpenSCMFn:          func() (windowsSCM, error) { return fakeSCM, nil },
		RunCmdFn:           func(_ context.Context, _ string, _ ...string) ([]byte, int, error) { return []byte("ok"), 0, nil },
		retrySleepFn:       func(time.Duration) {},
		svcPollInterval:    time.Millisecond,
		svcStartTimeout:    time.Second,
		svcStopTimeout:     time.Second,
	}

	// Install v1 initially -> running.
	if err := svcMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "user-v1",
		Password:       "PassV1#2026",
	}); err != nil {
		t.Fatalf("initial v1 install failed: %v", err)
	}

	svcName := svcMgr.ServiceName(*loaded)
	svcObj := fakeSCM.services[svcName]
	origCfg := svcObj.cfg
	managedExe := svcMgr.ManagedBinaryPath(*loaded)

	// Case A: Upgrade Start() fails once -> rollback restores v1 binary, v1 creds, v1 config,
	// NEVER deletes the service, and restarts it back to Running!
	failNextStart := true
	svcObj.onStart = func(s *fakeWinService) error {
		if failNextStart {
			failNextStart = false
			return errors.New("simulated v2 startup failure")
		}
		s.state = svc.Running
		return nil
	}
	err = svcMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v2Exe,
		Username:       "user-v2",
		Password:       "PassV2#2026",
	})
	if err == nil {
		t.Fatal("expected upgrade Install to fail when v2 Start() fails")
	}
	if svcObj.deleteCalls != 0 {
		t.Fatalf("upgrade rollback MUST NOT delete existing service, deleteCalls=%d", svcObj.deleteCalls)
	}
	if svcObj.state != svc.Running {
		t.Fatalf("expected previously-running v1 service restarted on rollback, state=%v", svcObj.state)
	}
	if svcObj.cfg.BinaryPathName != origCfg.BinaryPathName || svcObj.cfg.DisplayName != origCfg.DisplayName {
		t.Fatalf("expected SCM config restored to %+v, got %+v", origCfg, svcObj.cfg)
	}
	gotBin, err := os.ReadFile(managedExe)
	if err != nil || string(gotBin) != string(v1Bytes) {
		t.Fatalf("expected v1 binary restored on rollback, err=%v len=%d want=%d", err, len(gotBin), len(v1Bytes))
	}
	gotCreds, err := svcMgr.LoadServiceCreds(loaded.ProfileHash)
	if err != nil || gotCreds.Username != "user-v1" || gotCreds.Password != "PassV1#2026" {
		t.Fatalf("expected v1 credentials restored on rollback, got %+v err=%v", gotCreds, err)
	}

	// Case B: UpdateConfig() fails during upgrade -> restores v1 binary & creds and restarts running service.
	svcObj.onStart = nil
	svcObj.updateErr = errors.New("simulated UpdateConfig failure")
	err = svcMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v2Exe,
		Username:       "user-v2b",
		Password:       "PassV2b#2026",
	})
	svcObj.updateErr = nil
	if err == nil {
		t.Fatal("expected upgrade Install to fail when UpdateConfig fails")
	}
	if svcObj.deleteCalls != 0 || svcObj.state != svc.Running {
		t.Fatalf("expected service kept and restarted after UpdateConfig rollback, del=%d state=%v", svcObj.deleteCalls, svcObj.state)
	}
	if gotBin, _ := os.ReadFile(managedExe); string(gotBin) != string(v1Bytes) {
		t.Fatal("expected v1 binary restored after UpdateConfig rollback")
	}
	if gotCreds, err := svcMgr.LoadServiceCreds(loaded.ProfileHash); err != nil || gotCreds.Username != "user-v1" {
		t.Fatalf("expected v1 creds restored after UpdateConfig rollback, got %+v err=%v", gotCreds, err)
	}

	// Case C: Existing service was Stopped before upgrade -> rollback on UpdateConfig failure
	// restores v1 artifacts and keeps it Stopped (without calling Start()).
	svcObj.state = svc.Stopped
	startCallsBeforeC := svcObj.startCalls
	svcObj.updateErr = errors.New("v2 update config failure")
	err = svcMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v2Exe,
		Username:       "user-v2c",
		Password:       "PassV2c#2026",
	})
	svcObj.updateErr = nil
	if err == nil {
		t.Fatal("expected upgrade Install failure")
	}
	if svcObj.deleteCalls != 0 || svcObj.state != svc.Stopped || svcObj.startCalls != startCallsBeforeC {
		t.Fatalf("previously-stopped service must remain stopped without deletion or start, del=%d state=%v startCalls=%d want=%d",
			svcObj.deleteCalls, svcObj.state, svcObj.startCalls, startCallsBeforeC)
	}
	if gotBin, _ := os.ReadFile(managedExe); string(gotBin) != string(v1Bytes) {
		t.Fatal("expected v1 binary restored for stopped service rollback")
	}
	if gotCreds, err := svcMgr.LoadServiceCreds(loaded.ProfileHash); err != nil || gotCreds.Username != "user-v1" {
		t.Fatalf("expected v1 creds restored for stopped service rollback, got %+v err=%v", gotCreds, err)
	}
}

func TestWindowsRunningBinaryReplacementInAutostartAndServiceStage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	prof := makeTestProfile(t)
	v1Bytes, err := domain.AppendOverlayToExecutable([]byte("MZ-OLD-RUNNING-BINARY"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, err := domain.AppendOverlayToExecutable([]byte("MZ-NEW-UPGRADED-BINARY"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v2Exe := filepath.Join(srcDir, "client-v2.exe")
	if err := os.WriteFile(v2Exe, v2Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err := VerifyProfileFromPath(v2Exe)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate Windows running-image replacement semantics:
	// Direct overwrite of an existing dstExe fails with ERROR_ACCESS_DENIED, while renaming dstExe -> .old-*.tmp
	// and then moving tmp -> dstExe (now vacant) succeeds!
	makeRunningRenameFn := func(dstExe string, failSwap bool, retiredOut *string) func(string, string) error {
		return func(src, dst string) error {
			if strings.EqualFold(filepath.Clean(dst), filepath.Clean(dstExe)) {
				if _, err := os.Lstat(dstExe); err == nil {
					return &os.PathError{Op: "rename", Path: dst, Err: windows.ERROR_ACCESS_DENIED}
				}
				if failSwap && !strings.HasPrefix(filepath.Base(src), ".old-") {
					return &os.PathError{Op: "rename", Path: dst, Err: windows.ERROR_SHARING_VIOLATION}
				}
			}
			if strings.EqualFold(filepath.Clean(src), filepath.Clean(dstExe)) && strings.HasPrefix(filepath.Base(dst), ".old-") {
				*retiredOut = dst
			}
			return os.Rename(src, dst)
		}
	}

	// 1. WindowsAutostartManager.stageManagedBinary replaces running dstExe via same-dir .old-* retire.
	{
		binDir := filepath.Join(tmp, "auto", "EnterpriseVPN", "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		autoMgr := &WindowsAutostartManager{
			BinDir:             binDir,
			IsElevatedFn:       func() bool { return true },
			EnsureAdminOwnerFn: func(string) error { return nil },
			RunCmdFn:           func(_ context.Context, _ string, _ ...string) ([]byte, int, error) { return []byte("ok"), 0, nil },
			retrySleepFn:       func(time.Duration) {},
		}
		dstExe := autoMgr.ManagedBinaryPath(*loaded)
		if err := os.WriteFile(dstExe, v1Bytes, 0o700); err != nil {
			t.Fatal(err)
		}
		var retiredPath string
		autoMgr.renamePathFn = makeRunningRenameFn(dstExe, false, &retiredPath)
		gotPath, err := autoMgr.stageManagedBinary(ctx, *loaded, v2Exe)
		if err != nil {
			t.Fatalf("autostart stageManagedBinary on running dstExe failed: %v", err)
		}
		if !strings.EqualFold(gotPath, dstExe) || retiredPath == "" || !strings.EqualFold(filepath.Dir(retiredPath), binDir) {
			t.Fatalf("expected same-dir retire in %s, got dst=%s retired=%s", binDir, gotPath, retiredPath)
		}
		if got, _ := os.ReadFile(dstExe); string(got) != string(v2Bytes) {
			t.Fatal("expected new v2 binary installed at dstExe")
		}
		if gotOld, _ := os.ReadFile(retiredPath); string(gotOld) != string(v1Bytes) {
			t.Fatal("expected old v1 binary preserved at retired .old-* path")
		}
	}

	// 2. WindowsServiceManager.stageManagedBinary replaces running dstExe AND rolls back if second rename fails.
	{
		binDir := filepath.Join(tmp, "svc", "EnterpriseVPN", "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		svcMgr := &WindowsServiceManager{
			ServiceBinDir:      binDir,
			ServiceCredDir:     filepath.Join(tmp, "svc", "EnterpriseVPN", "service"),
			IsElevatedFn:       func() bool { return true },
			EnsureAdminOwnerFn: func(string) error { return nil },
			RunCmdFn:           func(_ context.Context, _ string, _ ...string) ([]byte, int, error) { return []byte("ok"), 0, nil },
			retrySleepFn:       func(time.Duration) {},
		}
		dstExe := svcMgr.ManagedBinaryPath(*loaded)
		if err := os.WriteFile(dstExe, v1Bytes, 0o700); err != nil {
			t.Fatal(err)
		}

		// 2a. Failed swap rolls back retired old binary to dstExe!
		var retiredRollback string
		svcMgr.renamePathFn = makeRunningRenameFn(dstExe, true, &retiredRollback)
		if _, err := svcMgr.stageManagedBinary(ctx, *loaded, v2Exe); err == nil {
			t.Fatal("expected stageManagedBinary to fail when swap rename fails")
		}
		if got, err := os.ReadFile(dstExe); err != nil || string(got) != string(v1Bytes) {
			t.Fatalf("expected old v1 binary rolled back to dstExe on swap failure, err=%v", err)
		}

		// 2b. Successful running replacement installs v2 and retires v1 to same-dir .old-*.tmp!
		var retiredOK string
		svcMgr.renamePathFn = makeRunningRenameFn(dstExe, false, &retiredOK)
		if _, err := svcMgr.stageManagedBinary(ctx, *loaded, v2Exe); err != nil {
			t.Fatalf("service stageManagedBinary on running dstExe failed: %v", err)
		}
		if retiredOK == "" || !strings.HasPrefix(filepath.Base(retiredOK), ".old-") || !strings.EqualFold(filepath.Dir(retiredOK), binDir) {
			t.Fatalf("expected same-dir .old-* retire, got %q", retiredOK)
		}
		if got, _ := os.ReadFile(dstExe); string(got) != string(v2Bytes) {
			t.Fatal("expected new v2 binary installed at dstExe")
		}
	}
}

func TestWindowsServiceInstallLocksBinDirBeforeBackupAndHardensSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prof := makeTestProfile(t)
	v1Bytes, err := domain.AppendOverlayToExecutable([]byte("MZ-FAKE-PE-V1"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, err := domain.AppendOverlayToExecutable([]byte("MZ-FAKE-PE-V2-UPGRADE"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v1Exe := filepath.Join(srcDir, "client-v1.exe")
	v2Exe := filepath.Join(srcDir, "client-v2.exe")
	if err := os.WriteFile(v1Exe, v1Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2Exe, v2Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err := VerifyProfileFromPath(v1Exe)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Upgrade Install MUST lock EnterpriseVPN + binDir BEFORE creating/locking .ovpn-bin-bak-*.tmp,
	//    and the backup temp file MUST be 0 bytes and locked strictly to Admins+SYSTEM (NO Users) before bytes are copied.
	{
		entRoot := filepath.Join(tmp, "upgrade", "ProgramData", "EnterpriseVPN")
		binDir := filepath.Join(entRoot, "bin")
		credDir := filepath.Join(entRoot, "service")
		fakeSCM := newFakeWinSCM()

		var upgradeEvents []string
		var backupSizeOnLock int64 = -1
		var backupLockArgs string
		var credTempSizesOnLock []int64
		trackUpgrade := false

		svcMgr := &WindowsServiceManager{
			ServiceBinDir:      binDir,
			ServiceCredDir:     credDir,
			IsElevatedFn:       func() bool { return true },
			EnsureAdminOwnerFn: func(string) error { return nil },
			PrepareRuntimeFn:   func(context.Context) error { return nil },
			OpenSCMFn:          func() (windowsSCM, error) { return fakeSCM, nil },
			retrySleepFn:       func(time.Duration) {},
			svcPollInterval:    time.Millisecond,
			svcStartTimeout:    time.Second,
			svcStopTimeout:     time.Second,
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				if trackUpgrade && strings.EqualFold(filepath.Base(name), "icacls.exe") && len(args) > 0 {
					target := args[0]
					base := filepath.Base(target)
					switch {
					case strings.EqualFold(filepath.Clean(target), filepath.Clean(entRoot)):
						upgradeEvents = append(upgradeEvents, "lock:EnterpriseVPN")
					case strings.EqualFold(filepath.Clean(target), filepath.Clean(binDir)):
						upgradeEvents = append(upgradeEvents, "lock:bin")
					case strings.HasPrefix(strings.ToLower(base), ".ovpn-bin-bak-"):
						if backupSizeOnLock < 0 {
							upgradeEvents = append(upgradeEvents, "lock:backup")
							backupLockArgs = strings.Join(args, " ")
							if st, serr := os.Stat(target); serr == nil {
								backupSizeOnLock = st.Size()
							}
						}
					case strings.EqualFold(filepath.Clean(filepath.Dir(target)), filepath.Clean(credDir)) &&
						strings.HasSuffix(strings.ToLower(base), ".tmp"):
						if st, serr := os.Stat(target); serr == nil {
							credTempSizesOnLock = append(credTempSizesOnLock, st.Size())
						}
					}
				}
				return []byte("ok"), 0, nil
			},
		}

		// Initial install (v1).
		if err := svcMgr.Install(ctx, ServiceInstallOptions{
			Profile:        *loaded,
			ExecutablePath: v1Exe,
			Username:       "u1",
			Password:       "P1#2026",
		}); err != nil {
			t.Fatalf("v1 install failed: %v", err)
		}

		// Upgrade to v2 and fail UpdateConfig to also exercise restoreRawCredFile temp-lock-before-write.
		svcObj := fakeSCM.services[svcMgr.ServiceName(*loaded)]
		svcObj.updateErr = errors.New("trigger rollback")
		trackUpgrade = true
		if err := svcMgr.Install(ctx, ServiceInstallOptions{
			Profile:        *loaded,
			ExecutablePath: v2Exe,
			Username:       "u2",
			Password:       "P2#2026",
		}); err == nil {
			t.Fatal("expected upgrade failure to trigger rollback")
		}
		svcObj.updateErr = nil

		if len(upgradeEvents) < 3 ||
			upgradeEvents[0] != "lock:EnterpriseVPN" ||
			upgradeEvents[1] != "lock:bin" ||
			upgradeEvents[2] != "lock:backup" {
			t.Fatalf("expected EnterpriseVPN + bin locked strictly BEFORE backup snapshot, got events=%v", upgradeEvents)
		}
		if backupSizeOnLock != 0 {
			t.Fatalf("SECURITY VIOLATION: .ovpn-bin-bak-*.tmp must be 0 bytes when ACL is locked, got size=%d", backupSizeOnLock)
		}
		if !strings.Contains(backupLockArgs, "*S-1-5-32-544:F") ||
			!strings.Contains(backupLockArgs, "*S-1-5-18:F") ||
			strings.Contains(backupLockArgs, "*S-1-5-32-545") {
			t.Fatalf("backup file DACL must grant Administrators+SYSTEM ONLY (no Users): %s", backupLockArgs)
		}
		if len(credTempSizesOnLock) != 2 {
			t.Fatalf("expected 2 temp cred ACL locks during upgrade+rollback (SaveServiceCreds + restoreRawCredFile), got %v", credTempSizesOnLock)
		}
		for i, sz := range credTempSizesOnLock {
			if sz != 0 {
				t.Fatalf("SECURITY VIOLATION: temp cred file #%d must be 0 bytes when ACL is locked, got size=%d", i, sz)
			}
		}
	}

	// 2. snapshotWindowsRegularFileToBackup MUST reject hardlinked source files (NumberOfLinks > 1)
	//    and ancestor NTFS junctions.
	{
		hlDir := filepath.Join(tmp, "hardlink-test")
		if err := os.MkdirAll(hlDir, 0o700); err != nil {
			t.Fatal(err)
		}
		realFile := filepath.Join(hlDir, "real.exe")
		linkFile := filepath.Join(hlDir, "linked.exe")
		if err := os.WriteFile(realFile, []byte("exe-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(realFile, linkFile); err != nil {
			t.Fatalf("os.Link: %v", err)
		}
		if _, _, err := snapshotWindowsRegularFileToBackup(linkFile, func(string) error { return nil }); !errors.Is(err, ErrUnsafeRuntimePath) {
			t.Fatalf("expected ErrUnsafeRuntimePath for hardlinked srcPath, got %v", err)
		}

		// Ancestor junction test.
		juncTarget := filepath.Join(tmp, "junc-target")
		if err := os.MkdirAll(juncTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(juncTarget, "bin.exe"), []byte("exe"), 0o600); err != nil {
			t.Fatal(err)
		}
		juncLink := filepath.Join(tmp, "junc-link")
		if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncLink, juncTarget).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
		}
		if _, _, err := snapshotWindowsRegularFileToBackup(filepath.Join(juncLink, "bin.exe"), func(string) error { return nil }); !errors.Is(err, ErrVaultUnsafePath) {
			t.Fatalf("expected ErrVaultUnsafePath for ancestor junction in srcPath, got %v", err)
		}
	}
}

func TestWindowsServiceInstallUpgradePreservesStartTypeAndStoppedState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prof := makeTestProfile(t)
	v1Bytes, err := domain.AppendOverlayToExecutable([]byte("MZ-CLIENT-V1"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, err := domain.AppendOverlayToExecutable([]byte("MZ-CLIENT-V2"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v1Exe := filepath.Join(srcDir, "v1.exe")
	v2Exe := filepath.Join(srcDir, "v2.exe")
	if err := os.WriteFile(v1Exe, v1Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2Exe, v2Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err := VerifyProfileFromPath(v1Exe)
	if err != nil {
		t.Fatal(err)
	}

	entRoot := filepath.Join(tmp, "ProgramData", "EnterpriseVPN")
	fakeSCM := newFakeWinSCM()
	svcMgr := &WindowsServiceManager{
		ServiceBinDir:      filepath.Join(entRoot, "bin"),
		ServiceCredDir:     filepath.Join(entRoot, "service"),
		IsElevatedFn:       func() bool { return true },
		EnsureAdminOwnerFn: func(string) error { return nil },
		PrepareRuntimeFn:   func(context.Context) error { return nil },
		OpenSCMFn:          func() (windowsSCM, error) { return fakeSCM, nil },
		RunCmdFn:           func(_ context.Context, _ string, _ ...string) ([]byte, int, error) { return []byte("ok"), 0, nil },
		retrySleepFn:       func(time.Duration) {},
		svcPollInterval:    time.Millisecond,
		svcStartTimeout:    time.Second,
		svcStopTimeout:     time.Second,
	}

	// 1. Fresh install MUST set StartAutomatic and start the service immediately.
	if err := svcMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "u1",
		Password:       "Pass1#2026",
	}); err != nil {
		t.Fatalf("fresh install failed: %v", err)
	}
	svcObj := fakeSCM.services[svcMgr.ServiceName(*loaded)]
	if svcObj == nil || svcObj.cfg.StartType != mgr.StartAutomatic || svcObj.state != svc.Running || svcObj.startCalls != 1 {
		t.Fatalf("fresh install expected StartAutomatic + Running (startCalls=1), got %+v", svcObj)
	}

	// 2. Admin sets StartManual and stops service -> upgrade MUST preserve StartManual and remain Stopped,
	//    while still updating binary and credentials.
	svcObj.cfg.StartType = mgr.StartManual
	svcObj.state = svc.Stopped
	if err := svcMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v2Exe,
		Username:       "u2",
		Password:       "Pass2#2026",
	}); err != nil {
		t.Fatalf("upgrade of stopped StartManual service failed: %v", err)
	}
	if svcObj.cfg.StartType != mgr.StartManual {
		t.Fatalf("upgrade overwrote StartManual with %d", svcObj.cfg.StartType)
	}
	if svcObj.state != svc.Stopped || svcObj.startCalls != 1 {
		t.Fatalf("upgrade MUST NOT start a previously-stopped service: state=%v startCalls=%d", svcObj.state, svcObj.startCalls)
	}
	if gotBin, err := os.ReadFile(svcMgr.ManagedBinaryPath(*loaded)); err != nil || string(gotBin) != string(v2Bytes) {
		t.Fatalf("expected binary updated to v2 during stopped upgrade, err=%v", err)
	}
	if gotCreds, err := svcMgr.LoadServiceCreds(loaded.ProfileHash); err != nil || gotCreds.Username != "u2" {
		t.Fatalf("expected creds updated to u2 during stopped upgrade, got %+v err=%v", gotCreds, err)
	}

	// 3. Admin sets StartDisabled and keeps service Stopped -> upgrade preserves StartDisabled and Stopped.
	svcObj.cfg.StartType = mgr.StartDisabled
	svcObj.state = svc.Stopped
	if err := svcMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "u3",
		Password:       "Pass3#2026",
	}); err != nil {
		t.Fatalf("upgrade of disabled service failed: %v", err)
	}
	if svcObj.cfg.StartType != mgr.StartDisabled || svcObj.state != svc.Stopped || svcObj.startCalls != 1 {
		t.Fatalf("upgrade MUST preserve StartDisabled & Stopped, got StartType=%d state=%v startCalls=%d",
			svcObj.cfg.StartType, svcObj.state, svcObj.startCalls)
	}

	// 4. Admin sets StartManual and starts service (Running) -> upgrade preserves StartManual AND restarts to Running!
	svcObj.cfg.StartType = mgr.StartManual
	svcObj.state = svc.Running
	if err := svcMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v2Exe,
		Username:       "u4",
		Password:       "Pass4#2026",
	}); err != nil {
		t.Fatalf("upgrade of running StartManual service failed: %v", err)
	}
	if svcObj.cfg.StartType != mgr.StartManual {
		t.Fatalf("upgrade of running StartManual service overwrote StartType=%d", svcObj.cfg.StartType)
	}
	if svcObj.state != svc.Running || svcObj.startCalls != 2 {
		t.Fatalf("upgrade of running service must restart it to Running (startCalls=2), got state=%v startCalls=%d",
			svcObj.state, svcObj.startCalls)
	}
}

func TestWindowsClientServiceLogLocksPrecreatedSmallFileOncePerFileID(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	logDir := filepath.Join(root, "EnterpriseVPN", "service", "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(logDir, "enterprise-vpn-client-precreated.log")
	if err := os.WriteFile(logPath, []byte("precreated-small-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var lockCalls []string
	failNextLock := true
	hooks := windowsServiceLogHooks{
		isElevatedFn:       func() bool { return true },
		ensureTrustedDirFn: func(string, bool) error { return nil },
		ensureAdminOwnerFn: func(string) error { return nil },
		restrictRootDirFn:  func(string) error { return nil },
		lockPrivateDirFn:   func(string) error { return nil },
		lockPrivateFileFn: func(file string) error {
			lockCalls = append(lockCalls, file)
			if failNextLock {
				failNextLock = false
				return errors.New("simulated lock failure")
			}
			return nil
		},
	}

	// 1. Failing lockPrivateFileFn on a pre-created <20MiB log MUST abort before appending
	//    and MUST NOT cache the fileID as locked.
	appendRotatedWindowsClientServiceLogWith(logPath, "should-not-append", infra.DefaultMaxLogFileBytes, hooks)
	if len(lockCalls) != 1 {
		t.Fatalf("expected 1 lockPrivateFileFn attempt on pre-created log, got %d", len(lockCalls))
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "should-not-append") {
		t.Fatalf("SECURITY VIOLATION: appended log line after lockPrivateFileFn failed: %q", string(raw))
	}

	// 2. Next append to the pre-created <20MiB log MUST run lockPrivateFileFn and then append.
	appendRotatedWindowsClientServiceLogWith(logPath, "first-trusted-append", infra.DefaultMaxLogFileBytes, hooks)
	if len(lockCalls) != 2 {
		t.Fatalf("expected lockPrivateFileFn called on first successful append to pre-created log, got %d calls", len(lockCalls))
	}
	raw, err = os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(raw), "first-trusted-append") {
		t.Fatalf("expected first-trusted-append written, err=%v raw=%q", err, string(raw))
	}

	// 3. Subsequent appends to the SAME unchanged fileID MUST NOT spam lockPrivateFileFn.
	appendRotatedWindowsClientServiceLogWith(logPath, "second-same-fileid", infra.DefaultMaxLogFileBytes, hooks)
	appendRotatedWindowsClientServiceLogWith(logPath, "third-same-fileid", infra.DefaultMaxLogFileBytes, hooks)
	if len(lockCalls) != 2 {
		t.Fatalf("expected lockPrivateFileFn skipped on unchanged fileID (want 2 total calls), got %d", len(lockCalls))
	}
	raw, err = os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(raw), "third-same-fileid") {
		t.Fatalf("expected subsequent lines appended, err=%v raw=%q", err, string(raw))
	}

	// 4. Replacing logPath with a different file inode (new fileID) MUST trigger lockPrivateFileFn again.
	replacement := filepath.Join(logDir, "replacement-new-inode.log")
	if err := os.WriteFile(replacement, []byte("brand-new-precreated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, logPath); err != nil {
		t.Fatal(err)
	}
	appendRotatedWindowsClientServiceLogWith(logPath, "fourth-after-inode-change", infra.DefaultMaxLogFileBytes, hooks)
	if len(lockCalls) != 3 {
		t.Fatalf("expected lockPrivateFileFn re-invoked after fileID changed (want 3 total calls), got %d", len(lockCalls))
	}
}

func TestWindowsClientElevatedEntryPointsRejectUntrustedPrecreatedRoot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Verify production constructors/default hooks wire EnsureTrustedWindowsSystemDir by default.
	if NewWindowsServiceManager().EnsureTrustedDirFn == nil {
		t.Fatal("NewWindowsServiceManager().EnsureTrustedDirFn must be wired by default")
	}
	if NewWindowsAutostartManager().EnsureTrustedDirFn == nil {
		t.Fatal("NewWindowsAutostartManager().EnsureTrustedDirFn must be wired by default")
	}
	if defaultWindowsTunnelHolderHooks().ensureTrustedDirFn == nil {
		t.Fatal("defaultWindowsTunnelHolderHooks().ensureTrustedDirFn must be wired by default")
	}
	if defaultWindowsServiceLogHooks().ensureTrustedDirFn == nil {
		t.Fatal("defaultWindowsServiceLogHooks().ensureTrustedDirFn must be wired by default")
	}

	// 1. WindowsServiceManager (lockEnterpriseParentACL / ensureAndLockManagedBinDir / SaveServiceCreds)
	//    rejects non-admin pre-created EnterpriseVPN without calling EnsureAdminOwnerFn or icacls.
	{
		tmp := t.TempDir()
		entRoot := filepath.Join(tmp, "ProgramData", "EnterpriseVPN")
		if err := os.MkdirAll(entRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(entRoot, "attacker.txt"), []byte("untrusted"), 0o600); err != nil {
			t.Fatal(err)
		}
		binDir := filepath.Join(entRoot, "bin")
		credDir := filepath.Join(entRoot, "service")

		ownerCalls := 0
		cmdCalls := 0
		var trustChecks []string
		svcMgr := &WindowsServiceManager{
			ServiceBinDir:  binDir,
			ServiceCredDir: credDir,
			IsElevatedFn:   func() bool { return true },
			EnsureTrustedDirFn: func(dir string, allowReplaceNonEmpty bool) error {
				if allowReplaceNonEmpty {
					t.Fatalf("client service paths must pass allowReplaceNonEmpty=false, got true for %s", dir)
				}
				trustChecks = append(trustChecks, dir)
				return infra.ErrPermissionDenied
			},
			EnsureAdminOwnerFn: func(string) error {
				ownerCalls++
				return nil
			},
			RunCmdFn: func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
				cmdCalls++
				return []byte("ok"), 0, nil
			},
		}

		if err := svcMgr.ensureAndLockManagedBinDir(ctx); !errors.Is(err, infra.ErrPermissionDenied) {
			t.Fatalf("ensureAndLockManagedBinDir must fail closed on untrusted EnterpriseVPN root, got %v", err)
		}
		if err := svcMgr.lockEnterpriseParentACL(ctx, binDir); !errors.Is(err, infra.ErrPermissionDenied) {
			t.Fatalf("lockEnterpriseParentACL must fail closed on untrusted EnterpriseVPN root, got %v", err)
		}
		if _, err := svcMgr.SaveServiceCreds(ctx, ServiceCredentials{
			ProfileHash: "0123456789abcdef0123456789abcdef",
			Username:    "u",
			Password:    "p",
		}, true); !errors.Is(err, infra.ErrPermissionDenied) {
			t.Fatalf("SaveServiceCreds(lockACL=true) must fail closed on untrusted EnterpriseVPN root, got %v", err)
		}
		if ownerCalls != 0 || cmdCalls != 0 {
			t.Fatalf("SECURITY VIOLATION: untrusted root must never trigger EnsureAdminOwnerFn (%d) or icacls (%d)", ownerCalls, cmdCalls)
		}
		if len(trustChecks) != 3 {
			t.Fatalf("expected 3 trust checks, got %v", trustChecks)
		}
		if _, err := os.Stat(binDir); !os.IsNotExist(err) {
			t.Fatalf("binDir must not be created when root trust fails, err=%v", err)
		}
		if _, err := os.Stat(credDir); !os.IsNotExist(err) {
			t.Fatalf("credDir must not be created when root trust fails, err=%v", err)
		}
	}

	// 2. WindowsAutostartManager (lockAutostartDirACL / Enable) rejects untrusted EnterpriseVPN root.
	{
		tmp := t.TempDir()
		srcDir := filepath.Join(tmp, "src")
		if err := os.MkdirAll(srcDir, 0o700); err != nil {
			t.Fatal(err)
		}
		srcExe, loaded := makeBoundOverlayExeWindowsTest(t, srcDir)
		entRoot := filepath.Join(tmp, "ProgramData", "EnterpriseVPN")
		binDir := filepath.Join(entRoot, "bin")
		if err := os.MkdirAll(entRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(entRoot, "attacker.txt"), []byte("untrusted"), 0o600); err != nil {
			t.Fatal(err)
		}

		ownerCalls := 0
		cmdCalls := 0
		autoMgr := &WindowsAutostartManager{
			BinDir:       binDir,
			IsElevatedFn: func() bool { return true },
			EnsureTrustedDirFn: func(dir string, allowReplaceNonEmpty bool) error {
				if allowReplaceNonEmpty {
					t.Fatalf("autostart must pass allowReplaceNonEmpty=false, got true for %s", dir)
				}
				return infra.ErrPermissionDenied
			},
			EnsureAdminOwnerFn: func(string) error {
				ownerCalls++
				return nil
			},
			RunCmdFn: func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
				cmdCalls++
				return []byte("ok"), 0, nil
			},
		}
		if err := autoMgr.Enable(ctx, AutostartEnableOptions{Profile: loaded, ExecutablePath: srcExe}); !errors.Is(err, infra.ErrPermissionDenied) {
			t.Fatalf("WindowsAutostartManager.Enable must fail closed on untrusted EnterpriseVPN root, got %v", err)
		}
		if ownerCalls != 0 || cmdCalls != 0 {
			t.Fatalf("SECURITY VIOLATION: autostart invoked owner (%d) or cmd (%d) after trust failure", ownerCalls, cmdCalls)
		}
		if _, err := os.Stat(binDir); !os.IsNotExist(err) {
			t.Fatalf("autostart binDir must not be created when root trust fails, err=%v", err)
		}
	}

	// 3. writeWindowsTunnelHolderWithHooks rejects untrusted EnterpriseVPN root before owner/ACL/write.
	{
		tmp := t.TempDir()
		entRoot := filepath.Join(tmp, "EnterpriseVPN")
		sessDir := filepath.Join(entRoot, "sessions")
		holderPath := filepath.Join(sessDir, "tunnel-holder.json")
		if err := os.MkdirAll(entRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(entRoot, "attacker.txt"), []byte("untrusted"), 0o600); err != nil {
			t.Fatal(err)
		}

		trustCalled := false
		mutated := false
		hooks := windowsTunnelHolderHooks{
			isElevatedFn: func() bool { return true },
			ensureTrustedDirFn: func(dir string, allowReplaceNonEmpty bool) error {
				trustCalled = true
				if allowReplaceNonEmpty || !strings.EqualFold(filepath.Clean(dir), filepath.Clean(sessDir)) {
					t.Fatalf("unexpected ensureTrustedDirFn args: dir=%q allowReplace=%v", dir, allowReplaceNonEmpty)
				}
				return infra.ErrPermissionDenied
			},
			ensureAdminOwnerFn: func(string) error { mutated = true; return nil },
			restrictRootDirFn:  func(string) error { mutated = true; return nil },
			lockPrivateDirFn:   func(string) error { mutated = true; return nil },
			lockPrivateFileFn:  func(string) error { mutated = true; return nil },
		}
		writeWindowsTunnelHolderWithHooks(holderPath, TunnelLockHolder{PID: 1234, Mode: TunnelModeService}, hooks)
		if !trustCalled {
			t.Fatal("expected ensureTrustedDirFn invoked in writeWindowsTunnelHolderWithHooks")
		}
		if mutated {
			t.Fatal("SECURITY VIOLATION: writeWindowsTunnelHolderWithHooks mutated owner/ACL after root trust failure")
		}
		if _, err := os.Stat(holderPath); !os.IsNotExist(err) {
			t.Fatalf("tunnel-holder.json must not be created after root trust failure, err=%v", err)
		}
	}

	// 4. appendRotatedWindowsClientServiceLogWith rejects untrusted EnterpriseVPN root before owner/ACL/write.
	{
		tmp := t.TempDir()
		entRoot := filepath.Join(tmp, "EnterpriseVPN")
		logDir := filepath.Join(entRoot, "service", "logs")
		logPath := filepath.Join(logDir, "enterprise-vpn-client-test.log")
		if err := os.MkdirAll(entRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(entRoot, "attacker.txt"), []byte("untrusted"), 0o600); err != nil {
			t.Fatal(err)
		}

		trustCalled := false
		mutated := false
		hooks := windowsServiceLogHooks{
			isElevatedFn: func() bool { return true },
			ensureTrustedDirFn: func(dir string, allowReplaceNonEmpty bool) error {
				trustCalled = true
				if allowReplaceNonEmpty || !strings.EqualFold(filepath.Clean(dir), filepath.Clean(logDir)) {
					t.Fatalf("unexpected ensureTrustedDirFn args: dir=%q allowReplace=%v", dir, allowReplaceNonEmpty)
				}
				return infra.ErrPermissionDenied
			},
			ensureAdminOwnerFn: func(string) error { mutated = true; return nil },
			restrictRootDirFn:  func(string) error { mutated = true; return nil },
			lockPrivateDirFn:   func(string) error { mutated = true; return nil },
			lockPrivateFileFn:  func(string) error { mutated = true; return nil },
		}
		appendRotatedWindowsClientServiceLogWith(logPath, "should-not-write", infra.DefaultMaxLogFileBytes, hooks)
		if !trustCalled {
			t.Fatal("expected ensureTrustedDirFn invoked in appendRotatedWindowsClientServiceLogWith")
		}
		if mutated {
			t.Fatal("SECURITY VIOLATION: appendRotatedWindowsClientServiceLogWith mutated owner/ACL after root trust failure")
		}
		if _, err := os.Stat(logPath); !os.IsNotExist(err) {
			t.Fatalf("client service log must not be created after root trust failure, err=%v", err)
		}
	}
}

func TestWindowsServiceInstallRecoveryNonCrashTcpipAndLogDirCacheMutex(t *testing.T) {
	// 1. Fresh install & upgrade configure Dependencies=["Tcpip"] and SetRecoveryActionsOnNonCrashFailures(true).
	{
		tmp := t.TempDir()
		srcDir := filepath.Join(tmp, "src")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		srcExe, loaded := makeBoundOverlayExeWindowsTest(t, srcDir)

		enterpriseRoot := filepath.Join(tmp, "ProgramData", "EnterpriseVPN")
		binDir := filepath.Join(enterpriseRoot, "bin")
		credDir := filepath.Join(enterpriseRoot, "service")
		fakeSCM := newFakeWinSCM()
		svcMgr := &WindowsServiceManager{
			ServiceCredDir: credDir,
			ServiceBinDir:  binDir,
			IsElevatedFn:   func() bool { return true },
			OpenSCMFn:      func() (windowsSCM, error) { return fakeSCM, nil },
			RunCmdFn: func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
				return []byte("ok"), 0, nil
			},
		}

		if err := svcMgr.Install(context.Background(), ServiceInstallOptions{
			Profile:        loaded,
			ExecutablePath: srcExe,
			Username:       "svc-user",
			Password:       "SvcPass#2026",
		}); err != nil {
			t.Fatalf("fresh Install failed: %v", err)
		}
		svcObj := fakeSCM.services[svcMgr.ServiceName(loaded)]
		if svcObj == nil {
			t.Fatal("service not created")
		}
		if len(svcObj.cfg.Dependencies) != 1 || svcObj.cfg.Dependencies[0] != "Tcpip" {
			t.Fatalf("expected Dependencies=[Tcpip], got %v", svcObj.cfg.Dependencies)
		}
		if svcObj.recoveryNonCrashCall != 1 || !svcObj.recoveryNonCrashFlag {
			t.Fatalf("expected SetRecoveryActionsOnNonCrashFailures(true) called once, got calls=%d flag=%v",
				svcObj.recoveryNonCrashCall, svcObj.recoveryNonCrashFlag)
		}

		// Upgrade preserves custom dependencies while ensuring Tcpip is present without duplicates.
		svcObj.cfg.Dependencies = []string{"Dnscache"}
		if err := svcMgr.Install(context.Background(), ServiceInstallOptions{
			Profile:        loaded,
			ExecutablePath: srcExe,
			Username:       "svc-user",
			Password:       "SvcPass#2026",
		}); err != nil {
			t.Fatalf("upgrade Install failed: %v", err)
		}
		if len(svcObj.cfg.Dependencies) != 2 || svcObj.cfg.Dependencies[0] != "Dnscache" || svcObj.cfg.Dependencies[1] != "Tcpip" {
			t.Fatalf("expected Dependencies=[Dnscache Tcpip] on upgrade, got %v", svcObj.cfg.Dependencies)
		}
		if svcObj.recoveryNonCrashCall != 2 || !svcObj.recoveryNonCrashFlag {
			t.Fatalf("expected SetRecoveryActionsOnNonCrashFailures(true) called on upgrade, got calls=%d flag=%v",
				svcObj.recoveryNonCrashCall, svcObj.recoveryNonCrashFlag)
		}
	}

	// 2. Service log caches verified & locked parent dirs: zero per-line ACL calls after initial setup,
	//    re-locks on rotation or dir removal, and handles concurrent writers without races.
	{
		root := t.TempDir()
		logDir := filepath.Join(root, "EnterpriseVPN", "service", "logs")
		logPath := filepath.Join(logDir, "enterprise-vpn-client-cache.log")

		var (
			trustCalls    int
			ownerCalls    int
			restrictCalls int
			lockDirCalls  int
			lockFileCalls int
		)
		hooks := windowsServiceLogHooks{
			isElevatedFn: func() bool { return true },
			ensureTrustedDirFn: func(dir string, _ bool) error {
				trustCalls++
				return os.MkdirAll(dir, 0o700)
			},
			ensureAdminOwnerFn: func(string) error {
				ownerCalls++
				return nil
			},
			restrictRootDirFn: func(string) error {
				restrictCalls++
				return nil
			},
			lockPrivateDirFn: func(string) error {
				lockDirCalls++
				return nil
			},
			lockPrivateFileFn: func(string) error {
				lockFileCalls++
				return nil
			},
		}

		// First write locks EnterpriseVPN + service + logs + log file once.
		appendRotatedWindowsClientServiceLogWith(logPath, "line-0", 1<<20, hooks)
		if trustCalls != 1 || ownerCalls != 3 || restrictCalls != 1 || lockDirCalls != 2 || lockFileCalls != 1 {
			t.Fatalf("initial write counts mismatch: trust=%d owner=%d restrict=%d lockDir=%d lockFile=%d",
				trustCalls, ownerCalls, restrictCalls, lockDirCalls, lockFileCalls)
		}

		// Next 20 writes MUST perform ZERO dir/file ACL calls.
		for i := 1; i <= 20; i++ {
			appendRotatedWindowsClientServiceLogWith(logPath, "steady-line", 1<<20, hooks)
		}
		if trustCalls != 1 || ownerCalls != 3 || restrictCalls != 1 || lockDirCalls != 2 || lockFileCalls != 1 {
			t.Fatalf("steady writes must perform ZERO ACL calls, got trust=%d owner=%d restrict=%d lockDir=%d lockFile=%d",
				trustCalls, ownerCalls, restrictCalls, lockDirCalls, lockFileCalls)
		}

		// Rotation MUST re-verify/re-lock dirs and lock rotated/new file.
		appendRotatedWindowsClientServiceLogWith(logPath, "trigger-rotate", 64, hooks)
		if trustCalls != 2 || lockDirCalls != 4 || lockFileCalls < 2 {
			t.Fatalf("rotation must re-lock dirs and file, got trust=%d lockDir=%d lockFile=%d",
				trustCalls, lockDirCalls, lockFileCalls)
		}

		// Removing logDir MUST invalidate cache and re-create/re-lock on next write.
		if err := os.RemoveAll(logDir); err != nil {
			t.Fatal(err)
		}
		appendRotatedWindowsClientServiceLogWith(logPath, "after-dir-removed", 1<<20, hooks)
		if trustCalls != 3 || lockDirCalls != 6 {
			t.Fatalf("missing logDir must trigger re-lock, got trust=%d lockDir=%d", trustCalls, lockDirCalls)
		}

		// Concurrent appends across rotations must serialize cleanly via windowsClientServiceLogMu.
		done := make(chan struct{}, 4)
		for g := 0; g < 4; g++ {
			go func() {
				for j := 0; j < 15; j++ {
					appendRotatedWindowsClientServiceLogWith(logPath, strings.Repeat("Z", 40), 256, hooks)
				}
				done <- struct{}{}
			}()
		}
		for g := 0; g < 4; g++ {
			<-done
		}
		if _, err := os.Stat(logPath); err != nil {
			t.Fatalf("log file missing after concurrent writes: %v", err)
		}
	}
}
