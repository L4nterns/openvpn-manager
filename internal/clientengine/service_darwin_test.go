//go:build darwin

package clientengine

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
)

func TestDarwinRuntimeAndEnvironmentInspectCleanup(t *testing.T) {
	rt := NewDarwinRuntime()
	st := rt.Inspect()
	if st.OS != "darwin" {
		t.Fatalf("expected OS=darwin, got %q", st.OS)
	}
	if !st.DriverReady || !st.AdapterReady {
		t.Fatalf("expected DriverReady/AdapterReady on darwin/arm64 bundled runtime: %+v", st)
	}

	root := t.TempDir()
	plistDir := filepath.Join(root, "LaunchDaemons")
	credDir := filepath.Join(root, "client-service")
	binDir := filepath.Join(root, "bin")
	sysRoot := filepath.Join(root, "EnterpriseVPN")
	userCache := filepath.Join(root, "UserCache")
	_ = os.MkdirAll(filepath.Join(sysRoot, "runtime", "fp1234"), 0o755)
	_ = os.MkdirAll(filepath.Join(userCache, "runtime", "fp1234"), 0o700)
	_ = os.MkdirAll(plistDir, 0o755)

	loaded := false
	svcMgr := &DarwinServiceManager{
		PlistDir:  plistDir,
		CredDir:   credDir,
		BinDir:    binDir,
		GetEUIDFn: func() int { return 0 },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			if name == "/bin/launchctl" && len(args) >= 1 {
				switch args[0] {
				case "print":
					if !loaded {
						return []byte("Could not find service"), 113, os.ErrNotExist
					}
					return []byte("state = running\npid = 555\n"), 0, nil
				case "bootstrap", "kickstart":
					loaded = true
					return []byte(""), 0, nil
				case "bootout":
					loaded = false
					return []byte(""), 0, nil
				}
			}
			return []byte("OK"), 0, nil
		},
	}

	testUID, testGID := os.Geteuid(), os.Getegid()
	envMgr := &DarwinEnvironmentManager{
		Runtime: &DarwinRuntime{
			GetEUIDFn: func() int { return 0 },
			BundleFn:  rt.BundleFn,
		},
		ServiceManager:   svcMgr,
		AutostartManager: &DarwinAutostartManager{UserHomeDir: filepath.Join(root, "home"), TargetUID: testUID, TargetGID: testGID},
		SystemRootDir:    sysRoot,
		UserCacheDir:     userCache,
		SessionTempDir:   filepath.Join(root, "sess"),
		systemOwnerUID:   &testUID,
		systemOwnerGID:   &testGID,
	}

	prof := LoadedProfile{
		Bound:       true,
		ProfileHash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Profile: domain.ClientOverlayProfile{
			ProfileName: "CorpMac",
		},
	}
	vault := NewVaultStore(filepath.Join(root, "vault"))
	if err := vault.Save(prof.ProfileHash, VaultData{
		RememberPassword: true,
		Username:         "alice",
		Password:         "secret",
	}); err != nil {
		t.Fatalf("vault.Save failed: %v", err)
	}

	fp := envMgr.Inspect(context.Background(), prof, vault)
	if fp.AdapterStatus != EnvStatusSystem || fp.DriverStatus != EnvStatusSystem {
		t.Fatalf("expected system-native utun/network status: %+v", fp)
	}
	if !strings.HasPrefix(svcMgr.ServiceName(prof), "com.enterprisevpn.client-service.") {
		t.Fatalf("unexpected darwin daemon label: %q", svcMgr.ServiceName(prof))
	}
	if !strings.HasPrefix(envMgr.AutostartManager.EntryName(prof), "com.enterprisevpn.client.") || svcMgr.ServiceName(prof) == envMgr.AutostartManager.EntryName(prof) {
		t.Fatalf("darwin agent/daemon labels must be distinct: agent=%q daemon=%q", envMgr.AutostartManager.EntryName(prof), svcMgr.ServiceName(prof))
	}
	if !strings.HasPrefix(filepath.Base(svcMgr.ManagedBinaryPath(prof)), "enterprise-vpn-client-") {
		t.Fatalf("unexpected darwin managed binary path: %q", svcMgr.ManagedBinaryPath(prof))
	}
	if !fp.VaultHasData {
		t.Fatal("expected VaultHasData == true")
	}

	// Preserve shared runtime when co-located server binary exists.
	serverBin := filepath.Join(sysRoot, "bin", "enterprise-vpn-server")
	_ = os.MkdirAll(filepath.Dir(serverBin), 0o755)
	_ = os.WriteFile(serverBin, []byte("server-bin"), 0o755)
	res, err := envMgr.Cleanup(context.Background(), CleanupOptions{
		Profile:       prof,
		Vault:         vault,
		PurgeUserData: true,
	})
	if err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if !res.OK || !strings.Contains(res.DriverKeptReason, "服务端程序") {
		t.Fatalf("expected shared runtime preserved when server binary exists: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "runtime")); err != nil {
		t.Fatal("expected shared runtime directory preserved")
	}
	if _, err := os.Stat(userCache); !os.IsNotExist(err) {
		t.Fatal("expected user cache removed")
	}
	if res.Environment.VaultHasData {
		t.Fatal("expected vault purged")
	}

	// Preserved server/ data dir ONLY (without bin/enterprise-vpn-server) removes runtime/ while preserving server/.
	_ = os.Remove(serverBin)
	serverDataFile := filepath.Join(sysRoot, "server", "users.csv")
	_ = os.MkdirAll(filepath.Dir(serverDataFile), 0o700)
	_ = os.WriteFile(serverDataFile, []byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\n"), 0o600)
	res2, err := envMgr.Cleanup(context.Background(), CleanupOptions{
		Profile:       prof,
		Vault:         vault,
		PurgeUserData: true,
	})
	if err != nil {
		t.Fatalf("Cleanup with preserved server/ failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "runtime")); !os.IsNotExist(err) {
		t.Fatalf("expected runtime removed when only server/ data dir exists, err=%v", err)
	}
	if _, err := os.Stat(serverDataFile); err != nil {
		t.Fatalf("expected server/ data dir preserved: %v", err)
	}
	if res2.Environment.RuntimeFilesPresent || res2.Environment.HasSystemFootprint {
		t.Fatalf("expected clean client footprint after cleanup with preserved server/ dir, got %+v", res2.Environment)
	}
}

func TestDarwinMgmtPortOwnerRealLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	myPID := os.Getpid()
	if err := verifyMgmtPortListenerPID(port, myPID); err != nil {
		t.Fatalf("verifyMgmtPortListenerPID(self) failed: %v", err)
	}
	if err := verifyMgmtPortListenerPID(port, myPID+999999); err == nil {
		t.Fatal("expected hijack error when expectedPID does not own listener")
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			accepted <- c
		}
	}()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srvConn := <-accepted
	defer srvConn.Close()

	cliPort := cli.LocalAddr().(*net.TCPAddr).Port
	if err := verifyMgmtConnectionPeerPID(port, cliPort, myPID); err != nil {
		t.Fatalf("verifyMgmtConnectionPeerPID(self) failed: %v", err)
	}
}

func TestDarwinBootoutIdempotentTimeoutError(t *testing.T) {
	mgr := &DarwinServiceManager{
		bootoutTimeout:      20 * time.Millisecond,
		bootoutPollInterval: 5 * time.Millisecond,
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			if name == "/bin/launchctl" && len(args) > 0 && args[0] == "print" {
				// Simulate service stubbornly staying loaded past timeout.
				return []byte("state = terminating\n"), 0, nil
			}
			return []byte(""), 0, nil
		},
	}
	err := mgr.bootoutIdempotent(context.Background(), "com.enterprisevpn.client-service.demo", "/Library/LaunchDaemons/demo.plist")
	if err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("expected explicit timeout error from bootoutIdempotent, got %v", err)
	}
}

func TestDarwinServiceInstallUpgradeRollback(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	prof := makeTestProfile(t)
	v1Bytes, err := domain.AppendOverlayToExecutable([]byte("FAKE-DARWIN-BIN-V1"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, err := domain.AppendOverlayToExecutable([]byte("FAKE-DARWIN-BIN-V2-NEW"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v1Exe := filepath.Join(srcDir, "client-v1")
	v2Exe := filepath.Join(srcDir, "client-v2")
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

	plistDir := filepath.Join(tmp, "LaunchDaemons")
	credDir := filepath.Join(tmp, "EnterpriseVPN", "client-service")
	binDir := filepath.Join(tmp, "EnterpriseVPN", "bin")

	jobLoaded := false
	failNextKickstart := false
	var cmdCalls []string
	mgr := &DarwinServiceManager{
		PlistDir:            plistDir,
		CredDir:             credDir,
		BinDir:              binDir,
		GetEUIDFn:           func() int { return 0 },
		EnsureOpenVPNFn:     func(context.Context) error { return nil },
		VerifyRootDirFn:     func(dir string, mode fs.FileMode) error { return os.MkdirAll(dir, mode) },
		bootoutTimeout:      200 * time.Millisecond,
		bootoutPollInterval: 5 * time.Millisecond,
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			cmdCalls = append(cmdCalls, name+" "+strings.Join(args, " "))
			if name == "/usr/bin/plutil" {
				return []byte("OK"), 0, nil
			}
			if name == "/bin/launchctl" && len(args) > 0 {
				switch args[0] {
				case "print":
					if !jobLoaded {
						return []byte("Could not find service"), 113, errors.New("exit 113")
					}
					return []byte("state = running\npid = 777\n"), 0, nil
				case "bootout":
					jobLoaded = false
					return []byte(""), 0, nil
				case "bootstrap":
					jobLoaded = true
					return []byte(""), 0, nil
				case "kickstart":
					if failNextKickstart {
						failNextKickstart = false
						return []byte("kickstart failed"), 1, errors.New("exit 1")
					}
					jobLoaded = true
					return []byte(""), 0, nil
				}
			}
			return []byte("ok"), 0, nil
		},
	}

	// 1. Fresh install v1 -> loaded & running.
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "mac-v1",
		Password:       "PassV1#2026",
	}); err != nil {
		t.Fatalf("v1 Darwin Install failed: %v", err)
	}
	origPlistBytes, err := os.ReadFile(mgr.plistPath(*loaded))
	if err != nil {
		t.Fatal(err)
	}

	// 2. Upgrade to v2 fails on kickstart -> rollback boots out broken v2, restores v1 bin/creds/plist,
	//    and reloads + restarts the restored v1 service via bootstrap + kickstart -k!
	cmdCalls = nil
	failNextKickstart = true
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v2Exe,
		Username:       "mac-v2",
		Password:       "PassV2#2026",
	}); err == nil {
		t.Fatal("expected Darwin upgrade Install to fail when kickstart fails")
	}
	if !jobLoaded {
		t.Fatalf("expected restored v1 launchd job reloaded and running, calls:\n%s", strings.Join(cmdCalls, "\n"))
	}
	joined := strings.Join(cmdCalls, "\n")
	if strings.Count(joined, "/bin/launchctl bootstrap system ") < 2 || strings.Count(joined, "/bin/launchctl kickstart -k ") < 2 {
		t.Fatalf("expected rollback bootstrap+kickstart for restored running daemon, calls:\n%s", joined)
	}
	gotBin, err := os.ReadFile(mgr.ManagedBinaryPath(*loaded))
	if err != nil || string(gotBin) != string(v1Bytes) {
		t.Fatalf("expected v1 binary restored on Darwin upgrade rollback, err=%v", err)
	}
	gotCreds, err := mgr.readAuthCreds(*loaded)
	if err != nil || gotCreds.Username != "mac-v1" || gotCreds.Password != "PassV1#2026" {
		t.Fatalf("expected v1 creds restored on Darwin upgrade rollback, got %+v err=%v", gotCreds, err)
	}
	gotPlist, err := os.ReadFile(mgr.plistPath(*loaded))
	if err != nil || string(gotPlist) != string(origPlistBytes) {
		t.Fatalf("expected v1 plist restored on Darwin upgrade rollback, err=%v", err)
	}
}

func TestDarwinElevateScriptSUDOUIDCancelAndVaultOwnerIsolation(t *testing.T) {
	// 1. BuildDarwinClientElevateScript injects /usr/bin/env with SUDO_UID/SUDO_GID safely.
	script, err := BuildDarwinClientElevateScript(
		"/Applications/EnterpriseVPN/enterprise-vpn-client",
		[]string{"--wait-exit-pid", "4321"},
		"SUDO_UID=501",
		"SUDO_GID=20",
	)
	if err != nil {
		t.Fatalf("BuildDarwinClientElevateScript failed: %v", err)
	}
	for _, want := range []string{"/usr/bin/env", "SUDO_UID=501", "SUDO_GID=20", "enterprise-vpn-client", "--wait-exit-pid", "4321"} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected %q in AppleScript command: %s", want, script)
		}
	}
	if _, err := BuildDarwinClientElevateScript("/opt/client", nil, "BAD-KEY=1"); err == nil {
		t.Fatal("expected invalid env key to be rejected")
	}
	if _, err := BuildDarwinClientElevateScript("/opt/client", nil, "SUDO_UID=501\nrm -rf /"); err == nil {
		t.Fatal("expected control character in env pair to be rejected")
	}

	// 2. DarwinRuntime.ElevateSelf injects SUDO_UID/SUDO_GID into osascript and wraps ErrElevationCanceled.
	origConsoleFn := darwinConsoleUIDFn
	t.Cleanup(func() { darwinConsoleUIDFn = origConsoleFn })
	darwinConsoleUIDFn = func() (int, bool) { return 501, true }

	var capturedScript string
	rt := &DarwinRuntime{
		GetEUIDFn:   func() int { return 501 },
		GetEGIDFn:   func() int { return 20 },
		EnvLookupFn: func(string) string { return "" },
		RunElevateCmdFn: func(name string, args ...string) ([]byte, int, error) {
			if name == "/usr/bin/osascript" && len(args) >= 2 && args[0] == "-e" {
				capturedScript = args[1]
			}
			return []byte("execution error: User canceled. (-128)"), 1, errors.New("exit status 1")
		},
	}
	if _, statErr := os.Stat("/usr/bin/osascript"); statErr == nil {
		err := rt.ElevateSelf([]string{"--from-gui"})
		if !errors.Is(err, ErrElevationCanceled) {
			t.Fatalf("expected errors.Is(err, ErrElevationCanceled), got %v", err)
		}
		if !strings.Contains(capturedScript, "/usr/bin/env") || !strings.Contains(capturedScript, "SUDO_UID=501") || !strings.Contains(capturedScript, "SUDO_GID=20") {
			t.Fatalf("expected osascript to inject /usr/bin/env SUDO_UID=501 SUDO_GID=20, got: %s", capturedScript)
		}
	}

	// 3. ResolveDesktopVaultOwner(0, emptyEnv) MUST return nil (never leak root Vault to /dev/console user).
	if owner := ResolveDesktopVaultOwner(0, func(string) string { return "" }); owner != nil {
		t.Fatalf("expected nil DesktopVaultOwner for root without SUDO_UID/SUDO_USER even with active /dev/console, got %+v", owner)
	}
}

func TestDarwinCleanupStaleTunnelDNSActiveLockGuard(t *testing.T) {
	origEUID := darwinDNSGetEUIDFn
	origProbe := darwinDNSProbeLockFn
	origScutil := darwinScutilRunnerFn
	t.Cleanup(func() {
		darwinDNSGetEUIDFn = origEUID
		darwinDNSProbeLockFn = origProbe
		darwinScutilRunnerFn = origScutil
	})

	lockDir := t.TempDir()
	lock, err := AcquireTunnelLock(lockDir, TunnelLockHolder{Mode: TunnelModeService, ProfileHash: "abcd", PID: os.Getpid()})
	if err != nil {
		t.Fatalf("AcquireTunnelLock: %v", err)
	}

	var scutilCalls []string
	darwinDNSGetEUIDFn = func() int { return 0 }
	darwinDNSProbeLockFn = func() (bool, TunnelLockHolder) {
		return ProbeTunnelLock(lockDir)
	}
	darwinScutilRunnerFn = func(stdin string) (string, error) {
		scutilCalls = append(scutilCalls, stdin)
		if strings.HasPrefix(stdin, "list ") {
			return "  subKey [0] = State:/Network/Service/EnterpriseVPN-corp/DNS\n", nil
		}
		return "", nil
	}

	// While active lock is held, CleanupStaleTunnelDNS MUST NOT call scutil or wipe live DNS.
	CleanupStaleTunnelDNS()
	if len(scutilCalls) != 0 {
		t.Fatalf("expected CleanupStaleTunnelDNS to skip scutil while lock is active, calls=%v", scutilCalls)
	}

	// After lock is released, CleanupStaleTunnelDNS lists and removes stale keys.
	lock.Release()
	CleanupStaleTunnelDNS()
	if len(scutilCalls) != 2 || !strings.Contains(scutilCalls[1], "remove State:/Network/Service/EnterpriseVPN-corp/DNS") {
		t.Fatalf("expected stale DNS cleanup after lock release, calls=%v", scutilCalls)
	}
}

func TestDarwinServiceRotatedLoggingAndCredHashCheck(t *testing.T) {
	root := t.TempDir()
	credDir := filepath.Join(root, "EnterpriseVPN", "client-service")
	verifiedDirs := map[string]bool{}
	mgr := &DarwinServiceManager{
		CredDir: credDir,
		VerifyRootDirFn: func(dir string, mode fs.FileMode) error {
			verifiedDirs[dir] = true
			return os.MkdirAll(dir, mode)
		},
	}
	prof := LoadedProfile{
		Bound:       true,
		ProfileHash: "0123456789abcdef0123456789abcdef",
		Profile:     domain.ClientOverlayProfile{ProfileName: "CorpMac"},
	}

	logPath := mgr.ServiceLogPath(prof)
	if !strings.HasSuffix(logPath, filepath.Join("logs", "enterprise-vpn-client-corpmac.log")) {
		t.Fatalf("unexpected darwin ServiceLogPath: %q", logPath)
	}
	for i := 0; i < 12; i++ {
		mgr.appendRotatedServiceLog(logPath, strings.Repeat("D", 64), 256)
	}
	if !verifiedDirs[filepath.Dir(logPath)] {
		t.Fatalf("expected VerifyRootDirFn called for logDir %s", filepath.Dir(logPath))
	}
	info, err := os.Stat(logPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 active darwin service log, info=%v err=%v", info, err)
	}
	bakInfo, err := os.Stat(logPath + ".1")
	if err != nil || bakInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 rotated darwin .1 backup log, info=%v err=%v", bakInfo, err)
	}

	// Symlink at logPath must be ignored without touching victim file.
	victim := filepath.Join(root, "victim.log")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(logPath)
	if err := os.Symlink(victim, logPath); err != nil {
		t.Fatal(err)
	}
	mgr.appendRotatedServiceLog(logPath, "should-not-write", 256)
	if raw, err := os.ReadFile(victim); err != nil || string(raw) != "untouched" {
		t.Fatalf("symlink log target was modified: raw=%q err=%v", string(raw), err)
	}

	// readAuthCreds strictly rejects mismatched/empty ProfileHash.
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mgr.credPath(prof), []byte(`{"profile_hash":"","username":"u","password":"p"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.readAuthCreds(prof); err == nil {
		t.Fatal("expected readAuthCreds to reject empty profile_hash")
	}
}

func TestDarwinInspectMultiProfileCoexistenceNoPhantomResidue(t *testing.T) {
	root := t.TempDir()
	plistDir := filepath.Join(root, "LaunchDaemons")
	sysRoot := filepath.Join(root, "EnterpriseVPN")
	_ = os.MkdirAll(plistDir, 0o755)
	_ = os.MkdirAll(filepath.Join(sysRoot, "runtime", "fp1"), 0o755)
	_ = os.MkdirAll(filepath.Join(sysRoot, "bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(sysRoot, "run"), 0o700)
	_ = os.MkdirAll(filepath.Join(sysRoot, "client-service"), 0o700)

	// Coexisting second profile daemon plist + assets.
	_ = os.WriteFile(filepath.Join(plistDir, "com.enterprisevpn.client-service.other.plist"), []byte("<plist/>"), 0o644)
	_ = os.WriteFile(filepath.Join(sysRoot, "bin", "enterprise-vpn-client-other"), []byte("bin"), 0o755)
	_ = os.WriteFile(filepath.Join(sysRoot, "client-service", "other.auth"), []byte("{}"), 0o600)

	prof := LoadedProfile{
		Bound:       true,
		ProfileHash: "0123456789abcdef0123456789abcdef",
		Profile:     domain.ClientOverlayProfile{ProfileName: "RemovedProfile"},
	}
	testUID, testGID := os.Geteuid(), os.Getegid()
	envMgr := &DarwinEnvironmentManager{
		Runtime: &DarwinRuntime{GetEUIDFn: func() int { return 501 }},
		ServiceManager: &DarwinServiceManager{
			PlistDir:  plistDir,
			CredDir:   filepath.Join(sysRoot, "client-service"),
			BinDir:    filepath.Join(sysRoot, "bin"),
			GetEUIDFn: func() int { return 501 },
			RunCmdFn:  func(context.Context, string, ...string) ([]byte, int, error) { return nil, 113, os.ErrNotExist },
		},
		AutostartManager: &DarwinAutostartManager{UserHomeDir: filepath.Join(root, "home"), TargetUID: testUID, TargetGID: testGID},
		SystemRootDir:    sysRoot,
		UserCacheDir:     filepath.Join(root, "missing-cache"),
		SessionTempDir:   filepath.Join(root, "sess"),
	}
	fp := envMgr.Inspect(context.Background(), prof, NewVaultStore(filepath.Join(root, "vault")))
	if fp.RuntimeFilesPresent || fp.HasSystemFootprint || fp.NeedsElevationForSystemCleanup {
		t.Fatalf("expected zero phantom residue when another client profile coexists, got %+v", fp)
	}
}

func TestDarwinServiceStartRollbackStatusErrorsAndUpgradePreservesState(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	prof := makeTestProfile(t)
	v1Bytes, err := domain.AppendOverlayToExecutable([]byte("FAKE-DARWIN-V1"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, err := domain.AppendOverlayToExecutable([]byte("FAKE-DARWIN-V2"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v1Exe := filepath.Join(srcDir, "client-v1")
	v2Exe := filepath.Join(srcDir, "client-v2")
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

	plistDir := filepath.Join(tmp, "LaunchDaemons")
	credDir := filepath.Join(tmp, "EnterpriseVPN", "client-service")
	binDir := filepath.Join(tmp, "EnterpriseVPN", "bin")

	jobLoaded := false
	jobRunning := false
	failNextKickstart := false
	var printOverride func() ([]byte, int, error)
	var calls []string

	mgr := &DarwinServiceManager{
		PlistDir:            plistDir,
		CredDir:             credDir,
		BinDir:              binDir,
		GetEUIDFn:           func() int { return 0 },
		EnsureOpenVPNFn:     func(context.Context) error { return nil },
		VerifyRootDirFn:     func(dir string, mode fs.FileMode) error { return os.MkdirAll(dir, mode) },
		bootoutTimeout:      200 * time.Millisecond,
		bootoutPollInterval: 5 * time.Millisecond,
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if name == "/usr/bin/plutil" {
				return []byte("OK"), 0, nil
			}
			if name == "/bin/launchctl" && len(args) > 0 {
				switch args[0] {
				case "print":
					if printOverride != nil {
						return printOverride()
					}
					if !jobLoaded {
						return []byte("Could not find service"), 113, errors.New("exit 113")
					}
					if jobRunning {
						return []byte("state = running\npid = 888\n"), 0, nil
					}
					return []byte("state = waiting\n"), 0, nil
				case "bootout":
					jobLoaded = false
					jobRunning = false
					return []byte(""), 0, nil
				case "bootstrap":
					jobLoaded = true
					return []byte(""), 0, nil
				case "kickstart":
					if failNextKickstart {
						failNextKickstart = false
						return []byte("kickstart failed"), 1, errors.New("exit 1")
					}
					jobLoaded = true
					jobRunning = true
					return []byte(""), 0, nil
				}
			}
			return []byte("ok"), 0, nil
		},
	}

	// 1. Fresh install enables RunAtLoad=<true/> and starts the daemon.
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "u1",
		Password:       "Pass#1234",
	}); err != nil {
		t.Fatalf("fresh Install failed: %v", err)
	}
	freshPlist, err := os.ReadFile(mgr.plistPath(*loaded))
	if err != nil {
		t.Fatal(err)
	}
	if val, ok := ParseDarwinLaunchdRunAtLoad(string(freshPlist)); !ok || !val {
		t.Fatalf("expected RunAtLoad=true on fresh install, got val=%v ok=%v\n%s", val, ok, string(freshPlist))
	}

	// 2. Status propagates timeouts and unexpected launchctl errors instead of swallowing them.
	printOverride = func() ([]byte, int, error) {
		return []byte("timed out"), -1, context.DeadlineExceeded
	}
	st, err := mgr.Status(ctx, *loaded)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || st.State != domain.ServiceUnknown {
		t.Fatalf("expected timeout error and ServiceUnknown from Status, got state=%v err=%v", st.State, err)
	}

	printOverride = func() ([]byte, int, error) {
		return []byte("Operation not permitted"), 1, errors.New("exit status 1")
	}
	st, err = mgr.Status(ctx, *loaded)
	if err == nil || st.State != domain.ServiceUnknown {
		t.Fatalf("expected unexpected exit-1 error from Status, got state=%v err=%v", st.State, err)
	}

	printOverride = func() ([]byte, int, error) {
		return []byte("Could not find service"), 113, errors.New("exit status 113")
	}
	st, err = mgr.Status(ctx, *loaded)
	if err != nil || !st.Installed || st.State != domain.ServiceStopped {
		t.Fatalf("expected ServiceStopped with nil error on exit 113, got info=%+v err=%v", st, err)
	}
	printOverride = nil

	// 3. Start() rolls back launchctl bootstrap via bootoutIdempotent if kickstart -k fails.
	jobLoaded = false
	jobRunning = false
	calls = nil
	failNextKickstart = true
	if err := mgr.Start(ctx, *loaded); err == nil {
		t.Fatal("expected Start() to fail when kickstart fails")
	}
	if jobLoaded {
		t.Fatalf("expected Start() to bootout after kickstart failure so launchd cannot crash-loop, calls:\n%s", strings.Join(calls, "\n"))
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "/bin/launchctl bootstrap system ") || !strings.Contains(joined, "/bin/launchctl bootout system/") {
		t.Fatalf("expected bootstrap followed by rollback bootout in Start(), calls:\n%s", joined)
	}

	// 4. Upgrade when previously stopped with RunAtLoad=<false/> preserves RunAtLoad=<false/>
	//    and leaves the service stopped (no bootstrap / kickstart).
	disabledPlist, err := RenderDarwinClientLaunchdPlistWithAutoStart(mgr.ServiceName(*loaded), mgr.ManagedBinaryPath(*loaded), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mgr.plistPath(*loaded), []byte(disabledPlist), 0o644); err != nil {
		t.Fatal(err)
	}
	jobLoaded = false
	jobRunning = false
	calls = nil
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v2Exe,
		Username:       "u2",
		Password:       "Pass#5678",
	}); err != nil {
		t.Fatalf("stopped upgrade Install failed: %v", err)
	}
	upgradedPlist, err := os.ReadFile(mgr.plistPath(*loaded))
	if err != nil {
		t.Fatal(err)
	}
	if val, ok := ParseDarwinLaunchdRunAtLoad(string(upgradedPlist)); !ok || val {
		t.Fatalf("expected RunAtLoad=false preserved across upgrade, got val=%v ok=%v\n%s", val, ok, string(upgradedPlist))
	}
	if jobLoaded || jobRunning {
		t.Fatalf("expected stopped service to remain stopped after upgrade, calls:\n%s", strings.Join(calls, "\n"))
	}
	joined = strings.Join(calls, "\n")
	if strings.Contains(joined, "bootstrap") || strings.Contains(joined, "kickstart") {
		t.Fatalf("upgrade of stopped service must NOT bootstrap or kickstart, calls:\n%s", joined)
	}
	gotBin, err := os.ReadFile(mgr.ManagedBinaryPath(*loaded))
	if err != nil || string(gotBin) != string(v2Bytes) {
		t.Fatalf("expected v2 binary staged during stopped upgrade, err=%v", err)
	}

	// 5. Upgrade when running with RunAtLoad=<false/> preserves RunAtLoad=<false/> AND restarts via bootstrap+kickstart.
	jobLoaded = true
	jobRunning = true
	calls = nil
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "u1",
		Password:       "Pass#1234",
	}); err != nil {
		t.Fatalf("running upgrade Install failed: %v", err)
	}
	upgradedRunningPlist, err := os.ReadFile(mgr.plistPath(*loaded))
	if err != nil {
		t.Fatal(err)
	}
	if val, ok := ParseDarwinLaunchdRunAtLoad(string(upgradedRunningPlist)); !ok || val {
		t.Fatalf("expected RunAtLoad=false preserved during running upgrade, got val=%v ok=%v", val, ok)
	}
	if !jobRunning {
		t.Fatalf("expected running service to remain running after upgrade, calls:\n%s", strings.Join(calls, "\n"))
	}
}

func TestDarwinActiveTunnelLockProtectsDNSOnStopUninstallAndCleanup(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	lockDir := filepath.Join(root, "run")

	profA := LoadedProfile{
		Bound:       true,
		ProfileHash: "1111111122222222333333334444444455555555666666667777777788888888",
		Profile:     domain.ClientOverlayProfile{ProfileName: "corp-vpn"},
	}
	profB := LoadedProfile{
		Bound:       true,
		ProfileHash: "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffff0000000011111111",
		Profile:     domain.ClientOverlayProfile{ProfileName: "corp-vpn"},
	}
	slugA := ProfileDNSSlug(profA.Profile.ProfileName, profA.ProfileHash)
	slugB := ProfileDNSSlug(profB.Profile.ProfileName, profB.ProfileHash)
	if slugA == slugB || slugA != "corp-vpn-11111111" || slugB != "corp-vpn-aaaaaaaa" {
		t.Fatalf("expected distinct always-hashed DNS slugs, got slugA=%q slugB=%q", slugA, slugB)
	}

	origClear := clearPlatformTunnelDNSFn
	origDNSGetEUID := darwinDNSGetEUIDFn
	origDNSProbe := darwinDNSProbeLockFn
	origScutil := darwinScutilRunnerFn
	t.Cleanup(func() {
		clearPlatformTunnelDNSFn = origClear
		darwinDNSGetEUIDFn = origDNSGetEUID
		darwinDNSProbeLockFn = origDNSProbe
		darwinScutilRunnerFn = origScutil
	})

	var clearedSlugs []string
	var scutilCalls []string
	clearPlatformTunnelDNSFn = func(slug string) {
		clearedSlugs = append(clearedSlugs, slug)
	}
	darwinDNSGetEUIDFn = func() int { return 0 }
	darwinDNSProbeLockFn = func() (bool, TunnelLockHolder) {
		return ProbeTunnelLock(lockDir)
	}
	darwinScutilRunnerFn = func(stdin string) (string, error) {
		scutilCalls = append(scutilCalls, stdin)
		return "", nil
	}

	plistDir := filepath.Join(root, "LaunchDaemons")
	_ = os.MkdirAll(plistDir, 0o755)
	svcMgr := &DarwinServiceManager{
		PlistDir:       plistDir,
		CredDir:        filepath.Join(root, "EnterpriseVPN", "client-service"),
		BinDir:         filepath.Join(root, "EnterpriseVPN", "bin"),
		SessionTempDir: lockDir,
		GetEUIDFn:      func() int { return 0 },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			if name == "/bin/launchctl" && len(args) > 0 && args[0] == "print" {
				return []byte("Could not find service"), 113, errors.New("exit 113")
			}
			return []byte(""), 0, nil
		},
	}

	// 1. Acquire active tunnel lock for profA -> Stop & Uninstall of profA MUST NOT clear DNS!
	lockA, err := AcquireTunnelLock(lockDir, TunnelLockHolder{
		Mode:        TunnelModeDesktop,
		ProfileName: profA.Profile.ProfileName,
		ProfileHash: profA.ProfileHash,
		PID:         os.Getpid(),
	})
	if err != nil {
		t.Fatalf("AcquireTunnelLock(profA): %v", err)
	}

	if err := svcMgr.Stop(ctx, profA); err != nil {
		lockA.Release()
		t.Fatalf("Stop(profA): %v", err)
	}
	if err := svcMgr.Uninstall(ctx, profA); err != nil {
		lockA.Release()
		t.Fatalf("Uninstall(profA): %v", err)
	}
	if len(clearedSlugs) != 0 {
		lockA.Release()
		t.Fatalf("expected DNS clear skipped while same-profile tunnel lock is active, cleared=%v", clearedSlugs)
	}

	// 2. While profA holds the tunnel lock, Cleanup for profA (with coexisting other LaunchDaemon)
	//    MUST ALSO skip clearing profA's live scutil DNS!
	_ = os.WriteFile(filepath.Join(plistDir, "com.enterprisevpn.client-service.other.plist"), []byte("<plist/>"), 0o644)
	testUID, testGID := os.Geteuid(), os.Getegid()
	envMgr := &DarwinEnvironmentManager{
		Runtime:          &DarwinRuntime{GetEUIDFn: func() int { return 0 }},
		ServiceManager:   svcMgr,
		AutostartManager: &DarwinAutostartManager{UserHomeDir: filepath.Join(root, "home"), TargetUID: testUID, TargetGID: testGID},
		SystemRootDir:    filepath.Join(root, "EnterpriseVPN"),
		UserCacheDir:     filepath.Join(root, "cache"),
		SessionTempDir:   lockDir,
		systemOwnerUID:   &testUID,
		systemOwnerGID:   &testGID,
	}
	if _, err := envMgr.Cleanup(ctx, CleanupOptions{
		Profile: profA,
		Vault:   NewVaultStore(filepath.Join(root, "vault")),
	}); err != nil {
		lockA.Release()
		t.Fatalf("Cleanup(profA): %v", err)
	}
	if len(clearedSlugs) != 0 || len(scutilCalls) != 0 {
		lockA.Release()
		t.Fatalf("expected Cleanup to skip wiping live DNS while same-profile lock held, cleared=%v scutil=%v", clearedSlugs, scutilCalls)
	}

	// 3. While profA holds the tunnel lock, stopping profB (different ProfileHash, same ProfileName)
	//    safely clears ONLY profB's hashed DNS slug without touching profA's DNS!
	if err := svcMgr.Stop(ctx, profB); err != nil {
		lockA.Release()
		t.Fatalf("Stop(profB): %v", err)
	}
	if len(clearedSlugs) != 1 || clearedSlugs[0] != slugB {
		lockA.Release()
		t.Fatalf("expected Stop(profB) to clear only %q, got %v", slugB, clearedSlugs)
	}

	// 4. After profA releases its lock, Stop(profA) clears profA's hashed DNS slug.
	lockA.Release()
	clearedSlugs = nil
	if err := svcMgr.Stop(ctx, profA); err != nil {
		t.Fatalf("Stop(profA) after lock release: %v", err)
	}
	if len(clearedSlugs) != 1 || clearedSlugs[0] != slugA {
		t.Fatalf("expected Stop(profA) after lock release to clear %q, got %v", slugA, clearedSlugs)
	}
}
