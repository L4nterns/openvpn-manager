//go:build darwin

package clientengine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ovpn-manager/internal/domain"
)

func TestDarwinAutostartEnableStatusDisableAndZeroResidue(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "downloads")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prof := makeTestProfile(t)
	exeBytes, err := domain.AppendOverlayToExecutable([]byte("MACHO-STUB-DATA"), prof)
	if err != nil {
		t.Fatal(err)
	}
	srcExe := filepath.Join(srcDir, "enterprise-vpn-client-mac")
	if err := os.WriteFile(srcExe, exeBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err := VerifyProfileFromPath(srcExe)
	if err != nil {
		t.Fatal(err)
	}

	fakeHome := filepath.Join(tmp, "home")
	if err := os.MkdirAll(filepath.Join(fakeHome, "Library"), 0o700); err != nil {
		t.Fatal(err)
	}

	plutilCalled := false
	mgr := &DarwinAutostartManager{
		UserHomeDir: fakeHome,
		TargetUID:   os.Geteuid(),
		TargetGID:   os.Getegid(),
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			if name == "/usr/bin/plutil" && len(args) >= 2 && args[0] == "-lint" {
				plutilCalled = true
				return []byte("OK"), 0, nil
			}
			return []byte("OK"), 0, nil
		},
	}

	st0, err := mgr.Status(ctx, *loaded)
	if err != nil || st0.Enabled {
		t.Fatalf("expected initially disabled, got %+v err=%v", st0, err)
	}

	if err := mgr.Enable(ctx, AutostartEnableOptions{
		Profile:        *loaded,
		ExecutablePath: srcExe,
	}); err != nil {
		t.Fatalf("DarwinAutostartManager.Enable failed: %v", err)
	}
	if !plutilCalled {
		t.Fatal("expected /usr/bin/plutil -lint called")
	}

	st1, err := mgr.Status(ctx, *loaded)
	if err != nil || !st1.Enabled {
		t.Fatalf("expected enabled after Enable, got %+v err=%v", st1, err)
	}
	rawPlist, err := os.ReadFile(st1.ConfigPath)
	if err != nil {
		t.Fatalf("read LaunchAgent plist: %v", err)
	}
	if !strings.Contains(string(rawPlist), st1.TargetPath) || !strings.Contains(string(rawPlist), "<string>--autostart</string>") || !strings.Contains(string(rawPlist), "<string>Aqua</string>") {
		t.Fatalf("unexpected LaunchAgent plist:\n%s", string(rawPlist))
	}
	binInfo, err := os.Stat(st1.TargetPath)
	if err != nil || binInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected staged autostart binary 0700, got info=%v err=%v", binInfo, err)
	}

	deadAgentTmp := filepath.Join(fakeHome, "Library", "LaunchAgents", ".ovpn-auto-plist-999999-dead.tmp")
	liveAgentTmp := filepath.Join(fakeHome, "Library", "LaunchAgents", fmt.Sprintf(".ovpn-auto-plist-%d-live.tmp", os.Getpid()))
	deadBinTmp := filepath.Join(fakeHome, "Library", "Application Support", "EnterpriseVPN", "bin", ".ovpn-auto-bin-999999-dead.tmp")
	for _, f := range []string{deadAgentTmp, liveAgentTmp, deadBinTmp} {
		if err := os.WriteFile(f, []byte("tmp"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := mgr.Disable(ctx, *loaded); err != nil {
		t.Fatalf("DarwinAutostartManager.Disable failed: %v", err)
	}
	st2, _ := mgr.Status(ctx, *loaded)
	if st2.Enabled {
		t.Fatalf("expected disabled after Disable, got %+v", st2)
	}
	if _, err := os.Lstat(liveAgentTmp); err != nil {
		t.Fatalf("expected live-PID .ovpn-auto-plist tmp preserved, err=%v", err)
	}
	_ = os.Remove(liveAgentTmp)
	for _, p := range []string{
		st1.ConfigPath,
		st1.TargetPath,
		deadAgentTmp,
		deadBinTmp,
		filepath.Join(fakeHome, "Library", "Application Support", "EnterpriseVPN", "bin"),
		filepath.Join(fakeHome, "Library", "Application Support", "EnterpriseVPN"),
	} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed after Disable, err=%v", p, err)
		}
	}
}

func TestDarwinPureRootCleanupSkipsUserAutostartAndSweepsOvpnAuthAndTemps(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	prof := makeTestProfile(t)
	loaded := LoadedProfile{
		Bound:       true,
		Profile:     prof,
		ProfileHash: ProfileHash(prof),
	}

	sysRoot := filepath.Join(tmp, "Library", "Application Support", "EnterpriseVPN")
	plistDir := filepath.Join(tmp, "Library", "LaunchDaemons")
	credDir := filepath.Join(sysRoot, "client-service")
	binDir := filepath.Join(sysRoot, "bin")
	rtDir := filepath.Join(sysRoot, "runtime", "0123456789abcdef")
	runDir := filepath.Join(sysRoot, "run")
	pidLessSess := filepath.Join(runDir, "ovpn-sess-freshcrash")
	vaultDir := filepath.Join(tmp, "root-cfg", "EnterpriseVPN", "client")
	authTmpDir := filepath.Join(tmp, "private-tmp-auth")

	for _, d := range []string{plistDir, credDir, binDir, rtDir, pidLessSess, vaultDir, authTmpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svcMgr := &DarwinServiceManager{
		PlistDir:  plistDir,
		CredDir:   credDir,
		BinDir:    binDir,
		GetEUIDFn: func() int { return 0 },
		RunCmdFn: func(_ context.Context, _ string, args ...string) ([]byte, int, error) {
			if len(args) > 0 && args[0] == "print" {
				return []byte("Could not find service"), 113, os.ErrNotExist
			}
			return []byte("OK"), 0, nil
		},
	}
	plistFile := svcMgr.plistPath(loaded)
	managedBin := svcMgr.ManagedBinaryPath(loaded)
	credFile := svcMgr.credPath(loaded)
	deadAuthTmp := filepath.Join(credDir, ".ovpn-auth-999999-dead.tmp")
	liveAuthTmp := filepath.Join(credDir, fmt.Sprintf(".ovpn-auth-%d-live.tmp", os.Getpid()))
	deadPlistTmp := filepath.Join(plistDir, ".ovpn-plist-999999-dead.tmp")
	deadBinBak := filepath.Join(binDir, ".ovpn-bin-bak-999999-dead.tmp")
	liveBinBak := filepath.Join(binDir, fmt.Sprintf(".ovpn-bin-bak-%d-live.tmp", os.Getpid()))
	deadVaultTmp := filepath.Join(vaultDir, ".vault-999999-dead.tmp")
	deadAuthDir := filepath.Join(authTmpDir, "enterprisevpn-auth-999999-dead")
	liveAuthDir := filepath.Join(authTmpDir, fmt.Sprintf("enterprisevpn-auth-%d-live", os.Getpid()))

	for _, f := range []string{plistFile, managedBin, credFile, deadAuthTmp, liveAuthTmp, deadPlistTmp, deadBinBak, liveBinBak, deadVaultTmp, filepath.Join(rtDir, "openvpn")} {
		if err := os.WriteFile(f, []byte("stub"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, ad := range []string{deadAuthDir, liveAuthDir} {
		if err := os.MkdirAll(ad, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ad, "launch.html"), []byte("<html></html>"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	origScutil := darwinScutilRunnerFn
	origDNSEUID := darwinDNSGetEUIDFn
	darwinScutilRunnerFn = func(string) (string, error) { return "", nil }
	darwinDNSGetEUIDFn = func() int { return 0 }
	t.Cleanup(func() {
		darwinScutilRunnerFn = origScutil
		darwinDNSGetEUIDFn = origDNSEUID
	})

	uid := os.Geteuid()
	gid := os.Getegid()
	envMgr := &DarwinEnvironmentManager{
		Runtime: &DarwinRuntime{
			GetEUIDFn:   func() int { return 0 },
			EnvLookupFn: func(string) string { return "" },
		},
		ServiceManager: svcMgr,
		AutostartManager: &DarwinAutostartManager{
			GetEUIDFn:   func() int { return 0 },
			EnvLookupFn: func(string) string { return "" },
		},
		SystemRootDir:   sysRoot,
		SessionTempDir:  runDir,
		AuthTempDir:     authTmpDir,
		ScutilListDNSFn: func(context.Context) (string, error) { return "", nil },
		systemOwnerUID:  &uid,
		systemOwnerGID:  &gid,
	}

	res, err := envMgr.Cleanup(ctx, CleanupOptions{
		Profile:       loaded,
		Vault:         NewVaultStore(vaultDir),
		PurgeUserData: true,
	})
	if err != nil || !res.OK {
		t.Fatalf("pure-root Darwin Cleanup MUST NOT abort on user autostart: res=%+v err=%v", res, err)
	}
	foundSkipStep := false
	for _, s := range res.Steps {
		if s == "当前为纯 root 会话，已跳过桌面用户级开机自启项清理" {
			foundSkipStep = true
			break
		}
	}
	if !foundSkipStep {
		t.Fatalf("expected pure-root autostart skip step, got steps=%v", res.Steps)
	}
	for _, gone := range []string{plistFile, managedBin, credFile, deadAuthTmp, deadPlistTmp, deadBinBak, deadVaultTmp, deadAuthDir, rtDir, pidLessSess, runDir, vaultDir} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed on pure-root Darwin Cleanup, err=%v", gone, err)
		}
	}
	if _, err := os.Lstat(liveAuthTmp); err != nil {
		t.Fatalf("expected live-PID .ovpn-auth tmp preserved, err=%v", err)
	}
	if _, err := os.Lstat(liveBinBak); err != nil {
		t.Fatalf("expected live-PID .ovpn-bin-bak preserved, err=%v", err)
	}
	if _, err := os.Lstat(liveAuthDir); err != nil {
		t.Fatalf("expected live-PID enterprisevpn-auth dir preserved, err=%v", err)
	}
}

func TestDarwinInspectDetectsStaleDynamicStoreDNSKeys(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	prof := makeTestProfile(t)
	loaded := LoadedProfile{
		Bound:       true,
		Profile:     prof,
		ProfileHash: ProfileHash(prof),
	}
	fakeHome := filepath.Join(tmp, "home")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}

	scutilOut := "  subKey [0] = State:/Network/Service/EnterpriseVPN-corp-hq/DNS\n"
	envMgr := &DarwinEnvironmentManager{
		Runtime: &DarwinRuntime{
			GetEUIDFn:   func() int { return 501 },
			EnvLookupFn: func(string) string { return "" },
		},
		ServiceManager: &DarwinServiceManager{
			PlistDir: filepath.Join(tmp, "empty-plists"),
			CredDir:  filepath.Join(tmp, "empty-creds"),
			BinDir:   filepath.Join(tmp, "empty-bin"),
		},
		AutostartManager: &DarwinAutostartManager{
			UserHomeDir: fakeHome,
			TargetUID:   os.Geteuid(),
			TargetGID:   os.Getegid(),
		},
		SystemRootDir:  filepath.Join(tmp, "nonexistent-sysroot"),
		UserCacheDir:   filepath.Join(tmp, "nonexistent-cache"),
		SessionTempDir: filepath.Join(tmp, "nonexistent-sess"),
		ScutilListDNSFn: func(context.Context) (string, error) {
			return scutilOut, nil
		},
	}
	vault := NewVaultStore(filepath.Join(tmp, "empty-vault"))

	fpStale := envMgr.Inspect(ctx, loaded, vault)
	if !fpStale.HasSystemFootprint || !fpStale.NeedsElevationForSystemCleanup {
		t.Fatalf("expected stale DynamicStore DNS key to require elevated cleanup, got %+v", fpStale)
	}

	scutilOut = ""
	fpClean := envMgr.Inspect(ctx, loaded, vault)
	if fpClean.HasSystemFootprint || fpClean.NeedsElevationForSystemCleanup {
		t.Fatalf("expected clean footprint with no DynamicStore DNS keys, got %+v", fpClean)
	}
}

func TestDarwinDefaultHasServerServiceChecksBinaryPlistAndServerOVPN(t *testing.T) {
	tmp := t.TempDir()
	sysRoot := filepath.Join(tmp, "Library", "Application Support", "EnterpriseVPN")
	plistDir := filepath.Join(tmp, "Library", "LaunchDaemons")
	if err := os.MkdirAll(plistDir, 0o700); err != nil {
		t.Fatal(err)
	}

	envMgr := &DarwinEnvironmentManager{
		ServiceManager: &DarwinServiceManager{
			PlistDir: plistDir,
		},
		SystemRootDir: sysRoot,
	}

	if envMgr.defaultHasServerService() {
		t.Fatal("expected defaultHasServerService=false with no server artifacts")
	}

	// Preserved server/users.csv alone MUST NOT trigger defaultHasServerService.
	usersCSV := filepath.Join(sysRoot, "server", "users.csv")
	if err := os.MkdirAll(filepath.Dir(usersCSV), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(usersCSV, []byte("u\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if envMgr.defaultHasServerService() {
		t.Fatal("preserved server/users.csv alone must NOT trigger defaultHasServerService")
	}

	// LaunchDaemon plist -> true.
	serverPlist := filepath.Join(plistDir, "com.enterprisevpn.server.plist")
	if err := os.WriteFile(serverPlist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !envMgr.defaultHasServerService() {
		t.Fatal("expected defaultHasServerService=true when com.enterprisevpn.server.plist exists")
	}
	_ = os.Remove(serverPlist)

	// server/config/server.ovpn -> true.
	serverOVPN := filepath.Join(sysRoot, "server", "config", "server.ovpn")
	if err := os.MkdirAll(filepath.Dir(serverOVPN), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serverOVPN, []byte("port 1194\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !envMgr.defaultHasServerService() {
		t.Fatal("expected defaultHasServerService=true when server/config/server.ovpn exists")
	}
	_ = os.Remove(serverOVPN)

	// bin/enterprise-vpn-server -> true.
	serverBin := filepath.Join(sysRoot, "bin", "enterprise-vpn-server")
	if err := os.MkdirAll(filepath.Dir(serverBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serverBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !envMgr.defaultHasServerService() {
		t.Fatal("expected defaultHasServerService=true when bin/enterprise-vpn-server exists")
	}
}
