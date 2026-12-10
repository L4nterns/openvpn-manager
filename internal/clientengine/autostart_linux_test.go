//go:build linux

package clientengine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxAutostartEnableStatusDisableAndZeroResidue(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "downloads")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcExe, loaded := makeBoundOverlayBinLinuxTest(t, srcDir)

	cfgDir := filepath.Join(tmp, ".config")
	if err := os.MkdirAll(cfgDir, 0o775); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(cfgDir, 0o775)

	mgr := &LinuxAutostartManager{
		UserConfigDir: cfgDir,
		TargetUID:     os.Geteuid(),
		TargetGID:     os.Getegid(),
	}

	st0, err := mgr.Status(ctx, loaded)
	if err != nil || st0.Enabled {
		t.Fatalf("expected initially disabled, got %+v err=%v", st0, err)
	}

	if err := mgr.Enable(ctx, AutostartEnableOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
	}); err != nil {
		t.Fatalf("LinuxAutostartManager.Enable failed: %v", err)
	}

	st1, err := mgr.Status(ctx, loaded)
	if err != nil || !st1.Enabled {
		t.Fatalf("expected enabled after Enable, got %+v err=%v", st1, err)
	}
	rawDesktop, err := os.ReadFile(st1.ConfigPath)
	if err != nil {
		t.Fatalf("read .desktop file: %v", err)
	}
	if !strings.Contains(string(rawDesktop), st1.TargetPath) || !strings.Contains(string(rawDesktop), "--autostart") {
		t.Fatalf("unexpected .desktop content:\n%s", string(rawDesktop))
	}
	binInfo, err := os.Stat(st1.TargetPath)
	if err != nil || binInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected staged autostart binary 0700, got info=%v err=%v", binInfo, err)
	}

	if err := os.WriteFile(filepath.Join(cfgDir, "autostart", ".ovpn-auto-desktop-999999-dead.tmp"), []byte("dead"), 0o600); err != nil {
		t.Fatal(err)
	}
	liveAutoDesk := filepath.Join(cfgDir, "autostart", fmt.Sprintf(".ovpn-auto-desktop-%d-live.tmp", os.Getpid()))
	if err := os.WriteFile(liveAutoDesk, []byte("live"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "enterprise-vpn", "bin", ".ovpn-auto-bin-999999-dead.tmp"), []byte("dead"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := mgr.Disable(ctx, loaded); err != nil {
		t.Fatalf("LinuxAutostartManager.Disable failed: %v", err)
	}
	st2, _ := mgr.Status(ctx, loaded)
	if st2.Enabled {
		t.Fatalf("expected disabled after Disable, got %+v", st2)
	}
	if _, err := os.Lstat(liveAutoDesk); err != nil {
		t.Fatalf("expected live-PID .ovpn-auto-desktop tmp preserved, err=%v", err)
	}
	_ = os.Remove(liveAutoDesk)
	for _, p := range []string{
		st1.ConfigPath,
		st1.TargetPath,
		filepath.Join(cfgDir, "autostart", ".ovpn-auto-desktop-999999-dead.tmp"),
		filepath.Join(cfgDir, "enterprise-vpn", "bin", ".ovpn-auto-bin-999999-dead.tmp"),
		filepath.Join(cfgDir, "enterprise-vpn", "bin"),
		filepath.Join(cfgDir, "enterprise-vpn"),
	} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed after Disable, err=%v", p, err)
		}
	}
}

func TestLinuxPureRootCleanupSkipsUserAutostartAndSweepsAllManagedTemps(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "downloads")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, loaded := makeBoundOverlayBinLinuxTest(t, srcDir)

	sysRoot := filepath.Join(tmp, "var-lib", "enterprise-vpn")
	sysEtc := filepath.Join(tmp, "etc", "enterprise-vpn")
	unitDir := filepath.Join(tmp, "etc", "systemd", "system")
	credDir := filepath.Join(sysEtc, "service")
	binDir := filepath.Join(sysRoot, "bin")
	rtDir := filepath.Join(sysRoot, "runtime", "0123456789abcdef")
	runDir := filepath.Join(sysRoot, "run")
	pidLessSess := filepath.Join(runDir, "ovpn-sess-freshcrash")
	vaultDir := filepath.Join(tmp, "root-cfg", "enterprise-vpn", "client")
	authTmpDir := filepath.Join(tmp, "tmp-auth")

	for _, d := range []string{unitDir, credDir, binDir, rtDir, pidLessSess, vaultDir, authTmpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svcMgr := &LinuxServiceManager{
		UnitDir:   unitDir,
		CredDir:   credDir,
		BinDir:    binDir,
		GetEUIDFn: func() int { return 0 },
		RunCmdFn:  func(_ context.Context, _ string, _ ...string) ([]byte, error) { return []byte("inactive"), nil },
	}
	unitFile := svcMgr.unitPath(loaded)
	managedBin := svcMgr.ManagedBinaryPath(loaded)
	credFile := filepath.Join(credDir, loaded.ProfileHash+".json")
	deadUnitTmp := filepath.Join(unitDir, ".ovpn-unit-999999-dead.tmp")
	deadBinBak := filepath.Join(binDir, ".ovpn-bin-bak-999999-dead.tmp")
	liveBinBak := filepath.Join(binDir, fmt.Sprintf(".ovpn-bin-bak-%d-live.tmp", os.Getpid()))
	deadBinTmp := filepath.Join(binDir, ".ovpn-bin-999999-dead.tmp")
	deadVaultTmp := filepath.Join(vaultDir, ".vault-999999-dead.tmp")
	deadAuthDir := filepath.Join(authTmpDir, "enterprisevpn-auth-999999-dead")
	liveAuthDir := filepath.Join(authTmpDir, fmt.Sprintf("enterprisevpn-auth-%d-live", os.Getpid()))

	for _, f := range []string{unitFile, managedBin, credFile, deadUnitTmp, deadBinBak, liveBinBak, deadBinTmp, deadVaultTmp, filepath.Join(rtDir, "openvpn")} {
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

	uid := os.Geteuid()
	gid := os.Getegid()
	envMgr := &LinuxEnvironmentManager{
		Runtime: &LinuxRuntime{
			GetEUIDFn:   func() int { return 0 },
			EnvLookupFn: func(string) string { return "" },
		},
		ServiceManager: svcMgr,
		AutostartManager: &LinuxAutostartManager{
			GetEUIDFn:   func() int { return 0 },
			EnvLookupFn: func(string) string { return "" },
		},
		SystemRootDir:  sysRoot,
		SystemEtcDir:   sysEtc,
		SessionTempDir: runDir,
		AuthTempDir:    authTmpDir,
		systemOwnerUID: &uid,
		systemOwnerGID: &gid,
	}

	res, err := envMgr.Cleanup(ctx, CleanupOptions{
		Profile:       loaded,
		Vault:         NewVaultStore(vaultDir),
		PurgeUserData: true,
	})
	if err != nil || !res.OK {
		t.Fatalf("pure-root Linux Cleanup MUST NOT abort on user autostart: res=%+v err=%v", res, err)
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
	for _, gone := range []string{unitFile, managedBin, credFile, deadUnitTmp, deadBinBak, deadBinTmp, deadVaultTmp, deadAuthDir, rtDir, pidLessSess, runDir, sysEtc, vaultDir} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed on pure-root Linux Cleanup, err=%v", gone, err)
		}
	}
	if _, err := os.Lstat(liveBinBak); err != nil {
		t.Fatalf("expected live-PID .ovpn-bin-bak preserved during concurrent upgrade, err=%v", err)
	}
	if _, err := os.Lstat(liveAuthDir); err != nil {
		t.Fatalf("expected live-PID enterprisevpn-auth dir preserved, err=%v", err)
	}
}

func TestLinuxCleanupRestoresResolvConfSweepsDNSTempsAndSnapArtifactsAndServerDetect(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "downloads")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, loaded := makeBoundOverlayBinLinuxTest(t, srcDir)

	sysRoot := filepath.Join(tmp, "var-lib", "enterprise-vpn")
	sysEtc := filepath.Join(tmp, "etc", "enterprise-vpn")
	unitDir := filepath.Join(tmp, "etc", "systemd", "system")
	runDir := filepath.Join(sysRoot, "run")
	fakeHome := filepath.Join(tmp, "home-alice")
	snapCommon := filepath.Join(fakeHome, "snap", "chromium", "common")
	vaultDir := filepath.Join(tmp, "vault", "enterprise-vpn", "client")

	for _, d := range []string{unitDir, runDir, snapCommon, vaultDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// 1. defaultHasServerService detects bin/enterprise-vpn-server, server systemd unit, OR server/config/server.ovpn,
	//    while ignoring preserved server/users.csv without server.ovpn.
	uid := os.Geteuid()
	gid := os.Getegid()
	svcMgr := &LinuxServiceManager{
		UnitDir:   unitDir,
		CredDir:   filepath.Join(sysEtc, "service"),
		BinDir:    filepath.Join(sysRoot, "bin"),
		GetEUIDFn: func() int { return 0 },
		RunCmdFn:  func(_ context.Context, _ string, _ ...string) ([]byte, error) { return []byte("inactive"), nil },
	}
	envMgr := &LinuxEnvironmentManager{
		Runtime: &LinuxRuntime{
			GetEUIDFn:   func() int { return 0 },
			EnvLookupFn: func(string) string { return "" },
		},
		ServiceManager: svcMgr,
		AutostartManager: &LinuxAutostartManager{
			GetEUIDFn:   func() int { return 0 },
			EnvLookupFn: func(string) string { return "" },
		},
		SystemRootDir:  sysRoot,
		SystemEtcDir:   sysEtc,
		SessionTempDir: runDir,
		AuthTempDir:    filepath.Join(tmp, "tmp-auth"),
		UserHomeDir:    fakeHome,
		systemOwnerUID: &uid,
		systemOwnerGID: &gid,
	}

	if envMgr.defaultHasServerService() {
		t.Fatal("expected defaultHasServerService=false with no server artifacts")
	}
	// Preserved users.csv only -> still false.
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
	// Server systemd unit -> true.
	serverUnit := filepath.Join(unitDir, "enterprise-vpn-server.service")
	if err := os.WriteFile(serverUnit, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !envMgr.defaultHasServerService() {
		t.Fatal("expected defaultHasServerService=true when server systemd unit exists")
	}
	_ = os.Remove(serverUnit)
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
	_ = os.RemoveAll(filepath.Join(sysRoot, "server"))

	// 2. Linux Cleanup restores /etc/resolv.conf from resolv.conf.orig and sweeps dead-PID .evpn-dns-*.tmp.
	fakeResolv := filepath.Join(tmp, "etc", "resolv.conf")
	if err := os.MkdirAll(filepath.Dir(fakeResolv), 0o755); err != nil {
		t.Fatal(err)
	}
	origResolvText := "nameserver 1.1.1.1\n"
	if err := os.WriteFile(fakeResolv, []byte(linuxManagedResolvHeader+"\nnameserver 10.8.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resolvBackup := filepath.Join(runDir, linuxResolvBackupFilename)
	if err := os.WriteFile(resolvBackup, []byte(origResolvText), 0o600); err != nil {
		t.Fatal(err)
	}
	deadDNSTmp := filepath.Join(runDir, ".evpn-dns-999999-dead.tmp")
	liveDNSTmp := filepath.Join(runDir, fmt.Sprintf(".evpn-dns-%d-live.tmp", os.Getpid()))
	for _, f := range []string{deadDNSTmp, liveDNSTmp} {
		if err := os.WriteFile(f, []byte("tmp"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	origEUID := linuxDNSGetEUIDFn
	origResolvPath := linuxResolvConfPath
	origRunDir := linuxDNSRunDir
	origProbe := linuxDNSProbeLockFn
	linuxDNSGetEUIDFn = func() int { return 0 }
	linuxResolvConfPath = fakeResolv
	linuxDNSRunDir = runDir
	linuxDNSProbeLockFn = func() (bool, TunnelLockHolder) { return false, TunnelLockHolder{} }
	t.Cleanup(func() {
		linuxDNSGetEUIDFn = origEUID
		linuxResolvConfPath = origResolvPath
		linuxDNSRunDir = origRunDir
		linuxDNSProbeLockFn = origProbe
	})

	// 3. Snap ~/snap/<pkg>/common/ dead-PID auth & console-browser sweep with symlink safety.
	deadSnapAuth := filepath.Join(snapCommon, "enterprisevpn-auth-999999-dead")
	liveSnapAuth := filepath.Join(snapCommon, fmt.Sprintf("enterprisevpn-auth-%d-live", os.Getpid()))
	deadSnapBrowser := filepath.Join(snapCommon, "enterprisevpn-console-browser-999999-dead")
	liveSnapBrowser := filepath.Join(snapCommon, fmt.Sprintf("enterprisevpn-console-browser-%d-live", os.Getpid()))
	victimDir := filepath.Join(tmp, "victim-outside")
	victimFile := filepath.Join(victimDir, "precious.txt")
	for _, d := range []string{deadSnapAuth, liveSnapAuth, filepath.Join(deadSnapBrowser, "Default"), liveSnapBrowser, victimDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(victimFile, []byte("KEEP"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deadSnapAuth, "launch.html"), []byte("<html></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deadSnapBrowser, "Default", "cache.dat"), []byte("cache"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Chromium SingletonLock symlink inside dead profile must be unlinked without touching victimFile!
	if err := os.Symlink(victimFile, filepath.Join(deadSnapBrowser, "SingletonLock")); err != nil {
		t.Fatal(err)
	}
	// Top-level symlinked auth dir & symlinked snap package must be rejected without touching victimDir!
	symAuth := filepath.Join(snapCommon, "enterprisevpn-auth-999999-symlink")
	if err := os.Symlink(victimDir, symAuth); err != nil {
		t.Fatal(err)
	}
	symPkg := filepath.Join(fakeHome, "snap", "evilpkg")
	if err := os.Symlink(victimDir, symPkg); err != nil {
		t.Fatal(err)
	}
	userBookmark := filepath.Join(snapCommon, "user-bookmarks.json")
	if err := os.WriteFile(userBookmark, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := envMgr.Cleanup(ctx, CleanupOptions{
		Profile:       loaded,
		Vault:         NewVaultStore(vaultDir),
		PurgeUserData: true,
	})
	if err != nil || !res.OK {
		t.Fatalf("Linux Cleanup failed: res=%+v err=%v", res, err)
	}

	gotResolv, err := os.ReadFile(fakeResolv)
	if err != nil || string(gotResolv) != origResolvText {
		t.Fatalf("expected /etc/resolv.conf restored to %q, got %q (err=%v)", origResolvText, string(gotResolv), err)
	}
	for _, gone := range []string{resolvBackup, deadDNSTmp, deadSnapAuth, deadSnapBrowser} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed on Linux Cleanup, err=%v", gone, err)
		}
	}
	for _, kept := range []string{liveDNSTmp, liveSnapAuth, liveSnapBrowser, userBookmark, victimFile} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected %s preserved on Linux Cleanup, err=%v", kept, err)
		}
	}
	// Once live DNS tmp is removed, a subsequent Cleanup prunes empty runDir completely.
	_ = os.Remove(liveDNSTmp)
	if _, err := envMgr.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: NewVaultStore(vaultDir), PurgeUserData: true}); err != nil {
		t.Fatalf("second Linux Cleanup failed: %v", err)
	}
	if _, err := os.Lstat(runDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty sysRunDir pruned after DNS/temp sweep, err=%v", err)
	}
}
