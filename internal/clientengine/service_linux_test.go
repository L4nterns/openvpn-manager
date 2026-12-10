//go:build linux

package clientengine

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"ovpn-manager/internal/domain"
)

func TestRenderSystemdUnitEscaping(t *testing.T) {
	unit := RenderSystemdUnit(`/opt/My Apps/100% $HOME/${VAR} "VPN"\enterprise-vpn-client`, "Corp %HQ\nEvil=1")
	if !strings.Contains(unit, `ExecStart="/opt/My Apps/100%% $$HOME/$${VAR} \"VPN\"\\enterprise-vpn-client" service run`) {
		t.Fatalf("unexpected ExecStart escaping:\n%s", unit)
	}
	if !strings.Contains(unit, `Description=Enterprise VPN Client (Corp %%HQ Evil=1)`) {
		t.Fatalf("unexpected Description sanitization:\n%s", unit)
	}
}

func makeBoundOverlayBinLinuxTest(t *testing.T, dir string) (string, LoadedProfile) {
	t.Helper()
	prof := makeTestProfile(t)
	exeBytes, err := domain.AppendOverlayToExecutable([]byte("\x7fELF-FAKE-PAYLOAD"), prof)
	if err != nil {
		t.Fatalf("AppendOverlayToExecutable: %v", err)
	}
	srcExe := filepath.Join(dir, "enterprise-vpn-client-download")
	if err := os.WriteFile(srcExe, exeBytes, 0o755); err != nil {
		t.Fatalf("write fake elf: %v", err)
	}
	loaded, err := VerifyProfileFromPath(srcExe)
	if err != nil {
		t.Fatalf("VerifyProfileFromPath: %v", err)
	}
	return srcExe, *loaded
}

func TestLinuxServiceInstallSelfCopyVerifyAndUninstall(t *testing.T) {
	tmp := t.TempDir()
	userDownloads := filepath.Join(tmp, "home-alice-downloads")
	if err := os.MkdirAll(userDownloads, 0o755); err != nil {
		t.Fatal(err)
	}
	srcExe, loaded := makeBoundOverlayBinLinuxTest(t, userDownloads)

	unitDir := filepath.Join(tmp, "systemd")
	credDir := filepath.Join(tmp, "etc-service")
	binDir := filepath.Join(tmp, "var-lib-bin")

	var systemctlCalls []string
	mgr := &LinuxServiceManager{
		UnitDir:         unitDir,
		CredDir:         credDir,
		BinDir:          binDir,
		GetEUIDFn:       func() int { return 0 },
		EnsureOpenVPNFn: func(context.Context) error { return nil },
		VerifyRootDirFn: func(dir string, mode fs.FileMode) error {
			return os.MkdirAll(dir, mode)
		},
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			systemctlCalls = append(systemctlCalls, name+" "+strings.Join(args, " "))
			return []byte("active"), nil
		},
	}

	if err := mgr.Install(context.Background(), ServiceInstallOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
		Username:       "svc-linux",
		Password:       "SecretPass#2026",
	}); err != nil {
		t.Fatalf("Linux Install failed: %v", err)
	}

	managedExe := mgr.ManagedBinaryPath(loaded)
	info, err := os.Stat(managedExe)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("expected staged binary 0755 at %s, info=%v err=%v", managedExe, info, err)
	}
	verified, err := VerifyProfileFromPath(managedExe)
	if err != nil || verified.ProfileHash != loaded.ProfileHash || verified.Source != domain.ProfileSourceOverlay {
		t.Fatalf("staged Linux binary overlay check failed: loaded=%+v err=%v", verified, err)
	}

	unitBytes, err := os.ReadFile(mgr.unitPath(loaded))
	if err != nil {
		t.Fatalf("read rendered unit: %v", err)
	}
	unitText := string(unitBytes)
	if !strings.Contains(unitText, `ExecStart="`+managedExe+`" service run`) {
		t.Fatalf("systemd ExecStart must point to managed copy %q:\n%s", managedExe, unitText)
	}
	if strings.Contains(unitText, srcExe) {
		t.Fatalf("systemd ExecStart must NOT point to user download binary %q:\n%s", srcExe, unitText)
	}

	// Uninstall removes unit, creds AND managed binary copy.
	if err := mgr.Uninstall(context.Background(), loaded); err != nil {
		t.Fatalf("Linux Uninstall failed: %v", err)
	}
	for _, p := range []string{mgr.unitPath(loaded), filepath.Join(credDir, loaded.ProfileHash+".json"), managedExe} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed after Uninstall, err=%v", p, err)
		}
	}
	_ = systemctlCalls
}

func TestLinuxRootSecureDirAndVaultXDGAndSymlinkHardening(t *testing.T) {
	// 1. ensureLinuxRootSecureDir MUST reject world-writable /tmp (or t.TempDir under /tmp).
	if err := ensureLinuxRootSecureDir(filepath.Join(t.TempDir(), "bin"), 0o755); !errors.Is(err, ErrUnsafeRuntimePath) {
		t.Fatalf("expected ErrUnsafeRuntimePath for /tmp subdir, got %v", err)
	}

	// 2. DefaultVaultDir uses lowercase enterprise-vpn/client under XDG_CONFIG_HOME.
	gotDir := resolveDefaultVaultDir(1000, func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return "/home/alice/.config"
		}
		return ""
	})
	if gotDir != "/home/alice/.config/enterprise-vpn/client" {
		t.Fatalf("expected lowercase XDG vault path, got %q", gotDir)
	}

	// 3. VaultStore rejects symlink target file.
	tmp := t.TempDir()
	vaultDir := filepath.Join(tmp, "vault")
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hash := "0123456789abcdef0123456789abcdef"
	decoy := filepath.Join(tmp, "decoy.json")
	_ = os.WriteFile(decoy, []byte("{}"), 0o600)
	if err := os.Symlink(decoy, filepath.Join(vaultDir, hash+".json")); err != nil {
		t.Fatal(err)
	}
	store := NewVaultStore(vaultDir)
	if _, err := store.Load(hash); !errors.Is(err, ErrVaultUnsafePath) {
		t.Fatalf("expected ErrVaultUnsafePath on symlink vault Load, got %v", err)
	}
	if err := store.Save(hash, VaultData{Username: "alice"}); !errors.Is(err, ErrVaultUnsafePath) {
		t.Fatalf("expected ErrVaultUnsafePath on symlink vault Save, got %v", err)
	}
}

func TestLinuxEnvironmentInspectAndCleanup(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	_ = os.MkdirAll(srcDir, 0o755)
	_, loaded := makeBoundOverlayBinLinuxTest(t, srcDir)

	sysRoot := filepath.Join(tmp, "var-lib-enterprise-vpn")
	sysEtc := filepath.Join(tmp, "etc-enterprise-vpn")
	unitDir := filepath.Join(tmp, "systemd")
	userCache := filepath.Join(tmp, "user-cache")
	vaultDir := filepath.Join(tmp, "vault")
	_ = os.MkdirAll(filepath.Join(sysRoot, "runtime", "abcd"), 0o755)
	_ = os.MkdirAll(filepath.Join(userCache, "runtime", "abcd"), 0o755)

	vault := NewVaultStore(vaultDir)
	_ = vault.Save(loaded.ProfileHash, VaultData{Username: "bob"})

	euid := 1000
	rt := &LinuxRuntime{
		GetEUIDFn: func() int { return euid },
		LookPathFn: func(name string) (string, error) {
			if name == "pkexec" {
				return "/usr/bin/pkexec", nil
			}
			return "", errors.New("not found")
		},
	}
	svcMgr := &LinuxServiceManager{
		UnitDir:   unitDir,
		CredDir:   filepath.Join(sysEtc, "service"),
		BinDir:    filepath.Join(sysRoot, "bin"),
		GetEUIDFn: func() int { return euid },
		RunCmdFn:  func(context.Context, string, ...string) ([]byte, error) { return []byte("inactive"), nil },
	}
	testUID, testGID := os.Geteuid(), os.Getegid()
	envMgr := &LinuxEnvironmentManager{
		Runtime:          rt,
		ServiceManager:   svcMgr,
		AutostartManager: &LinuxAutostartManager{UserConfigDir: filepath.Join(tmp, "xdg-cfg"), TargetUID: testUID, TargetGID: testGID},
		SystemRootDir:    sysRoot,
		SystemEtcDir:     sysEtc,
		UserCacheDir:     userCache,
		SessionTempDir:   filepath.Join(tmp, "sessions"),
		systemOwnerUID:   &testUID,
		systemOwnerGID:   &testGID,
	}

	fp := envMgr.Inspect(ctx, loaded, vault)
	if !strings.Contains(fp.AdapterSummary, "内核原生 tun") || !strings.Contains(fp.DriverSummary, "内核原生模块") {
		t.Fatalf("unexpected Linux native summaries: adapter=%q driver=%q", fp.AdapterSummary, fp.DriverSummary)
	}
	if !fp.NeedsElevationForSystemCleanup {
		t.Fatalf("expected elevation required when client-only root runtime exists and euid=1000")
	}
	if _, err := envMgr.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: vault}); !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired, got %v", err)
	}

	// Root cleanup preserves /var/lib/enterprise-vpn/runtime when bin/enterprise-vpn-server exists, cleans user cache and vault.
	serverBin := filepath.Join(sysRoot, "bin", "enterprise-vpn-server")
	_ = os.MkdirAll(filepath.Dir(serverBin), 0o755)
	_ = os.WriteFile(serverBin, []byte("server-bin"), 0o755)
	euid = 0
	res, err := envMgr.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: vault, PurgeUserData: true})
	if err != nil {
		t.Fatalf("root cleanup failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "runtime")); err != nil {
		t.Fatalf("expected shared root runtime preserved when server binary exists")
	}
	if _, err := os.Stat(filepath.Join(userCache, "runtime")); !os.IsNotExist(err) {
		t.Fatalf("expected user cache runtime removed")
	}
	if res.Environment.VaultHasData {
		t.Fatalf("expected vault cleared on purge")
	}
	if res.FinalNotice != FinalCleanupNotice {
		t.Fatalf("unexpected final notice: %q", res.FinalNotice)
	}

	// Preserved server/ data dir ONLY (without bin/enterprise-vpn-server) must NOT block removing runtime/,
	// while server/ data dir itself stays intact via RemoveDirIfEmpty.
	_ = os.Remove(serverBin)
	serverDataFile := filepath.Join(sysRoot, "server", "users.csv")
	_ = os.MkdirAll(filepath.Dir(serverDataFile), 0o755)
	_ = os.WriteFile(serverDataFile, []byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\n"), 0o600)
	res2, err := envMgr.Cleanup(ctx, CleanupOptions{Profile: loaded, Vault: vault, PurgeUserData: true})
	if err != nil {
		t.Fatalf("root cleanup with preserved server/ dir failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "runtime")); !os.IsNotExist(err) {
		t.Fatalf("expected runtime removed when only preserved server/ dir exists, err=%v", err)
	}
	if _, err := os.Stat(serverDataFile); err != nil {
		t.Fatalf("expected preserved server/ data dir intact: %v", err)
	}
	if res2.Environment.RuntimeFilesPresent || res2.Environment.HasSystemFootprint {
		t.Fatalf("expected clean client footprint after cleanup with preserved server/ dir, got %+v", res2.Environment)
	}
}

func TestLinuxVaultPerm0644AndSymlinkDeleteBlocked(t *testing.T) {
	tmp := t.TempDir()
	vaultDir := filepath.Join(tmp, "vault")
	store := NewVaultStore(vaultDir)
	hash := "0123456789abcdef0123456789abcdef"

	if err := store.Save(hash, VaultData{
		RememberPassword: true,
		Username:         "alice",
		Password:         "Secret!2026",
	}); err != nil {
		t.Fatal(err)
	}
	vaultFile := filepath.Join(vaultDir, hash+".json")

	// Group/world-readable 0644 plaintext vault must be rejected by Load.
	if err := os.Chmod(vaultFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(hash); !errors.Is(err, ErrVaultUnsafePath) {
		t.Fatalf("expected ErrVaultUnsafePath for 0644 vault file, got %v", err)
	}
	if err := os.Chmod(vaultFile, 0o600); err != nil {
		t.Fatal(err)
	}

	// ClearSavedVault(credentialsOnly=true) must abort on ErrVaultUnsafePath without deleting target.
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(vaultFile)
	if err := os.Symlink(victim, vaultFile); err != nil {
		t.Fatal(err)
	}
	prof := LoadedProfile{Bound: true, ProfileHash: hash}
	if err := ClearSavedVault(store, prof, true); !errors.Is(err, ErrVaultUnsafePath) {
		t.Fatalf("ClearSavedVault must abort on symlink vault, got %v", err)
	}
	if err := store.Delete(hash); !errors.Is(err, ErrVaultUnsafePath) {
		t.Fatalf("VaultStore.Delete must reject symlink leaf, got %v", err)
	}
	if raw, err := os.ReadFile(victim); err != nil || string(raw) != "keep-me" {
		t.Fatalf("victim file was touched: err=%v raw=%q", err, string(raw))
	}

	// Symlinked cache dir must not allow safeRemoveUnixSubtreeAnchored to delete victim dir.
	victimDir := filepath.Join(tmp, "victim-dir")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victimNested := filepath.Join(victimDir, "keep.txt")
	if err := os.WriteFile(victimNested, []byte("intact"), 0o600); err != nil {
		t.Fatal(err)
	}
	cacheParent := filepath.Join(tmp, "cache")
	if err := os.MkdirAll(cacheParent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(cacheParent, "runtime")); err != nil {
		t.Fatal(err)
	}
	if err := safeRemoveUnixSubtreeAnchored(filepath.Join(cacheParent, "runtime"), os.Geteuid(), os.Getegid()); !errors.Is(err, ErrUnsafeRuntimePath) {
		t.Fatalf("expected ErrUnsafeRuntimePath on symlinked runtime dir, got %v", err)
	}
	if raw, err := os.ReadFile(victimNested); err != nil || string(raw) != "intact" {
		t.Fatalf("victim dir content was affected: err=%v raw=%q", err, string(raw))
	}
}

func TestLinuxRootRunAsDesktopUserFSBlocksPrivilegeEscalation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (euid == 0) to verify setfsuid/setfsgid drop")
	}
	// Find a non-root user on the host (e.g. uid 1000 or nobody).
	nonRootUID := 65534
	nonRootGID := 65534
	ownerHome, err := os.MkdirTemp("", "ovpn-fsuid-user-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(ownerHome)
	if err := os.Chown(ownerHome, nonRootUID, nonRootGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ownerHome, 0o700); err != nil {
		t.Fatal(err)
	}
	owner := &DesktopVaultOwner{
		Username: "nobody",
		UID:      nonRootUID,
		GID:      nonRootGID,
		HomeDir:  ownerHome,
	}

	// Create a root-only directory outside user control.
	rootSecretDir := filepath.Join(t.TempDir(), "root-only")
	if err := os.MkdirAll(rootSecretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootSecretFile := filepath.Join(rootSecretDir, "secret.conf")
	if err := os.WriteFile(rootSecretFile, []byte("root-only-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Under RunAsDesktopUserFS(nobody), attempting to open/delete/write inside rootSecretDir MUST fail with EACCES/EPERM.
	err = RunAsDesktopUserFS(owner, func() error {
		if _, rerr := os.ReadFile(rootSecretFile); rerr == nil {
			return errors.New("unexpectedly read root-only file while dropped to non-root fsuid")
		}
		if rmErr := os.Remove(rootSecretFile); rmErr == nil {
			return errors.New("unexpectedly removed root-only file while dropped to non-root fsuid")
		}
		// Creating a file in owner.HomeDir succeeds and is owned by nonRootUID:nonRootGID natively.
		fPath := filepath.Join(owner.HomeDir, "owned.txt")
		if werr := os.WriteFile(fPath, []byte("ok"), 0o600); werr != nil {
			return werr
		}
		info, serr := os.Stat(fPath)
		if serr != nil {
			return serr
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != nonRootUID || int(st.Gid) != nonRootGID {
			return errors.New("file created under RunAsDesktopUserFS did not inherit dropped uid/gid")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunAsDesktopUserFS security check failed: %v", err)
	}
	// Verify root credentials were restored after RunAsDesktopUserFS returned.
	if _, err := os.ReadFile(rootSecretFile); err != nil {
		t.Fatalf("root fsuid not restored after RunAsDesktopUserFS: %v", err)
	}
}

func TestLinuxServiceInstallUpgradeRollbackAndFreshRollback(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prof := makeTestProfile(t)
	v1Bytes, err := domain.AppendOverlayToExecutable([]byte("\x7fELF-FAKE-V1"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, err := domain.AppendOverlayToExecutable([]byte("\x7fELF-FAKE-V2-NEW"), prof)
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

	unitDir := filepath.Join(tmp, "systemd")
	credDir := filepath.Join(tmp, "etc", "enterprise-vpn", "service")
	binDir := filepath.Join(tmp, "var", "lib", "enterprise-vpn", "bin")

	var calls []string
	failFirstRestart := false
	mgr := &LinuxServiceManager{
		UnitDir:         unitDir,
		CredDir:         credDir,
		BinDir:          binDir,
		GetEUIDFn:       func() int { return 0 },
		EnsureOpenVPNFn: func(context.Context) error { return nil },
		VerifyRootDirFn: func(dir string, mode fs.FileMode) error { return os.MkdirAll(dir, mode) },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmdLine := name + " " + strings.Join(args, " ")
			calls = append(calls, cmdLine)
			if len(args) > 0 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			if len(args) > 0 && args[0] == "restart" && failFirstRestart {
				failFirstRestart = false
				return []byte("simulated restart failure"), errors.New("exit status 1")
			}
			return []byte("ok"), nil
		},
	}

	// 1. Fresh install succeeds with v1.
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "linux-v1",
		Password:       "PassV1#2026",
	}); err != nil {
		t.Fatalf("v1 Install failed: %v", err)
	}
	origUnitBytes, err := os.ReadFile(mgr.unitPath(*loaded))
	if err != nil {
		t.Fatal(err)
	}

	// 2. Upgrade with v2 fails on systemctl restart -> MUST NOT disable --now, MUST restore v1 bin/creds/unit,
	//    run daemon-reload, and restart the previously-running v1 service!
	calls = nil
	failFirstRestart = true
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v2Exe,
		Username:       "linux-v2",
		Password:       "PassV2#2026",
	}); err == nil {
		t.Fatal("expected upgrade Install to fail when systemctl restart fails")
	}

	joinedCalls := strings.Join(calls, "\n")
	if strings.Contains(joinedCalls, "disable --now") {
		t.Fatalf("upgrade rollback MUST NOT call systemctl disable --now:\n%s", joinedCalls)
	}
	if strings.Count(joinedCalls, "systemctl restart ") < 2 {
		t.Fatalf("expected rollback to restart restored running service:\n%s", joinedCalls)
	}
	if strings.Count(joinedCalls, "systemctl daemon-reload") < 2 {
		t.Fatalf("expected rollback to run systemctl daemon-reload:\n%s", joinedCalls)
	}
	gotBin, err := os.ReadFile(mgr.ManagedBinaryPath(*loaded))
	if err != nil || string(gotBin) != string(v1Bytes) {
		t.Fatalf("expected v1 binary restored on Linux upgrade rollback, err=%v", err)
	}
	gotCreds, err := readUnixServiceCreds(credDir, loaded.ProfileHash)
	if err != nil || gotCreds.Username != "linux-v1" || gotCreds.Password != "PassV1#2026" {
		t.Fatalf("expected v1 creds restored on Linux upgrade rollback, got %+v err=%v", gotCreds, err)
	}
	gotUnit, err := os.ReadFile(mgr.unitPath(*loaded))
	if err != nil || string(gotUnit) != string(origUnitBytes) {
		t.Fatalf("expected v1 unit restored on Linux upgrade rollback, err=%v", err)
	}

	// 3. Fresh install failure on a clean directory DOES call disable --now and removes newly created artifacts.
	freshUnitDir := filepath.Join(tmp, "fresh-systemd")
	freshCredDir := filepath.Join(tmp, "fresh-etc", "enterprise-vpn", "service")
	freshBinDir := filepath.Join(tmp, "fresh-var", "enterprise-vpn", "bin")
	calls = nil
	freshMgr := &LinuxServiceManager{
		UnitDir:         freshUnitDir,
		CredDir:         freshCredDir,
		BinDir:          freshBinDir,
		GetEUIDFn:       func() int { return 0 },
		EnsureOpenVPNFn: func(context.Context) error { return nil },
		VerifyRootDirFn: func(dir string, mode fs.FileMode) error { return os.MkdirAll(dir, mode) },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if len(args) > 0 && args[0] == "restart" {
				return []byte("fail"), errors.New("exit status 1")
			}
			return []byte("ok"), nil
		},
	}
	if err := freshMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "fresh",
		Password:       "FreshPass#2026",
	}); err == nil {
		t.Fatal("expected fresh Install to fail on restart error")
	}
	if !strings.Contains(strings.Join(calls, "\n"), "disable --now") {
		t.Fatalf("fresh install rollback MUST call systemctl disable --now: %v", calls)
	}
	if _, err := os.Stat(freshMgr.unitPath(*loaded)); !os.IsNotExist(err) {
		t.Fatalf("expected fresh unit removed on rollback, err=%v", err)
	}
	if _, err := os.Stat(freshMgr.ManagedBinaryPath(*loaded)); !os.IsNotExist(err) {
		t.Fatalf("expected fresh managed binary removed on rollback, err=%v", err)
	}
}

func TestLinuxServiceCredsAndUnitHardening(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcExe, loaded := makeBoundOverlayBinLinuxTest(t, srcDir)

	// 1. VerifyRootDirFn MUST be called for BinDir, CredDir, AND UnitDir.
	unitDir := filepath.Join(tmp, "systemd")
	credDir := filepath.Join(tmp, "etc-service")
	binDir := filepath.Join(tmp, "var-bin")
	verified := map[string]bool{}
	mgr := &LinuxServiceManager{
		UnitDir:         unitDir,
		CredDir:         credDir,
		BinDir:          binDir,
		GetEUIDFn:       func() int { return 0 },
		EnsureOpenVPNFn: func(context.Context) error { return nil },
		VerifyRootDirFn: func(dir string, mode fs.FileMode) error {
			verified[dir] = true
			return os.MkdirAll(dir, mode)
		},
		RunCmdFn: func(context.Context, string, ...string) ([]byte, error) { return []byte("active"), nil },
	}
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
		Username:       "svc-hardened",
		Password:       "SecretPass#2026",
	}); err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	for _, wantDir := range []string{binDir, credDir, unitDir} {
		if !verified[wantDir] {
			t.Fatalf("expected VerifyRootDirFn called for %s, verified=%v", wantDir, verified)
		}
	}

	// 2. Rejects unsafe UnitDir when VerifyRootDirFn fails.
	badUnitMgr := &LinuxServiceManager{
		UnitDir:         filepath.Join(tmp, "bad-systemd"),
		CredDir:         filepath.Join(tmp, "bad-cred"),
		BinDir:          filepath.Join(tmp, "bad-bin"),
		GetEUIDFn:       func() int { return 0 },
		EnsureOpenVPNFn: func(context.Context) error { return nil },
		VerifyRootDirFn: func(dir string, mode fs.FileMode) error {
			if dir == filepath.Join(tmp, "bad-systemd") {
				return ErrUnsafeRuntimePath
			}
			return os.MkdirAll(dir, mode)
		},
		RunCmdFn: func(context.Context, string, ...string) ([]byte, error) { return []byte("ok"), nil },
	}
	if err := badUnitMgr.Install(ctx, ServiceInstallOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
		Username:       "svc",
		Password:       "SecretPass#2026",
	}); !errors.Is(err, ErrUnsafeRuntimePath) {
		t.Fatalf("expected ErrUnsafeRuntimePath for unsafe UnitDir, got %v", err)
	}

	// 3. Rejects symlink at cred target file.
	symCredDir := filepath.Join(tmp, "sym-cred")
	if err := os.MkdirAll(symCredDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(tmp, "victim.json")
	_ = os.WriteFile(victim, []byte("keep"), 0o600)
	if err := os.Symlink(victim, filepath.Join(symCredDir, loaded.ProfileHash+".json")); err != nil {
		t.Fatal(err)
	}
	symMgr := &LinuxServiceManager{
		UnitDir:         filepath.Join(tmp, "sym-unit"),
		CredDir:         symCredDir,
		BinDir:          filepath.Join(tmp, "sym-bin"),
		GetEUIDFn:       func() int { return 0 },
		EnsureOpenVPNFn: func(context.Context) error { return nil },
		VerifyRootDirFn: func(dir string, mode fs.FileMode) error { return os.MkdirAll(dir, mode) },
		RunCmdFn:        func(context.Context, string, ...string) ([]byte, error) { return []byte("ok"), nil },
	}
	if err := symMgr.Install(ctx, ServiceInstallOptions{
		Profile:        loaded,
		ExecutablePath: srcExe,
		Username:       "svc",
		Password:       "SecretPass#2026",
	}); !errors.Is(err, ErrVaultUnsafePath) {
		t.Fatalf("expected ErrVaultUnsafePath on symlink cred file, got %v", err)
	}

	// 4. readUnixServiceCreds strictly rejects empty or mismatched ProfileHash.
	hashDir := filepath.Join(tmp, "hash-check")
	if err := os.MkdirAll(hashDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credFile := filepath.Join(hashDir, loaded.ProfileHash+".json")
	if err := os.WriteFile(credFile, []byte(`{"profile_hash":"","username":"u","password":"p"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readUnixServiceCreds(hashDir, loaded.ProfileHash); err == nil {
		t.Fatal("expected readUnixServiceCreds to reject empty ProfileHash")
	}
	if err := os.WriteFile(credFile, []byte(`{"profile_hash":"ffffffffffffffffffffffffffffffff","username":"u","password":"p"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readUnixServiceCreds(hashDir, loaded.ProfileHash); err == nil {
		t.Fatal("expected readUnixServiceCreds to reject mismatched ProfileHash")
	}
}

func TestLinuxElevateSelfWrapsErrElevationCanceledAndMultiProfileInspect(t *testing.T) {
	// 1. pkexec exit 126 wraps ErrElevationCanceled so errors.Is succeeds.
	rt := &LinuxRuntime{
		GetEUIDFn: func() int { return 1000 },
		LookPathFn: func(name string) (string, error) {
			if name == "pkexec" {
				return "/usr/bin/pkexec", nil
			}
			if name == "env" {
				return "/usr/bin/env", nil
			}
			return "", errors.New("not found")
		},
		RunElevateCmdFn: func(name string, args ...string) ([]byte, int, error) {
			return []byte("dismissed"), 126, errors.New("exit status 126")
		},
	}
	if err := rt.ElevateSelf(nil); !errors.Is(err, ErrElevationCanceled) {
		t.Fatalf("expected errors.Is(err, ErrElevationCanceled) on pkexec exit 126, got %v", err)
	}

	// 2. Multi-profile coexistence: another client systemd unit + shared dirs must not cause phantom residue.
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	_ = os.MkdirAll(srcDir, 0o755)
	_, loaded := makeBoundOverlayBinLinuxTest(t, srcDir)

	sysRoot := filepath.Join(tmp, "var-lib-enterprise-vpn")
	sysEtc := filepath.Join(tmp, "etc-enterprise-vpn")
	unitDir := filepath.Join(tmp, "systemd")
	_ = os.MkdirAll(filepath.Join(sysRoot, "runtime", "fp1"), 0o755)
	_ = os.MkdirAll(filepath.Join(sysRoot, "bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(sysRoot, "run"), 0o700)
	_ = os.MkdirAll(filepath.Join(sysEtc, "service"), 0o700)
	_ = os.MkdirAll(unitDir, 0o755)
	_ = os.WriteFile(filepath.Join(unitDir, "enterprise-vpn-client-other.service"), []byte("[Unit]\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sysRoot, "bin", "enterprise-vpn-client-other"), []byte("bin"), 0o755)

	testUID, testGID := os.Geteuid(), os.Getegid()
	envMgr := &LinuxEnvironmentManager{
		Runtime: &LinuxRuntime{GetEUIDFn: func() int { return 1000 }},
		ServiceManager: &LinuxServiceManager{
			UnitDir:   unitDir,
			CredDir:   filepath.Join(sysEtc, "service"),
			BinDir:    filepath.Join(sysRoot, "bin"),
			GetEUIDFn: func() int { return 1000 },
			RunCmdFn:  func(context.Context, string, ...string) ([]byte, error) { return []byte("inactive"), nil },
		},
		AutostartManager: &LinuxAutostartManager{UserConfigDir: filepath.Join(tmp, "xdg"), TargetUID: testUID, TargetGID: testGID},
		SystemRootDir:    sysRoot,
		SystemEtcDir:     sysEtc,
		UserCacheDir:     filepath.Join(tmp, "missing-cache"),
		SessionTempDir:   filepath.Join(tmp, "sessions"),
	}
	fp := envMgr.Inspect(context.Background(), loaded, NewVaultStore(filepath.Join(tmp, "vault")))
	if fp.RuntimeFilesPresent || fp.HasSystemFootprint || fp.NeedsElevationForSystemCleanup {
		t.Fatalf("expected zero phantom residue when another client systemd service coexists, got %+v", fp)
	}
}

func TestLinuxServiceUpgradePreservesDisabledAndStoppedStateAndFreshStopRollback(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prof := makeTestProfile(t)
	v1Bytes, err := domain.AppendOverlayToExecutable([]byte("\x7fELF-V1"), prof)
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, err := domain.AppendOverlayToExecutable([]byte("\x7fELF-V2"), prof)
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

	unitDir := filepath.Join(tmp, "systemd")
	credDir := filepath.Join(tmp, "etc", "enterprise-vpn", "service")
	binDir := filepath.Join(tmp, "var", "lib", "enterprise-vpn", "bin")

	activeState := "active"
	enabledState := "enabled"
	enabledErr := error(nil)
	var calls []string

	mgr := &LinuxServiceManager{
		UnitDir:         unitDir,
		CredDir:         credDir,
		BinDir:          binDir,
		GetEUIDFn:       func() int { return 0 },
		EnsureOpenVPNFn: func(context.Context) error { return nil },
		VerifyRootDirFn: func(dir string, mode fs.FileMode) error { return os.MkdirAll(dir, mode) },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if len(args) > 0 {
				switch args[0] {
				case "is-active":
					if activeState == "active" {
						return []byte("active\n"), nil
					}
					return []byte(activeState + "\n"), errors.New("exit status 3")
				case "is-enabled":
					return []byte(enabledState + "\n"), enabledErr
				}
			}
			return []byte("ok"), nil
		},
	}

	// 1. Fresh install enables and starts the unit.
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "u1",
		Password:       "Pass#1234",
	}); err != nil {
		t.Fatalf("fresh Install failed: %v", err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "systemctl enable ") || !strings.Contains(joined, "systemctl restart ") {
		t.Fatalf("expected fresh install to enable and restart unit, calls:\n%s", joined)
	}

	// 2. Upgrade while previously disabled AND stopped: ONLY daemon-reload (no enable, no restart).
	activeState = "inactive"
	enabledState = "disabled"
	enabledErr = errors.New("exit status 1")
	calls = nil
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v2Exe,
		Username:       "u2",
		Password:       "Pass#5678",
	}); err != nil {
		t.Fatalf("disabled+stopped upgrade Install failed: %v", err)
	}
	joined = strings.Join(calls, "\n")
	if !strings.Contains(joined, "systemctl is-enabled ") {
		t.Fatalf("expected upgrade to query systemctl is-enabled, calls:\n%s", joined)
	}
	if !strings.Contains(joined, "systemctl daemon-reload") {
		t.Fatalf("expected upgrade to run systemctl daemon-reload, calls:\n%s", joined)
	}
	if strings.Contains(joined, "systemctl enable ") {
		t.Fatalf("upgrade of disabled service MUST NOT call systemctl enable, calls:\n%s", joined)
	}
	if strings.Contains(joined, "systemctl restart ") {
		t.Fatalf("upgrade of stopped service MUST NOT call systemctl restart, calls:\n%s", joined)
	}
	gotBin, err := os.ReadFile(mgr.ManagedBinaryPath(*loaded))
	if err != nil || string(gotBin) != string(v2Bytes) {
		t.Fatalf("expected v2 binary staged on stopped upgrade, err=%v", err)
	}

	// 3. Upgrade while previously disabled AND running: NO enable, YES restart.
	activeState = "active"
	enabledState = "disabled"
	enabledErr = errors.New("exit status 1")
	calls = nil
	if err := mgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "u1",
		Password:       "Pass#1234",
	}); err != nil {
		t.Fatalf("disabled+running upgrade Install failed: %v", err)
	}
	joined = strings.Join(calls, "\n")
	if strings.Contains(joined, "systemctl enable ") {
		t.Fatalf("upgrade of disabled+running service MUST NOT call systemctl enable, calls:\n%s", joined)
	}
	if !strings.Contains(joined, "systemctl restart ") {
		t.Fatalf("upgrade of disabled+running service MUST call systemctl restart, calls:\n%s", joined)
	}

	// 4. Fresh install failure on restart (!wasRunning) MUST call systemctl stop on rollback.
	calls = nil
	freshMgr := &LinuxServiceManager{
		UnitDir:         filepath.Join(tmp, "fresh-stop-systemd"),
		CredDir:         filepath.Join(tmp, "fresh-stop-etc", "enterprise-vpn", "service"),
		BinDir:          filepath.Join(tmp, "fresh-stop-var", "enterprise-vpn", "bin"),
		GetEUIDFn:       func() int { return 0 },
		EnsureOpenVPNFn: func(context.Context) error { return nil },
		VerifyRootDirFn: func(dir string, mode fs.FileMode) error { return os.MkdirAll(dir, mode) },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if len(args) > 0 && args[0] == "restart" {
				return []byte("start failed"), errors.New("exit status 1")
			}
			return []byte("ok"), nil
		},
	}
	if err := freshMgr.Install(ctx, ServiceInstallOptions{
		Profile:        *loaded,
		ExecutablePath: v1Exe,
		Username:       "u-fresh",
		Password:       "Pass#1234",
	}); err == nil {
		t.Fatal("expected fresh Install to fail on restart error")
	}
	joined = strings.Join(calls, "\n")
	if !strings.Contains(joined, "systemctl stop ") {
		t.Fatalf("expected !wasRunning rollback after failed start attempt to call systemctl stop, calls:\n%s", joined)
	}
}

func TestLinuxServiceUninstallCleansStaleTunnelDNSAfterStop(t *testing.T) {
	saveAndResetLinuxDNSHooks(t)

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, loaded := makeBoundOverlayBinLinuxTest(t, srcDir)

	resolvPath := filepath.Join(tmp, "resolv.conf")
	runDir := filepath.Join(tmp, "var", "lib", "enterprise-vpn", "run")
	backupPath := filepath.Join(runDir, linuxResolvBackupFilename)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	origResolv := "nameserver 1.1.1.1\n"
	if err := os.WriteFile(backupPath, []byte(origResolv), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resolvPath, []byte(linuxManagedResolvHeader+"\nnameserver 10.99.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	linuxDNSGetEUIDFn = func() int { return 0 }
	linuxDNSProbeLockFn = func() (bool, TunnelLockHolder) { return false, TunnelLockHolder{} }
	linuxResolvConfPath = resolvPath
	linuxDNSRunDir = runDir

	var backupStillPresentDuringStop bool
	mgr := &LinuxServiceManager{
		UnitDir:   filepath.Join(tmp, "systemd"),
		CredDir:   filepath.Join(tmp, "etc", "enterprise-vpn", "service"),
		BinDir:    filepath.Join(tmp, "var", "lib", "enterprise-vpn", "bin"),
		GetEUIDFn: func() int { return 0 },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "disable" && args[1] == "--now" {
				if _, err := os.Lstat(backupPath); err == nil {
					backupStillPresentDuringStop = true
				}
			}
			return []byte("ok"), nil
		},
	}

	if err := mgr.Uninstall(context.Background(), loaded); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if !backupStillPresentDuringStop {
		t.Fatal("expected CleanupStaleTunnelDNS to run AFTER systemctl disable --now stops the service")
	}
	got, err := os.ReadFile(resolvPath)
	if err != nil || string(got) != origResolv {
		t.Fatalf("expected Uninstall to restore /etc/resolv.conf from stale backup, err=%v got=%q want=%q", err, string(got), origResolv)
	}
	if _, err := os.Lstat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale resolv.conf.orig removed during Uninstall, err=%v", err)
	}
}
