//go:build darwin

package clientengine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/version"
)

const defaultDarwinSystemRootDir = "/Library/Application Support/EnterpriseVPN"

type DarwinEnvironmentManager struct {
	Runtime          *DarwinRuntime
	ServiceManager   *DarwinServiceManager
	AutostartManager *DarwinAutostartManager
	SystemRootDir    string
	UserCacheDir     string
	SessionTempDir   string
	AuthTempDir      string
	ScutilListDNSFn  func(ctx context.Context) (string, error)
	systemOwnerUID   *int
	systemOwnerGID   *int
}

func (m *DarwinEnvironmentManager) systemOwnerIDs() (int, int) {
	uid, gid := 0, 0
	if m.systemOwnerUID != nil {
		uid = *m.systemOwnerUID
	}
	if m.systemOwnerGID != nil {
		gid = *m.systemOwnerGID
	}
	return uid, gid
}

func NewDarwinEnvironmentManager() *DarwinEnvironmentManager {
	return &DarwinEnvironmentManager{
		Runtime:          NewDarwinRuntime(),
		ServiceManager:   NewDarwinServiceManager(),
		AutostartManager: NewDarwinAutostartManager(),
		SystemRootDir:    defaultDarwinSystemRootDir,
		UserCacheDir:     resolveDefaultDarwinUserCacheDir(os.Geteuid(), os.Getenv),
		SessionTempDir:   defaultSessionTempBaseDir(),
	}
}

func resolveDefaultDarwinUserCacheDir(euid int, envLookup func(string) string) string {
	if envLookup == nil {
		envLookup = os.Getenv
	}
	if owner := ResolveDesktopVaultOwner(euid, envLookup); owner != nil {
		return filepath.Join(owner.HomeDir, "Library", "Caches", "EnterpriseVPN")
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && filepath.IsAbs(cacheDir) {
		return filepath.Join(cacheDir, "EnterpriseVPN")
	}
	if homeDir, err := os.UserHomeDir(); err == nil && filepath.IsAbs(homeDir) {
		return filepath.Join(homeDir, "Library", "Caches", "EnterpriseVPN")
	}
	return ""
}

func inspectPlatformEnvironment(ctx context.Context, profile LoadedProfile, vault *VaultStore) EnvironmentFootprint {
	return NewDarwinEnvironmentManager().Inspect(ctx, profile, vault)
}

func cleanupPlatformEnvironment(ctx context.Context, opts CleanupOptions) (CleanupResult, error) {
	return NewDarwinEnvironmentManager().Cleanup(ctx, opts)
}

func (m *DarwinEnvironmentManager) runtimeOrDefault() *DarwinRuntime {
	if m.Runtime != nil {
		return m.Runtime
	}
	return NewDarwinRuntime()
}

func (m *DarwinEnvironmentManager) serviceMgrOrDefault() *DarwinServiceManager {
	if m.ServiceManager != nil {
		return m.ServiceManager
	}
	return NewDarwinServiceManager()
}

func (m *DarwinEnvironmentManager) autostartMgrOrDefault() *DarwinAutostartManager {
	if m.AutostartManager != nil {
		return m.AutostartManager
	}
	return NewDarwinAutostartManager()
}

func (m *DarwinEnvironmentManager) systemRootDir() string {
	if strings.TrimSpace(m.SystemRootDir) != "" {
		return m.SystemRootDir
	}
	return defaultDarwinSystemRootDir
}

func pathExistsNoFollowDarwin(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	_, err := os.Lstat(p)
	return err == nil
}

func (m *DarwinEnvironmentManager) hasOtherActiveTunnel(profile LoadedProfile) bool {
	busy, holder := ProbeTunnelLock(m.SessionTempDir)
	if !busy || holder.PID == os.Getpid() {
		return false
	}
	// Fail closed when current profile is unbound or holder metadata is missing/corrupt.
	if !profile.Bound || holder.PID <= 1 || strings.TrimSpace(holder.ProfileHash) == "" {
		return true
	}
	return holder.ProfileHash != profile.ProfileHash
}

func (m *DarwinEnvironmentManager) hasOtherClientLaunchDaemons(profile LoadedProfile) bool {
	svcMgr := m.serviceMgrOrDefault()
	entries, err := os.ReadDir(svcMgr.plistDir())
	if err != nil {
		return false
	}
	ownFile := ""
	if profile.Bound {
		ownFile = svcMgr.ServiceName(profile) + ".plist"
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, version.DarwinClientDaemonPrefix) || !strings.HasSuffix(name, ".plist") {
			continue
		}
		if ownFile != "" && name == ownFile {
			continue
		}
		return true
	}
	return false
}

func isEmptyDirNoFollowDarwin(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	info, err := os.Lstat(dir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return false
	}
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) == 0
}

// defaultHasServerService reports whether our co-located server is installed or deployed:
// <SystemRootDir>/bin/enterprise-vpn-server, the server LaunchDaemon plist
// (/Library/LaunchDaemons/com.enterprisevpn.server.plist), or <SystemRootDir>/server/config/server.ovpn.
// Preserved post-uninstall server data (such as server/users.csv or server/pki without server.ovpn)
// intentionally does NOT block client runtime cleanup.
func (m *DarwinEnvironmentManager) defaultHasServerService() bool {
	sysRoot := m.systemRootDir()
	serverBin := filepath.Join(sysRoot, "bin", version.ServerBinaryName)
	if info, err := os.Lstat(serverBin); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		return true
	}
	plistDir := strings.TrimSpace(m.serviceMgrOrDefault().plistDir())
	if plistDir == "" {
		plistDir = "/Library/LaunchDaemons"
	}
	serverPlist := filepath.Join(plistDir, version.DarwinServiceName+".plist")
	if info, err := os.Lstat(serverPlist); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		return true
	}
	serverConfig := filepath.Join(sysRoot, "server", "config", "server.ovpn")
	if info, err := os.Lstat(serverConfig); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		return true
	}
	return false
}

func defaultDarwinScutilListDNS(ctx context.Context) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, "/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader("list State:/Network/Service/EnterpriseVPN-.*\nquit\n")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (m *DarwinEnvironmentManager) hasStaleTunnelDNSKeys(ctx context.Context, profile LoadedProfile, hasOtherClient bool) bool {
	listFn := m.ScutilListDNSFn
	if listFn == nil {
		listFn = defaultDarwinScutilListDNS
	}
	out, err := listFn(ctx)
	if err != nil {
		return false
	}
	keys := ParseDarwinScutilStaleDNSKeys(out)
	if len(keys) == 0 {
		return false
	}
	if !hasOtherClient || !profile.Bound {
		// Never classify our own live tunnel's DynamicStore DNS key as stale.
		if profile.Bound {
			if busy, holder := ProbeTunnelLock(m.SessionTempDir); busy && (holder.PID == os.Getpid() || holder.ProfileHash == profile.ProfileHash) {
				ownKey := DarwinDNSServiceKey(ProfileDNSSlug(profile.Profile.ProfileName, profile.ProfileHash))
				for _, k := range keys {
					if k != ownKey {
						return true
					}
				}
				return false
			}
		}
		return true
	}
	ownKey := DarwinDNSServiceKey(ProfileDNSSlug(profile.Profile.ProfileName, profile.ProfileHash))
	for _, k := range keys {
		if k == ownKey {
			return true
		}
	}
	return false
}

func (m *DarwinEnvironmentManager) Inspect(ctx context.Context, profile LoadedProfile, vault *VaultStore) EnvironmentFootprint {
	rt := m.runtimeOrDefault()
	svcMgr := m.serviceMgrOrDefault()
	autoMgr := m.autostartMgrOrDefault()
	rtStatus := rt.Inspect()

	fp := EnvironmentFootprint{
		OS:         runtime.GOOS,
		IsElevated: rtStatus.IsElevated,
		CanElevate: rtStatus.CanElevate,
	}

	// 1. Local saved records — inspected first so autostart summary reflects AutoLogin state.
	hasAutoLogin := populateVaultFootprint(&fp, vault, profile)

	// 2. Desktop LaunchAgent autostart & headless LaunchDaemon service
	var autoInfo AutostartStatusInfo
	var svcInfo ServiceStatusInfo
	if profile.Bound {
		autoInfo, _ = autoMgr.Status(ctx, profile)
		svcInfo, _ = svcMgr.Status(ctx, profile)
	}
	populateAutostartFootprint(&fp, autoInfo, profile, false, hasAutoLogin)
	populateServiceFootprint(&fp, svcInfo, profile)

	// 3. Virtual network adapter (macOS uses kernel native utun)
	fp.AdapterInstalled = false
	fp.AdapterStatus = EnvStatusSystem
	fp.AdapterSummary = "系统原生 utun 接口"

	// 4. Kernel driver (macOS uses native Darwin network stack, no kext/SystemExtension)
	fp.DriverInstalled = false
	fp.DriverStatus = EnvStatusSystem
	fp.DriverSummary = "系统原生网络栈"

	hasServer := m.defaultHasServerService()
	hasOtherClient := m.hasOtherClientLaunchDaemons(profile) || m.hasOtherActiveTunnel(profile)
	sysRoot := m.systemRootDir()
	rootRuntimeExists := !hasServer && !hasOtherClient && pathExistsNoFollowDarwin(filepath.Join(sysRoot, "runtime"))
	rootRunExists := !hasOtherClient && pathExistsNoFollowDarwin(filepath.Join(sysRoot, "run"))
	rootBinExists := !hasServer && !hasOtherClient && pathExistsNoFollowDarwin(filepath.Join(sysRoot, "bin"))
	rootSvcDirExists := !hasOtherClient && pathExistsNoFollowDarwin(filepath.Join(sysRoot, "client-service"))
	rootDirResidual := !hasServer && !hasOtherClient && isEmptyDirNoFollowDarwin(sysRoot)
	userCacheExists := m.UserCacheDir != "" && (pathExistsNoFollowDarwin(filepath.Join(m.UserCacheDir, "runtime")) || pathExistsNoFollowDarwin(m.UserCacheDir))
	managedBinExists := profile.Bound && pathExistsNoFollowDarwin(svcMgr.ManagedBinaryPath(profile))
	credExists := profile.Bound && pathExistsNoFollowDarwin(svcMgr.credPath(profile))
	logExists := false
	if profile.Bound {
		slug := ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
		logBase := filepath.Join(sysRoot, "logs", version.ClientBinaryName+"-"+slug+".log")
		logExists = pathExistsNoFollowDarwin(logBase) || pathExistsNoFollowDarwin(logBase+".1")
	}
	autostartBinExists := profile.Bound && autoInfo.TargetPath != "" && pathExistsNoFollowDarwin(autoInfo.TargetPath)
	staleDNSExists := m.hasStaleTunnelDNSKeys(ctx, profile, hasOtherClient)

	fp.RuntimeFilesPresent = rootRuntimeExists || rootRunExists || rootBinExists || rootSvcDirExists || rootDirResidual || userCacheExists || managedBinExists || credExists || logExists || autostartBinExists
	rootSystemFootprint := fp.ServiceInstalled || rootRuntimeExists || rootRunExists || rootBinExists || rootSvcDirExists || rootDirResidual || managedBinExists || credExists || logExists || staleDNSExists
	fp.HasSystemFootprint = rootSystemFootprint || fp.AutostartEnabled || autostartBinExists || userCacheExists
	fp.HasRemovableSystemComponents = fp.HasSystemFootprint
	fp.NeedsElevationForSystemCleanup = rootSystemFootprint && !fp.IsElevated
	return fp
}

func safeRemoveAtDarwin(parentFD int, name, displayPath string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, displayPath)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		if err := unix.Unlinkat(parentFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		return nil
	}

	childFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, displayPath)
		}
		return err
	}
	dupFD, dupErr := unix.FcntlInt(uintptr(childFD), unix.F_DUPFD_CLOEXEC, 0)
	if dupErr != nil {
		_ = unix.Close(childFD)
		return dupErr
	}
	f := os.NewFile(uintptr(dupFD), displayPath)
	names, readErr := f.Readdirnames(-1)
	_ = f.Close()
	if readErr != nil {
		_ = unix.Close(childFD)
		return readErr
	}
	for _, entry := range names {
		if err := safeRemoveAtDarwin(childFD, entry, filepath.Join(displayPath, entry)); err != nil {
			_ = unix.Close(childFD)
			return err
		}
	}
	_ = unix.Close(childFD)
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

func safeRemoveDarwinSubtreeAnchored(dir string, expectedUID, expectedGID int) error {
	absDir, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil {
		return err
	}
	absDir = normalizeUnixAnchoredPath(absDir)
	parentDir := filepath.Dir(absDir)
	baseName := filepath.Base(absDir)
	if absDir == "/" || baseName == "" || baseName == "." || baseName == ".." {
		return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, dir)
	}
	parentFD, err := OpenAnchoredUnixDir(parentDir, expectedUID, expectedGID, false, 0o755, 0o022)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("%w: %v", ErrUnsafeRuntimePath, err)
	}
	defer unix.Close(parentFD)
	return safeRemoveAtDarwin(parentFD, baseName, absDir)
}

func removeDirIfEmptyDarwinAnchored(dir string, expectedUID, expectedGID int) bool {
	absDir, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil || absDir == "/" {
		return false
	}
	absDir = normalizeUnixAnchoredPath(absDir)
	parentDir := filepath.Dir(absDir)
	baseName := filepath.Base(absDir)
	parentFD, err := OpenAnchoredUnixDir(parentDir, expectedUID, expectedGID, false, 0o755, 0o022)
	if err != nil {
		return false
	}
	defer unix.Close(parentFD)
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, baseName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	return unix.Unlinkat(parentFD, baseName, unix.AT_REMOVEDIR) == nil
}

var darwinManagedTempPrefixes = []string{
	".ovpn-bin-bak-",
	".ovpn-bin-",
	".ovpn-plist-",
	".ovpn-auth-",
	".svc-cred-",
	".ovpn-auto-bin-",
	".ovpn-auto-plist-",
	".ovpn-autostart-",
	".vault-",
	".old-",
	".ovpn-retired-",
	".enterprise-vpn-client-",
}

func sweepManagedDarwinTempArtifacts(dir string) {
	sweepManagedUnixTempFilesInDir(dir, darwinManagedTempPrefixes)
}

func (m *DarwinEnvironmentManager) Cleanup(ctx context.Context, opts CleanupOptions) (CleanupResult, error) {
	svcMgr := m.serviceMgrOrDefault()
	autoMgr := m.autostartMgrOrDefault()
	vault := opts.Vault
	if vault == nil {
		vault = NewVaultStore("")
	}

	var steps []string
	var keptReason string

	if opts.Engine != nil && opts.Engine.IsTunnelActive() {
		opts.Engine.Disconnect()
		steps = append(steps, "已断开当前活跃安全隧道")
	}

	before := m.Inspect(ctx, opts.Profile, vault)
	if before.NeedsElevationForSystemCleanup {
		return CleanupResult{
			OK:          false,
			Environment: before,
		}, ErrElevationRequired
	}

	stoppedOther, otherProfileBusy := StopSameProfileTunnelHolder(ctx, m.SessionTempDir, opts.Profile, 5*time.Second)
	if stoppedOther {
		steps = append(steps, "已停止同配置的另一运行中安全隧道进程")
	}

	// Unconditionally & idempotently clean user-level LaunchAgent & managed binary
	// (skip cleanly when running in a pure root session with no originating desktop user).
	skipUserAutostart := before.IsElevated && strings.TrimSpace(autoMgr.UserHomeDir) == "" && ResolveDesktopVaultOwner(0, autoMgr.envLookup()) == nil
	if opts.Profile.Bound {
		if skipUserAutostart {
			steps = append(steps, "当前为纯 root 会话，已跳过桌面用户级开机自启项清理")
		} else {
			if err := autoMgr.Disable(ctx, opts.Profile); err != nil {
				return CleanupResult{OK: false, Steps: steps, Environment: before},
					fmt.Errorf("清理桌面开机自启项失败: %w", err)
			}
			if before.AutostartEnabled {
				steps = append(steps, fmt.Sprintf("已关闭并移除 LaunchAgent 开机自启项 (%s) 及托管程序副本", autoMgr.EntryName(opts.Profile)))
			}
		}
	} else if !skipUserAutostart {
		autoMgr.sweepUserTempArtifacts()
	}

	if before.IsElevated {
		hasServer := m.defaultHasServerService()
		hasOtherClient := m.hasOtherClientLaunchDaemons(opts.Profile) || otherProfileBusy

		if opts.Profile.Bound {
			uninstallMgr := svcMgr
			if strings.TrimSpace(uninstallMgr.SessionTempDir) == "" && strings.TrimSpace(m.SessionTempDir) != "" {
				cp := *svcMgr
				cp.SessionTempDir = m.SessionTempDir
				uninstallMgr = &cp
			}
			if err := uninstallMgr.Uninstall(ctx, opts.Profile); err != nil {
				if before.ServiceInstalled {
					return CleanupResult{OK: false, Steps: steps, Environment: before}, err
				}
			} else if before.ServiceInstalled {
				steps = append(steps, fmt.Sprintf("已停用并卸载 launchd 后台服务 (%s) 及托管程序副本", before.ServiceName))
			}
		}

		if hasOtherClient && opts.Profile.Bound {
			dnsSlug := ProfileDNSSlug(opts.Profile.Profile.ProfileName, opts.Profile.ProfileHash)
			if clearDarwinProfileTunnelDNSIfInactive(m.SessionTempDir, opts.Profile.ProfileHash, dnsSlug) {
				steps = append(steps, "检测到其他客户端仍在运行，已仅清理当前配置的 macOS DynamicStore 隧道 DNS")
			} else {
				steps = append(steps, "检测到当前配置仍有活跃隧道锁，已跳过清理 macOS DynamicStore 隧道 DNS")
			}
		} else if !opts.Profile.Bound || !isSameProfileTunnelLockActive(m.SessionTempDir, opts.Profile.ProfileHash) {
			CleanupStaleTunnelDNS()
			steps = append(steps, "已巡检并清理 macOS DynamicStore 残留隧道 DNS 配置")
		} else {
			steps = append(steps, "检测到当前配置仍有活跃隧道锁，已跳过清理 macOS DynamicStore 隧道 DNS")
		}

		sysRoot := m.systemRootDir()
		sysUID, sysGID := m.systemOwnerIDs()
		if opts.Profile.Bound {
			slug := ProfileSlug(opts.Profile.Profile.ProfileName, opts.Profile.ProfileHash)
			_ = safeRemoveDarwinSubtreeAnchored(svcMgr.ManagedBinaryPath(opts.Profile), sysUID, sysGID)
			_ = safeRemoveDarwinSubtreeAnchored(svcMgr.credPath(opts.Profile), sysUID, sysGID)
			logBase := filepath.Join(sysRoot, "logs", version.ClientBinaryName+"-"+slug+".log")
			_ = safeRemoveDarwinSubtreeAnchored(logBase, sysUID, sysGID)
			_ = safeRemoveDarwinSubtreeAnchored(logBase+".1", sysUID, sysGID)
		}
		sweepManagedDarwinTempArtifacts(filepath.Join(sysRoot, "bin"))
		sweepManagedDarwinTempArtifacts(svcMgr.BinDir)
		sweepManagedDarwinTempArtifacts(svcMgr.credDir())
		sweepManagedUnixTempFilesInDir(svcMgr.plistDir(), []string{".ovpn-plist-"})

		sysRuntime := filepath.Join(sysRoot, "runtime")
		if pathExistsNoFollowDarwin(sysRuntime) {
			if hasServer || hasOtherClient {
				bundled.SweepStaleUnixStagingDirs(sysRuntime)
				keptReason = "检测到本机存在服务端程序或其他客户端 launchd 服务，已保留共享运行时目录 (/Library/Application Support/EnterpriseVPN/runtime)"
				steps = append(steps, keptReason)
			} else {
				if err := safeRemoveDarwinSubtreeAnchored(sysRuntime, sysUID, sysGID); err != nil {
					return CleanupResult{OK: false, Steps: steps, Environment: before},
						fmt.Errorf("清理系统运行时目录失败: %w", err)
				}
				steps = append(steps, "已清理系统级运行时目录 (/Library/Application Support/EnterpriseVPN/runtime)")
			}
		}
		sysRunDir := filepath.Join(sysRoot, "run")
		if !hasOtherClient {
			CleanupStaleSessionDirsForUninstall(sysRunDir)
			if strings.TrimSpace(m.SessionTempDir) != "" && filepath.Clean(m.SessionTempDir) != filepath.Clean(sysRunDir) {
				CleanupStaleSessionDirsForUninstall(m.SessionTempDir)
			}
			CleanupStaleUnixTunnelLock(filepath.Join(sysRunDir, "tunnel.lock"))
		} else {
			CleanupStaleSessionDirs(m.SessionTempDir)
		}
		removeDirIfEmptyDarwinAnchored(sysRunDir, sysUID, sysGID)
		removeDirIfEmptyDarwinAnchored(filepath.Join(sysRoot, "logs"), sysUID, sysGID)
		removeDirIfEmptyDarwinAnchored(filepath.Join(sysRoot, "bin"), sysUID, sysGID)
		removeDirIfEmptyDarwinAnchored(filepath.Join(sysRoot, "client-service"), sysUID, sysGID)
		removeDirIfEmptyDarwinAnchored(sysRoot, sysUID, sysGID)
	} else {
		steps = append(steps, "本机未检测到需要管理员权限卸载的系统服务或系统级运行时组件")
	}

	if m.UserCacheDir != "" {
		userRuntime := filepath.Join(m.UserCacheDir, "runtime")
		owner := DesktopOwnerForPath(userRuntime)
		expectedUID := os.Geteuid()
		expectedGID := os.Getegid()
		if owner != nil {
			expectedUID = owner.UID
			expectedGID = owner.GID
		}
		if rtFD, err := OpenAnchoredUnixDir(userRuntime, expectedUID, expectedGID, false, 0o700, 0o022); err == nil {
			_ = unix.Close(rtFD)
			if err := safeRemoveDarwinSubtreeAnchored(userRuntime, expectedUID, expectedGID); err == nil {
				steps = append(steps, "已清理当前用户缓存运行时目录 (~/Library/Caches/EnterpriseVPN/runtime)")
			}
		}
		removeDirIfEmptyDarwinAnchored(m.UserCacheDir, expectedUID, expectedGID)
	}

	if !otherProfileBusy {
		CleanupStaleSessionDirsForUninstall(m.SessionTempDir)
		if strings.TrimSpace(m.SessionTempDir) != "" {
			CleanupStaleUnixTunnelLock(filepath.Join(m.SessionTempDir, "tunnel.lock"))
		}
	} else {
		CleanupStaleSessionDirs(m.SessionTempDir)
	}
	if before.IsElevated && m.systemRootDir() == defaultDarwinSystemRootDir {
		if owner := ResolveDesktopVaultOwner(os.Geteuid(), os.Getenv); owner != nil && owner.UID != os.Geteuid() {
			CleanupDesktopUserSessionDir(owner, "")
		}
	}
	if !otherProfileBusy {
		RemoveDirIfEmptyUnixAnchored(m.SessionTempDir, os.Geteuid(), os.Getegid())
	}

	// Sweep stale dead-PID auth redirect directories under /private/tmp/enterprisevpn-auth-*.
	authBaseDir := strings.TrimSpace(m.AuthTempDir)
	if authBaseDir == "" {
		authBaseDir = "/private/tmp"
	}
	allowedAuthUIDs := []int{os.Geteuid()}
	if before.IsElevated {
		allowedAuthUIDs = append(allowedAuthUIDs, 0)
		if owner := ResolveDesktopVaultOwner(0, autoMgr.envLookup()); owner != nil {
			allowedAuthUIDs = append(allowedAuthUIDs, owner.UID)
		}
	}
	sweepStaleUnixAuthRedirectDirs(authBaseDir, allowedAuthUIDs...)

	// Sweep dead-PID .vault-*.tmp files in client/ even when keeping user credentials.
	if strings.TrimSpace(vault.BaseDir) != "" {
		vOwner := DesktopOwnerForPath(vault.BaseDir)
		vUID, vGID := os.Geteuid(), os.Getegid()
		if vOwner != nil {
			vUID, vGID = vOwner.UID, vOwner.GID
		}
		sweepManagedUnixTempFilesAnchored(vault.BaseDir, vUID, vGID, 0o077, []string{".vault-"})
	}

	if opts.PurgeUserData {
		if err := ClearSavedVault(vault, opts.Profile, false); err != nil {
			return CleanupResult{OK: false, Steps: steps, Environment: before},
				fmt.Errorf("清理本机保存记录失败: %w", err)
		}
		CleanupEmptyVaultDirsUnix(vault.BaseDir, opts.Profile)
		steps = append(steps, "已彻底清除本机保存的账号密码与自定义网关记录")
	}

	after := m.Inspect(ctx, opts.Profile, vault)
	finalNotice := FinalCleanupNotice
	if !opts.PurgeUserData && after.VaultHasData {
		finalNotice = FinalCleanupNoticeKeepVault
	}
	return CleanupResult{
		OK:               true,
		Steps:            steps,
		DriverKeptReason: keptReason,
		FinalNotice:      finalNotice,
		Environment:      after,
	}, nil
}
