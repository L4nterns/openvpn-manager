//go:build linux

package clientengine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/version"
)

const (
	defaultLinuxSystemRootDir = "/var/lib/enterprise-vpn"
	defaultLinuxSystemEtcDir  = "/etc/enterprise-vpn"
)

type LinuxEnvironmentManager struct {
	Runtime          *LinuxRuntime
	ServiceManager   *LinuxServiceManager
	AutostartManager *LinuxAutostartManager
	SystemRootDir    string
	SystemEtcDir     string
	UserCacheDir     string
	SessionTempDir   string
	AuthTempDir      string
	UserHomeDir      string
	systemOwnerUID   *int
	systemOwnerGID   *int
}

func (m *LinuxEnvironmentManager) systemOwnerIDs() (int, int) {
	uid, gid := 0, 0
	if m.systemOwnerUID != nil {
		uid = *m.systemOwnerUID
	}
	if m.systemOwnerGID != nil {
		gid = *m.systemOwnerGID
	}
	return uid, gid
}

func NewLinuxEnvironmentManager() *LinuxEnvironmentManager {
	return &LinuxEnvironmentManager{
		Runtime:          NewLinuxRuntime(),
		ServiceManager:   NewLinuxServiceManager(),
		AutostartManager: NewLinuxAutostartManager(),
		SystemRootDir:    defaultLinuxSystemRootDir,
		SystemEtcDir:     defaultLinuxSystemEtcDir,
		UserCacheDir:     resolveDefaultLinuxUserCacheDir(os.Geteuid(), os.Getenv),
		SessionTempDir:   defaultSessionTempBaseDir(),
	}
}

func resolveDefaultLinuxUserCacheDir(euid int, envLookup func(string) string) string {
	if envLookup == nil {
		envLookup = os.Getenv
	}
	if owner := ResolveDesktopVaultOwner(euid, envLookup); owner != nil {
		return filepath.Join(owner.HomeDir, ".cache", "enterprise-vpn")
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && filepath.IsAbs(cacheDir) {
		return filepath.Join(cacheDir, "enterprise-vpn")
	}
	if homeDir, err := os.UserHomeDir(); err == nil && filepath.IsAbs(homeDir) {
		return filepath.Join(homeDir, ".cache", "enterprise-vpn")
	}
	return ""
}

func inspectPlatformEnvironment(ctx context.Context, profile LoadedProfile, vault *VaultStore) EnvironmentFootprint {
	return NewLinuxEnvironmentManager().Inspect(ctx, profile, vault)
}

func cleanupPlatformEnvironment(ctx context.Context, opts CleanupOptions) (CleanupResult, error) {
	return NewLinuxEnvironmentManager().Cleanup(ctx, opts)
}

func (m *LinuxEnvironmentManager) runtimeOrDefault() *LinuxRuntime {
	if m.Runtime != nil {
		return m.Runtime
	}
	return NewLinuxRuntime()
}

func (m *LinuxEnvironmentManager) serviceMgrOrDefault() *LinuxServiceManager {
	if m.ServiceManager != nil {
		return m.ServiceManager
	}
	return NewLinuxServiceManager()
}

func (m *LinuxEnvironmentManager) autostartMgrOrDefault() *LinuxAutostartManager {
	if m.AutostartManager != nil {
		return m.AutostartManager
	}
	return NewLinuxAutostartManager()
}

func (m *LinuxEnvironmentManager) systemRootDir() string {
	if strings.TrimSpace(m.SystemRootDir) != "" {
		return m.SystemRootDir
	}
	return defaultLinuxSystemRootDir
}

func (m *LinuxEnvironmentManager) systemEtcDir() string {
	if strings.TrimSpace(m.SystemEtcDir) != "" {
		return m.SystemEtcDir
	}
	return defaultLinuxSystemEtcDir
}

func pathExistsNoFollow(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	_, err := os.Lstat(p)
	return err == nil
}

func (m *LinuxEnvironmentManager) hasOtherActiveTunnel(profile LoadedProfile) bool {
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

func (m *LinuxEnvironmentManager) hasOtherClientSystemdUnits(profile LoadedProfile) bool {
	svcMgr := m.serviceMgrOrDefault()
	entries, err := os.ReadDir(svcMgr.UnitDir)
	if err != nil {
		return false
	}
	ownUnit := ""
	if profile.Bound {
		ownUnit = svcMgr.ServiceName(profile)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, version.LinuxClientServicePrefix) || !strings.HasSuffix(name, ".service") {
			continue
		}
		if ownUnit != "" && name == ownUnit {
			continue
		}
		return true
	}
	return false
}

func isEmptyDirNoFollow(dir string) bool {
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
// <SystemRootDir>/bin/enterprise-vpn-server, the server systemd unit
// (/etc/systemd/system/enterprise-vpn-server.service), or <SystemRootDir>/server/config/server.ovpn.
// Preserved post-uninstall server data (such as server/users.csv or server/pki without server.ovpn)
// intentionally does NOT block client runtime cleanup.
func (m *LinuxEnvironmentManager) defaultHasServerService() bool {
	sysRoot := m.systemRootDir()
	serverBin := filepath.Join(sysRoot, "bin", version.ServerBinaryName)
	if info, err := os.Lstat(serverBin); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		return true
	}
	unitDir := strings.TrimSpace(m.serviceMgrOrDefault().UnitDir)
	if unitDir == "" {
		unitDir = "/etc/systemd/system"
	}
	serverUnit := filepath.Join(unitDir, version.LinuxServiceName)
	if info, err := os.Lstat(serverUnit); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		return true
	}
	serverConfig := filepath.Join(sysRoot, "server", "config", "server.ovpn")
	if info, err := os.Lstat(serverConfig); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		return true
	}
	return false
}

func (m *LinuxEnvironmentManager) Inspect(ctx context.Context, profile LoadedProfile, vault *VaultStore) EnvironmentFootprint {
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

	// 2. Desktop autostart & headless service
	var autoInfo AutostartStatusInfo
	var svcInfo ServiceStatusInfo
	if profile.Bound {
		autoInfo, _ = autoMgr.Status(ctx, profile)
		svcInfo, _ = svcMgr.Status(ctx, profile)
	}
	populateAutostartFootprint(&fp, autoInfo, profile, false, hasAutoLogin)
	populateServiceFootprint(&fp, svcInfo, profile)

	// 3. Virtual network adapter (Linux uses kernel native tun)
	fp.AdapterInstalled = false
	fp.AdapterStatus = EnvStatusSystem
	fp.AdapterSummary = "内核原生 tun 接口"

	// 4. Kernel driver (Linux uses kernel native modules)
	fp.DriverInstalled = false
	fp.DriverStatus = EnvStatusSystem
	fp.DriverSummary = "内核原生模块"

	hasServer := m.defaultHasServerService()
	hasOtherClient := m.hasOtherClientSystemdUnits(profile) || m.hasOtherActiveTunnel(profile)
	sysRoot := m.systemRootDir()
	sysEtc := m.systemEtcDir()
	rootRuntimeExists := !hasServer && !hasOtherClient && pathExistsNoFollow(filepath.Join(sysRoot, "runtime"))
	rootRunExists := !hasOtherClient && pathExistsNoFollow(filepath.Join(sysRoot, "run"))
	rootBinExists := !hasServer && !hasOtherClient && pathExistsNoFollow(filepath.Join(sysRoot, "bin"))
	rootDirResidual := !hasServer && !hasOtherClient && (isEmptyDirNoFollow(sysRoot) || pathExistsNoFollow(filepath.Join(sysEtc, "service")) || isEmptyDirNoFollow(sysEtc))
	userCacheExists := m.UserCacheDir != "" && (pathExistsNoFollow(filepath.Join(m.UserCacheDir, "runtime")) || pathExistsNoFollow(m.UserCacheDir))
	managedBinExists := profile.Bound && pathExistsNoFollow(svcMgr.ManagedBinaryPath(profile))
	credExists := profile.Bound && pathExistsNoFollow(filepath.Join(svcMgr.CredDir, profile.ProfileHash+".json"))
	autostartBinExists := profile.Bound && autoInfo.TargetPath != "" && pathExistsNoFollow(autoInfo.TargetPath)

	fp.RuntimeFilesPresent = rootRuntimeExists || rootRunExists || rootBinExists || rootDirResidual || userCacheExists || managedBinExists || credExists || autostartBinExists
	rootSystemFootprint := fp.ServiceInstalled || rootRuntimeExists || rootRunExists || rootBinExists || rootDirResidual || managedBinExists || credExists
	fp.HasSystemFootprint = rootSystemFootprint || fp.AutostartEnabled || autostartBinExists || userCacheExists
	fp.HasRemovableSystemComponents = fp.HasSystemFootprint
	fp.NeedsElevationForSystemCleanup = rootSystemFootprint && !fp.IsElevated
	return fp
}

// safeRemoveAt recursively removes name inside an already-anchored dirfd using
// openat(O_NOFOLLOW|O_DIRECTORY) and unlinkat, eliminating Lstat->Remove TOCTOU races.
func safeRemoveAt(parentFD int, name, displayPath string) error {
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
		if err := safeRemoveAt(childFD, entry, filepath.Join(displayPath, entry)); err != nil {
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

// safeRemoveUnixSubtreeAnchored anchors the parent directory from "/" with O_NOFOLLOW
// and recursively deletes dir strictly via dirfd-relative syscalls.
func safeRemoveUnixSubtreeAnchored(dir string, expectedUID, expectedGID int) error {
	absDir, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil {
		return err
	}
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
	return safeRemoveAt(parentFD, baseName, absDir)
}

func removeDirIfEmptyUnixAnchored(dir string, expectedUID, expectedGID int) bool {
	absDir, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil || absDir == "/" {
		return false
	}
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

var linuxManagedTempPrefixes = []string{
	".ovpn-bin-bak-",
	".ovpn-bin-",
	".ovpn-unit-",
	".svc-cred-",
	".ovpn-auto-bin-",
	".ovpn-auto-desktop-",
	".ovpn-autostart-",
	".vault-",
	".old-",
	".ovpn-retired-",
	".enterprise-vpn-client-",
}

func isSafeOwnedSnapDirStat(st *unix.Stat_t, expectedUID, expectedGID int) bool {
	if st == nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	if int(st.Uid) != expectedUID {
		return false
	}
	if st.Mode&0o6002 != 0 {
		return false
	}
	if st.Mode&0o020 != 0 && int(st.Gid) != expectedGID {
		return false
	}
	return true
}

func safeRemoveDirContentsAllowLeafSymlinkUnlink(dirFD int, displayPath string) error {
	names, err := readDirNamesFromFD(dirFD, displayPath)
	if err != nil {
		return err
	}
	for _, entry := range names {
		if entry == "" || entry == "." || entry == ".." || strings.ContainsRune(entry, '/') {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, entry, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			subFD, oerr := unix.Openat(dirFD, entry, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if oerr != nil {
				if errors.Is(oerr, unix.ENOENT) {
					continue
				}
				return oerr
			}
			var subSt unix.Stat_t
			if ferr := unix.Fstat(subFD, &subSt); ferr != nil ||
				subSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
				subSt.Dev != st.Dev || subSt.Ino != st.Ino {
				_ = unix.Close(subFD)
				return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, filepath.Join(displayPath, entry))
			}
			recErr := safeRemoveDirContentsAllowLeafSymlinkUnlink(subFD, filepath.Join(displayPath, entry))
			_ = unix.Close(subFD)
			if recErr != nil {
				return recErr
			}
			if err := unix.Unlinkat(dirFD, entry, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
				return err
			}
			continue
		}
		// Unlink regular files, sockets, and leaf symlinks (e.g. Chromium SingletonLock)
		// without ever following symlinks.
		if err := unix.Unlinkat(dirFD, entry, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return nil
}

func safeRemoveDeadSnapArtifactDirAt(parentFD int, name string, expectedSt unix.Stat_t, expectedUID int, displayPath string) {
	childFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	var openSt unix.Stat_t
	if ferr := unix.Fstat(childFD, &openSt); ferr != nil ||
		openSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
		int(openSt.Uid) != expectedUID ||
		openSt.Dev != expectedSt.Dev || openSt.Ino != expectedSt.Ino {
		_ = unix.Close(childFD)
		return
	}
	recErr := safeRemoveDirContentsAllowLeafSymlinkUnlink(childFD, displayPath)
	_ = unix.Close(childFD)
	if recErr != nil {
		return
	}
	var curSt unix.Stat_t
	if ferr := unix.Fstatat(parentFD, name, &curSt, unix.AT_SYMLINK_NOFOLLOW); ferr != nil ||
		curSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
		curSt.Dev != expectedSt.Dev || curSt.Ino != expectedSt.Ino {
		return
	}
	_ = unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
}

// sweepLinuxSnapBrowserArtifacts sweeps dead-PID enterprisevpn-auth-* and
// enterprisevpn-console-browser-* directories inside direct ~/snap/<pkg>/common/
// directories strictly anchored via OpenAnchoredUnixDir + openat(O_NOFOLLOW).
func sweepLinuxSnapBrowserArtifacts(homeDir string, expectedUID, expectedGID int) {
	trimmedHome := strings.TrimSpace(homeDir)
	if trimmedHome == "" || !filepath.IsAbs(trimmedHome) {
		return
	}
	snapDir := filepath.Join(trimmedHome, "snap")
	snapFD, err := OpenAnchoredUnixDir(snapDir, expectedUID, expectedGID, false, 0o755, 0o002)
	if err != nil {
		return
	}
	defer unix.Close(snapFD)

	var snapSt unix.Stat_t
	if err := unix.Fstat(snapFD, &snapSt); err != nil || !isSafeOwnedSnapDirStat(&snapSt, expectedUID, expectedGID) {
		return
	}
	pkgNames, err := readDirNamesFromFD(snapFD, snapDir)
	if err != nil {
		return
	}
	for _, pkgName := range pkgNames {
		if pkgName == "" || pkgName == "." || pkgName == ".." || strings.HasPrefix(pkgName, ".") || strings.ContainsRune(pkgName, '/') {
			continue
		}
		pkgFD, perr := unix.Openat(snapFD, pkgName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if perr != nil {
			continue
		}
		var pkgSt unix.Stat_t
		if ferr := unix.Fstat(pkgFD, &pkgSt); ferr != nil || !isSafeOwnedSnapDirStat(&pkgSt, expectedUID, expectedGID) {
			_ = unix.Close(pkgFD)
			continue
		}
		commonFD, cerr := unix.Openat(pkgFD, "common", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(pkgFD)
		if cerr != nil {
			continue
		}
		var commonSt unix.Stat_t
		if ferr := unix.Fstat(commonFD, &commonSt); ferr != nil || !isSafeOwnedSnapDirStat(&commonSt, expectedUID, expectedGID) {
			_ = unix.Close(commonFD)
			continue
		}
		commonPath := filepath.Join(snapDir, pkgName, "common")
		entries, rerr := readDirNamesFromFD(commonFD, commonPath)
		if rerr != nil {
			_ = unix.Close(commonFD)
			continue
		}
		for _, entryName := range entries {
			pid, ok := parseUnixPrefixedDirPID(entryName, "enterprisevpn-auth-")
			if !ok {
				pid, ok = parseUnixPrefixedDirPID(entryName, "enterprisevpn-console-browser-")
			}
			if !ok || isUnixTempPIDAlive(pid) {
				continue
			}
			var entSt unix.Stat_t
			if ferr := unix.Fstatat(commonFD, entryName, &entSt, unix.AT_SYMLINK_NOFOLLOW); ferr != nil {
				continue
			}
			if entSt.Mode&unix.S_IFMT != unix.S_IFDIR || int(entSt.Uid) != expectedUID {
				continue
			}
			safeRemoveDeadSnapArtifactDirAt(commonFD, entryName, entSt, expectedUID, filepath.Join(commonPath, entryName))
		}
		_ = unix.Close(commonFD)
	}
}

func sweepManagedUnixTempArtifacts(dir string) {
	sweepManagedUnixTempFilesInDir(dir, linuxManagedTempPrefixes)
}

func (m *LinuxEnvironmentManager) Cleanup(ctx context.Context, opts CleanupOptions) (CleanupResult, error) {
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

	// Unconditionally & idempotently clean user-level XDG autostart entry & managed copy
	// (skip cleanly when running in a pure root session with no originating desktop user).
	skipUserAutostart := before.IsElevated && strings.TrimSpace(autoMgr.UserConfigDir) == "" && ResolveDesktopVaultOwner(0, autoMgr.envLookup()) == nil
	if opts.Profile.Bound {
		if skipUserAutostart {
			steps = append(steps, "当前为纯 root 会话，已跳过桌面用户级开机自启项清理")
		} else {
			if err := autoMgr.Disable(ctx, opts.Profile); err != nil {
				return CleanupResult{OK: false, Steps: steps, Environment: before},
					fmt.Errorf("清理桌面开机自启项失败: %w", err)
			}
			if before.AutostartEnabled {
				steps = append(steps, fmt.Sprintf("已关闭并移除桌面开机自启项 (%s) 及托管程序副本", autoMgr.EntryName(opts.Profile)))
			}
		}
	} else if !skipUserAutostart {
		autoMgr.sweepUserTempArtifacts()
	}

	if before.IsElevated {
		if opts.Profile.Bound {
			if err := svcMgr.Uninstall(ctx, opts.Profile); err != nil {
				if before.ServiceInstalled {
					return CleanupResult{OK: false, Steps: steps, Environment: before}, err
				}
			} else if before.ServiceInstalled {
				steps = append(steps, fmt.Sprintf("已停用并卸载 systemd 系统服务 (%s) 及托管程序副本", before.ServiceName))
			}
		}

		sysUID, sysGID := m.systemOwnerIDs()
		// Clean stale managed binary/cred even if unit was manually removed.
		if opts.Profile.Bound {
			binPath := svcMgr.ManagedBinaryPath(opts.Profile)
			_ = safeRemoveUnixSubtreeAnchored(binPath, sysUID, sysGID)
			credPath := filepath.Join(svcMgr.CredDir, opts.Profile.ProfileHash+".json")
			_ = safeRemoveUnixSubtreeAnchored(credPath, sysUID, sysGID)
		}

		sysRoot := m.systemRootDir()
		sweepManagedUnixTempArtifacts(filepath.Join(sysRoot, "bin"))
		sweepManagedUnixTempArtifacts(svcMgr.BinDir)
		sweepManagedUnixTempArtifacts(svcMgr.CredDir)
		sweepManagedUnixTempFilesInDir(svcMgr.UnitDir, []string{".ovpn-unit-"})

		sysRuntime := filepath.Join(sysRoot, "runtime")
		hasServer := m.defaultHasServerService()
		hasOtherClient := m.hasOtherClientSystemdUnits(opts.Profile) || otherProfileBusy

		if pathExistsNoFollow(sysRuntime) {
			if hasServer || hasOtherClient {
				bundled.SweepStaleUnixStagingDirs(sysRuntime)
				keptReason = "检测到本机存在服务端程序或其他客户端 systemd 服务，已保留共享运行时目录 (/var/lib/enterprise-vpn/runtime)"
				steps = append(steps, keptReason)
			} else {
				if err := safeRemoveUnixSubtreeAnchored(sysRuntime, sysUID, sysGID); err != nil {
					return CleanupResult{OK: false, Steps: steps, Environment: before},
						fmt.Errorf("清理系统运行时目录失败: %w", err)
				}
				steps = append(steps, "已清理系统级运行时目录 (/var/lib/enterprise-vpn/runtime)")
			}
		}
		sysRunDir := filepath.Join(sysRoot, "run")
		if !otherProfileBusy {
			CleanupStaleTunnelDNS()
		}
		sweepManagedUnixTempFilesAnchored(sysRunDir, sysUID, sysGID, 0o022, []string{".evpn-dns-"})
		if !hasOtherClient {
			CleanupStaleSessionDirsForUninstall(sysRunDir)
			if strings.TrimSpace(m.SessionTempDir) != "" && filepath.Clean(m.SessionTempDir) != filepath.Clean(sysRunDir) {
				CleanupStaleSessionDirsForUninstall(m.SessionTempDir)
			}
			CleanupStaleUnixTunnelLock(filepath.Join(sysRunDir, "tunnel.lock"))
		} else {
			CleanupStaleSessionDirs(m.SessionTempDir)
		}
		removeDirIfEmptyUnixAnchored(sysRunDir, sysUID, sysGID)
		removeDirIfEmptyUnixAnchored(filepath.Join(sysRoot, "bin"), sysUID, sysGID)
		removeDirIfEmptyUnixAnchored(sysRoot, sysUID, sysGID)
		removeDirIfEmptyUnixAnchored(filepath.Join(m.systemEtcDir(), "service"), sysUID, sysGID)
		removeDirIfEmptyUnixAnchored(m.systemEtcDir(), sysUID, sysGID)
	} else {
		steps = append(steps, "本机未检测到需要 root 权限卸载的系统服务或系统级运行时组件")
	}

	// Clean user-level runtime cache (~/.cache/enterprise-vpn/runtime) strictly under the
	// desktop user's filesystem credentials (setfsuid/setfsgid) with dirfd-anchored syscalls.
	if m.UserCacheDir != "" {
		userRuntime := filepath.Join(m.UserCacheDir, "runtime")
		owner := DesktopOwnerForPath(userRuntime)
		expectedUID := os.Geteuid()
		expectedGID := os.Getegid()
		if owner != nil {
			expectedUID = owner.UID
			expectedGID = owner.GID
		}
		var cleanedUserCache bool
		_ = RunAsDesktopUserFS(owner, func() error {
			if rtFD, err := OpenAnchoredUnixDir(userRuntime, expectedUID, expectedGID, false, 0o700, 0o022); err == nil {
				_ = unix.Close(rtFD)
				if err := safeRemoveUnixSubtreeAnchored(userRuntime, expectedUID, expectedGID); err != nil {
					return err
				}
				cleanedUserCache = true
			}
			removeDirIfEmptyUnixAnchored(m.UserCacheDir, expectedUID, expectedGID)
			return nil
		})
		if cleanedUserCache {
			steps = append(steps, "已清理当前用户缓存运行时目录 (~/.cache/enterprise-vpn/runtime)")
		}
	}

	if !otherProfileBusy {
		CleanupStaleSessionDirsForUninstall(m.SessionTempDir)
		if strings.TrimSpace(m.SessionTempDir) != "" {
			CleanupStaleUnixTunnelLock(filepath.Join(m.SessionTempDir, "tunnel.lock"))
		}
	} else {
		CleanupStaleSessionDirs(m.SessionTempDir)
	}
	if before.IsElevated && m.systemRootDir() == defaultLinuxSystemRootDir {
		if owner := ResolveDesktopVaultOwner(os.Geteuid(), os.Getenv); owner != nil && owner.UID != os.Geteuid() {
			CleanupDesktopUserSessionDir(owner, "")
		}
	}
	if !otherProfileBusy {
		RemoveDirIfEmptyUnixAnchored(m.SessionTempDir, os.Geteuid(), os.Getegid())
	}

	// Sweep stale dead-PID auth redirect directories under /tmp/enterprisevpn-auth-*.
	authBaseDir := strings.TrimSpace(m.AuthTempDir)
	if authBaseDir == "" {
		authBaseDir = "/tmp"
	}
	allowedAuthUIDs := []int{os.Geteuid()}
	if before.IsElevated {
		allowedAuthUIDs = append(allowedAuthUIDs, 0)
		if owner := ResolveDesktopVaultOwner(0, autoMgr.envLookup()); owner != nil {
			allowedAuthUIDs = append(allowedAuthUIDs, owner.UID)
		}
	}
	sweepStaleUnixAuthRedirectDirs(authBaseDir, allowedAuthUIDs...)

	// Sweep dead-PID enterprisevpn-auth-* and enterprisevpn-console-browser-* artifacts
	// inside target desktop user's ~/snap/<pkg>/common/ (strictly anchored, zero symlinks followed).
	var snapHome string
	var snapUID, snapGID int
	var snapOwner *DesktopVaultOwner
	if strings.TrimSpace(m.UserHomeDir) != "" {
		snapHome = strings.TrimSpace(m.UserHomeDir)
		if ow := DesktopOwnerForPath(snapHome); ow != nil {
			snapOwner = ow
			snapUID, snapGID = ow.UID, ow.GID
		} else {
			snapUID, snapGID = os.Geteuid(), os.Getegid()
		}
	} else if before.IsElevated {
		if ow := ResolveDesktopVaultOwner(0, autoMgr.envLookup()); ow != nil {
			snapOwner = ow
			snapHome = ow.HomeDir
			snapUID, snapGID = ow.UID, ow.GID
		}
	} else {
		if homeDir := strings.TrimSpace(autoMgr.envLookup()("HOME")); filepath.IsAbs(homeDir) {
			snapHome = homeDir
		} else if h, err := os.UserHomeDir(); err == nil && filepath.IsAbs(h) {
			snapHome = h
		}
		snapUID, snapGID = os.Geteuid(), os.Getegid()
	}
	if snapHome != "" {
		_ = RunAsDesktopUserFS(snapOwner, func() error {
			sweepLinuxSnapBrowserArtifacts(snapHome, snapUID, snapGID)
			return nil
		})
	}

	// Sweep dead-PID .vault-*.tmp files in client/ even when keeping user credentials.
	if strings.TrimSpace(vault.BaseDir) != "" {
		vOwner := DesktopOwnerForPath(vault.BaseDir)
		vUID, vGID := os.Geteuid(), os.Getegid()
		if vOwner != nil {
			vUID, vGID = vOwner.UID, vOwner.GID
		}
		_ = RunAsDesktopUserFS(vOwner, func() error {
			sweepManagedUnixTempFilesAnchored(vault.BaseDir, vUID, vGID, 0o077, []string{".vault-"})
			return nil
		})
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
