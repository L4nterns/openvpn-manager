//go:build darwin

package infra

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/serverrt"
	"ovpn-manager/internal/version"
)

const (
	DefaultDarwinEnterpriseRootDir = "/Library/Application Support/EnterpriseVPN"
	DefaultDarwinServerDataDir     = DefaultDarwinEnterpriseRootDir + "/server"
	DefaultDarwinServerBinDir      = DefaultDarwinEnterpriseRootDir + "/bin"
	DefaultDarwinServerServiceExe  = DefaultDarwinServerBinDir + "/" + version.ServerBinaryName
	DarwinLaunchDaemonsDir         = "/Library/LaunchDaemons"
)

// DefaultServerDataDir returns the default machine-level server data directory on macOS.
func DefaultServerDataDir() string {
	return DefaultDarwinServerDataDir
}

// VerifyAdminOwnedWindows verifies (read-only) that path is root-owned, non-symlink, single-link,
// and free of group/world write bits when running as root on macOS.
func VerifyAdminOwnedWindows(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return verifyUnixRootPathSafety(path, info.IsDir())
}

// EnsureTrustedWindowsSystemDir is a Windows-specific trusted directory verifier;
// on macOS it delegates directly to EnsureManagedServerDir.
func EnsureTrustedWindowsSystemDir(dir string, _ bool) error {
	_, err := EnsureManagedServerDir(dir)
	return err
}

func isRegularNonReparseFile(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	if err := CheckNotReparsePoint(path); err != nil {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func isDarwinExecutableFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func detectExplicitDarwinOpenVPNBinary(openvpnDirOverride string) string {
	dir := strings.TrimSpace(openvpnDirOverride)
	if dir == "" {
		return ""
	}
	if absDir, err := filepath.Abs(dir); err == nil {
		dir = absDir
	}
	candidates := []string{
		dir,
		filepath.Join(dir, "bin", "openvpn"),
		filepath.Join(dir, "sbin", "openvpn"),
		filepath.Join(dir, "openvpn"),
	}
	for _, c := range candidates {
		if isDarwinExecutableFile(c) {
			if resolved, err := filepath.EvalSymlinks(c); err == nil && isDarwinExecutableFile(resolved) {
				return resolved
			}
			return c
		}
	}
	return ""
}

func sameDarwinPath(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	return normalizeDarwinPathForCompare(a) == normalizeDarwinPathForCompare(b)
}

// StageDarwinServerServiceExe copies the server binary into /Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-server
// with root:wheel ownership and 0755 permissions so launchd always runs a root-locked host executable.
func StageDarwinServerServiceExe(selfExe, dstExe string, acl ACLManager) error {
	if !IsCurrentProcessAdmin() {
		return &EnvironmentError{
			Message: "同步 macOS 系统服务可执行副本需要管理员权限（请使用 sudo）。",
			Cause:   ErrPermissionDenied,
		}
	}
	if acl == nil {
		acl = NewSystemACLManager()
	}
	if strings.TrimSpace(selfExe) == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("无法定位当前服务端程序路径：%w", err)
		}
		selfExe = exe
	}
	if resolved, err := filepath.EvalSymlinks(selfExe); err == nil && resolved != "" {
		selfExe = resolved
	}
	if err := CheckNotReparsePoint(selfExe); err != nil {
		return err
	}
	srcInfo, err := os.Lstat(selfExe)
	if err != nil || !srcInfo.Mode().IsRegular() {
		return &EnvironmentError{Message: fmt.Sprintf("服务端可执行文件不可用：%s", selfExe), Cause: err}
	}

	absDst, err := filepath.Abs(dstExe)
	if err != nil {
		return err
	}
	binDir := filepath.Dir(absDst)
	enterpriseRoot := filepath.Dir(binDir)

	if err := CheckNotReparsePoint(enterpriseRoot); err != nil {
		return err
	}
	if err := CheckNotReparsePoint(binDir); err != nil {
		return err
	}
	if err := CheckNotReparsePoint(absDst); err != nil {
		return err
	}

	if _, err := EnsureManagedServerDir(binDir); err != nil {
		return err
	}
	if IsManagedBrandParentDir(enterpriseRoot) {
		_ = os.Chown(enterpriseRoot, 0, 0)
		if err := acl.RestrictRuntimeDir(enterpriseRoot); err != nil {
			return err
		}
	}
	_ = os.Chown(binDir, 0, 0)
	if err := acl.RestrictRuntimeDir(binDir); err != nil {
		return err
	}
	if err := CheckNotReparsePoint(absDst); err != nil {
		return err
	}

	lockExec := func(p string) error {
		_ = os.Chown(p, 0, 0)
		return acl.GrantServiceExec(p)
	}
	if sameDarwinPath(selfExe, absDst) {
		return lockExec(absDst)
	}
	if err := AtomicCopyFile(selfExe, absDst, 0o755, lockExec); err != nil {
		return err
	}
	return CheckNotReparsePoint(absDst)
}

// SyncServerServiceExe refreshes the hardened macOS launchd host binary copy during transactional deployment.
func SyncServerServiceExe(selfExe string, paths RuntimePaths, acl ACLManager) (string, error) {
	if strings.TrimSpace(paths.ServiceExe) == "" {
		return "", nil
	}
	if err := StageDarwinServerServiceExe(selfExe, paths.ServiceExe, acl); err != nil {
		return "", err
	}
	return paths.ServiceExe, nil
}

func verifyBundledDarwinServerOpenVPN(euid int) (exePath string, runtimeDir string, ok bool) {
	if !serverrt.Available() {
		return "", "", false
	}
	b, err := serverrt.Runtime()
	if err != nil || b == nil {
		return "", "", false
	}
	if rootDir, derr := bundled.DefaultUnixRuntimeDir(0, b.Fingerprint()); derr == nil {
		if exe, verified := bundled.VerifyUnixRuntimeDir(rootDir, b, 0); verified {
			return exe, rootDir, true
		}
	}
	if euid != 0 {
		if userDir, derr := bundled.DefaultUnixRuntimeDir(euid, b.Fingerprint()); derr == nil {
			if exe, verified := bundled.VerifyUnixRuntimeDir(userDir, b, euid); verified {
				return exe, userDir, true
			}
		}
	}
	return "", "", false
}

// EnsureDarwinServerOpenVPN resolves an explicit --openvpn-dir binary or extracts and verifies
// the embedded static macOS OpenVPN 2.7.10 runtime into /Library/Application Support/EnterpriseVPN/runtime/<fp16>.
func EnsureDarwinServerOpenVPN(openvpnDirOverride string) (string, string, []string, error) {
	if dir := strings.TrimSpace(openvpnDirOverride); dir != "" {
		if exe := detectExplicitDarwinOpenVPNBinary(dir); exe != "" {
			return exe, "", []string{"已检测到指定目录 openvpn：" + exe}, nil
		}
		return "", "", nil, &EnvironmentError{
			Message: fmt.Sprintf("指定目录 %s 中未找到可执行的 openvpn 二进制文件。", dir),
			Cause:   ErrOpenVPNNotReady,
		}
	}

	b, err := serverrt.Runtime()
	if err != nil {
		return "", "", nil, &EnvironmentError{
			Message: fmt.Sprintf("加载内置 macOS 静态 OpenVPN 运行时失败：%v", err),
			Cause:   err,
		}
	}
	euid := os.Geteuid()
	markerContent := fmt.Sprintf("managed_by=EnterpriseVPN\nfingerprint=%s\n", strings.TrimSpace(b.Fingerprint()))
	exePath, extracted, err := bundled.EnsureUnixRuntimeWithMarkers(b, "", euid, map[string]string{
		ManagedRuntimeMarkerFile:     markerContent,
		ManagedServerRuntimeRoleFile: markerContent,
	}, ManagedClientRuntimeRoleFile)
	if err != nil {
		return "", "", nil, &EnvironmentError{
			Message: fmt.Sprintf("释放并校验内置 macOS 静态 OpenVPN 运行时失败：%v", err),
			Cause:   err,
		}
	}
	step := fmt.Sprintf("已复用并通过 SHA-256 校验内置静态 OpenVPN 引擎：%s", exePath)
	if extracted {
		step = fmt.Sprintf("已释放并校验内置静态 OpenVPN 引擎与许可证至 %s", filepath.Dir(filepath.Dir(exePath)))
	}
	return exePath, b.Fingerprint(), []string{step}, nil
}

// BundledOpenVPNVersion reports the embedded macOS OpenVPN version from in-memory metadata.
func BundledOpenVPNVersion() string {
	if !serverrt.Available() {
		return ""
	}
	if b, err := serverrt.Runtime(); err == nil && b != nil {
		return bundled.BundledOpenVPNVersion
	}
	return ""
}

func ResolveRuntimePaths(appDir, dataDir, openvpnDirOverride string) RuntimePaths {
	absApp, _ := filepath.Abs(appDir)
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultServerDataDir()
	}
	absData, _ := filepath.Abs(dataDir)

	ovpnDir := strings.TrimSpace(openvpnDirOverride)
	explicitOvpnDir := ovpnDir != ""
	var (
		ovpnExe   string
		absOvpn   string
		configDir string
		logDir    string
	)
	if explicitOvpnDir {
		absOvpn, _ = filepath.Abs(ovpnDir)
		ovpnExe = detectExplicitDarwinOpenVPNBinary(absOvpn)
		// When running as root, never accept or execute an explicit OpenVPN binary owned by
		// a non-root user or residing in a group/world-writable directory.
		if ovpnExe != "" && os.Geteuid() == 0 {
			if verifyUnixRootPathSafety(ovpnExe, false) != nil || verifyUnixRootPathSafety(filepath.Dir(ovpnExe), true) != nil {
				ovpnExe = ""
			}
		}
		if useDataDirForExplicitUnixOpenVPN(absOvpn) {
			configDir = filepath.Join(absData, "config")
			logDir = filepath.Join(absData, "log")
		} else {
			configDir = filepath.Join(absOvpn, "config")
			logDir = filepath.Join(absOvpn, "log")
		}
	} else {
		configDir = filepath.Join(absData, "config")
		logDir = filepath.Join(absData, "log")
		if verifiedExe, rtDir, ok := verifyBundledDarwinServerOpenVPN(os.Geteuid()); ok {
			ovpnExe = verifiedExe
			absOvpn = rtDir
		}
	}

	binDir := ""
	if ovpnExe != "" {
		binDir = filepath.Dir(ovpnExe)
	}

	underUser := IsUnderUserProfile(absData)
	serviceExe := ""
	if !underUser {
		serviceExe = DefaultDarwinServerServiceExe
	}

	p := RuntimePaths{
		AppDir:                  absApp,
		DataDir:                 absData,
		OpenVPNDir:              absOvpn,
		BinDir:                  binDir,
		ConfigDir:               configDir,
		LogDir:                  logDir,
		OpenVPNExe:              ovpnExe,
		ServiceExe:              serviceExe,
		UnderUserProfile:        underUser,
		BundledRuntimeAvailable: serverrt.Available(),
		OpenVPNInstalled:        ovpnExe != "",
		ExplicitOpenVPNDir:      explicitOvpnDir,
	}
	return p
}

// DeployBundledServerRuntime extracts and verifies the embedded static macOS OpenVPN engine
// into the root-locked runtime directory (/Library/Application Support/EnterpriseVPN/runtime/<fp16>/).
func DeployBundledServerRuntime(targetOpenVPNDir string, _ ACLManager) (DeployRuntimeResult, error) {
	if !IsCurrentProcessAdmin() {
		return DeployRuntimeResult{}, &EnvironmentError{
			Message: "部署内置 macOS 静态 OpenVPN 运行时需要管理员权限（请使用 sudo）。",
			Cause:   ErrPermissionDenied,
		}
	}
	_, fp, steps, err := EnsureDarwinServerOpenVPN(targetOpenVPNDir)
	if err != nil {
		return DeployRuntimeResult{Steps: steps}, err
	}
	return DeployRuntimeResult{
		TargetDir:   "",
		Fingerprint: fp,
		Steps:       steps,
	}, nil
}

type darwinRuntimeCleanupOpts struct {
	runtimeRootDir     string
	launchDaemonsDir   string
	serviceExePath     string
	openVPNDir         string
	explicitOpenVPNDir bool
}

func hasClientLaunchDaemons(launchDaemonsDir string) (bool, error) {
	entries, err := os.ReadDir(launchDaemonsDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, version.DarwinClientDaemonPrefix) && strings.HasSuffix(name, ".plist") {
			return true, nil
		}
	}
	return false, nil
}

func hasCoLocatedClientBinariesDarwin(binDir string) bool {
	if strings.TrimSpace(binDir) == "" {
		return false
	}
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.HasPrefix(entry.Name(), version.ClientBinaryName+"-") {
			return true
		}
	}
	return false
}

func sweepStaleDarwinPlistLints(daemonsDir string) {
	dir := strings.TrimSpace(daemonsDir)
	if dir == "" {
		return
	}
	if err := CheckNotReparsePoint(dir); err != nil {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, ".evpn-plist-lint-") || !strings.HasSuffix(name, ".plist") {
			continue
		}
		full := filepath.Join(dir, name)
		if err := CheckNotReparsePoint(full); err != nil {
			continue
		}
		if _, ok := isSingleLinkRegularFile(full); !ok {
			continue
		}
		_ = os.Remove(full)
	}
}

func cleanupBundledServerRuntimeDarwin(opts darwinRuntimeCleanupOpts) (RuntimeCleanupResult, error) {
	var res RuntimeCleanupResult

	daemonsDir := strings.TrimSpace(opts.launchDaemonsDir)
	if daemonsDir == "" {
		daemonsDir = DarwinLaunchDaemonsDir
	}
	sweepStaleDarwinPlistLints(daemonsDir)

	svcExe := strings.TrimSpace(opts.serviceExePath)
	if svcExe != "" {
		if err := CheckNotReparsePoint(svcExe); err == nil {
			if err := os.Remove(svcExe); err == nil {
				res.Steps = append(res.Steps, "已清理受管服务端二进制副本："+svcExe)
			}
			binDir := filepath.Dir(svcExe)
			sweepStaleUnixServerBinTemps(binDir)
			if removed, _ := RemoveDirIfEmpty(binDir); removed {
				res.Steps = append(res.Steps, "已清理空程序目录："+binDir)
			}
			if parent := filepath.Dir(binDir); IsManagedBrandParentDir(parent) {
				if removed, _ := RemoveDirIfEmpty(parent); removed {
					res.Steps = append(res.Steps, "已清理空上级目录："+parent)
				}
			}
		}
	}

	if opts.explicitOpenVPNDir {
		res.Steps = append(res.Steps, fmt.Sprintf("检测到外部指定 OpenVPN 目录（%s），已安全保留外部二进制文件", opts.openVPNDir))
		return res, nil
	}

	rtRoot := strings.TrimSpace(opts.runtimeRootDir)
	if rtRoot == "" {
		rtRoot = bundled.DarwinRootRuntimeBaseDir
	}
	enterpriseRoot := filepath.Dir(filepath.Clean(rtRoot))

	binDir := ""
	if svcExe != "" {
		binDir = filepath.Dir(svcExe)
	}
	if hasClients, err := hasClientLaunchDaemons(daemonsDir); (err == nil && hasClients) ||
		hasCoLocatedClientBinariesDarwin(binDir) ||
		isUnixEnterpriseTunnelLockActive(enterpriseRoot) {
		res.Steps = append(res.Steps, "检测到本机存在客户端后台服务、客户端程序副本或活跃交互隧道，已安全保留共享静态 OpenVPN 运行时目录")
		return res, nil
	}

	bundled.SweepStaleUnixStagingDirs(rtRoot)

	removedAny := false
	if entries, err := os.ReadDir(rtRoot); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			subDir := filepath.Join(rtRoot, entry.Name())
			if !HasManagedRuntimeMarker(subDir) && !isRegularNonReparseFile(filepath.Join(subDir, bundled.ManifestFilename)) {
				continue
			}
			if err := CheckNotReparsePoint(subDir); err != nil {
				return res, err
			}
			if err := os.RemoveAll(subDir); err != nil {
				return res, &EnvironmentError{Message: fmt.Sprintf("删除受管静态运行时目录 %s 失败：%v", subDir, err), Cause: err}
			}
			removedAny = true
			res.Steps = append(res.Steps, "已清理受管静态 OpenVPN 运行时目录："+subDir)
		}
		if removed, _ := RemoveDirIfEmpty(rtRoot); removed {
			res.Steps = append(res.Steps, "已清理空运行时根目录："+rtRoot)
		}
		parent := filepath.Dir(filepath.Clean(rtRoot))
		if IsManagedBrandParentDir(parent) {
			if removed, _ := RemoveDirIfEmpty(parent); removed {
				res.Steps = append(res.Steps, "已清理空上级目录："+parent)
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return res, err
	}

	// Never delete an arbitrary external OpenVPNDir merely because a bare manifest.json exists.
	// Only remove opts.openVPNDir when it carries our verified managed marker AND resides inside
	// the managed runtime root or managed brand parent directory.
	if !removedAny && opts.openVPNDir != "" && HasManagedRuntimeMarker(opts.openVPNDir) {
		cleanOvpn := filepath.Clean(opts.openVPNDir)
		parent := filepath.Dir(cleanOvpn)
		grand := filepath.Dir(parent)
		insideManagedRoot := (rtRoot != "" && sameDarwinPath(parent, rtRoot)) ||
			IsManagedBrandParentDir(parent) ||
			IsManagedBrandParentDir(grand)
		if insideManagedRoot {
			if err := CheckNotReparsePoint(opts.openVPNDir); err != nil {
				return res, err
			}
			if err := os.RemoveAll(opts.openVPNDir); err != nil {
				return res, &EnvironmentError{Message: fmt.Sprintf("删除受管静态运行时目录 %s 失败：%v", opts.openVPNDir, err), Cause: err}
			}
			removedAny = true
			res.Steps = append(res.Steps, "已清理受管静态 OpenVPN 运行时目录："+opts.openVPNDir)
			if removed, _ := RemoveDirIfEmpty(parent); removed {
				res.Steps = append(res.Steps, "已清理空运行时根目录："+parent)
			}
			if IsManagedBrandParentDir(grand) {
				if removed, _ := RemoveDirIfEmpty(grand); removed {
					res.Steps = append(res.Steps, "已清理空上级目录："+grand)
				}
			}
		}
	}
	if !removedAny {
		res.Steps = append(res.Steps, "未检测到需清理的受管静态 OpenVPN 运行时目录")
	}
	return res, nil
}

// HasResidualServerManagedEnv reports whether server-owned ServiceExe or non-shared managed runtime
// directories remain on disk. Returns false for user-profile/temp directories so isolated tests stay hermetic.
func HasResidualServerManagedEnv(paths RuntimePaths) bool {
	if paths.UnderUserProfile {
		return false
	}
	if svcExe := strings.TrimSpace(paths.ServiceExe); svcExe != "" {
		if _, err := os.Lstat(svcExe); err == nil {
			return true
		}
	}
	if paths.ExplicitOpenVPNDir {
		return false
	}
	rtRoot := bundled.DarwinRootRuntimeBaseDir
	enterpriseRoot := filepath.Dir(filepath.Clean(rtRoot))
	binDir := filepath.Dir(DefaultDarwinServerServiceExe)
	if hasClients, err := hasClientLaunchDaemons(DarwinLaunchDaemonsDir); (err == nil && hasClients) ||
		hasCoLocatedClientBinariesDarwin(binDir) ||
		isUnixEnterpriseTunnelLockActive(enterpriseRoot) {
		return false
	}
	if entries, err := os.ReadDir(rtRoot); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			subDir := filepath.Join(rtRoot, entry.Name())
			if HasManagedRuntimeMarker(subDir) || isRegularNonReparseFile(filepath.Join(subDir, bundled.ManifestFilename)) {
				return true
			}
		}
	}
	return false
}

// CleanupBundledServerRuntime removes managed macOS static runtime directories and the staged
// server binary unless co-located com.enterprisevpn.client-service.*.plist units rely on the shared runtime.
func CleanupBundledServerRuntime(paths RuntimePaths) (RuntimeCleanupResult, error) {
	if !IsCurrentProcessAdmin() {
		return RuntimeCleanupResult{}, &EnvironmentError{Message: "卸载服务端运行环境需要管理员权限（请使用 sudo）。", Cause: ErrPermissionDenied}
	}
	svcExe := paths.ServiceExe
	if strings.TrimSpace(svcExe) == "" {
		svcExe = DefaultDarwinServerServiceExe
	}
	return cleanupBundledServerRuntimeDarwin(darwinRuntimeCleanupOpts{
		runtimeRootDir:     bundled.DarwinRootRuntimeBaseDir,
		launchDaemonsDir:   DarwinLaunchDaemonsDir,
		serviceExePath:     svcExe,
		openVPNDir:         paths.OpenVPNDir,
		explicitOpenVPNDir: paths.ExplicitOpenVPNDir,
	})
}
