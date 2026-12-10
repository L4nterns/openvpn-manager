//go:build windows

package clientengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

const (
	enterpriseAdapterName       = version.WindowsClientAdapterName
	swShowNormal                = 1
	seeMaskFlagNoUI             = 0x00000400
	windowsNetshTimeout         = 15 * time.Second
	windowsProbeCommandTimeout  = 30 * time.Second
	windowsDriverInstallTimeout = 90 * time.Second
)

var (
	modShell32          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = modShell32.NewProc("ShellExecuteExW")

	// windowsRuntimeFSGuard serializes runtime directory cleanup against concurrent
	// status/environment probes so tools inside ProgramData\EnterpriseVPN\runtime cannot
	// hold DLL image-section handles while Cleanup deletes that subtree.
	windowsRuntimeFSGuard sync.RWMutex
)

type shellExecuteInfoW struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIcon        uintptr
	hProcess     windows.Handle
}

// IsCurrentProcessElevated reports whether the current Windows process holds an elevated token.
func IsCurrentProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

type WindowsRuntime struct {
	ProgramDataDir         string
	DriverStoreDir         string
	IsElevatedFn           func() bool
	RunCmdFn               func(ctx context.Context, name string, args ...string) ([]byte, int, error)
	BundleFn               func() (*bundled.Bundle, error)
	EnsureAdminOwnerFn     func(target string) error
	VerifyAdminOwnerFn     func(target string) error
	VerifyAncestorDACLFn   func(target string) error
	CheckAdapterDisabledFn func(alias string) (disabled bool, known bool)
	DriverModeFn           func() infra.WindowsDriverMode
}

func (r *WindowsRuntime) driverMode() infra.WindowsDriverMode {
	if r != nil && r.DriverModeFn != nil {
		if m := r.DriverModeFn(); m != "" {
			return m
		}
	}
	return infra.DetectWindowsDriverMode()
}

func withBoundedWindowsCmdTimeout(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= limit {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, limit)
}

func withProbeTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return withBoundedWindowsCmdTimeout(ctx, windowsProbeCommandTimeout)
}

func withDriverInstallTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return withBoundedWindowsCmdTimeout(ctx, windowsDriverInstallTimeout)
}

func formatClientWinCmdErr(out []byte, code int, err error) string {
	if msg := strings.TrimSpace(string(out)); msg != "" {
		return msg
	}
	if err != nil {
		return infra.FormatWindowsCmdError(out, err)
	}
	if code != 0 {
		return fmt.Sprintf("命令异常退出（退出码 0x%X / %d）", uint32(code), code)
	}
	return "未知错误"
}

func NewDefaultRuntime() RuntimeBackend {
	return NewWindowsRuntime()
}

func NewWindowsRuntime() *WindowsRuntime {
	progData := infra.ResolveWindowsProgramDataDir()
	winDir := infra.ResolveWindowsSystemRootDir()
	return &WindowsRuntime{
		ProgramDataDir:         progData,
		DriverStoreDir:         filepath.Join(winDir, "System32", "DriverStore", "FileRepository"),
		IsElevatedFn:           isCurrentProcessElevated,
		RunCmdFn:               runWindowsCommand,
		BundleFn:               clientrt.Runtime,
		EnsureAdminOwnerFn:     EnsureAdminOwnershipWindows,
		CheckAdapterDisabledFn: infra.CheckWindowsAdapterDisabled,
	}
}

func isCurrentProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func resolveSystem32Exe(name string) string {
	return infra.ResolveSystem32Exe(name)
}

func runWindowsCommand(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	cmdCtx, cancel := withBoundedWindowsCmdTimeout(ctx, windowsDriverInstallTimeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	out, err := cmd.CombinedOutput()
	out = infra.DecodeWindowsCommandOutput(out)
	if err == nil {
		return out, 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return out, exitErr.ExitCode(), err
	}
	return out, -1, err
}

func (r *WindowsRuntime) enterpriseRootDir() string {
	return filepath.Join(r.ProgramDataDir, "EnterpriseVPN")
}

func (r *WindowsRuntime) runtimeRootDir() string {
	return filepath.Join(r.enterpriseRootDir(), "runtime")
}

func (r *WindowsRuntime) runtimeDirForBundle(b *bundled.Bundle) string {
	fp := b.Fingerprint()
	if len(fp) > 16 {
		fp = fp[:16]
	}
	return filepath.Join(r.runtimeRootDir(), fp)
}

// checkRuntimePathsSafe rejects symlinks and NTFS junctions starting at <ProgramDataDir>\EnterpriseVPN.
func (r *WindowsRuntime) checkRuntimePathsSafe(runtimeDir string, manifest bundled.RuntimeManifest) error {
	enterpriseRoot := r.enterpriseRootDir()
	runtimeRoot := filepath.Join(enterpriseRoot, "runtime")
	paths := []string{enterpriseRoot, runtimeRoot, runtimeDir}
	for _, entry := range manifest.Files {
		rel := filepath.FromSlash(entry.Path)
		parts := strings.Split(rel, string(filepath.Separator))
		cur := runtimeDir
		for _, part := range parts {
			if part == "" {
				continue
			}
			cur = filepath.Join(cur, part)
			paths = append(paths, cur)
		}
	}
	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		isRP, err := hasReparsePoint(p)
		if err != nil {
			return fmt.Errorf("检查目录属性失败 %s: %w", p, err)
		}
		if isRP {
			return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, p)
		}
	}
	return nil
}

func (r *WindowsRuntime) checkExistingAdminOwnerErr(target string) error {
	if r != nil && r.VerifyAdminOwnerFn != nil {
		return r.VerifyAdminOwnerFn(target)
	}
	if !isCurrentProcessElevated() {
		return nil
	}
	return verifyAdminOwnedWindows(target)
}

func (r *WindowsRuntime) checkExistingAdminOwner(target string) bool {
	return r.checkExistingAdminOwnerErr(target) == nil
}

func (r *WindowsRuntime) checkAncestorDACL(target string) error {
	if r != nil && r.VerifyAncestorDACLFn != nil {
		return r.VerifyAncestorDACLFn(target)
	}
	if r != nil && r.IsElevatedFn != nil {
		if !r.IsElevatedFn() {
			return nil
		}
	} else if !isCurrentProcessElevated() {
		return nil
	}
	return infra.VerifyWindowsAncestorNoNonAdminDeleteACE(target)
}

// verifyClientRuntimeTreeNoExtraFiles recursively enumerates runtimeDir and rejects any
// unmanifested file, stray DLL (e.g. version.dll/wintrust.dll), unexpected subdir, or reparse point.
func verifyClientRuntimeTreeNoExtraFiles(runtimeDir string, manifest bundled.RuntimeManifest) bool {
	if strings.TrimSpace(runtimeDir) == "" || len(manifest.Files) == 0 {
		return false
	}
	allowedFiles := map[string]struct{}{
		strings.ToLower(bundled.ManifestFilename):           {},
		strings.ToLower(infra.ManagedRuntimeMarkerFile):     {},
		strings.ToLower(infra.ManagedServerRuntimeRoleFile): {},
		strings.ToLower(infra.ManagedClientRuntimeRoleFile): {},
	}
	allowedDirs := map[string]struct{}{
		".": {},
	}
	for _, entry := range manifest.Files {
		rel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(entry.Path)))
		allowedFiles[strings.ToLower(rel)] = struct{}{}
		for {
			idx := strings.LastIndex(rel, "/")
			if idx <= 0 {
				break
			}
			rel = rel[:idx]
			allowedDirs[strings.ToLower(rel)] = struct{}{}
		}
	}
	type node struct {
		abs string
		rel string
	}
	stack := []node{{abs: runtimeDir, rel: "."}}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		entries, err := os.ReadDir(cur.abs)
		if err != nil {
			return false
		}
		for _, entry := range entries {
			childAbs := filepath.Join(cur.abs, entry.Name())
			if isRP, err := hasReparsePoint(childAbs); err != nil || isRP {
				return false
			}
			childRel := entry.Name()
			if cur.rel != "." {
				childRel = cur.rel + "/" + entry.Name()
			}
			key := strings.ToLower(childRel)
			info, lerr := os.Lstat(childAbs)
			if lerr != nil {
				return false
			}
			if info.IsDir() {
				if _, ok := allowedDirs[key]; !ok {
					return false
				}
				stack = append(stack, node{abs: childAbs, rel: childRel})
				continue
			}
			if !info.Mode().IsRegular() {
				return false
			}
			if _, ok := allowedFiles[key]; !ok {
				return false
			}
		}
	}
	return true
}

func verifyExtractedFilesWithOwner(
	enterpriseRoot string,
	runtimeRoot string,
	runtimeDir string,
	manifest bundled.RuntimeManifest,
	requireMarker bool,
	checkAdminOwner func(target string) bool,
) bool {
	if len(manifest.Files) == 0 {
		return false
	}
	if checkAdminOwner == nil {
		checkAdminOwner = func(target string) bool {
			if !isCurrentProcessElevated() {
				return true
			}
			return verifyAdminOwnedWindows(target) == nil
		}
	}
	for _, dir := range []string{enterpriseRoot, runtimeRoot, runtimeDir} {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		if err := ensureNoReparseInChain(dir); err != nil {
			return false
		}
		if !checkAdminOwner(dir) {
			return false
		}
	}
	if requireMarker {
		if !infra.HasManagedRuntimeMarker(runtimeDir) {
			return false
		}
		markerPath := filepath.Join(runtimeDir, infra.ManagedRuntimeMarkerFile)
		if isRP, err := hasReparsePoint(markerPath); err != nil || isRP {
			return false
		}
		if !checkAdminOwner(markerPath) {
			return false
		}
	}
	if !verifyClientRuntimeTreeNoExtraFiles(runtimeDir, manifest) {
		return false
	}
	cleanRuntimeDir := filepath.Clean(runtimeDir)
	seenSubdir := map[string]struct{}{
		cleanRuntimeDir: {},
	}
	for _, entry := range manifest.Files {
		target := filepath.Join(runtimeDir, filepath.FromSlash(entry.Path))
		for cur := filepath.Clean(filepath.Dir(target)); cur != "" && len(cur) > len(cleanRuntimeDir); cur = filepath.Clean(filepath.Dir(cur)) {
			if _, seen := seenSubdir[cur]; seen {
				break
			}
			seenSubdir[cur] = struct{}{}
			if isRP, err := hasReparsePoint(cur); err != nil || isRP {
				return false
			}
			if !checkAdminOwner(cur) {
				return false
			}
		}
		if isRP, err := hasReparsePoint(target); err != nil || isRP {
			return false
		}
		if !checkAdminOwner(target) {
			return false
		}
		info, err := os.Lstat(target)
		if err != nil || !info.Mode().IsRegular() || info.Size() != entry.Size {
			return false
		}
		f, err := os.Open(target)
		if err != nil {
			return false
		}
		finfo, statErr := f.Stat()
		if statErr != nil || !finfo.Mode().IsRegular() || !os.SameFile(info, finfo) || finfo.Size() != entry.Size {
			_ = f.Close()
			return false
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, f)
		_ = f.Close()
		if copyErr != nil || n != entry.Size {
			return false
		}
		if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), entry.SHA256) {
			return false
		}
	}
	return true
}

func (r *WindowsRuntime) verifyExtractedFiles(runtimeDir string, manifest bundled.RuntimeManifest) bool {
	return verifyExtractedFilesWithOwner(
		r.enterpriseRootDir(),
		r.runtimeRootDir(),
		runtimeDir,
		manifest,
		true,
		r.checkExistingAdminOwner,
	)
}

func verifyExtractedFiles(runtimeDir string, manifest bundled.RuntimeManifest) bool {
	rtRoot := filepath.Dir(filepath.Clean(runtimeDir))
	entRoot := filepath.Dir(rtRoot)
	return verifyExtractedFilesWithOwner(entRoot, rtRoot, runtimeDir, manifest, false, nil)
}

func (r *WindowsRuntime) hasDriverInStore(mode infra.WindowsDriverMode) bool {
	if mode == "" {
		mode = r.driverMode()
	}
	installed, _ := infra.CheckWindowsDriverInFileRepository(mode, r.DriverStoreDir)
	return installed
}

func (r *WindowsRuntime) Inspect() RuntimeStatus {
	elevated := false
	if r.IsElevatedFn != nil {
		elevated = r.IsElevatedFn()
	}
	mode := r.driverMode()

	st := RuntimeStatus{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		IsElevated:  elevated,
		CanElevate:  !elevated,
		DriverName:  mode.DisplayName(),
		DriverReady: r.hasDriverInStore(mode),
	}

	b, err := r.BundleFn()
	if err == nil && b != nil {
		mf := b.Manifest()
		if mode.IsTAP() {
			st.DriverVersion = bundled.BundledTapDriverVersion
		} else {
			st.DriverVersion = mf.DriverVersion
		}
		rtDir := r.runtimeDirForBundle(b)
		st.RuntimeDir = rtDir
		if windowsRuntimeFSGuard.TryRLock() {
			func() {
				defer windowsRuntimeFSGuard.RUnlock()
				if r.verifyExtractedFiles(rtDir, mf) {
					st.EngineReady = true
					st.EnginePath = filepath.Join(rtDir, filepath.FromSlash(bundled.RelOpenVPNExe))
					// Query adapter readiness via System32 netsh.exe first (never touching binaries
					// inside runtime\ during periodic status polls), falling back to tapctl.exe only
					// if netsh output is unavailable (safe because verifyExtractedFiles already verified
					// read-only admin ownership, .enterprise-vpn-managed marker, and manifest SHA-256).
					netshExe := resolveSystem32Exe("netsh.exe")
					netshCtx, netshCancel := context.WithTimeout(context.Background(), windowsNetshTimeout)
					out, code, runErr := r.RunCmdFn(netshCtx, netshExe, "interface", "show", "interface")
					netshCancel()
					if runErr == nil && code == 0 {
						if adapters, ok := parseNetshAdaptersForMode(string(out), mode); ok {
							st.AdapterReady = HasClientAdapterForDriver(adapters, mode.IsTAP())
							return
						}
					}
					tapctlExe := filepath.Join(rtDir, filepath.FromSlash(bundled.RelTapctlExe))
					tapCtx, tapCancel := context.WithTimeout(context.Background(), windowsNetshTimeout)
					tapOut, tapCode, tapErr := r.RunCmdFn(tapCtx, tapctlExe, "list")
					tapCancel()
					if tapErr == nil && tapCode == 0 {
						st.AdapterReady = HasClientAdapterForDriver(ParseTapctlList(string(tapOut)), mode.IsTAP())
					}
				}
			}()
		} else {
			st.Transient = true
		}
	}

	switch {
	case !elevated:
		st.Summary = "连接前需管理员权限"
		st.PrivilegeHint = "建立虚拟网卡与配置内网路由需要管理员权限"
	case st.EngineReady && st.DriverReady && st.AdapterReady:
		if st.DriverVersion != "" {
			if mode.IsTAP() {
				st.Summary = fmt.Sprintf("环境就绪 (TAP %s)", st.DriverVersion)
			} else {
				st.Summary = fmt.Sprintf("环境就绪 (DCO %s)", st.DriverVersion)
			}
		} else {
			st.Summary = "环境就绪"
		}
	default:
		st.Summary = "首次连接将自动准备虚拟网卡"
	}
	return st
}

func (r *WindowsRuntime) ensureAdminOwner(target string) error {
	return ensureWindowsAdminOwner(target, r.EnsureAdminOwnerFn, r.RunCmdFn)
}

func (r *WindowsRuntime) lockDirectoryACL(ctx context.Context, targetDir string) error {
	return lockWindowsPathACL(ctx, targetDir, true, windowsACLSharedRX, r.ensureAdminOwner, r.RunCmdFn, "锁定运行时目录 ACL 失败")
}

func (r *WindowsRuntime) collectRuntimeDirs(runtimeDir string, manifest bundled.RuntimeManifest) []string {
	enterpriseRoot := r.enterpriseRootDir()
	runtimeRoot := r.runtimeRootDir()
	dirs := []string{enterpriseRoot, runtimeRoot, runtimeDir}
	seenDir := map[string]struct{}{
		enterpriseRoot: {},
		runtimeRoot:    {},
		runtimeDir:     {},
	}
	for _, entry := range manifest.Files {
		parent := filepath.Dir(filepath.Join(runtimeDir, filepath.FromSlash(entry.Path)))
		if _, ok := seenDir[parent]; !ok {
			seenDir[parent] = struct{}{}
			dirs = append(dirs, parent)
		}
	}
	return dirs
}

func (r *WindowsRuntime) prepareAndLockRuntimeDirs(ctx context.Context, runtimeDir string, manifest bundled.RuntimeManifest) error {
	if err := ensureNoReparseInChain(runtimeDir); err != nil {
		return err
	}
	if err := r.checkRuntimePathsSafe(runtimeDir, manifest); err != nil {
		return err
	}
	dirs := r.collectRuntimeDirs(runtimeDir, manifest)
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("创建运行时目录失败 %s: %w", dir, err)
		}
	}
	if err := ensureNoReparseInChain(runtimeDir); err != nil {
		return err
	}
	if err := r.checkRuntimePathsSafe(runtimeDir, manifest); err != nil {
		return err
	}
	for _, dir := range dirs {
		if err := r.lockDirectoryACL(ctx, dir); err != nil {
			return err
		}
	}
	return r.checkRuntimePathsSafe(runtimeDir, manifest)
}

func (r *WindowsRuntime) lockRuntimeSubtreeACL(ctx context.Context, runtimeDir string, manifest bundled.RuntimeManifest) error {
	for _, dir := range r.collectRuntimeDirs(runtimeDir, manifest) {
		if err := r.lockDirectoryACL(ctx, dir); err != nil {
			return err
		}
	}
	for _, entry := range manifest.Files {
		target := filepath.Join(runtimeDir, filepath.FromSlash(entry.Path))
		if err := lockWindowsPathACL(ctx, target, false, windowsACLSharedRX, r.ensureAdminOwner, r.RunCmdFn, "锁定运行时文件 ACL 失败 "+entry.Path); err != nil {
			return err
		}
	}
	for _, meta := range []string{bundled.ManifestFilename, infra.ManagedRuntimeMarkerFile, infra.ManagedClientRuntimeRoleFile, infra.ManagedServerRuntimeRoleFile} {
		metaPath := filepath.Join(runtimeDir, meta)
		if _, statErr := os.Lstat(metaPath); statErr == nil {
			if err := lockWindowsPathACL(ctx, metaPath, false, windowsACLSharedRX, r.ensureAdminOwner, r.RunCmdFn, "锁定运行时元数据 ACL 失败 "+meta); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *WindowsRuntime) isAdapterDisabled(adapterName string) bool {
	if strings.TrimSpace(adapterName) == "" {
		return false
	}
	checkFn := r.CheckAdapterDisabledFn
	if checkFn == nil {
		checkFn = infra.CheckWindowsAdapterDisabled
	}
	disabled, known := checkFn(adapterName)
	return known && disabled
}

func (r *WindowsRuntime) enableAdapterIfDisabled(ctx context.Context, adapterName string, logf func(string)) (bool, error) {
	if strings.TrimSpace(adapterName) == "" {
		return false, nil
	}
	if logf == nil {
		logf = func(string) {}
	}
	if !r.isAdapterDisabled(adapterName) {
		return false, nil
	}
	if r.RunCmdFn == nil {
		return false, fmt.Errorf("检测到虚拟网卡 %s 处于已禁用状态，但无法执行启用命令", adapterName)
	}
	netshExe := resolveSystem32Exe("netsh.exe")
	logf("检测到虚拟网卡 " + adapterName + " 处于已禁用状态，正在自动启用...")
	setCtx, setCancel := context.WithTimeout(ctx, windowsNetshTimeout)
	setOut, setCode, setErr := r.RunCmdFn(setCtx, netshExe, "interface", "set", "interface", "name="+adapterName, "admin=enabled")
	setCancel()
	if setErr != nil || setCode != 0 {
		errMsg := fmt.Sprintf("自动启用虚拟网卡 %s 失败 (exit=%d): %s", adapterName, setCode, formatClientWinCmdErr(setOut, setCode, setErr))
		logf(errMsg)
		return false, errors.New(errMsg)
	}
	logf("虚拟网卡 " + adapterName + " 已自动恢复启用")
	return true, nil
}

func (r *WindowsRuntime) ensureDCODriver(ctx context.Context, runtimeDir string, logf func(string)) error {
	mode := r.driverMode()
	drvName := mode.DisplayName()
	pnputilExe := resolveSystem32Exe("pnputil.exe")

	// Always run idempotent `pnputil /add-driver <inf> /install` (matching server) so older
	// pre-existing ovpn-dco drivers (e.g. <2.8.2 / CVE-2026-2738) are upgraded to the bundled version.
	infPath := filepath.Join(runtimeDir, filepath.FromSlash(mode.RelDriverInf()))
	logf("正在注册或更新内置 " + drvName + " 驱动...")
	drvCtx, drvCancel := withDriverInstallTimeout(ctx)
	out, code, err := r.RunCmdFn(drvCtx, pnputilExe, "/add-driver", infPath, "/install")
	drvCancel()
	// pnputil returns 0 (installed), 3010 (installed, reboot requested), or 259 (staged to DriverStore, no existing device matched yet).
	okExit := (err == nil && code == 0) || code == 259 || code == 3010
	if !okExit {
		return fmt.Errorf("安装 %s 驱动失败 (exit=%d): %s", drvName, code, formatClientWinCmdErr(out, code, err))
	}
	if code == 3010 {
		logf(drvName + " 驱动已注册更新（系统提示重启后生效）")
	} else {
		logf(drvName + " 驱动已注册就绪")
	}
	return nil
}

func (r *WindowsRuntime) ensureDCOAdapter(ctx context.Context, runtimeDir string, logf func(string)) (string, error) {
	mode := r.driverMode()
	drvName := mode.DisplayName()
	tapctlExe := filepath.Join(runtimeDir, filepath.FromSlash(bundled.RelTapctlExe))
	ovpnExe := filepath.Join(runtimeDir, filepath.FromSlash(bundled.RelOpenVPNExe))

	listCtx, listCancel := withProbeTimeout(ctx)
	out, code, err := r.RunCmdFn(listCtx, tapctlExe, "list")
	listCancel()
	if err != nil || code != 0 {
		return "", fmt.Errorf("查询虚拟网卡列表失败 (exit=%d): %s", code, formatClientWinCmdErr(out, code, err))
	}
	adapters := ParseTapctlList(string(out))
	if name, ok := SelectClientAdapterForDriver(adapters, mode.IsTAP()); ok {
		if _, enableErr := r.enableAdapterIfDisabled(ctx, name, logf); enableErr != nil {
			return "", enableErr
		}
		logf("已检测到可用 " + drvName + " 虚拟网卡：" + name)
		return name, nil
	}
	for _, a := range adapters {
		if strings.EqualFold(strings.TrimSpace(a.Name), enterpriseAdapterName) && strings.TrimSpace(a.Driver) != "" && !mode.MatchesAdapterDriver(a.Driver) {
			return "", fmt.Errorf("检测到同名虚拟网卡 %s 使用了不兼容驱动 %s（需要 %s）", enterpriseAdapterName, a.Driver, drvName)
		}
	}

	// Cross-check with openvpn --show-adapters in case tapctl omits hardware IDs in its summary output.
	showCtx, showCancel := withProbeTimeout(ctx)
	showOut, showCode, showErr := r.RunCmdFn(showCtx, ovpnExe, "--show-adapters")
	showCancel()
	if showErr == nil && showCode == 0 {
		shownAdapters := ParseShowAdapters(string(showOut))
		if name, ok := SelectClientAdapterForDriver(shownAdapters, mode.IsTAP()); ok {
			if _, enableErr := r.enableAdapterIfDisabled(ctx, name, logf); enableErr != nil {
				return "", enableErr
			}
			logf("已检测到可用 " + drvName + " 虚拟网卡：" + name)
			return name, nil
		}
		for _, a := range shownAdapters {
			if strings.EqualFold(strings.TrimSpace(a.Name), enterpriseAdapterName) && strings.TrimSpace(a.Driver) != "" && !mode.MatchesAdapterDriver(a.Driver) {
				return "", fmt.Errorf("检测到同名虚拟网卡 %s 使用了不兼容驱动 %s（需要 %s）", enterpriseAdapterName, a.Driver, drvName)
			}
		}
	}

	// If the dedicated adapter exists in Windows but is currently administratively disabled
	// (e.g. after sleep/wake or Windows Update), re-enable it instead of creating a duplicate.
	reEnabled, enableErr := r.enableAdapterIfDisabled(ctx, enterpriseAdapterName, logf)
	if enableErr != nil {
		return "", enableErr
	}
	if reEnabled {
		logf("已检测到可用 " + drvName + " 虚拟网卡：" + enterpriseAdapterName)
		return enterpriseAdapterName, nil
	}

	logf("正在创建 " + enterpriseAdapterName + " (" + drvName + ") 虚拟网卡...")
	createCtx, createCancel := withDriverInstallTimeout(ctx)
	createOut, createCode, createErr := r.RunCmdFn(createCtx, tapctlExe, "create", "--hwid", mode.HWID(), "--name", enterpriseAdapterName)
	createCancel()
	if createErr != nil || createCode != 0 {
		return "", fmt.Errorf("创建 %s 虚拟网卡失败 (exit=%d): %s", drvName, createCode, formatClientWinCmdErr(createOut, createCode, createErr))
	}
	logf("虚拟网卡 " + enterpriseAdapterName + " 创建完成")
	return enterpriseAdapterName, nil
}

func isHexFingerprint16(name string) bool {
	if len(name) != 16 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func pruneOldClientRuntimeFingerprintDirs(runtimeRoot, activeBase string) {
	if !isHexFingerprint16(activeBase) || strings.TrimSpace(runtimeRoot) == "" {
		return
	}
	entries, err := os.ReadDir(runtimeRoot)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(name, ".staging-") {
			continue
		}
		if !isHexFingerprint16(name) || strings.EqualFold(name, activeBase) {
			continue
		}
		cand := filepath.Join(runtimeRoot, name)
		if isRP, rerr := hasReparsePoint(cand); rerr != nil || isRP {
			continue
		}
		// Preserve sibling runtime directories owned by a co-located server installation.
		if infra.HasRuntimeRoleMarker(cand, infra.ManagedServerRuntimeRoleFile) {
			continue
		}
		// Best-effort: skip without error if an older runtime dir is locked by another process.
		_ = infra.SafeRemoveWindowsSubtree(cand)
	}
}

// ensureTrustedRuntimeParents verifies and locks <ProgramData>\EnterpriseVPN and
// <ProgramData>\EnterpriseVPN\runtime without ever adopting a pre-created non-admin inode
// in place:
//   - Pre-existing non-admin EnterpriseVPN: if empty, removes it via handle-pinned
//     infra.SafeRemoveWindowsSubtree and recreates it fresh; if non-empty or blocked by an
//     open handle, aborts immediately with a clear security error.
//   - Pre-existing non-admin runtime: removes it via infra.SafeRemoveWindowsSubtree and
//     recreates it fresh (aborting immediately if blocked by an open handle).
func (r *WindowsRuntime) ensureTrustedRuntimeParents(ctx context.Context, verifyOwnerErr func(string) error) error {
	if verifyOwnerErr == nil {
		verifyOwnerErr = r.checkExistingAdminOwnerErr
	}
	enterpriseRoot := r.enterpriseRootDir()
	runtimeRoot := r.runtimeRootDir()

	// 0. Verify every existing ancestor strictly above EnterpriseVPN (including the volume root)
	// is owned by Administrators/SYSTEM/TrustedInstaller and grants no effective non-admin DELETE/
	// FILE_DELETE_CHILD/WRITE_DAC/WRITE_OWNER/GENERIC_ALL ACE so a parent can never rename-swap children.
	for anc := filepath.Dir(filepath.Clean(enterpriseRoot)); anc != "" && anc != filepath.Clean(enterpriseRoot); {
		if _, stErr := os.Lstat(anc); !errors.Is(stErr, os.ErrNotExist) {
			if err := ensureNoReparseInChain(anc); err != nil {
				return err
			}
			if ownerErr := verifyOwnerErr(anc); ownerErr != nil {
				return fmt.Errorf("%w: 检测到非管理员所有的上级系统目录 %s，拒绝在其下部署高权限运行时: %v", ErrUnsafeRuntimePath, anc, ownerErr)
			}
			if daclErr := r.checkAncestorDACL(anc); daclErr != nil {
				return fmt.Errorf("%w: 上级系统目录 %s 存在非管理员删除或改权权限，拒绝在其下部署高权限运行时: %v", ErrUnsafeRuntimePath, anc, daclErr)
			}
		}
		parent := filepath.Dir(anc)
		if parent == "" || parent == anc {
			break
		}
		anc = parent
	}

	// 1. EnterpriseVPN root directory.
	if err := ensureNoReparseInChain(enterpriseRoot); err != nil {
		return err
	}
	entInfo, entErr := os.Lstat(enterpriseRoot)
	switch {
	case entErr == nil:
		if !entInfo.IsDir() {
			return fmt.Errorf("%w: %s 不是目录", ErrUnsafeRuntimePath, enterpriseRoot)
		}
		if ownerErr := verifyOwnerErr(enterpriseRoot); ownerErr != nil {
			// Only remove/rebuild on confirmed untrusted-owner / reparse errors; abort immediately
			// on transient sharing/IO/AV errors so shared directories are never wiped.
			if !errors.Is(ownerErr, infra.ErrPermissionDenied) && !errors.Is(ownerErr, ErrUnsafeRuntimePath) {
				return fmt.Errorf("校验运行时根目录 %s 所有权时发生异常，已中止以避免误删数据: %w", enterpriseRoot, ownerErr)
			}
			entries, readErr := os.ReadDir(enterpriseRoot)
			if readErr != nil {
				return fmt.Errorf("检测到非管理员所有的预置根目录 %s 且无法检查内容: %w", enterpriseRoot, readErr)
			}
			if len(entries) > 0 {
				// A standard-user squatter on C:\ProgramData\EnterpriseVPN cannot create
				// admin-owned children. Only refuse if any existing child is admin-owned or transient-errored.
				for _, entry := range entries {
					childPath := filepath.Join(enterpriseRoot, entry.Name())
					if err := ensureNoReparseInChain(childPath); err != nil {
						return err
					}
					if childErr := verifyOwnerErr(childPath); childErr == nil {
						return fmt.Errorf("%w: 检测到非管理员所有的非空预置根目录 %s（含管理员所有子目录），拒绝就地接管", ErrUnsafeRuntimePath, enterpriseRoot)
					} else if !errors.Is(childErr, infra.ErrPermissionDenied) && !errors.Is(childErr, ErrUnsafeRuntimePath) {
						return childErr
					}
				}
			}
			if rmErr := infra.SafeRemoveWindowsSubtree(enterpriseRoot); rmErr != nil {
				return fmt.Errorf("检测到非管理员所有的预置根目录 %s 且无法安全移除（可能被外部进程占用）: %w", enterpriseRoot, rmErr)
			}
			if mkErr := os.Mkdir(enterpriseRoot, 0o755); mkErr != nil {
				return fmt.Errorf("重建运行时根目录失败 %s: %w", enterpriseRoot, mkErr)
			}
		}
	case errors.Is(entErr, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(enterpriseRoot), 0o755); err != nil {
			return fmt.Errorf("创建运行父目录失败 %s: %w", filepath.Dir(enterpriseRoot), err)
		}
		if mkErr := os.Mkdir(enterpriseRoot, 0o755); mkErr != nil {
			if !errors.Is(mkErr, os.ErrExist) {
				return fmt.Errorf("创建运行时根目录失败 %s: %w", enterpriseRoot, mkErr)
			}
			if err := ensureNoReparseInChain(enterpriseRoot); err != nil {
				return err
			}
			if racedInfo, stErr := os.Lstat(enterpriseRoot); stErr != nil || !racedInfo.IsDir() || verifyOwnerErr(enterpriseRoot) != nil {
				return fmt.Errorf("%w: 并发创建的预置根目录 %s 未通过管理员所有权校验", ErrUnsafeRuntimePath, enterpriseRoot)
			}
		}
	default:
		return fmt.Errorf("检查运行时根目录状态失败 %s: %w", enterpriseRoot, entErr)
	}
	if err := ensureNoReparseInChain(enterpriseRoot); err != nil {
		return err
	}
	if err := r.lockDirectoryACL(ctx, enterpriseRoot); err != nil {
		return err
	}

	// 2. EnterpriseVPN\runtime directory (now strictly beneath an ACL-locked EnterpriseVPN parent).
	if err := ensureNoReparseInChain(runtimeRoot); err != nil {
		return err
	}
	rtInfo, rtErr := os.Lstat(runtimeRoot)
	switch {
	case rtErr == nil:
		if !rtInfo.IsDir() {
			return fmt.Errorf("%w: %s 不是目录", ErrUnsafeRuntimePath, runtimeRoot)
		}
		if ownerErr := verifyOwnerErr(runtimeRoot); ownerErr != nil {
			// Abort on transient IO/AV errors instead of wiping shared runtimeRoot,
			// and refuse to delete runtimeRoot if it contains any admin-owned child (e.g. server runtime).
			if !errors.Is(ownerErr, infra.ErrPermissionDenied) && !errors.Is(ownerErr, ErrUnsafeRuntimePath) {
				return fmt.Errorf("校验运行时目录 %s 所有权时发生异常，已中止以避免误删共享运行时: %w", runtimeRoot, ownerErr)
			}
			entries, readErr := os.ReadDir(runtimeRoot)
			if readErr != nil {
				return fmt.Errorf("检测到非管理员所有的预置运行时目录 %s 且无法检查内容: %w", runtimeRoot, readErr)
			}
			for _, entry := range entries {
				childPath := filepath.Join(runtimeRoot, entry.Name())
				if err := ensureNoReparseInChain(childPath); err != nil {
					return err
				}
				if childErr := verifyOwnerErr(childPath); childErr == nil {
					return fmt.Errorf("%w: 检测到非管理员所有的预置运行时目录 %s（含管理员所有运行时子目录），拒绝就地接管", ErrUnsafeRuntimePath, runtimeRoot)
				} else if !errors.Is(childErr, infra.ErrPermissionDenied) && !errors.Is(childErr, ErrUnsafeRuntimePath) {
					return childErr
				}
			}
			if rmErr := infra.SafeRemoveWindowsSubtree(runtimeRoot); rmErr != nil {
				return fmt.Errorf("检测到非管理员所有的预置运行时目录 %s 且无法安全移除（可能被外部进程占用）: %w", runtimeRoot, rmErr)
			}
			if mkErr := os.Mkdir(runtimeRoot, 0o755); mkErr != nil {
				return fmt.Errorf("重建运行时目录失败 %s: %w", runtimeRoot, mkErr)
			}
		}
	case errors.Is(rtErr, os.ErrNotExist):
		if mkErr := os.Mkdir(runtimeRoot, 0o755); mkErr != nil {
			if !errors.Is(mkErr, os.ErrExist) {
				return fmt.Errorf("创建运行时目录失败 %s: %w", runtimeRoot, mkErr)
			}
			if err := ensureNoReparseInChain(runtimeRoot); err != nil {
				return err
			}
			if racedInfo, stErr := os.Lstat(runtimeRoot); stErr != nil || !racedInfo.IsDir() || verifyOwnerErr(runtimeRoot) != nil {
				return fmt.Errorf("%w: 并发创建的预置运行时目录 %s 未通过管理员所有权校验", ErrUnsafeRuntimePath, runtimeRoot)
			}
		}
	default:
		return fmt.Errorf("检查运行时目录状态失败 %s: %w", runtimeRoot, rtErr)
	}
	if err := ensureNoReparseInChain(runtimeRoot); err != nil {
		return err
	}
	return r.lockDirectoryACL(ctx, runtimeRoot)
}

func (r *WindowsRuntime) verifyExistingRuntimeOwnerAndStructure(runtimeDir string, manifest bundled.RuntimeManifest) bool {
	if len(manifest.Files) == 0 {
		return false
	}
	for _, dir := range []string{r.enterpriseRootDir(), r.runtimeRootDir(), runtimeDir} {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		if err := ensureNoReparseInChain(dir); err != nil {
			return false
		}
		if !r.checkExistingAdminOwner(dir) {
			return false
		}
	}
	if !infra.HasManagedRuntimeMarker(runtimeDir) {
		return false
	}
	markerPath := filepath.Join(runtimeDir, infra.ManagedRuntimeMarkerFile)
	if !r.checkExistingAdminOwner(markerPath) {
		return false
	}
	if !verifyClientRuntimeTreeNoExtraFiles(runtimeDir, manifest) {
		return false
	}
	cleanRuntimeDir := filepath.Clean(runtimeDir)
	seenSubdir := map[string]struct{}{cleanRuntimeDir: {}}
	for _, entry := range manifest.Files {
		target := filepath.Join(runtimeDir, filepath.FromSlash(entry.Path))
		for cur := filepath.Clean(filepath.Dir(target)); cur != "" && len(cur) > len(cleanRuntimeDir); cur = filepath.Clean(filepath.Dir(cur)) {
			if _, seen := seenSubdir[cur]; seen {
				break
			}
			seenSubdir[cur] = struct{}{}
			if !r.checkExistingAdminOwner(cur) {
				return false
			}
		}
		if !r.checkExistingAdminOwner(target) {
			return false
		}
	}
	return true
}

func (r *WindowsRuntime) Prepare(ctx context.Context, logf func(string)) (prepared PreparedEngine, retErr error) {
	if logf == nil {
		logf = func(string) {}
	}
	if r.IsElevatedFn == nil || !r.IsElevatedFn() {
		return PreparedEngine{}, ErrElevationRequired
	}

	b, err := r.BundleFn()
	if err != nil {
		return PreparedEngine{}, fmt.Errorf("加载内置 OpenVPN 运行时包失败: %w", err)
	}
	manifest := b.Manifest()
	mode := r.driverMode()
	runtimeRoot := r.runtimeRootDir()
	runtimeDir := r.runtimeDirForBundle(b)
	createdRuntimeDir := false

	// If Prepare fails partway (including driver/adapter failure after extracting a brand-new
	// runtimeDir), roll back newly created artifacts and prune empty parents.
	defer func() {
		if retErr != nil {
			if createdRuntimeDir {
				_ = infra.SafeRemoveWindowsSubtree(runtimeDir)
			}
			removeDirIfEmptyWindows(runtimeRoot)
			removeDirIfEmptyWindows(r.enterpriseRootDir())
		}
	}()

	// Ensure EnterpriseVPN and runtime parent directories exist, are trusted (never adopting
	// a non-admin pre-created inode in place), and are ACL-locked before staging.
	if err := r.ensureTrustedRuntimeParents(ctx, nil); err != nil {
		return PreparedEngine{}, err
	}
	infra.SweepStaleWindowsStagingDirs(runtimeRoot)

	if err := r.checkRuntimePathsSafe(runtimeDir, manifest); err != nil {
		return PreparedEngine{}, err
	}

	reusedExisting := false
	if r.verifyExistingRuntimeOwnerAndStructure(runtimeDir, manifest) {
		// Enforce protected DACLs FIRST before verifying SHA-256 so no non-admin writer can race
		// between hash verification and ACL tightening.
		if lockErr := r.lockRuntimeSubtreeACL(ctx, runtimeDir, manifest); lockErr != nil {
			return PreparedEngine{}, lockErr
		}
		if r.verifyExtractedFiles(runtimeDir, manifest) {
			_ = infra.WriteRuntimeRoleMarker(runtimeDir, infra.ManagedClientRuntimeRoleFile, b.Fingerprint())
			rolePath := filepath.Join(runtimeDir, infra.ManagedClientRuntimeRoleFile)
			_ = lockWindowsPathACL(ctx, rolePath, false, windowsACLSharedRX, r.ensureAdminOwner, r.RunCmdFn, "锁定客户端角色标记 ACL 失败")
			reusedExisting = true
		}
	}

	if !reusedExisting {
		// If runtimeDir already exists but failed read-only admin ownership, marker, extra-file, or SHA-256 verification,
		// NEVER take ownership or run icacls in place (an attacker may still hold an open write handle on
		// the pre-created inode). Remove the untrusted subtree via handle-pinned SafeRemoveWindowsSubtree
		// (aborting immediately if locked) and deploy a brand-new inode via .staging-* atomic rename.
		_, existedBefore := os.Lstat(runtimeDir)
		if existedBefore == nil {
			if rmErr := infra.SafeRemoveWindowsSubtree(runtimeDir); rmErr != nil {
				return PreparedEngine{}, fmt.Errorf("清理不受信任或残缺运行时目录失败: %w", rmErr)
			}
		} else if !errors.Is(existedBefore, os.ErrNotExist) {
			return PreparedEngine{}, fmt.Errorf("检查运行时目录状态失败: %w", existedBefore)
		}

		logf("正在原子释放并校验内置 OpenVPN 运行时引擎...")
		tok, rerr := randomWindowsTempHex()
		if rerr != nil {
			return PreparedEngine{}, rerr
		}
		stagingDir := filepath.Join(runtimeRoot, fmt.Sprintf(".staging-%d-%s", os.Getpid(), tok))
		cleanupStaging := true
		defer func() {
			if cleanupStaging {
				_ = infra.SafeRemoveWindowsSubtree(stagingDir)
			}
		}()

		if err := r.prepareAndLockRuntimeDirs(ctx, stagingDir, manifest); err != nil {
			return PreparedEngine{}, err
		}
		if err := b.ExtractToDir(stagingDir); err != nil {
			return PreparedEngine{}, fmt.Errorf("释放内置运行时失败: %w", err)
		}
		if err := infra.WriteManagedRuntimeMarker(stagingDir, b.Fingerprint()); err != nil {
			return PreparedEngine{}, fmt.Errorf("写入运行时托管标记失败: %w", err)
		}
		if err := infra.WriteRuntimeRoleMarker(stagingDir, infra.ManagedClientRuntimeRoleFile, b.Fingerprint()); err != nil {
			return PreparedEngine{}, fmt.Errorf("写入客户端运行时角色标记失败: %w", err)
		}
		if err := r.lockRuntimeSubtreeACL(ctx, stagingDir, manifest); err != nil {
			return PreparedEngine{}, err
		}
		if err := r.checkRuntimePathsSafe(stagingDir, manifest); err != nil {
			return PreparedEngine{}, err
		}
		if !r.verifyExtractedFiles(stagingDir, manifest) {
			return PreparedEngine{}, bundled.ErrIntegrityFailed
		}

		if err := renameWindowsPathWithRetry(stagingDir, runtimeDir, nil, nil, nil); err != nil {
			// Another elevated process may have atomically published runtimeDir concurrently;
			// accept ONLY if it passes full admin-ownership + marker + extra-file + SHA-256 verification.
			if !r.verifyExtractedFiles(runtimeDir, manifest) {
				return PreparedEngine{}, fmt.Errorf("原子切换运行时目录失败: %w", err)
			}
		} else {
			cleanupStaging = false
			createdRuntimeDir = true
		}
		if !r.verifyExtractedFiles(runtimeDir, manifest) {
			return PreparedEngine{}, bundled.ErrIntegrityFailed
		}
	}
	logf("运行时目录权限隔离与 SHA-256 完整性复核通过")

	if err := r.ensureDCODriver(ctx, runtimeDir, logf); err != nil {
		return PreparedEngine{}, err
	}
	adapterName, err := r.ensureDCOAdapter(ctx, runtimeDir, logf)
	if err != nil {
		return PreparedEngine{}, err
	}

	pruneOldClientRuntimeFingerprintDirs(runtimeRoot, filepath.Base(runtimeDir))

	var extraArgs []string
	if mode.IsTAP() {
		extraArgs = []string{"--disable-dco"}
	}
	return PreparedEngine{
		OpenVPNPath: filepath.Join(runtimeDir, filepath.FromSlash(bundled.RelOpenVPNExe)),
		RuntimeDir:  runtimeDir,
		AdapterName: adapterName,
		ExtraArgs:   extraArgs,
	}, nil
}

func (r *WindowsRuntime) StartProcess(ctx context.Context, exePath string, args []string, workDir string) (ManagedProcess, error) {
	job, err := NewKillOnCloseJob()
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, exePath, args...)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	if err := cmd.Start(); err != nil {
		_ = job.Close()
		return nil, fmt.Errorf("启动隧道引擎进程失败: %w", err)
	}

	if err := job.AssignPID(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = job.Close()
		return nil, err
	}

	return &windowsManagedProcess{cmd: cmd, job: job}, nil
}

func quoteWindowsArg(arg string) string {
	if arg == "" {
		return `""`
	}
	needsQuote := strings.ContainsAny(arg, " \t\n\v\"")
	if !needsQuote {
		return arg
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if c == '\\' {
			backslashes++
			continue
		}
		if c == '"' {
			for j := 0; j < backslashes*2+1; j++ {
				b.WriteByte('\\')
			}
			b.WriteByte('"')
			backslashes = 0
			continue
		}
		for j := 0; j < backslashes; j++ {
			b.WriteByte('\\')
		}
		backslashes = 0
		b.WriteByte(c)
	}
	for j := 0; j < backslashes*2; j++ {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

func buildWindowsCmdParams(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = quoteWindowsArg(a)
	}
	return strings.Join(quoted, " ")
}

func buildClientElevateArgs(extraArgs []string, currentPID int) []string {
	out := make([]string, 0, len(extraArgs)+2)
	if currentPID > 0 {
		out = append(out, "--wait-exit-pid", strconv.Itoa(currentPID))
	}
	for i := 0; i < len(extraArgs); i++ {
		arg := extraArgs[i]
		if arg == "--" {
			out = append(out, extraArgs[i:]...)
			break
		}
		if arg == "--wait-exit-pid" || arg == "-wait-exit-pid" {
			if i+1 < len(extraArgs) {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "--wait-exit-pid=") || strings.HasPrefix(arg, "-wait-exit-pid=") {
			continue
		}
		out = append(out, arg)
	}
	return out
}

func (r *WindowsRuntime) ElevateSelf(extraArgs []string) error {
	exePath, err := ResolveSelfExecutable()
	if err != nil {
		return err
	}
	allArgs := buildClientElevateArgs(extraArgs, os.Getpid())
	params := buildWindowsCmdParams(allArgs)

	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	paramsPtr, err := windows.UTF16PtrFromString(params)
	if err != nil {
		return err
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(exePath))
	if err != nil {
		return err
	}

	sei := shellExecuteInfoW{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		fMask:        seeMaskFlagNoUI,
		hwnd:         uintptr(windows.GetForegroundWindow()),
		lpVerb:       verbPtr,
		lpFile:       filePtr,
		lpParameters: paramsPtr,
		lpDirectory:  dirPtr,
		nShow:        swShowNormal,
	}
	r1, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r1 == 0 {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return fmt.Errorf("%w，无法启动提权客户端", ErrElevationCanceled)
		}
		return fmt.Errorf("触发 Windows UAC 提权失败: %w", callErr)
	}
	return nil
}
