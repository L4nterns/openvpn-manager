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
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

type WindowsEnvironmentManager struct {
	Runtime            *WindowsRuntime
	ServiceManager     *WindowsServiceManager
	AutostartManager   *WindowsAutostartManager
	HasServerServiceFn func() bool
	verifyAdminOwnerFn func(target string) error
}

func NewWindowsEnvironmentManager() *WindowsEnvironmentManager {
	rt := NewWindowsRuntime()
	svcMgr := NewWindowsServiceManager()
	autoMgr := NewWindowsAutostartManager()
	m := &WindowsEnvironmentManager{
		Runtime:          rt,
		ServiceManager:   svcMgr,
		AutostartManager: autoMgr,
	}
	m.HasServerServiceFn = m.defaultHasServerService
	return m
}

func inspectPlatformEnvironment(ctx context.Context, profile LoadedProfile, vault *VaultStore) EnvironmentFootprint {
	return NewWindowsEnvironmentManager().Inspect(ctx, profile, vault)
}

func cleanupPlatformEnvironment(ctx context.Context, opts CleanupOptions) (CleanupResult, error) {
	return NewWindowsEnvironmentManager().Cleanup(ctx, opts)
}

func (m *WindowsEnvironmentManager) runtimeOrDefault() *WindowsRuntime {
	if m.Runtime != nil {
		return m.Runtime
	}
	return NewWindowsRuntime()
}

func (m *WindowsEnvironmentManager) serviceMgrOrDefault() *WindowsServiceManager {
	if m.ServiceManager != nil {
		return m.ServiceManager
	}
	return NewWindowsServiceManager()
}

func (m *WindowsEnvironmentManager) autostartMgrOrDefault() *WindowsAutostartManager {
	if m.AutostartManager != nil {
		return m.AutostartManager
	}
	if m.Runtime != nil {
		binDir := filepath.Join(m.Runtime.enterpriseRootDir(), "bin")
		hasSvcFn := defaultWindowsHasClientService
		if m.ServiceManager != nil {
			if strings.TrimSpace(m.ServiceManager.ServiceBinDir) != "" {
				binDir = m.ServiceManager.ServiceBinDir
			}
			svcMgr := m.ServiceManager
			hasSvcFn = func(ctx context.Context, profile LoadedProfile) bool {
				if !profile.Bound {
					return false
				}
				st, err := svcMgr.Status(ctx, profile)
				return err == nil && st.Installed
			}
		}
		return &WindowsAutostartManager{
			BinDir:                binDir,
			IsElevatedFn:          m.Runtime.IsElevatedFn,
			RunCmdFn:              m.Runtime.RunCmdFn,
			EnsureAdminOwnerFn:    m.Runtime.EnsureAdminOwnerFn,
			EnsureTrustedDirFn:    infra.EnsureTrustedWindowsSystemDir,
			CurrentUserSIDFn:      currentWindowsUserSID,
			SelfExePathFn:         ResolveSelfExecutable,
			HasServiceInstalledFn: hasSvcFn,
			DeleteTaskFolderFn:    deleteEmptyWindowsTaskFolderCOM,
		}
	}
	return NewWindowsAutostartManager()
}

// defaultHasServerService reports whether our co-located server binary is installed
// under <ProgramData>\EnterpriseVPN\bin\. It intentionally does NOT inspect preserved
// server/ data directories or Windows SCM so preserved server data never blocks client
// driver or shared runtime cleanup.
func (m *WindowsEnvironmentManager) defaultHasServerService() bool {
	rt := m.runtimeOrDefault()
	root := rt.enterpriseRootDir()
	info, err := os.Stat(filepath.Join(root, "bin", version.ServerBinaryName+".exe"))
	return err == nil && !info.IsDir()
}

func (m *WindowsEnvironmentManager) hasServerService() bool {
	if m.HasServerServiceFn != nil {
		return m.HasServerServiceFn()
	}
	return m.defaultHasServerService()
}

// verifyAdminOwnedWindows verifies (read-only, without mutating NTFS ownership) that target
// has no reparse points in its path chain and is owned by BUILTIN\Administrators or LocalSystem.
func verifyAdminOwnedWindows(target string) error {
	if err := ensureNoReparseInChain(target); err != nil {
		return err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("构造管理员 SID 失败: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("构造系统 SID 失败: %w", err)
	}
	h, err := openVerifiedNonReparseHandle(target, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return fmt.Errorf("读取对象 NTFS 所有者失败 (%s): %w", target, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || !isTrustedWindowsAdminOwner(owner, adminSID, systemSID) {
		return fmt.Errorf("%w: 对象非管理员或系统账户所有 (%s)", infra.ErrPermissionDenied, target)
	}
	return nil
}

func (m *WindowsEnvironmentManager) checkExtractedToolAdminOwnerErr(target string) error {
	if m.verifyAdminOwnerFn != nil {
		return m.verifyAdminOwnerFn(target)
	}
	if !isCurrentProcessElevated() {
		return nil
	}
	return verifyAdminOwnedWindows(target)
}

func (m *WindowsEnvironmentManager) checkExtractedToolAdminOwned(target string) bool {
	return m.checkExtractedToolAdminOwnerErr(target) == nil
}

func findClientManifestEntry(mf bundled.RuntimeManifest, relPath string) (bundled.RuntimeFileEntry, bool) {
	norm := strings.TrimSpace(filepath.ToSlash(relPath))
	for _, entry := range mf.Files {
		if entry.Path == norm {
			return entry, true
		}
	}
	return bundled.RuntimeFileEntry{}, false
}

func verifySingleExtractedFile(target string, entry bundled.RuntimeFileEntry) bool {
	if err := ensureNoReparseInChain(target); err != nil {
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
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(info, finfo) || finfo.Size() != entry.Size {
		return false
	}
	h := sha256.New()
	n, copyErr := io.Copy(h, f)
	if copyErr != nil || n != entry.Size {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), entry.SHA256)
}

// findExtractedTool locates an already-extracted, manifest-verified tool (e.g. bin/tapctl.exe)
// inside <ProgramDataDir>\EnterpriseVPN\runtime without mutating disk.
func (m *WindowsEnvironmentManager) findExtractedTool(relPath string) string {
	rt := m.runtimeOrDefault()
	if rt.BundleFn == nil {
		return ""
	}
	b, err := rt.BundleFn()
	if err != nil || b == nil {
		return ""
	}
	mf := b.Manifest()
	toolEntry, ok := findClientManifestEntry(mf, relPath)
	if !ok {
		return ""
	}
	vcEntry, hasVC := findClientManifestEntry(mf, bundled.RelVCRuntimeDLL)

	rtRoot := rt.runtimeRootDir()
	verifyDirCandidate := func(rtDir string) string {
		cand := filepath.Join(rtDir, filepath.FromSlash(relPath))
		if err := ensureNoReparseInChain(cand); err != nil {
			return ""
		}
		if info, serr := os.Lstat(cand); serr != nil || !info.Mode().IsRegular() {
			return ""
		}
		if !m.checkExtractedToolAdminOwned(rt.enterpriseRootDir()) ||
			!m.checkExtractedToolAdminOwned(rtRoot) ||
			!m.checkExtractedToolAdminOwned(rtDir) ||
			!m.checkExtractedToolAdminOwned(filepath.Dir(cand)) ||
			!m.checkExtractedToolAdminOwned(cand) {
			return ""
		}
		if !verifySingleExtractedFile(cand, toolEntry) {
			return ""
		}
		if hasVC && !strings.EqualFold(filepath.ToSlash(relPath), bundled.RelVCRuntimeDLL) {
			vcCand := filepath.Join(rtDir, filepath.FromSlash(bundled.RelVCRuntimeDLL))
			if err := ensureNoReparseInChain(vcCand); err != nil {
				return ""
			}
			if !m.checkExtractedToolAdminOwned(vcCand) {
				return ""
			}
			if !verifySingleExtractedFile(vcCand, vcEntry) {
				return ""
			}
		}
		return cand
	}

	if cand := verifyDirCandidate(rt.runtimeDirForBundle(b)); cand != "" {
		return cand
	}
	if err := ensureNoReparseInChain(rtRoot); err != nil {
		return ""
	}
	entries, err := os.ReadDir(rtRoot)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		if cand := verifyDirCandidate(filepath.Join(rtRoot, name)); cand != "" {
			return cand
		}
	}
	return ""
}

type netshCol struct {
	start int
	text  string
}

func splitMultiSpaceColumns(line string) []netshCol {
	var cols []netshCol
	n := len(line)
	i := 0
	for i < n {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		start := i
		for i < n {
			if line[i] == '\t' {
				break
			}
			if line[i] == ' ' && i+1 < n && line[i+1] == ' ' {
				break
			}
			i++
		}
		cols = append(cols, netshCol{
			start: start,
			text:  strings.TrimSpace(line[start:i]),
		})
	}
	return cols
}

func extractNetshInterfaceName(line string) string {
	cols := splitMultiSpaceColumns(line)
	switch {
	case len(cols) >= 4:
		// Standard netsh table separated by 2+ spaces: preserve internal spaces in Interface Name.
		return strings.TrimSpace(line[cols[3].start:])
	case len(cols) == 3:
		// Locale where Admin/State column has spaces and overflowed into a single space before Type
		// (e.g. German "Nicht verbunden Dediziert", Turkish "Bağlantı Kesildi Adanmış").
		return cols[2].text
	case len(cols) == 2 && len(strings.Fields(cols[0].text)) >= 3:
		// Locale where both Admin State and State overflowed to single spaces before Type.
		return cols[1].text
	default:
		// Fallback for single-space-delimited tables.
		fields := strings.Fields(line)
		if len(fields) < 4 {
			return ""
		}
		return strings.TrimSpace(strings.Join(fields[3:], " "))
	}
}

func parseNetshAdaptersForMode(output string, mode infra.WindowsDriverMode) ([]AdapterInfo, bool) {
	if mode == "" {
		mode = infra.DetectWindowsDriverMode()
	}
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	validTable := false
	var adapters []AdapterInfo
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "----") {
			validTable = true
			continue
		}
		if !validTable {
			continue
		}
		// Netsh table columns: Admin State | State | Type | Interface Name (may contain spaces)
		name := extractNetshInterfaceName(line)
		if name == "" {
			continue
		}
		low := strings.ToLower(name)
		switch {
		case strings.EqualFold(name, enterpriseAdapterName) || strings.EqualFold(name, version.WindowsServerAdapterName):
			adapters = append(adapters, AdapterInfo{Name: name, Driver: mode.DisplayName()})
		case strings.Contains(low, "data channel offload"):
			adapters = append(adapters, AdapterInfo{Name: name, Driver: "ovpn-dco"})
		case strings.Contains(low, "tap-windows") && !strings.Contains(low, "viscosity"):
			adapters = append(adapters, AdapterInfo{Name: name, Driver: "tap-windows6"})
		}
	}
	return adapters, validTable
}

func (m *WindowsEnvironmentManager) listWindowsAdapters(ctx context.Context) ([]AdapterInfo, bool) {
	rt := m.runtimeOrDefault()
	if rt.RunCmdFn == nil {
		return nil, false
	}
	mode := rt.driverMode()
	// Prefer System32 netsh.exe first so periodic inspections and pre-cleanup checks never
	// execute binaries inside ProgramData\EnterpriseVPN\runtime\.
	netshExe := resolveSystem32Exe("netsh.exe")
	netshCtx, netshCancel := withProbeTimeout(ctx)
	out, code, err := rt.RunCmdFn(netshCtx, netshExe, "interface", "show", "interface")
	netshCancel()
	if err == nil && code == 0 {
		if adapters, ok := parseNetshAdaptersForMode(string(out), mode); ok {
			return adapters, true
		}
	}
	if tapctlExe := m.findExtractedTool(bundled.RelTapctlExe); tapctlExe != "" {
		tapCtx, tapCancel := withProbeTimeout(ctx)
		tapOut, tapCode, tapErr := rt.RunCmdFn(tapCtx, tapctlExe, "list")
		tapCancel()
		if tapErr == nil && tapCode == 0 {
			return ParseTapctlList(string(tapOut)), true
		}
	}
	return nil, false
}

func hasEnterpriseVPNAdapter(adapters []AdapterInfo) bool {
	for _, a := range adapters {
		if strings.EqualFold(strings.TrimSpace(a.Name), enterpriseAdapterName) {
			return true
		}
	}
	return false
}

func hasServerAdapter(adapters []AdapterInfo) bool {
	for _, a := range adapters {
		if strings.EqualFold(strings.TrimSpace(a.Name), version.WindowsServerAdapterName) {
			return true
		}
	}
	return false
}

func isEmptyDirWindows(dir string) bool {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return false
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return false
	}
	if err := ensureNoReparseInChain(absDir); err != nil {
		return false
	}
	entries, err := os.ReadDir(absDir)
	return err == nil && len(entries) == 0
}

func (m *WindowsEnvironmentManager) detectDriverForMode(ctx context.Context, mode infra.WindowsDriverMode) bool {
	rt := m.runtimeOrDefault()
	if mode == "" {
		mode = rt.driverMode()
	}
	if rt.RunCmdFn != nil {
		pnputilExe := resolveSystem32Exe("pnputil.exe")
		pCtx, pCancel := withProbeTimeout(ctx)
		out, code, err := rt.RunCmdFn(pCtx, pnputilExe, "/enum-drivers")
		pCancel()
		if err == nil && code == 0 {
			return len(infra.ParsePnputilDriverInfsForMode(string(out), mode)) > 0
		}
	}
	return rt.hasDriverInStore(mode)
}

func (m *WindowsEnvironmentManager) tunnelLockTempBaseDir() string {
	rt := m.runtimeOrDefault()
	progData := infra.ResolveWindowsProgramDataDir()
	if strings.EqualFold(filepath.Clean(rt.ProgramDataDir), filepath.Clean(progData)) {
		return ""
	}
	return filepath.Join(rt.enterpriseRootDir(), "sessions")
}

func isOwnProcessRetiredWindowsTemp(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	prefix := fmt.Sprintf(".old-%d-", os.Getpid())
	return strings.HasPrefix(low, prefix) && strings.HasSuffix(low, ".tmp")
}

func dirContainsOnlyOwnRetiredWindowsTemp(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() || !isOwnProcessRetiredWindowsTemp(entry.Name()) {
			return false
		}
	}
	return true
}

func (m *WindowsEnvironmentManager) hasClientRuntimeFiles(profile LoadedProfile, hasServer, hasOtherClient bool) bool {
	rt := m.runtimeOrDefault()
	root := rt.enterpriseRootDir()
	binDir := filepath.Join(root, "bin")
	if !hasOtherClient {
		if _, err := os.Lstat(filepath.Join(root, "sessions")); err == nil {
			return true
		}
		if _, err := os.Lstat(filepath.Join(root, "service")); err == nil {
			return true
		}
		if !hasServer {
			if _, err := os.Lstat(filepath.Join(root, "runtime")); err == nil {
				return true
			}
			if _, err := os.Lstat(binDir); err == nil && !dirContainsOnlyOwnRetiredWindowsTemp(binDir) {
				return true
			}
			if isEmptyDirWindows(root) {
				return true
			}
		}
	}
	svcMgr := m.serviceMgrOrDefault()
	autoMgr := m.autostartMgrOrDefault()
	if entries, err := os.ReadDir(binDir); err == nil {
		var ownSvcBase, ownAutoBase string
		if profile.Bound {
			ownSvcBase = filepath.Base(svcMgr.ManagedBinaryPath(profile))
			ownAutoBase = filepath.Base(autoMgr.ManagedBinaryPath(profile))
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if isOwnProcessRetiredWindowsTemp(name) {
				continue
			}
			low := strings.ToLower(name)
			if profile.Bound {
				if (ownSvcBase != "" && strings.EqualFold(name, ownSvcBase)) ||
					(ownAutoBase != "" && strings.EqualFold(name, ownAutoBase)) {
					return true
				}
			} else if !hasOtherClient && strings.HasPrefix(low, version.ClientBinaryName+"-") {
				return true
			}
			if !hasOtherClient && (strings.Contains(low, ".retired.") || isManagedWindowsTempArtifact(name)) {
				return true
			}
		}
	}
	if profile.Bound {
		if _, err := os.Lstat(svcMgr.ManagedBinaryPath(profile)); err == nil {
			return true
		}
		if _, err := os.Lstat(autoMgr.ManagedBinaryPath(profile)); err == nil {
			return true
		}
		if credPath, err := svcMgr.CredFilePath(profile.ProfileHash); err == nil {
			if _, err := os.Lstat(credPath); err == nil {
				return true
			}
		}
		if logPath := svcMgr.ServiceLogPath(profile); logPath != "" {
			if _, err := os.Lstat(logPath); err == nil {
				return true
			}
			if _, err := os.Lstat(logPath + ".1"); err == nil {
				return true
			}
		}
	}
	return false
}

func (m *WindowsEnvironmentManager) hasOtherClientBinaries(profile LoadedProfile) bool {
	svcMgr := m.serviceMgrOrDefault()
	autoMgr := m.autostartMgrOrDefault()
	entries, err := os.ReadDir(svcMgr.binDir())
	if err != nil {
		return false
	}
	ownSvcBase := ""
	ownAutoBase := ""
	if profile.Bound {
		ownSvcBase = filepath.Base(svcMgr.ManagedBinaryPath(profile))
		ownAutoBase = filepath.Base(autoMgr.ManagedBinaryPath(profile))
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		low := strings.ToLower(name)
		if !strings.HasPrefix(low, version.ClientBinaryName+"-") || !strings.HasSuffix(low, ".exe") {
			continue
		}
		if (ownSvcBase != "" && strings.EqualFold(name, ownSvcBase)) ||
			(ownAutoBase != "" && strings.EqualFold(name, ownAutoBase)) {
			continue
		}
		return true
	}
	return false
}

func (m *WindowsEnvironmentManager) Inspect(ctx context.Context, profile LoadedProfile, vault *VaultStore) EnvironmentFootprint {
	rt := m.runtimeOrDefault()
	svcMgr := m.serviceMgrOrDefault()
	autoMgr := m.autostartMgrOrDefault()

	elevated := rt.IsElevatedFn != nil && rt.IsElevatedFn()
	fp := EnvironmentFootprint{
		OS:         runtime.GOOS,
		IsElevated: elevated,
		CanElevate: !elevated,
	}

	// 1. Local saved records (Vault) — inspected first so autostart summary reflects AutoLogin state.
	hasAutoLogin := populateVaultFootprint(&fp, vault, profile)

	// 2. Desktop autostart & headless service
	var autoInfo AutostartStatusInfo
	var svcInfo ServiceStatusInfo
	if profile.Bound {
		autoInfo, _ = autoMgr.Status(ctx, profile)
		svcInfo, _ = svcMgr.Status(ctx, profile)
	}
	populateAutostartFootprint(&fp, autoInfo, profile, !elevated, hasAutoLogin)
	populateServiceFootprint(&fp, svcInfo, profile)

	// 3. Virtual adapter (EnterpriseVPN-Client)
	adapters, _ := m.listWindowsAdapters(ctx)
	if hasEnterpriseVPNAdapter(adapters) {
		fp.AdapterInstalled = true
		fp.AdapterName = enterpriseAdapterName
		fp.AdapterStatus = EnvStatusInstalled
		fp.AdapterSummary = enterpriseAdapterName
	} else {
		fp.AdapterInstalled = false
		fp.AdapterStatus = EnvStatusClean
		fp.AdapterSummary = "待创建，首次连接时自动创建"
	}

	// 4. Virtual tunnel driver (ovpn-dco on Build >= 19041, tap-windows6 on Server 2016/2019).
	// DriverStore packages are managed by Windows and never deleted on uninstall.
	mode := rt.driverMode()
	drvName := mode.DisplayName()
	driverInstalled := m.detectDriverForMode(ctx, mode)
	hasCoLocatedServer := m.hasServerService() || hasServerAdapter(adapters)
	hasOtherClient := m.hasOtherClientBinaries(profile)
	if driverInstalled {
		fp.DriverInstalled = true
		fp.DriverName = drvName
		fp.DriverStatus = EnvStatusInstalled
		fp.DriverSummary = drvName + "（系统驱动库托管）"
	} else {
		fp.DriverInstalled = false
		fp.DriverName = drvName
		fp.DriverStatus = EnvStatusClean
		fp.DriverSummary = "首次连接时自动安装"
	}

	// Runtime / system footprint (DriverStore packages are OS-managed and not treated as removable residue)
	fp.RuntimeFilesPresent = m.hasClientRuntimeFiles(profile, hasCoLocatedServer, hasOtherClient)
	fp.HasSystemFootprint = fp.AutostartEnabled || fp.ServiceInstalled || fp.AdapterInstalled || fp.RuntimeFilesPresent
	fp.HasRemovableSystemComponents = fp.HasSystemFootprint
	fp.NeedsElevationForSystemCleanup = fp.HasSystemFootprint && !fp.IsElevated
	return fp
}

var windowsRemoveRetryBackoffs = []time.Duration{
	25 * time.Millisecond,
	50 * time.Millisecond,
	75 * time.Millisecond,
	100 * time.Millisecond,
	150 * time.Millisecond,
	200 * time.Millisecond,
	225 * time.Millisecond,
	250 * time.Millisecond,
	250 * time.Millisecond,
	250 * time.Millisecond,
}

func isRetryableWindowsRemoveErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	var errno windows.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.ERROR_ACCESS_DENIED, windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION, windows.ERROR_DIR_NOT_EMPTY:
			return true
		}
	}
	return false
}

func openPinnedNonReparseHandle(path string, access uint32) (windows.Handle, windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, info, err
	}
	// Deliberately omit FILE_SHARE_DELETE so neither this node nor any ancestor can be
	// renamed or swapped for a junction/symlink while the handle is pinned open.
	h, err := windows.CreateFile(
		ptr,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, info, err
	}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, info, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, info, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, path)
	}
	return h, info, nil
}

func clearReadOnlyAttrVerifiedHandle(path string) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return
	}
	if err := ensureNoReparseInChain(absPath); err != nil {
		return
	}
	h, info, err := openPinnedNonReparseHandle(absPath, windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	if info.FileAttributes&windows.FILE_ATTRIBUTE_READONLY == 0 {
		return
	}
	// Never mutate attributes on multi-link regular files.
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && info.NumberOfLinks > 1 {
		return
	}
	type winFileBasicInfo struct {
		CreationTime   int64
		LastAccessTime int64
		LastWriteTime  int64
		ChangeTime     int64
		FileAttributes uint32
		_              uint32
	}
	newAttrs := info.FileAttributes &^ windows.FILE_ATTRIBUTE_READONLY
	if newAttrs == 0 {
		newAttrs = windows.FILE_ATTRIBUTE_NORMAL
	}
	basic := winFileBasicInfo{FileAttributes: newAttrs}
	_ = windows.SetFileInformationByHandle(
		h,
		windows.FileBasicInfo,
		(*byte)(unsafe.Pointer(&basic)),
		uint32(unsafe.Sizeof(basic)),
	)
}

func removeWindowsPathWithRetry(path string, removeFn func(string) error, chmodFn func(string, os.FileMode) error, sleepFn func(time.Duration)) error {
	_ = chmodFn // Never invoke path-based os.Chmod (follows symlinks/hardlinks).
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := ensureNoReparseInChain(absPath); err != nil {
		return err
	}
	if removeFn == nil {
		return infra.SafeRemoveWindowsSubtree(absPath)
	}
	if sleepFn == nil {
		sleepFn = time.Sleep
	}
	var lastErr error
	for attempt := 0; attempt <= len(windowsRemoveRetryBackoffs); attempt++ {
		if attempt > 0 {
			if err := ensureNoReparseInChain(absPath); err != nil {
				return err
			}
			clearReadOnlyAttrVerifiedHandle(absPath)
			sleepFn(windowsRemoveRetryBackoffs[attempt-1])
		}
		err := removeFn(path)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		lastErr = err
		if !isRetryableWindowsRemoveErr(err) {
			return err
		}
	}
	return lastErr
}

func renameWindowsPathWithRetry(src, dst string, renameFn func(string, string) error, chmodFn func(string, os.FileMode) error, sleepFn func(time.Duration)) error {
	_ = chmodFn // Never invoke path-based os.Chmod (follows symlinks/hardlinks).
	absSrc, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	absDst, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	if err := ensureNoReparseInChain(absSrc); err != nil {
		return err
	}
	if err := ensureNoReparseInChain(absDst); err != nil {
		return err
	}
	if renameFn == nil {
		renameFn = os.Rename
	}
	if sleepFn == nil {
		sleepFn = time.Sleep
	}
	var lastErr error
	for attempt := 0; attempt <= len(windowsRemoveRetryBackoffs); attempt++ {
		if attempt > 0 {
			if err := ensureNoReparseInChain(absSrc); err != nil {
				return err
			}
			if err := ensureNoReparseInChain(absDst); err != nil {
				return err
			}
			clearReadOnlyAttrVerifiedHandle(absDst)
			sleepFn(windowsRemoveRetryBackoffs[attempt-1])
		}
		err := renameFn(src, dst)
		if err == nil {
			return nil
		}
		lastErr = err
		if !isRetryableWindowsRemoveErr(err) {
			return err
		}
	}
	return lastErr
}

func removeDirIfEmptyWindows(dir string) bool {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return false
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil || filepath.Dir(absDir) == absDir {
		return false
	}
	if err := ensureNoReparseInChain(absDir); err != nil {
		return false
	}
	// Pin absDir without FILE_SHARE_DELETE and delete directly via the verified handle.
	// NTFS atomically rejects FileDispositionInfo with ERROR_DIR_NOT_EMPTY when non-empty,
	// eliminating both os.ReadDir sharing conflicts and ancestor junction TOCTOU races.
	h, info, err := openPinnedNonReparseHandle(absDir, windows.DELETE|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if err := ensureNoReparseInChain(absDir); err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return false
	}
	var disp byte = 1
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &disp, 1) == nil
}

func lockAdminOnlyDirACL(ctx context.Context, rt *WindowsRuntime, targetDir string) error {
	return lockWindowsPathACL(ctx, targetDir, true, windowsACLAdminOnly, rt.ensureAdminOwner, rt.RunCmdFn, "锁定清理临时目录 ACL 失败")
}

func lockAdminOnlyFileACL(ctx context.Context, rt *WindowsRuntime, targetFile string) error {
	return lockWindowsPathACL(ctx, targetFile, false, windowsACLAdminOnly, rt.ensureAdminOwner, rt.RunCmdFn, "锁定清理工具文件 ACL 失败")
}

func sweepStaleWindowsCleanupDirs(runtimeRoot string) {
	if strings.TrimSpace(runtimeRoot) == "" {
		return
	}
	if err := ensureNoReparseInChain(runtimeRoot); err != nil {
		return
	}
	entries, err := os.ReadDir(runtimeRoot)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), ".cleanup-") {
			continue
		}
		rest := strings.TrimPrefix(entry.Name(), ".cleanup-")
		if dash := strings.IndexByte(rest, '-'); dash > 0 {
			if pid, perr := strconv.Atoi(rest[:dash]); perr == nil && pid > 0 && isProcessAlive(pid) {
				continue
			}
		}
		_ = infra.SafeRemoveWindowsSubtree(filepath.Join(runtimeRoot, entry.Name()))
	}
}

func (m *WindowsEnvironmentManager) resolveTapctlForCleanup(ctx context.Context) (exePath string, cleanup func()) {
	cleanup = func() {}
	rt := m.runtimeOrDefault()

	// Prefer calling tapctl.exe directly inside runtime\<fp16>\bin\ BEFORE deleting runtime\,
	// eliminating ProgramData\EnterpriseVPN\tmp\ completely.
	if existing := m.findExtractedTool(bundled.RelTapctlExe); existing != "" {
		return existing, cleanup
	}

	// Fallback only when runtime\ is already absent: stage inside admin-locked
	// <ProgramData>\EnterpriseVPN\runtime\.cleanup-<pid>-<rand> (NEVER %TEMP%), lock to
	// SYSTEM + Administrators BEFORE extracting, lock the full extracted tree, and verify
	// hashes AFTER locking.
	if rt.BundleFn == nil || rt.RunCmdFn == nil {
		return "", cleanup
	}
	b, err := rt.BundleFn()
	if err != nil || b == nil {
		return "", cleanup
	}
	mf := b.Manifest()

	enterpriseRoot := rt.enterpriseRootDir()
	runtimeRoot := rt.runtimeRootDir()
	pruneEmptyParents := func() {
		removeDirIfEmptyWindows(runtimeRoot)
		removeDirIfEmptyWindows(enterpriseRoot)
	}

	if err := rt.ensureTrustedRuntimeParents(ctx, m.checkExtractedToolAdminOwnerErr); err != nil {
		pruneEmptyParents()
		return "", cleanup
	}

	tok, err := randomWindowsTempHex()
	if err != nil {
		pruneEmptyParents()
		return "", cleanup
	}
	stagingDir := filepath.Join(runtimeRoot, fmt.Sprintf(".cleanup-%d-%s", os.Getpid(), tok))
	cleaned := false
	removeTmp := func() {
		if cleaned {
			return
		}
		cleaned = true
		_ = infra.SafeRemoveWindowsSubtree(stagingDir)
		pruneEmptyParents()
	}

	if err := os.Mkdir(stagingDir, 0o700); err != nil {
		pruneEmptyParents()
		return "", cleanup
	}
	if err := ensureNoReparseInChain(stagingDir); err != nil {
		removeTmp()
		return "", cleanup
	}

	stagingDirs := []string{stagingDir}
	seenDir := map[string]struct{}{stagingDir: {}}
	for _, entry := range mf.Files {
		parent := filepath.Dir(filepath.Join(stagingDir, filepath.FromSlash(entry.Path)))
		if _, ok := seenDir[parent]; !ok {
			seenDir[parent] = struct{}{}
			stagingDirs = append(stagingDirs, parent)
		}
	}
	if err := lockAdminOnlyDirACL(ctx, rt, stagingDir); err != nil {
		removeTmp()
		return "", cleanup
	}
	for _, dir := range stagingDirs[1:] {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			removeTmp()
			return "", cleanup
		}
		if err := ensureNoReparseInChain(dir); err != nil {
			removeTmp()
			return "", cleanup
		}
		if err := lockAdminOnlyDirACL(ctx, rt, dir); err != nil {
			removeTmp()
			return "", cleanup
		}
	}
	if err := rt.checkRuntimePathsSafe(stagingDir, mf); err != nil {
		removeTmp()
		return "", cleanup
	}

	if err := b.ExtractToDir(stagingDir); err != nil {
		removeTmp()
		return "", cleanup
	}
	if err := rt.checkRuntimePathsSafe(stagingDir, mf); err != nil {
		removeTmp()
		return "", cleanup
	}
	for _, dir := range stagingDirs {
		if err := lockAdminOnlyDirACL(ctx, rt, dir); err != nil {
			removeTmp()
			return "", cleanup
		}
	}
	for _, entry := range mf.Files {
		target := filepath.Join(stagingDir, filepath.FromSlash(entry.Path))
		if isRP, rerr := hasReparsePoint(target); rerr != nil || isRP {
			removeTmp()
			return "", cleanup
		}
		if err := lockAdminOnlyFileACL(ctx, rt, target); err != nil {
			removeTmp()
			return "", cleanup
		}
	}
	if !verifyExtractedFilesWithOwner(enterpriseRoot, runtimeRoot, stagingDir, mf, false, m.checkExtractedToolAdminOwned) {
		removeTmp()
		return "", cleanup
	}
	cand := filepath.Join(stagingDir, filepath.FromSlash(bundled.RelTapctlExe))
	if isRP, rerr := hasReparsePoint(cand); rerr != nil || isRP {
		removeTmp()
		return "", cleanup
	}
	return cand, removeTmp
}

func isDefaultWindowsVaultDir(baseDir string) bool {
	if strings.TrimSpace(baseDir) == "" {
		return true
	}
	def := DefaultVaultDir()
	if strings.TrimSpace(def) == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(baseDir), filepath.Clean(def))
}

func (m *WindowsEnvironmentManager) Cleanup(ctx context.Context, opts CleanupOptions) (CleanupResult, error) {
	rt := m.runtimeOrDefault()
	svcMgr := m.serviceMgrOrDefault()
	autoMgr := m.autostartMgrOrDefault()
	vault := opts.Vault
	if vault == nil {
		vault = NewVaultStore("")
	}

	var steps []string

	if opts.Engine != nil && opts.Engine.IsTunnelActive() {
		opts.Engine.Disconnect()
		steps = append(steps, "已断开当前活跃安全隧道")
	}

	before := m.Inspect(ctx, opts.Profile, vault)

	if before.HasSystemFootprint && !before.IsElevated {
		return CleanupResult{
			OK:          false,
			Environment: before,
		}, ErrElevationRequired
	}

	stoppedOther, otherProfileBusy := StopSameProfileTunnelHolder(ctx, m.tunnelLockTempBaseDir(), opts.Profile, 5*time.Second)
	if stoppedOther {
		steps = append(steps, "已停止同配置的另一运行中安全隧道进程")
	}

	if before.IsElevated {
		// Prevent concurrent /api/status Inspect() polls from spawning tools inside runtime\
		// while Cleanup removes the runtime subtree.
		windowsRuntimeFSGuard.Lock()
		guardLocked := true
		unlockGuard := func() {
			if guardLocked {
				guardLocked = false
				windowsRuntimeFSGuard.Unlock()
			}
		}
		defer unlockGuard()

		// 1a. Unconditionally & idempotently disable desktop autostart task, empty \EnterpriseVPN
		// task folder, and managed binary even if pre-cleanup Status() failed to detect it.
		if opts.Profile.Bound {
			if err := autoMgr.Disable(ctx, opts.Profile); err != nil {
				return CleanupResult{OK: false, Steps: steps, Environment: before}, err
			}
			if before.AutostartEnabled {
				steps = append(steps, fmt.Sprintf("已关闭并移除客户端开机自启计划任务 (%s) 及托管程序副本", before.AutostartName))
			}
		}

		// 1b. Idempotently uninstall headless client Windows service whenever profile is bound
		// (logging only when the service was installed).
		if opts.Profile.Bound {
			if err := svcMgr.Uninstall(ctx, opts.Profile); err != nil {
				if before.ServiceInstalled || !errors.Is(err, os.ErrNotExist) {
					return CleanupResult{OK: false, Steps: steps, Environment: before}, err
				}
			} else if before.ServiceInstalled {
				steps = append(steps, fmt.Sprintf("已停止并卸载客户端系统服务 (%s) 及托管程序副本", before.ServiceName))
			}
		}

		hasServerBinary := m.hasServerService()
		hasOtherClient := m.hasOtherClientBinaries(opts.Profile) || otherProfileBusy

		// 2. Delete EnterpriseVPN-Client virtual adapter via tapctl.exe when adapter or runtime files exist.
		// Windows DriverStore packages are intentionally left managed by the OS so uninstall never disrupts
		// co-installed VPN software.
		var remainingAdapters []AdapterInfo
		deletedAdapterCount := 0
		if before.AdapterInstalled || before.RuntimeFilesPresent {
			if hasOtherClient {
				steps = append(steps, fmt.Sprintf("检测到本机仍安装有其他客户端托管副本，已安全保留共享虚拟网卡 (%s)", enterpriseAdapterName))
			} else {
				tapctlExe, cleanupTapctl := m.resolveTapctlForCleanup(ctx)
				defer cleanupTapctl()

				if tapctlExe == "" {
					if before.AdapterInstalled || rt.BundleFn != nil {
						return CleanupResult{OK: false, Steps: steps, Environment: before},
							fmt.Errorf("无法定位或释放虚拟网卡管理工具 tapctl.exe，未能核验并移除客户端虚拟网卡 %s", enterpriseAdapterName)
					}
				} else if rt.RunCmdFn == nil {
					return CleanupResult{OK: false, Steps: steps, Environment: before},
						fmt.Errorf("无法执行虚拟网卡管理工具 tapctl.exe，未能核验并移除客户端虚拟网卡 %s", enterpriseAdapterName)
				} else {
					listCtx, listCancel := withProbeTimeout(ctx)
					out, code, err := rt.RunCmdFn(listCtx, tapctlExe, "list")
					listCancel()
					if err != nil || code != 0 {
						return CleanupResult{OK: false, Steps: steps, Environment: before},
							fmt.Errorf("查询虚拟网卡列表失败，未能移除 %s (exit=%d): %s", enterpriseAdapterName, code, formatClientWinCmdErr(out, code, err))
					}
					adapters := ParseTapctlList(string(out))
					for _, a := range adapters {
						if strings.EqualFold(strings.TrimSpace(a.Name), enterpriseAdapterName) && strings.TrimSpace(a.GUID) != "" {
							delCtx, delCancel := withDriverInstallTimeout(ctx)
							delOut, delCode, delErr := rt.RunCmdFn(delCtx, tapctlExe, "delete", a.GUID)
							delCancel()
							if delErr != nil || delCode != 0 {
								return CleanupResult{OK: false, Steps: steps, Environment: before},
									fmt.Errorf("移除 %s 虚拟网卡失败 (exit=%d): %s", enterpriseAdapterName, delCode, formatClientWinCmdErr(delOut, delCode, delErr))
							}
							deletedAdapterCount++
						} else {
							remainingAdapters = append(remainingAdapters, a)
						}
					}
				}
				cleanupTapctl()
				if deletedAdapterCount > 0 {
					steps = append(steps, fmt.Sprintf("已移除客户端虚拟加密网卡 (%s，共 %d 块)", enterpriseAdapterName, deletedAdapterCount))
				}
			}
		}

		// 3. Protect shared runtime\ ONLY when our server binary or EnterpriseVPN-Server adapter is present.
		hasCoLocatedServer := hasServerBinary || hasServerAdapter(remainingAdapters)
		if !hasCoLocatedServer {
			if netAdapters, ok := m.listWindowsAdapters(ctx); ok && hasServerAdapter(netAdapters) {
				hasCoLocatedServer = true
			}
		}

		// 4. Unconditionally sweep client-owned ProgramData\EnterpriseVPN subdirectories & empty brand root.
		enterpriseRoot := rt.enterpriseRootDir()
		if err := ensureNoReparseInChain(enterpriseRoot); err != nil {
			return CleanupResult{OK: false, Steps: steps, Environment: before}, err
		}
		cleanedDirs := false
		if !hasOtherClient {
			sessTarget := filepath.Join(enterpriseRoot, "sessions")
			if _, err := os.Lstat(sessTarget); err == nil {
				if err := infra.SafeRemoveWindowsSubtree(sessTarget); err != nil {
					return CleanupResult{OK: false, Steps: steps, Environment: before},
						fmt.Errorf("清理会话目录 %s 失败: %w", sessTarget, err)
				}
				cleanedDirs = true
			}
			rtTarget := filepath.Join(enterpriseRoot, "runtime")
			if hasCoLocatedServer {
				infra.SweepStaleWindowsStagingDirs(rtTarget)
				sweepStaleWindowsCleanupDirs(rtTarget)
			} else if _, err := os.Lstat(rtTarget); err == nil {
				if err := infra.SafeRemoveWindowsSubtree(rtTarget); err != nil {
					return CleanupResult{OK: false, Steps: steps, Environment: before},
						fmt.Errorf("清理运行目录 %s 失败: %w", rtTarget, err)
				}
				cleanedDirs = true
			}
		}
		if hasOtherClient {
			CleanupStaleSessionDirs(filepath.Join(enterpriseRoot, "sessions"))
		}
		// Remove stale managed binary/creds/logs/temps for current profile even if task/SCM entry was already absent.
		if opts.Profile.Bound {
			if p, err := svcMgr.CredFilePath(opts.Profile.ProfileHash); err == nil {
				if isRP, rerr := hasReparsePoint(p); rerr == nil && !isRP {
					_ = removeWindowsPathWithRetry(p, svcMgr.removePathFn, svcMgr.chmodPathFn, svcMgr.retrySleepFn)
				}
			}
			svcSelfFn := svcMgr.SelfExePathFn
			if svcSelfFn == nil {
				svcSelfFn = ResolveSelfExecutable
			}
			binPath := svcMgr.ManagedBinaryPath(opts.Profile)
			if err := removeOrRetireWindowsManagedBinary(binPath, svcSelfFn, svcMgr.removePathFn, svcMgr.renamePathFn, svcMgr.chmodPathFn, svcMgr.retrySleepFn); err != nil {
				return CleanupResult{OK: false, Steps: steps, Environment: before},
					fmt.Errorf("清理系统托管客户端副本 (%s) 失败: %w", binPath, err)
			}
			if logPath := svcMgr.ServiceLogPath(opts.Profile); logPath != "" {
				for _, p := range []string{logPath, logPath + ".1"} {
					if isRP, rerr := hasReparsePoint(p); rerr == nil && !isRP {
						_ = removeWindowsPathWithRetry(p, svcMgr.removePathFn, svcMgr.chmodPathFn, svcMgr.retrySleepFn)
					}
				}
			}
		}
		sweepRetiredWindowsBinaries(filepath.Join(enterpriseRoot, "bin"))
		sweepRetiredWindowsBinaries(filepath.Join(enterpriseRoot, "service"))
		sweepRetiredWindowsBinaries(filepath.Join(enterpriseRoot, "service", "logs"))
		sweepRetiredWindowsBinaries(svcMgr.ServiceBinDir)
		sweepRetiredWindowsBinaries(svcMgr.ServiceCredDir)
		if strings.TrimSpace(svcMgr.ServiceCredDir) != "" {
			sweepRetiredWindowsBinaries(filepath.Join(svcMgr.ServiceCredDir, "logs"))
		}
		removeDirIfEmptyWindows(filepath.Join(enterpriseRoot, "sessions"))
		if !hasCoLocatedServer && !hasOtherClient {
			removeDirIfEmptyWindows(filepath.Join(enterpriseRoot, "runtime"))
		}
		removeDirIfEmptyWindows(filepath.Join(enterpriseRoot, "bin"))
		removeDirIfEmptyWindows(filepath.Join(enterpriseRoot, "service", "logs"))
		removeDirIfEmptyWindows(filepath.Join(enterpriseRoot, "service"))
		rootRemoved := removeDirIfEmptyWindows(enterpriseRoot)

		if rootRemoved {
			steps = append(steps, "已清理运行目录与临时会话文件，并移除空目录 ProgramData\\EnterpriseVPN")
		} else if cleanedDirs {
			steps = append(steps, "已清理客户端运行目录与临时会话文件（检测到服务端或其他组件目录，已保留根目录）")
		}
		unlockGuard()
	}

	// Always sweep orphaned .vault-*.tmp crash artifacts in client\ even when retaining user data.
	sweepVaultTempFilesWindows(vault.BaseDir)

	// Purge local user vault, user-level session temp files, and WebView2 client cache (including cross-account UAC user).
	if opts.PurgeUserData {
		if err := ClearSavedVault(vault, opts.Profile, false); err != nil {
			return CleanupResult{OK: false, Steps: steps, Environment: before},
				fmt.Errorf("清理本机保存记录失败: %w", err)
		}
		sweepVaultTempFilesWindows(vault.BaseDir)
		userSessDir := filepath.Join(vault.BaseDir, "sessions")
		if _, err := os.Lstat(userSessDir); err == nil {
			_ = infra.SafeRemoveWindowsSubtree(userSessDir)
		}
		if strings.TrimSpace(vault.BaseDir) != "" {
			removeDirIfEmptyWindows(vault.BaseDir)
			parentDir := filepath.Dir(vault.BaseDir)
			if strings.EqualFold(filepath.Base(parentDir), "EnterpriseVPN") {
				removeDirIfEmptyWindows(parentDir)
			}
		}
		if isDefaultWindowsVaultDir(vault.BaseDir) {
			cleanupWindowsCrossAccountUserDirs(vault.BaseDir, opts.Profile, opts.DeferWebViewCleanup, infra.ResolveWindowsLocalAppDataDirs())
			cleanupWindowsTempWebViewFallback(os.TempDir())
		}
		steps = append(steps, "已彻底清除本机保存的账号密码、自定义网关记录与客户端缓存")
	}

	after := m.Inspect(ctx, opts.Profile, vault)
	finalNotice := FinalCleanupNotice
	if !opts.PurgeUserData && after.VaultHasData {
		finalNotice = FinalCleanupNoticeKeepVault
	}
	return CleanupResult{
		OK:          true,
		Steps:       steps,
		FinalNotice: finalNotice,
		Environment: after,
	}, nil
}

var windowsWebViewProcessAliveFn = isProcessAlive

func parseWebViewRunDirPIDWindows(name string) (int, bool) {
	if !strings.HasPrefix(name, "run-") {
		return 0, false
	}
	rest := strings.TrimPrefix(name, "run-")
	parts := strings.SplitN(rest, "-", 2)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return 0, false
	}
	pid, err := strconv.Atoi(parts[0])
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func cleanupWindowsWebViewLeafSafe(wvDir string) {
	if strings.TrimSpace(wvDir) == "" {
		return
	}
	absWVDir, err := filepath.Abs(wvDir)
	if err != nil {
		return
	}
	if err := ensureNoReparseInChain(absWVDir); err != nil {
		return
	}
	// Pin wvDir without FILE_SHARE_DELETE during enumeration & child cleanup so neither
	// wvDir nor any ancestor can be swapped for a junction/symlink mid-sweep.
	h, info, err := openPinnedNonReparseHandle(absWVDir, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return
	}
	if err := ensureNoReparseInChain(absWVDir); err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(h)
		return
	}
	entries, err := os.ReadDir(absWVDir)
	if err != nil {
		_ = windows.CloseHandle(h)
		return
	}
	isAlive := windowsWebViewProcessAliveFn
	if isAlive == nil {
		isAlive = isProcessAlive
	}
	hasLiveSibling := false
	for _, entry := range entries {
		name := entry.Name()
		child := filepath.Join(absWVDir, name)
		if isRP, rerr := hasReparsePoint(child); rerr != nil || isRP {
			_ = windows.CloseHandle(h)
			return
		}
		pid, ok := parseWebViewRunDirPIDWindows(name)
		if !ok {
			continue
		}
		if isAlive(pid) {
			hasLiveSibling = true
			continue
		}
		_ = infra.SafeRemoveWindowsSubtree(child)
	}
	_ = windows.CloseHandle(h)
	if !hasLiveSibling {
		removeDirIfEmptyWindows(absWVDir)
	}
}

func sweepVaultTempFilesWindows(vaultDir string) {
	trimmed := strings.TrimSpace(vaultDir)
	if trimmed == "" {
		return
	}
	absVaultDir, err := filepath.Abs(trimmed)
	if err != nil {
		return
	}
	if err := ensureNoReparseInChain(absVaultDir); err != nil {
		return
	}
	h, info, err := openPinnedNonReparseHandle(absVaultDir, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	if err := ensureNoReparseInChain(absVaultDir); err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return
	}
	entries, err := os.ReadDir(absVaultDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, ".vault-") || !strings.HasSuffix(lower, ".tmp") {
			continue
		}
		// Preserve live concurrent Save() temp files (.vault-<pid>-<rand>.tmp).
		rest := strings.TrimSuffix(strings.TrimPrefix(lower, ".vault-"), ".tmp")
		if dash := strings.IndexByte(rest, '-'); dash > 0 {
			if pid, perr := strconv.Atoi(rest[:dash]); perr == nil && pid > 0 && isProcessAlive(pid) {
				continue
			}
		}
		full := filepath.Join(absVaultDir, name)
		if isRP, rerr := hasReparsePoint(full); rerr == nil && !isRP {
			_ = infra.SafeRemoveWindowsSubtree(full)
		}
	}
}

func cleanupWindowsTempWebViewFallback(tempDir string) {
	trimmed := strings.TrimSpace(tempDir)
	if trimmed == "" {
		return
	}
	absTemp, err := filepath.Abs(trimmed)
	if err != nil {
		return
	}
	evpnTempRoot := filepath.Join(absTemp, "EnterpriseVPN")
	if err := ensureNoReparseInChain(evpnTempRoot); err != nil {
		return
	}
	wvDir := filepath.Join(evpnTempRoot, "webview2-client")
	cleanupWindowsWebViewLeafSafe(wvDir)
	removeDirIfEmptyWindows(evpnTempRoot)
}

// cleanupWindowsCrossAccountUserDirs purges client vault data (%LOCALAPPDATA%\EnterpriseVPN\client),
// session scratch directories, and (when not deferred to WebView2 exit) dead-PID WebView2 cache
// across all resolved Windows user LocalAppData roots (handling cross-account UAC elevation cleanly)
// while preserving any live sibling run-<pid>-* WebView2 directories.
func cleanupWindowsCrossAccountUserDirs(vaultBaseDir string, profile LoadedProfile, deferWebViewCleanup bool, localAppDirs []string) {
	absVaultBase := ""
	if strings.TrimSpace(vaultBaseDir) != "" {
		if abs, err := filepath.Abs(strings.TrimSpace(vaultBaseDir)); err == nil {
			absVaultBase = filepath.Clean(abs)
		} else {
			absVaultBase = filepath.Clean(vaultBaseDir)
		}
	}
	for _, localApp := range localAppDirs {
		if strings.TrimSpace(localApp) == "" {
			continue
		}
		absLocalApp, err := filepath.Abs(strings.TrimSpace(localApp))
		if err != nil {
			continue
		}
		evpnUserRoot := filepath.Join(absLocalApp, "EnterpriseVPN")
		if err := ensureNoReparseInChain(evpnUserRoot); err != nil {
			continue
		}
		// Pin evpnUserRoot without FILE_SHARE_DELETE during child operations so neither
		// evpnUserRoot nor any ancestor can be swapped for an NTFS junction mid-cleanup.
		rootH, rootInfo, rootErr := openPinnedNonReparseHandle(evpnUserRoot, windows.FILE_READ_ATTRIBUTES)
		if rootErr != nil {
			continue
		}
		if err := ensureNoReparseInChain(evpnUserRoot); err != nil || rootInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			_ = windows.CloseHandle(rootH)
			continue
		}

		altVaultDir := filepath.Join(evpnUserRoot, "client")
		if err := ensureNoReparseInChain(altVaultDir); err == nil {
			if profile.Bound && (absVaultBase == "" || !strings.EqualFold(filepath.Clean(altVaultDir), absVaultBase)) {
				if vaultPath, perr := NewVaultStore(altVaultDir).filePath(profile.ProfileHash); perr == nil {
					if err := ensureNoReparseInChain(vaultPath); err == nil {
						if linfo, serr := os.Lstat(vaultPath); serr == nil && linfo.Mode().IsRegular() {
							_ = infra.SafeRemoveWindowsSubtree(vaultPath)
						}
					}
				}
			}
			sweepVaultTempFilesWindows(altVaultDir)
			sessDir := filepath.Join(altVaultDir, "sessions")
			// Use PID-aware stale session cleanup so active ovpn-sess-* dirs of another account are never deleted.
			if err := ensureNoReparseInChain(sessDir); err == nil {
				cleanupStaleSessionDirs(sessDir, false)
				if entries, rerr := os.ReadDir(sessDir); rerr == nil {
					hasLiveSession := false
					for _, e := range entries {
						if e.IsDir() && strings.HasPrefix(strings.ToLower(e.Name()), "ovpn-sess-") {
							hasLiveSession = true
							break
						}
					}
					if !hasLiveSession {
						for _, e := range entries {
							if e.IsDir() {
								continue
							}
							full := filepath.Join(sessDir, e.Name())
							if isRP, rperr := hasReparsePoint(full); rperr == nil && !isRP {
								_ = infra.SafeRemoveWindowsSubtree(full)
							}
						}
						removeDirIfEmptyWindows(sessDir)
					}
				}
			}
			removeDirIfEmptyWindows(altVaultDir)
		}
		if !deferWebViewCleanup {
			wvDir := filepath.Join(evpnUserRoot, "webview2-client")
			cleanupWindowsWebViewLeafSafe(wvDir)
		}
		_ = windows.CloseHandle(rootH)
		removeDirIfEmptyWindows(evpnUserRoot)
	}
}
