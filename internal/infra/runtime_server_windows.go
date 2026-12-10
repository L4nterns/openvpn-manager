//go:build windows

package infra

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/serverrt"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

// DefaultWindowsEnterpriseRootDir returns the machine-level EnterpriseVPN root directory on Windows,
// anchored to the authoritative Win32 FOLDERID_ProgramData path (never reading %ProgramData%).
func DefaultWindowsEnterpriseRootDir() string {
	return filepath.Join(ResolveWindowsProgramDataDir(), "EnterpriseVPN")
}

// DefaultServerDataDir returns the default machine-level server data directory on Windows:
// %ProgramData%\EnterpriseVPN\server (falling back to C:\ProgramData\EnterpriseVPN\server).
func DefaultServerDataDir() string {
	return filepath.Join(DefaultWindowsEnterpriseRootDir(), "server")
}

// DefaultWindowsServerBinDir returns the hardened machine-level service binary directory on Windows.
func DefaultWindowsServerBinDir() string {
	return filepath.Join(DefaultWindowsEnterpriseRootDir(), "bin")
}

// DefaultWindowsServerServiceExe returns the hardened Windows SCM service host binary path.
func DefaultWindowsServerServiceExe() string {
	return filepath.Join(DefaultWindowsServerBinDir(), version.ServerBinaryName+".exe")
}

// DefaultWindowsServerRuntimeRootDir returns the unified shared EnterpriseVPN runtime directory on Windows:
// %ProgramData%\EnterpriseVPN\runtime (shared by both server and client via ref-counted cleanup).
func DefaultWindowsServerRuntimeRootDir() string {
	return filepath.Join(DefaultWindowsEnterpriseRootDir(), "runtime")
}

func sameWindowsPath(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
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

var (
	detectWindowsServerRuntimeIsAdminFn     = IsCurrentProcessAdmin
	detectWindowsServerRuntimeVerifyOwnerFn = verifyAdminOwnedWindowsServer
	detectWindowsServerRuntimeBundleFn      func() (*bundled.Bundle, error)

	windowsRootTrustIsAdminFn               func() bool
	verifyAdminOwnedWindowsFn               func(string) error
	verifyWindowsPathNoNonAdminWriteACEFn   func(string) error
	verifyWindowsAncestorNoNonAdminDeleteFn func(string) error
)

func effectiveVerifyWindowsPathNoNonAdminWriteACE(path string) error {
	if verifyWindowsPathNoNonAdminWriteACEFn != nil {
		return verifyWindowsPathNoNonAdminWriteACEFn(path)
	}
	return VerifyWindowsPathNoNonAdminWriteACE(path)
}

func effectiveVerifyWindowsAncestorNoNonAdminDeleteACE(path string) error {
	if verifyWindowsAncestorNoNonAdminDeleteFn != nil {
		return verifyWindowsAncestorNoNonAdminDeleteFn(path)
	}
	return VerifyWindowsAncestorNoNonAdminDeleteACE(path)
}

// verifyTrustedWindowsAncestors walks every existing ancestor strictly above anchor
// — including the volume root (e.g. C:\ or D:\) — and enforces no reparse points,
// trusted admin/SYSTEM/TrustedInstaller ownership, and no effective non-admin
// DELETE/FILE_DELETE_CHILD/WRITE_DAC/WRITE_OWNER/GENERIC_ALL ACE.
func verifyTrustedWindowsAncestors(anchor string, verifyOwner func(string) error, verifyAncestorDACL func(string) error) error {
	cleanAnchor := filepath.Clean(strings.TrimSpace(anchor))
	if cleanAnchor == "" || cleanAnchor == "." {
		return nil
	}
	anc := filepath.Dir(cleanAnchor)
	if anc == "" || anc == cleanAnchor {
		return nil
	}
	for {
		if _, stErr := os.Lstat(anc); !errors.Is(stErr, fs.ErrNotExist) {
			if err := CheckNotReparsePoint(anc); err != nil {
				return err
			}
			if verifyOwner != nil {
				if ownerErr := verifyOwner(anc); ownerErr != nil {
					if errors.Is(ownerErr, ErrReparsePoint) || errors.Is(ownerErr, ErrPermissionDenied) {
						return ownerErr
					}
					return &EnvironmentError{
						Message: fmt.Sprintf("校验上级系统目录 %s 所有权失败，已中止以防止父目录替换攻击：%v", anc, ownerErr),
						Cause:   ownerErr,
					}
				}
			}
			if verifyAncestorDACL != nil {
				if daclErr := verifyAncestorDACL(anc); daclErr != nil {
					return daclErr
				}
			}
		}
		parent := filepath.Dir(anc)
		if parent == "" || parent == anc {
			break
		}
		anc = parent
	}
	return nil
}

func effectiveWindowsTrustIsAdmin() bool {
	if windowsRootTrustIsAdminFn != nil {
		return windowsRootTrustIsAdminFn()
	}
	if detectWindowsServerRuntimeIsAdminFn != nil {
		return detectWindowsServerRuntimeIsAdminFn()
	}
	return IsCurrentProcessAdmin()
}

func effectiveVerifyAdminOwnedWindows(path string) error {
	if verifyAdminOwnedWindowsFn != nil {
		return verifyAdminOwnedWindowsFn(path)
	}
	if detectWindowsServerRuntimeVerifyOwnerFn != nil {
		return detectWindowsServerRuntimeVerifyOwnerFn(path)
	}
	return verifyAdminOwnedWindowsServer(path)
}

// VerifyAdminOwnedWindows verifies (read-only, without mutating NTFS ownership) that path
// has no reparse points/hardlinks and is already owned by BUILTIN\Administrators or LocalSystem.
// Returns nil when the current process is not elevated.
func VerifyAdminOwnedWindows(path string) error {
	if !effectiveWindowsTrustIsAdmin() {
		return nil
	}
	return effectiveVerifyAdminOwnedWindows(path)
}

func windowsSystemDirComponents(abs string) []string {
	clean := filepath.Clean(abs)
	entRoot := filepath.Clean(DefaultWindowsEnterpriseRootDir())

	var chain []string
	cur := clean
	foundBrand := false
	for {
		chain = append(chain, cur)
		if IsManagedBrandParentDir(cur) || sameWindowsPath(cur, entRoot) {
			foundBrand = true
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if !foundBrand {
		return []string{clean}
	}
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain
}

// EnsureTrustedWindowsSystemDir verifies or creates dir (and its managed EnterpriseVPN ancestor
// chain top-down) without ever adopting a non-admin pre-created directory in place.
// When the current process is not elevated, it creates dir via EnsureSafeDir and returns nil.
// When elevated, each component from the brand root down to dir is checked top-down:
//   - If absent: created fresh via createProtectedDirWindows (Administrators:F + SYSTEM:F, SE_DACL_PROTECTED).
//   - If present and owned by Administrators/SYSTEM: accepted.
//   - If present and NOT owned by Administrators/SYSTEM:
//   - If empty, OR (allowReplaceNonEmpty && component is NOT the EnterpriseVPN brand root):
//     removed via SafeRemoveWindowsSubtree (aborting immediately if locked or reparse-poisoned)
//     and recreated fresh via createProtectedDirWindows.
//   - Otherwise: aborted immediately with ErrPermissionDenied.
func EnsureTrustedWindowsSystemDir(dir string, allowReplaceNonEmpty bool) error {
	return ensureTrustedWindowsSystemDirWithDeps(dir, allowReplaceNonEmpty, effectiveWindowsTrustIsAdmin, effectiveVerifyAdminOwnedWindows, effectiveVerifyWindowsAncestorNoNonAdminDeleteACE)
}

func ensureTrustedWindowsSystemDirWithDeps(dir string, allowReplaceNonEmpty bool, isAdminFn func() bool, verifyOwnerFn func(string) error, verifyAncestorDACLFn func(string) error) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return &EnvironmentError{Message: "系统目录路径不能为空。"}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	abs = filepath.Clean(abs)
	if err := CheckNotReparsePoint(abs); err != nil {
		return err
	}
	if isAdminFn == nil {
		isAdminFn = IsCurrentProcessAdmin
	}
	if !isAdminFn() {
		_, err := EnsureSafeDir(abs)
		return err
	}
	if verifyOwnerFn == nil {
		verifyOwnerFn = verifyAdminOwnedWindowsServer
	}
	if verifyAncestorDACLFn == nil {
		verifyAncestorDACLFn = effectiveVerifyWindowsAncestorNoNonAdminDeleteACE
	}

	entRoot := filepath.Clean(DefaultWindowsEnterpriseRootDir())
	components := windowsSystemDirComponents(abs)
	// Verify every existing ancestor strictly above components[0] (up to, excluding, the drive root)
	// is admin/SYSTEM/TrustedInstaller-owned and lacks non-admin delete/modify-ACL rights so an
	// untrusted parent directory can never rename-swap managed children via FILE_DELETE_CHILD.
	if err := verifyTrustedWindowsAncestors(components[0], verifyOwnerFn, verifyAncestorDACLFn); err != nil {
		return err
	}
	for _, comp := range components {
		if err := CheckNotReparsePoint(comp); err != nil {
			return err
		}
		info, statErr := os.Lstat(comp)
		if errors.Is(statErr, fs.ErrNotExist) {
			if err := createProtectedDirWindows(comp); err != nil {
				return err
			}
			continue
		}
		if statErr != nil {
			return &EnvironmentError{Message: fmt.Sprintf("检查系统目录失败 %s：%v", comp, statErr), Cause: statErr}
		}
		if !info.IsDir() {
			return &EnvironmentError{Message: fmt.Sprintf("目标路径不是目录：%s", comp)}
		}
		if ownerErr := verifyOwnerFn(comp); ownerErr != nil {
			if errors.Is(ownerErr, ErrReparsePoint) {
				return ownerErr
			}
			// Abort on transient IO/sharing errors rather than treating them as hostile pre-creation.
			if !errors.Is(ownerErr, ErrPermissionDenied) {
				return &EnvironmentError{
					Message: fmt.Sprintf("校验系统目录 %s 所有权时发生异常，已中止以避免误删数据：%v", comp, ownerErr),
					Cause:   ownerErr,
				}
			}
			isBrandRoot := IsManagedBrandParentDir(comp) || sameWindowsPath(comp, entRoot)
			canReplace := allowReplaceNonEmpty && !isBrandRoot
			if !canReplace {
				entries, readErr := os.ReadDir(comp)
				if readErr != nil {
					return &EnvironmentError{
						Message: fmt.Sprintf("检测到非管理员或系统所有的预置系统目录 %s 且无法检查内容，已拒绝就地接管：%v", comp, readErr),
						Cause:   readErr,
					}
				}
				if len(entries) == 0 {
					canReplace = true
				} else if isBrandRoot {
					// A standard user squatting on C:\ProgramData\EnterpriseVPN cannot create
					// admin-owned children. Only replace the squatted brand root when every
					// existing child is confirmed non-admin-owned and free of reparse points.
					allChildrenUntrusted := true
					for _, e := range entries {
						childPath := filepath.Join(comp, e.Name())
						if err := CheckNotReparsePoint(childPath); err != nil {
							return err
						}
						if childOwnerErr := verifyOwnerFn(childPath); childOwnerErr == nil {
							allChildrenUntrusted = false
							break
						} else if !errors.Is(childOwnerErr, ErrPermissionDenied) {
							return childOwnerErr
						}
					}
					canReplace = allChildrenUntrusted
				}
			}
			if !canReplace {
				return &EnvironmentError{
					Message: fmt.Sprintf("检测到非管理员或系统所有的预置系统目录 %s（含既有内容），已拒绝就地接管：%v", comp, ownerErr),
					Cause:   ErrPermissionDenied,
				}
			}
			if rmErr := SafeRemoveWindowsSubtree(comp); rmErr != nil {
				return &EnvironmentError{
					Message: fmt.Sprintf("检测到非管理员或系统所有的预置系统目录 %s 且无法安全移除（可能被外部进程占用），已拒绝就地接管：%v", comp, rmErr),
					Cause:   rmErr,
				}
			}
			if err := createProtectedDirWindows(comp); err != nil {
				return err
			}
		} else if verifyAncestorDACLFn != nil {
			// Even when an existing managed/external parent dir is already admin-owned,
			// reject non-admin DELETE/FILE_DELETE_CHILD/WRITE_DAC/WRITE_OWNER/GENERIC_ALL ACEs
			// so a pre-existing directory with broad explicit ACLs cannot permit rename-swap attacks.
			if daclErr := verifyAncestorDACLFn(comp); daclErr != nil {
				return daclErr
			}
		}
	}
	return CheckNotReparsePoint(abs)
}

func verifyResolvedOpenVPNDirAdminOwned(absOvpn, binDir, ovpnExe string) bool {
	if !effectiveWindowsTrustIsAdmin() {
		return true
	}
	for _, comp := range windowsSystemDirComponents(absOvpn) {
		if err := effectiveVerifyAdminOwnedWindows(comp); err != nil {
			return false
		}
	}
	if err := verifyTrustedWindowsAncestors(windowsSystemDirComponents(absOvpn)[0], effectiveVerifyAdminOwnedWindows, effectiveVerifyWindowsAncestorNoNonAdminDeleteACE); err != nil {
		return false
	}
	if err := effectiveVerifyAdminOwnedWindows(binDir); err != nil {
		return false
	}
	if err := effectiveVerifyAdminOwnedWindows(ovpnExe); err != nil {
		return false
	}
	if err := effectiveVerifyWindowsPathNoNonAdminWriteACE(absOvpn); err != nil {
		return false
	}
	if err := effectiveVerifyWindowsPathNoNonAdminWriteACE(binDir); err != nil {
		return false
	}
	if err := effectiveVerifyWindowsPathNoNonAdminWriteACE(ovpnExe); err != nil {
		return false
	}
	// Enumerate every .exe and .dll inside binDir (including OpenSSL/pkcs11/CRT DLLs and
	// any planted side-load DLLs) and verify non-reparse regular file + trusted owner + no non-admin write ACE.
	binEntries, readErr := os.ReadDir(binDir)
	if readErr != nil {
		return false
	}
	for _, entry := range binEntries {
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".exe" && ext != ".dll" {
			continue
		}
		entryPath := filepath.Join(binDir, entry.Name())
		if !isRegularNonReparseFile(entryPath) {
			return false
		}
		if err := effectiveVerifyAdminOwnedWindows(entryPath); err != nil {
			return false
		}
		if err := effectiveVerifyWindowsPathNoNonAdminWriteACE(entryPath); err != nil {
			return false
		}
	}
	return true
}

func verifySettingsSourceAdminOwnedWindows(dataDir, settingsPath string) error {
	if !effectiveWindowsTrustIsAdmin() {
		return nil
	}
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(settingsPath) == "" {
		return &EnvironmentError{Message: "配置文件来源路径不能为空。", Cause: ErrPermissionDenied}
	}
	cleanData := filepath.Clean(dataDir)
	parent := filepath.Dir(cleanData)
	if IsManagedBrandParentDir(parent) {
		if err := VerifyAdminOwnedWindows(parent); err != nil {
			return err
		}
	}
	if err := VerifyAdminOwnedWindows(cleanData); err != nil {
		return err
	}
	return VerifyAdminOwnedWindows(settingsPath)
}

func detectManagedWindowsServerRuntimeDir() string {
	entRoot := DefaultWindowsEnterpriseRootDir()
	rtRoot := DefaultWindowsServerRuntimeRootDir()
	bundleFn := detectWindowsServerRuntimeBundleFn
	if bundleFn == nil {
		if !serverrt.Available() {
			return ""
		}
		bundleFn = serverrt.Runtime
	}
	var verifyOwner func(string) error
	if effectiveWindowsTrustIsAdmin() {
		verifyOwner = effectiveVerifyAdminOwnedWindows
	}
	return detectManagedWindowsServerRuntimeDirWithDeps(entRoot, rtRoot, bundleFn, verifyOwner)
}

func detectManagedWindowsServerRuntimeDirWithDeps(enterpriseRoot, rtRoot string, bundleFn func() (*bundled.Bundle, error), verifyOwner func(string) error) string {
	if bundleFn == nil || strings.TrimSpace(rtRoot) == "" {
		return ""
	}
	b, err := bundleFn()
	if err != nil || b == nil {
		return ""
	}
	fp := strings.TrimSpace(b.Fingerprint())
	if len(fp) < 16 {
		return ""
	}
	cand := filepath.Join(rtRoot, fp[:16])
	if err := CheckNotReparsePoint(cand); err != nil {
		return ""
	}
	if verifyOwner != nil {
		anchor := rtRoot
		if strings.TrimSpace(enterpriseRoot) != "" {
			anchor = enterpriseRoot
		}
		if err := verifyTrustedWindowsAncestors(anchor, verifyOwner, effectiveVerifyWindowsAncestorNoNonAdminDeleteACE); err != nil {
			return ""
		}
		if strings.TrimSpace(enterpriseRoot) != "" {
			if err := verifyOwner(enterpriseRoot); err != nil {
				return ""
			}
		}
		if err := verifyOwner(rtRoot); err != nil {
			return ""
		}
	}
	if !verifyWindowsRuntimeDirWithOwner(cand, b, verifyOwner) {
		return ""
	}
	if !isRegularNonReparseFile(filepath.Join(cand, filepath.FromSlash(bundled.RelOpenVPNExe))) {
		return ""
	}
	return cand
}

func ResolveRuntimePaths(appDir, dataDir, openvpnDirOverride string) RuntimePaths {
	absApp, _ := filepath.Abs(appDir)
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultServerDataDir()
	}
	absData, _ := filepath.Abs(dataDir)

	ovpnDir := strings.TrimSpace(openvpnDirOverride)
	explicitOvpnDir := ovpnDir != ""
	if ovpnDir == "" {
		ovpnDir = detectManagedWindowsServerRuntimeDir()
	}

	underUser := IsUnderUserProfile(absData)
	serviceExe := ""
	if !underUser {
		serviceExe = DefaultWindowsServerServiceExe()
	}

	p := RuntimePaths{
		AppDir:                  absApp,
		DataDir:                 absData,
		ConfigDir:               filepath.Join(absData, "config"),
		LogDir:                  filepath.Join(absData, "log"),
		ServiceExe:              serviceExe,
		UnderUserProfile:        underUser,
		BundledRuntimeAvailable: serverrt.Available(),
		ExplicitOpenVPNDir:      explicitOvpnDir,
	}

	if ovpnDir != "" {
		absOvpn, err := filepath.Abs(ovpnDir)
		if err == nil {
			p.OpenVPNDir = absOvpn
			p.BinDir = filepath.Join(absOvpn, "bin")
			ovpnExe := filepath.Join(p.BinDir, "openvpn.exe")
			p.OpenVPNExe = ovpnExe
			if isRegularNonReparseFile(ovpnExe) {
				if verifyResolvedOpenVPNDirAdminOwned(absOvpn, p.BinDir, ovpnExe) {
					p.OpenVPNInstalled = true
				} else {
					p.OpenVPNExe = ""
				}
			} else if effectiveWindowsTrustIsAdmin() && effectiveVerifyAdminOwnedWindows(absOvpn) != nil {
				p.OpenVPNExe = ""
			}
		}
	}

	return p
}

// ExtractBundledServerRuntime verifies and extracts the embedded server runtime into targetDir without touching SCM/registry.
func ExtractBundledServerRuntime(targetDir string) (bundled.RuntimeManifest, string, error) {
	bundle, err := serverrt.Runtime()
	if err != nil {
		return bundled.RuntimeManifest{}, "", &EnvironmentError{Message: fmt.Sprintf("加载内置服务端运行时失败：%v", err), Cause: err}
	}
	if err := bundle.Verify(); err != nil {
		return bundled.RuntimeManifest{}, "", &EnvironmentError{Message: fmt.Sprintf("内置服务端运行时完整性校验失败：%v", err), Cause: err}
	}
	resolved, err := EnsureSafeDir(targetDir)
	if err != nil {
		return bundled.RuntimeManifest{}, "", err
	}
	if err := bundle.ExtractToDir(resolved); err != nil {
		return bundled.RuntimeManifest{}, "", &EnvironmentError{Message: fmt.Sprintf("解压内置服务端运行时失败：%v", err), Cause: err}
	}
	return bundle.Manifest(), bundle.Fingerprint(), nil
}

func fileSHA256Hex(path string) (string, error) {
	if !isRegularNonReparseFile(path) {
		return "", fmt.Errorf("not a regular file: %s", path)
	}
	f, err := openFileNoFollow(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// StageWindowsServerServiceExe atomically copies selfExe to dstExe (C:\ProgramData\EnterpriseVPN\bin\enterprise-vpn-server.exe)
// after locking parent and bin directory ACLs (Administrators + SYSTEM only) and verifying zero reparse points.
func StageWindowsServerServiceExe(selfExe, dstExe string, acl ACLManager) error {
	if strings.TrimSpace(selfExe) == "" || strings.TrimSpace(dstExe) == "" {
		return &EnvironmentError{Message: "服务端宿主二进制路径不能为空。"}
	}
	if acl == nil {
		acl = NewSystemACLManager()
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

	if err := EnsureTrustedWindowsSystemDir(binDir, false); err != nil {
		return err
	}
	if IsManagedBrandParentDir(enterpriseRoot) {
		if err := acl.RestrictRuntimeDir(enterpriseRoot); err != nil {
			return err
		}
	}
	// Lock binDir to Administrators:F, SYSTEM:F, Users:RX BEFORE writing any executable bytes
	// so bin/ can safely co-host enterprise-vpn-server.exe (Admins/SYSTEM only) and enterprise-vpn-client-*.exe (Users:RX).
	if err := acl.RestrictRuntimeDir(binDir); err != nil {
		return err
	}
	if err := CheckNotReparsePoint(absDst); err != nil {
		return err
	}

	if sameWindowsPath(selfExe, absDst) {
		return acl.LockPrivateFile(absDst)
	}
	if isRegularNonReparseFile(absDst) {
		if srcHash, serr := fileSHA256Hex(selfExe); serr == nil {
			if dstHash, derr := fileSHA256Hex(absDst); derr == nil && srcHash == dstHash {
				return acl.LockPrivateFile(absDst)
			}
		}
	}
	if err := AtomicCopyFile(selfExe, absDst, 0o755, acl.LockPrivateFile); err != nil {
		return err
	}
	return CheckNotReparsePoint(absDst)
}

// SyncServerServiceExe refreshes the hardened Windows SCM host binary copy during transactional deployment.
func SyncServerServiceExe(selfExe string, paths RuntimePaths, acl ACLManager) (string, error) {
	if strings.TrimSpace(paths.ServiceExe) == "" {
		return "", nil
	}
	if err := StageWindowsServerServiceExe(selfExe, paths.ServiceExe, acl); err != nil {
		return "", err
	}
	return paths.ServiceExe, nil
}

type windowsAdapterInfo struct {
	Name   string
	GUID   string
	Driver string
}

func parseTapctlListWindows(output string) []windowsAdapterInfo {
	var adapters []windowsAdapterInfo
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	for _, raw := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		info := windowsAdapterInfo{
			GUID: strings.TrimSpace(parts[0]),
			Name: strings.TrimSpace(parts[1]),
		}
		if len(parts) >= 3 {
			info.Driver = strings.ToLower(strings.TrimSpace(parts[2]))
		}
		adapters = append(adapters, info)
	}
	return adapters
}

func parseShowAdaptersWindows(output string) []windowsAdapterInfo {
	var adapters []windowsAdapterInfo
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	for _, raw := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || !strings.HasPrefix(line, "'") {
			continue
		}
		endQuote := strings.Index(line[1:], "'")
		if endQuote < 0 {
			continue
		}
		name := line[1 : 1+endQuote]
		rest := strings.Fields(strings.TrimSpace(line[2+endQuote:]))
		info := windowsAdapterInfo{Name: name}
		if len(rest) >= 1 {
			info.GUID = rest[0]
		}
		if len(rest) >= 2 {
			info.Driver = strings.ToLower(rest[1])
		}
		adapters = append(adapters, info)
	}
	return adapters
}

func findNamedAdapterWindows(adapters []windowsAdapterInfo, targetName string) (windowsAdapterInfo, bool) {
	for _, a := range adapters {
		if strings.EqualFold(strings.TrimSpace(a.Name), strings.TrimSpace(targetName)) {
			return a, true
		}
	}
	return windowsAdapterInfo{}, false
}

// ensureServerAdapterWindows ensures the dedicated server virtual adapter (EnterpriseVPN-Server) exists
// and is administratively enabled for the active Windows driver mode (ovpn-dco on Build >= 19041,
// tap-windows6 on Server 2016/2019), without interfering with the client EnterpriseVPN-Client adapter.
func ensureServerAdapterWindows(tapctlExe, openvpnExe string, mode WindowsDriverMode, runner CommandRunner) (string, error) {
	if mode == "" {
		mode = DetectWindowsDriverMode()
	}
	if runner == nil {
		runner = defaultDriverCommandRunner
	}
	if err := CheckNotReparsePoint(tapctlExe); err != nil {
		return "", err
	}
	adapterName := version.WindowsServerAdapterName
	drvName := mode.DisplayName()

	recreateIncompatibleAdapter := func(guid, oldDriver string) error {
		if strings.TrimSpace(guid) != "" {
			if delOut, delErr := runner(tapctlExe, "delete", guid); delErr != nil {
				return &ServiceError{
					Message: fmt.Sprintf("检测到同名虚拟网卡 %s 使用了不兼容驱动 %s（需要 %s），自动重建删除旧网卡失败：%s", adapterName, oldDriver, drvName, FormatWindowsCmdError(delOut, delErr)),
					Cause:   delErr,
				}
			}
			return nil
		}
		if _, delErr := deleteServerDCOAdapterWindows(tapctlExe, runner); delErr != nil {
			return &ServiceError{
				Message: fmt.Sprintf("检测到同名虚拟网卡 %s 使用了不兼容驱动 %s（需要 %s），自动移除旧网卡失败：%v", adapterName, oldDriver, drvName, delErr),
				Cause:   delErr,
			}
		}
		return nil
	}

	recreatedForMode := false
	listOut, listErr := runner(tapctlExe, "list")
	if listErr == nil {
		if found, ok := findNamedAdapterWindows(parseTapctlListWindows(string(listOut)), adapterName); ok {
			mismatchDriver := ""
			if found.Driver != "" && !mode.MatchesAdapterDriver(found.Driver) {
				mismatchDriver = found.Driver
			} else if found.Driver == "" && isRegularNonReparseFile(openvpnExe) {
				if showOut, showErr := runner(openvpnExe, "--show-adapters"); showErr == nil {
					if shown, ok2 := findNamedAdapterWindows(parseShowAdaptersWindows(string(showOut)), adapterName); ok2 && shown.Driver != "" && !mode.MatchesAdapterDriver(shown.Driver) {
						mismatchDriver = shown.Driver
					}
				}
			}
			if mismatchDriver != "" {
				if err := recreateIncompatibleAdapter(found.GUID, mismatchDriver); err != nil {
					return "", err
				}
				recreatedForMode = true
			} else {
				if enabledNow, err := enableServerAdapterIfDisabledWindows(adapterName, runner); err != nil {
					return "", err
				} else if enabledNow {
					return fmt.Sprintf("已自动重新启用服务端专属虚拟网卡 %s（%s）", adapterName, drvName), nil
				}
				return fmt.Sprintf("已检测到服务端专属虚拟网卡 %s（%s）", adapterName, drvName), nil
			}
		}
	}

	if !recreatedForMode && isRegularNonReparseFile(openvpnExe) {
		if showOut, showErr := runner(openvpnExe, "--show-adapters"); showErr == nil {
			if shown, ok := findNamedAdapterWindows(parseShowAdaptersWindows(string(showOut)), adapterName); ok {
				if shown.Driver != "" && !mode.MatchesAdapterDriver(shown.Driver) {
					if err := recreateIncompatibleAdapter(shown.GUID, shown.Driver); err != nil {
						return "", err
					}
					recreatedForMode = true
				} else {
					if enabledNow, err := enableServerAdapterIfDisabledWindows(adapterName, runner); err != nil {
						return "", err
					} else if enabledNow {
						return fmt.Sprintf("已自动重新启用服务端专属虚拟网卡 %s（%s）", adapterName, drvName), nil
					}
					return fmt.Sprintf("已检测到服务端专属虚拟网卡 %s（%s）", adapterName, drvName), nil
				}
			}
		}
	}

	// If the adapter already exists in Windows NetCfg/PnP but is disabled (omitted by tapctl / --show-adapters),
	// re-enable it instead of falling through to tapctl create and creating a duplicate suffixed adapter.
	if !recreatedForMode {
		if enabledNow, err := enableServerAdapterIfDisabledWindows(adapterName, runner); err != nil {
			return "", err
		} else if enabledNow {
			return fmt.Sprintf("已自动重新启用服务端专属虚拟网卡 %s（%s）", adapterName, drvName), nil
		}
	}

	createOut, err := runner(tapctlExe, "create", "--hwid", mode.HWID(), "--name", adapterName)
	if err != nil {
		return "", &ServiceError{
			Message: fmt.Sprintf("创建服务端专属虚拟网卡 %s（%s）失败：%s", adapterName, drvName, FormatWindowsCmdError(createOut, err)),
			Cause:   err,
		}
	}
	return fmt.Sprintf("已创建服务端专属虚拟网卡 %s（%s）", adapterName, drvName), nil
}

// deleteServerDCOAdapterWindows removes only the dedicated EnterpriseVPN-Server adapter via tapctl.exe,
// preserving EnterpriseVPN-Client (client) and all other third-party adapters.
func deleteServerDCOAdapterWindows(tapctlExe string, runner CommandRunner) (int, error) {
	if strings.TrimSpace(tapctlExe) == "" || !isRegularNonReparseFile(tapctlExe) {
		return 0, nil
	}
	if runner == nil {
		runner = defaultDriverCommandRunner
	}
	out, err := runner(tapctlExe, "list")
	if err != nil {
		return 0, err
	}
	deleted := 0
	for _, a := range parseTapctlListWindows(string(out)) {
		if !strings.EqualFold(strings.TrimSpace(a.Name), version.WindowsServerAdapterName) {
			continue
		}
		if strings.TrimSpace(a.GUID) == "" {
			continue
		}
		if delOut, delErr := runner(tapctlExe, "delete", a.GUID); delErr != nil {
			return deleted, fmt.Errorf("移除服务端虚拟网卡 %s (%s) 失败：%s", a.Name, a.GUID, FormatWindowsCmdError(delOut, delErr))
		}
		deleted++
	}
	return deleted, nil
}

func installWindowsDriver(infPath string, mode WindowsDriverMode, runCmd CommandRunner) (string, error) {
	if mode == "" {
		mode = DetectWindowsDriverMode()
	}
	if runCmd == nil {
		runCmd = defaultDriverCommandRunner
	}
	if err := CheckNotReparsePoint(infPath); err != nil {
		return "", err
	}
	pnputil := ResolveSystem32Exe("pnputil.exe")
	drvName := mode.DisplayName()
	out, err := runCmd(pnputil, "/add-driver", infPath, "/install")
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code := exitErr.ExitCode()
			// 259 = ERROR_NO_MORE_ITEMS (driver already installed/up to date).
			if code == 259 {
				return fmt.Sprintf("%s 驱动已就绪（pnputil 退出码 259）", drvName), nil
			}
			// 3010 = ERROR_SUCCESS_REBOOT_REQUIRED (staged/installed, may require reboot before adapter creation).
			if code == 3010 {
				return fmt.Sprintf("%s 驱动已写入系统，建议重启主机后生效（pnputil 退出码 3010）", drvName), nil
			}
		}
		return "", &ServiceError{
			Message: fmt.Sprintf("注册内置 %s 驱动失败：%s", drvName, FormatWindowsCmdError(out, err)),
			Cause:   err,
		}
	}
	if mode.IsTAP() {
		return fmt.Sprintf("已注册官方 WHQL 签名 %s 兼容驱动（当前系统 %s）", drvName, WindowsOSVersionString()), nil
	}
	return "已注册官方签名 ovpn-dco 内核驱动", nil
}

var serverWindowsRemoveRetryBackoffs = []time.Duration{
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

func isRetryableServerWindowsRemoveErr(err error) bool {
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

func removeServerWindowsPathWithRetry(path string) error {
	var lastErr error
	for attempt := 0; attempt <= len(serverWindowsRemoveRetryBackoffs); attempt++ {
		if attempt > 0 {
			time.Sleep(serverWindowsRemoveRetryBackoffs[attempt-1])
		}
		if err := CheckNotReparsePoint(path); err != nil {
			return err
		}
		err := os.Remove(path)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		lastErr = err
		if !isRetryableServerWindowsRemoveErr(err) {
			return err
		}
	}
	return lastErr
}

func randomWindowsHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func isWindowsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		// ERROR_ACCESS_DENIED means the process exists under a higher-privilege account.
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	const stillActive = 259
	return code == stillActive
}

func isLiveWindowsStagingDirName(name string) bool {
	rest := strings.TrimPrefix(name, ".staging-")
	rest = strings.TrimPrefix(rest, "old-")
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 {
		return false
	}
	pid := 0
	for i := 0; i < dash; i++ {
		c := rest[i]
		if c < '0' || c > '9' {
			return false
		}
		pid = pid*10 + int(c-'0')
	}
	return isWindowsProcessAlive(pid)
}

// SweepStaleWindowsStagingDirs removes orphaned `.staging-*` directories in parentDir whose
// creator PID has exited.
func SweepStaleWindowsStagingDirs(parentDir string) {
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || !strings.HasPrefix(name, ".staging-") {
			continue
		}
		if isLiveWindowsStagingDirName(name) {
			continue
		}
		cand := filepath.Join(parentDir, name)
		_ = SafeRemoveWindowsSubtree(cand)
	}
}

func sweepStaleWindowsCleanupDirs(parentDir string) {
	if strings.TrimSpace(parentDir) == "" {
		return
	}
	if err := CheckNotReparsePoint(parentDir); err != nil {
		return
	}
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || !strings.HasPrefix(name, ".cleanup-") {
			continue
		}
		rest := strings.TrimPrefix(name, ".cleanup-")
		if dash := strings.IndexByte(rest, '-'); dash > 0 {
			pid := 0
			valid := true
			for i := 0; i < dash; i++ {
				if rest[i] < '0' || rest[i] > '9' {
					valid = false
					break
				}
				pid = pid*10 + int(rest[i]-'0')
			}
			if valid && pid > 0 && isWindowsProcessAlive(pid) {
				continue
			}
		}
		_ = SafeRemoveWindowsSubtree(filepath.Join(parentDir, name))
	}
}

var retireBinaryRebootDeleteFn = func(path string) error {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(ptr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

func parseSiblingPID(name, marker string) (int, bool) {
	idx := strings.Index(name, marker)
	if idx < 0 {
		return 0, false
	}
	rest := name[idx+len(marker):]
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 {
		return 0, false
	}
	pid := 0
	for i := 0; i < dash; i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return 0, false
		}
		pid = pid*10 + int(rest[i]-'0')
	}
	return pid, pid > 0
}

func sweepRetiredWindowsBinarySiblings(dir, keepPath string) {
	if strings.TrimSpace(dir) == "" {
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
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		isRetired := strings.Contains(name, ".old-")
		isBak := strings.Contains(name, ".bak-")
		isTmp := strings.HasPrefix(name, ".ovpn-") && strings.HasSuffix(name, ".tmp")
		if !isRetired && !isBak && !isTmp {
			continue
		}
		if isBak {
			if pid, ok := parseSiblingPID(name, ".bak-"); ok && isWindowsProcessAlive(pid) {
				continue
			}
		}
		cand := filepath.Join(dir, name)
		if keepPath != "" && sameWindowsPath(cand, keepPath) {
			continue
		}
		if !isRegularNonReparseFile(cand) {
			continue
		}
		_ = os.Remove(cand)
	}
}

// RemoveOrRetireWindowsBinary deletes path immediately (retrying transient locks when path is not
// the currently running executable), or if it remains locked, renames it inside the same admin-locked
// directory with a `.old-<pid>-<rand>` suffix and schedules deletion on reboot (followed by empty
// binDir and managed EnterpriseVPN parent directory cleanup). It never moves binaries into os.TempDir()
// and performs a best-effort sweep of existing `.old-*` siblings.
func RemoveOrRetireWindowsBinary(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil
	}
	if err := CheckNotReparsePoint(trimmed); err != nil {
		return err
	}
	isSelfExe := false
	if selfExe, exeErr := os.Executable(); exeErr == nil && strings.TrimSpace(selfExe) != "" {
		if realSelf, rerr := filepath.EvalSymlinks(selfExe); rerr == nil && realSelf != "" {
			selfExe = realSelf
		}
		if sameWindowsPath(trimmed, selfExe) {
			isSelfExe = true
		}
	}

	dir := filepath.Dir(trimmed)
	var rmErr error
	if isSelfExe {
		rmErr = os.Remove(trimmed)
	} else {
		rmErr = removeServerWindowsPathWithRetry(trimmed)
	}
	if rmErr == nil || errors.Is(rmErr, fs.ErrNotExist) {
		sweepRetiredWindowsBinarySiblings(dir, "")
		return nil
	} else if !isRetryableServerWindowsRemoveErr(rmErr) {
		return rmErr
	}

	if err := CheckNotReparsePoint(trimmed); err != nil {
		return err
	}
	// Retire exclusively inside the same admin-locked directory and mark delete-on-reboot.
	sameDirRetired := fmt.Sprintf("%s.old-%d-%s", trimmed, os.Getpid(), randomWindowsHex(6))
	if err := os.Rename(trimmed, sameDirRetired); err != nil {
		return err
	}
	sweepRetiredWindowsBinarySiblings(dir, sameDirRetired)
	_ = retireBinaryRebootDeleteFn(sameDirRetired)
	if CheckNotReparsePoint(dir) == nil {
		_ = retireBinaryRebootDeleteFn(dir)
		if parent := filepath.Dir(dir); IsManagedBrandParentDir(parent) && CheckNotReparsePoint(parent) == nil {
			_ = retireBinaryRebootDeleteFn(parent)
		}
	}
	return nil
}

func verifyWindowsRuntimeFile(path string, expectedSize int64, expectedSHA256 string) bool {
	if !isRegularNonReparseFile(path) {
		return false
	}
	f, err := openFileNoFollow(path)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != expectedSize {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil || n != expectedSize {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), expectedSHA256)
}

func verifyWindowsRuntimeDir(targetDir string, b *bundled.Bundle) bool {
	return verifyWindowsRuntimeDirWithOwner(targetDir, b, nil)
}

// verifyWindowsRuntimeNoExtraFiles enumerates every entry under targetDir and rejects any
// unmanifested file, DLL, unexpected subdirectory, or reparse point.
func verifyWindowsRuntimeNoExtraFiles(targetDir string, manifest bundled.RuntimeManifest) bool {
	if strings.TrimSpace(targetDir) == "" || len(manifest.Files) == 0 {
		return false
	}
	allowedFiles := map[string]struct{}{
		strings.ToLower(bundled.ManifestFilename):     {},
		strings.ToLower(ManagedRuntimeMarkerFile):     {},
		strings.ToLower(ManagedServerRuntimeRoleFile): {},
		strings.ToLower(ManagedClientRuntimeRoleFile): {},
	}
	allowedDirs := map[string]struct{}{
		".": {},
	}
	for _, entry := range manifest.Files {
		rel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(entry.Path)))
		allowedFiles[strings.ToLower(rel)] = struct{}{}
		for d := pathDirSlash(rel); d != "." && d != ""; d = pathDirSlash(d) {
			allowedDirs[strings.ToLower(d)] = struct{}{}
		}
	}
	type node struct {
		abs string
		rel string
	}
	stack := []node{{abs: targetDir, rel: "."}}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		entries, err := os.ReadDir(cur.abs)
		if err != nil {
			return false
		}
		for _, entry := range entries {
			childAbs := filepath.Join(cur.abs, entry.Name())
			if err := CheckNotReparsePoint(childAbs); err != nil {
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

func pathDirSlash(rel string) string {
	idx := strings.LastIndex(rel, "/")
	if idx <= 0 {
		return "."
	}
	return rel[:idx]
}

func verifyWindowsRuntimeDirWithOwner(targetDir string, b *bundled.Bundle, verifyOwner func(string) error) bool {
	if b == nil || strings.TrimSpace(targetDir) == "" {
		return false
	}
	if err := CheckNotReparsePoint(targetDir); err != nil {
		return false
	}
	if !HasManagedRuntimeMarker(targetDir) {
		return false
	}
	mf := b.Manifest()
	if len(mf.Files) == 0 {
		return false
	}
	if !verifyWindowsRuntimeNoExtraFiles(targetDir, mf) {
		return false
	}
	if verifyOwner != nil {
		if err := verifyOwner(targetDir); err != nil {
			return false
		}
		if err := verifyOwner(filepath.Join(targetDir, ManagedRuntimeMarkerFile)); err != nil {
			return false
		}
		manifestPath := filepath.Join(targetDir, bundled.ManifestFilename)
		if _, err := os.Lstat(manifestPath); err == nil {
			if err := CheckNotReparsePoint(manifestPath); err != nil {
				return false
			}
			if err := verifyOwner(manifestPath); err != nil {
				return false
			}
		}
	}
	checkedDirs := map[string]struct{}{strings.ToLower(filepath.Clean(targetDir)): {}}
	for _, entry := range mf.Files {
		target := filepath.Join(targetDir, filepath.FromSlash(entry.Path))
		if verifyOwner != nil {
			for d := filepath.Dir(target); !sameWindowsPath(d, targetDir) && d != filepath.Dir(d); d = filepath.Dir(d) {
				key := strings.ToLower(filepath.Clean(d))
				if _, seen := checkedDirs[key]; !seen {
					checkedDirs[key] = struct{}{}
					if err := verifyOwner(d); err != nil {
						return false
					}
				}
			}
			if err := verifyOwner(target); err != nil {
				return false
			}
		}
		if !verifyWindowsRuntimeFile(target, entry.Size, entry.SHA256) {
			return false
		}
	}
	return true
}

// verifyExistingWindowsRuntimeTreeAdminOwned performs a read-only ownership verification of
// EnterpriseVPN, runtime, targetDir, and every existing subdirectory and file under targetDir
// BEFORE any ACL mutation or reuse occurs.
func verifyExistingWindowsRuntimeTreeAdminOwned(targetDir, enterpriseRoot, rtRoot string, useDefault bool, verifyOwner func(string) error, verifyAncestorDACL func(string) error) error {
	if verifyOwner == nil {
		return nil
	}
	if verifyAncestorDACL == nil {
		verifyAncestorDACL = effectiveVerifyWindowsAncestorNoNonAdminDeleteACE
	}
	if useDefault || (rtRoot != "" && sameWindowsPath(filepath.Dir(targetDir), rtRoot)) {
		anchor := rtRoot
		if strings.TrimSpace(enterpriseRoot) != "" {
			anchor = enterpriseRoot
		}
		if err := verifyTrustedWindowsAncestors(anchor, verifyOwner, verifyAncestorDACL); err != nil {
			return err
		}
		if enterpriseRoot != "" {
			if err := verifyOwner(enterpriseRoot); err != nil {
				return err
			}
		}
		if rtRoot != "" {
			if err := verifyOwner(rtRoot); err != nil {
				return err
			}
		}
	}

	stack := []string{targetDir}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if err := CheckNotReparsePoint(cur); err != nil {
			return err
		}
		if err := verifyOwner(cur); err != nil {
			return err
		}
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			continue
		}
		entries, err := os.ReadDir(cur)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			stack = append(stack, filepath.Join(cur, entry.Name()))
		}
	}
	return nil
}

func lockExtractedWindowsRuntimeSubtree(runtimeDir string, manifest bundled.RuntimeManifest, acl ACLManager) error {
	dirs := []string{runtimeDir}
	seen := map[string]struct{}{runtimeDir: {}}
	for _, entry := range manifest.Files {
		parent := filepath.Dir(filepath.Join(runtimeDir, filepath.FromSlash(entry.Path)))
		if _, ok := seen[parent]; !ok {
			seen[parent] = struct{}{}
			dirs = append(dirs, parent)
		}
	}
	for _, d := range dirs {
		if err := acl.RestrictRuntimeDir(d); err != nil {
			return err
		}
	}
	for _, entry := range manifest.Files {
		target := filepath.Join(runtimeDir, filepath.FromSlash(entry.Path))
		if err := acl.RestrictRuntimeFile(target); err != nil {
			return err
		}
	}
	for _, metaFile := range []string{bundled.ManifestFilename, ManagedRuntimeMarkerFile, ManagedServerRuntimeRoleFile, ManagedClientRuntimeRoleFile} {
		p := filepath.Join(runtimeDir, metaFile)
		if _, err := os.Lstat(p); err == nil {
			if err := acl.RestrictRuntimeFile(p); err != nil {
				return err
			}
		}
	}
	return nil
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

func pruneOldWindowsRuntimeFingerprintDirs(rtRoot, activeBase string) {
	if !isHexFingerprint16(activeBase) || strings.TrimSpace(rtRoot) == "" {
		return
	}
	entries, err := os.ReadDir(rtRoot)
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
		cand := filepath.Join(rtRoot, name)
		if err := CheckNotReparsePoint(cand); err != nil {
			continue
		}
		// Never prune a sibling runtime directory still owned by a co-located client installation.
		if HasRuntimeRoleMarker(cand, ManagedClientRuntimeRoleFile) {
			continue
		}
		// Best-effort: skip without error if an older runtime is still locked by another process.
		_ = SafeRemoveWindowsSubtree(cand)
	}
}

// ensureTrustedWindowsRuntimeParents ensures EnterpriseVPN (when managed) and runtime exist
// and are already owned by Administrators/SYSTEM before locking DACLs or deploying files.
// If either parent ALREADY EXISTS on disk and is NOT owned by Administrators/SYSTEM, we refuse
// to adopt it in place via EnsureAdminOwnershipWindows (a non-admin pre-creator could retain an
// open WRITE_DAC handle): remove the untrusted directory via handle-pinned SafeRemoveWindowsSubtree
// (aborting if enterpriseRoot contains sibling data such as server/ or if an external handle
// blocks removal) and recreate it fresh under a protected Administrators+SYSTEM creation DACL.
func ensureTrustedWindowsRuntimeParents(enterpriseRoot, rtRoot string, manageEnterpriseRoot bool, acl ACLManager, verifyOwner func(string) error, verifyAncestorDACL func(string) error) (rebuilt bool, err error) {
	if verifyOwner != nil {
		if verifyAncestorDACL == nil {
			verifyAncestorDACL = effectiveVerifyWindowsAncestorNoNonAdminDeleteACE
		}
		anchor := rtRoot
		if manageEnterpriseRoot && strings.TrimSpace(enterpriseRoot) != "" {
			anchor = enterpriseRoot
		}
		if err := verifyTrustedWindowsAncestors(anchor, verifyOwner, verifyAncestorDACL); err != nil {
			return false, err
		}
	}
	if manageEnterpriseRoot && strings.TrimSpace(enterpriseRoot) != "" {
		if err := CheckNotReparsePoint(enterpriseRoot); err != nil {
			return false, err
		}
		entInfo, entErr := os.Lstat(enterpriseRoot)
		if entErr == nil {
			if !entInfo.IsDir() {
				return false, &EnvironmentError{Message: fmt.Sprintf("系统根目录不是目录：%s", enterpriseRoot)}
			}
			if verifyOwner != nil {
				if ownerErr := verifyOwner(enterpriseRoot); ownerErr != nil {
					// Only treat explicit untrusted-owner / reparse errors as hostile pre-creation;
					// abort immediately on transient sharing/IO errors rather than deleting the brand root.
					if !errors.Is(ownerErr, ErrPermissionDenied) && !errors.Is(ownerErr, ErrReparsePoint) {
						return false, &EnvironmentError{
							Message: fmt.Sprintf("校验系统根目录 %s 所有权时发生异常，已中止以避免误删数据：%v", enterpriseRoot, ownerErr),
							Cause:   ownerErr,
						}
					}
					entries, readErr := os.ReadDir(enterpriseRoot)
					if readErr != nil {
						return false, &EnvironmentError{
							Message: fmt.Sprintf("检测到非管理员或系统所有的预置系统根目录 %s 且无法检查内容，已拒绝就地接管：%v", enterpriseRoot, readErr),
							Cause:   readErr,
						}
					}
					hasAdminData := false
					for _, entry := range entries {
						child := filepath.Join(enterpriseRoot, entry.Name())
						if err := CheckNotReparsePoint(child); err != nil {
							return false, err
						}
						// Include rtRoot in the admin-data scan so an admin-owned shared runtime
						// subtree is never destroyed when enterpriseRoot has non-admin ownership.
						if childOwnerErr := verifyOwner(child); childOwnerErr == nil {
							hasAdminData = true
							break
						} else if !errors.Is(childOwnerErr, ErrPermissionDenied) {
							return false, childOwnerErr
						}
					}
					if hasAdminData {
						return false, &EnvironmentError{
							Message: fmt.Sprintf("检测到非管理员或系统所有的预置系统根目录 %s 且包含管理员所有子目录或数据，已拒绝就地接管：%v", enterpriseRoot, ownerErr),
							Cause:   ErrPermissionDenied,
						}
					}
					if rmErr := SafeRemoveWindowsSubtree(enterpriseRoot); rmErr != nil {
						return false, &EnvironmentError{
							Message: fmt.Sprintf("检测到非管理员或系统所有的预置系统根目录 %s 且无法安全移除（可能被外部进程占用），已拒绝就地接管：%v", enterpriseRoot, rmErr),
							Cause:   rmErr,
						}
					}
					rebuilt = true
					if err := createProtectedDirWindows(enterpriseRoot); err != nil {
						return false, err
					}
				}
			}
			if err := acl.RestrictRuntimeDir(enterpriseRoot); err != nil {
				return false, err
			}
		} else if errors.Is(entErr, fs.ErrNotExist) {
			if err := createProtectedDirWindows(enterpriseRoot); err != nil {
				return false, err
			}
			if err := acl.RestrictRuntimeDir(enterpriseRoot); err != nil {
				return false, err
			}
		} else {
			return false, entErr
		}
	}

	if strings.TrimSpace(rtRoot) != "" {
		if err := CheckNotReparsePoint(rtRoot); err != nil {
			return false, err
		}
		rtInfo, rtErr := os.Lstat(rtRoot)
		if rtErr == nil {
			if !rtInfo.IsDir() {
				return false, &EnvironmentError{Message: fmt.Sprintf("运行时根目录不是目录：%s", rtRoot)}
			}
			if verifyOwner != nil {
				if ownerErr := verifyOwner(rtRoot); ownerErr != nil {
					// Mirror enterpriseRoot's transient-error guard — only explicit untrusted-owner / reparse errors
					// indicate hostile pre-creation; abort immediately on transient IO/AV/sharing errors
					// instead of recursively wiping the shared server+client runtime root.
					if !errors.Is(ownerErr, ErrPermissionDenied) && !errors.Is(ownerErr, ErrReparsePoint) {
						return false, &EnvironmentError{
							Message: fmt.Sprintf("校验运行时根目录 %s 所有权时发生异常，已中止以避免误删共享运行时：%v", rtRoot, ownerErr),
							Cause:   ownerErr,
						}
					}
					entries, readErr := os.ReadDir(rtRoot)
					if readErr != nil {
						return false, &EnvironmentError{
							Message: fmt.Sprintf("检测到非管理员或系统所有的预置运行时根目录 %s 且无法检查内容，已拒绝就地接管：%v", rtRoot, readErr),
							Cause:   readErr,
						}
					}
					for _, entry := range entries {
						child := filepath.Join(rtRoot, entry.Name())
						if err := CheckNotReparsePoint(child); err != nil {
							return false, err
						}
						if childOwnerErr := verifyOwner(child); childOwnerErr == nil {
							return false, &EnvironmentError{
								Message: fmt.Sprintf("检测到非管理员或系统所有的预置运行时根目录 %s 且包含管理员所有运行时子目录，已拒绝就地接管：%v", rtRoot, ownerErr),
								Cause:   ErrPermissionDenied,
							}
						} else if !errors.Is(childOwnerErr, ErrPermissionDenied) {
							return false, childOwnerErr
						}
					}
					if rmErr := SafeRemoveWindowsSubtree(rtRoot); rmErr != nil {
						return false, &EnvironmentError{
							Message: fmt.Sprintf("检测到非管理员或系统所有的预置运行时根目录 %s 且无法安全移除（可能被外部进程占用），已拒绝就地接管：%v", rtRoot, rmErr),
							Cause:   rmErr,
						}
					}
					rebuilt = true
					if err := createProtectedDirWindows(rtRoot); err != nil {
						return false, err
					}
				}
			}
			if err := acl.RestrictRuntimeDir(rtRoot); err != nil {
				return false, err
			}
		} else if errors.Is(rtErr, fs.ErrNotExist) {
			if err := createProtectedDirWindows(rtRoot); err != nil {
				return false, err
			}
			if err := acl.RestrictRuntimeDir(rtRoot); err != nil {
				return false, err
			}
		} else {
			return false, rtErr
		}
	}
	return rebuilt, nil
}

type windowsServerDeployDeps struct {
	isAdmin            func() bool
	svcCtl             ServiceController
	enterpriseRootDir  string
	runtimeRootDir     string
	driverMode         WindowsDriverMode
	installDriver      func(infPath string) (string, error)
	ensureAdapter      func(tapctlExe, openvpnExe string) (string, error)
	verifyAdminOwner   func(target string) error
	verifyAncestorDACL func(target string) error
}

// DeployBundledServerRuntime atomically stages and verifies the embedded signed OpenVPN engine,
// ovpn-dco kernel driver, dedicated EnterpriseVPN-Server virtual adapter, and hardened NTFS ACLs
// under the shared C:\ProgramData\EnterpriseVPN\runtime\<fp16>\ directory.
func DeployBundledServerRuntime(targetOpenVPNDir string, acl ACLManager) (DeployRuntimeResult, error) {
	return deployBundledServerRuntimeWithDeps(targetOpenVPNDir, acl, windowsServerDeployDeps{})
}

func deployBundledServerRuntimeWithDeps(targetOpenVPNDir string, acl ACLManager, deps windowsServerDeployDeps) (DeployRuntimeResult, error) {
	isAdmin := deps.isAdmin
	if isAdmin == nil {
		isAdmin = IsCurrentProcessAdmin
	}
	if !isAdmin() {
		return DeployRuntimeResult{}, &EnvironmentError{Message: "部署内置 OpenVPN 运行时与驱动需要管理员权限。", Cause: ErrPermissionDenied}
	}
	if acl == nil {
		acl = NewSystemACLManager()
	}

	var steps []string
	// Verify the embedded bundle BEFORE stopping any running service so corrupt or missing
	// runtime payloads never interrupt an active server.
	bundle, err := serverrt.Runtime()
	if err != nil {
		return DeployRuntimeResult{Steps: steps}, &EnvironmentError{Message: fmt.Sprintf("加载内置服务端运行时失败：%v", err), Cause: err}
	}
	if err := bundle.Verify(); err != nil {
		return DeployRuntimeResult{Steps: steps}, &EnvironmentError{Message: fmt.Sprintf("内置服务端运行时完整性校验失败：%v", err), Cause: err}
	}
	manifest := bundle.Manifest()
	fp := bundle.Fingerprint()

	verifyOwner := deps.verifyAdminOwner
	if verifyOwner == nil && IsCurrentProcessAdmin() {
		verifyOwner = verifyAdminOwnedWindowsServer
	}

	useDefault := strings.TrimSpace(targetOpenVPNDir) == ""
	var absTarget string
	if !useDefault {
		absTarget, err = filepath.Abs(targetOpenVPNDir)
		if err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		if _, statErr := os.Lstat(absTarget); statErr == nil {
			if err := CheckNotReparsePoint(absTarget); err != nil {
				return DeployRuntimeResult{Steps: steps}, err
			}
			// Managed directory protection: never overwrite or delete a pre-existing non-empty custom
			// directory unless it carries a genuine, admin-owned managed marker.
			// Check BEFORE stopping any running service so an invalid target never disrupts live traffic.
			if entries, rerr := os.ReadDir(absTarget); rerr != nil || len(entries) > 0 {
				trustedManaged := HasManagedRuntimeMarker(absTarget)
				if trustedManaged && verifyOwner != nil {
					if verifyOwner(absTarget) != nil || verifyOwner(filepath.Join(absTarget, ManagedRuntimeMarkerFile)) != nil {
						trustedManaged = false
					}
				}
				if !trustedManaged {
					return DeployRuntimeResult{Steps: steps}, &EnvironmentError{
						Message: fmt.Sprintf("目标运行目录 %s 非空且不是受信任的本平台托管目录，已拒绝覆盖或删除既有文件；请指定空目录或留空使用默认托管目录。", absTarget),
						Cause:   ErrPermissionDenied,
					}
				}
			}
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			return DeployRuntimeResult{Steps: steps}, statErr
		}
	}

	svcCtl := deps.svcCtl
	if svcCtl == nil {
		svcCtl = NewSystemServiceController(RuntimePaths{})
	}
	wasRunning := false
	if st, qerr := svcCtl.QueryState(); qerr == nil && (st == domain.ServiceRunning || st == domain.ServiceStartPending) {
		if err := svcCtl.Stop(30 * time.Second); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		wasRunning = true
		steps = append(steps, fmt.Sprintf("已停止运行中的系统服务 %s 以安全更新核心文件", version.ServiceName))
	}

	driverMode := deps.driverMode
	if driverMode == "" {
		driverMode = DetectWindowsDriverMode()
	}
	enterpriseRoot := strings.TrimSpace(deps.enterpriseRootDir)
	if enterpriseRoot == "" {
		enterpriseRoot = DefaultWindowsEnterpriseRootDir()
	}
	rtRoot := strings.TrimSpace(deps.runtimeRootDir)
	if rtRoot == "" {
		rtRoot = filepath.Join(enterpriseRoot, "runtime")
	}

	var retiredDir string
	createdRuntimeDir := false
	startAttempted := false
	committed := false
	defer func() {
		if committed {
			if retiredDir != "" {
				_ = SafeRemoveWindowsSubtree(retiredDir)
			}
			return
		}
		if startAttempted {
			_ = svcCtl.Stop(20 * time.Second)
		}
		if retiredDir != "" && absTarget != "" {
			_ = SafeRemoveWindowsSubtree(absTarget)
			_ = os.Rename(retiredDir, absTarget)
		} else if createdRuntimeDir && absTarget != "" {
			_ = SafeRemoveWindowsSubtree(absTarget)
		}
		if useDefault {
			_, _ = RemoveDirIfEmpty(rtRoot)
			if IsManagedBrandParentDir(enterpriseRoot) {
				_, _ = RemoveDirIfEmpty(enterpriseRoot)
			}
		}
		if wasRunning {
			_ = svcCtl.Start(35 * time.Second)
		}
	}()

	if useDefault {
		tag := strings.TrimSpace(fp)
		if len(tag) > 16 {
			tag = tag[:16]
		}
		if tag == "" {
			tag = "current"
		}
		absTarget = filepath.Join(rtRoot, tag)
	} else {
		absTarget, err = filepath.Abs(targetOpenVPNDir)
		if err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
	}

	// Verify/rebuild EnterpriseVPN and runtime parent directories BEFORE taking ownership or
	// locking DACLs: never adopt a non-admin pre-created parent directory in place because the
	// pre-creator could retain an open WRITE_DAC handle.
	managesRuntimeParents := useDefault || (rtRoot != "" && sameWindowsPath(filepath.Dir(absTarget), rtRoot))
	if managesRuntimeParents {
		manageEntRoot := useDefault || (enterpriseRoot != "" && sameWindowsPath(filepath.Dir(rtRoot), enterpriseRoot))
		if _, err := ensureTrustedWindowsRuntimeParents(enterpriseRoot, rtRoot, manageEntRoot, acl, verifyOwner, deps.verifyAncestorDACL); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
	} else {
		// Explicit external deployment parent must also pass trusted system dir & ancestor checks when elevated.
		if verifyOwner != nil {
			if err := ensureTrustedWindowsSystemDirWithDeps(filepath.Dir(absTarget), false, isAdmin, verifyOwner, deps.verifyAncestorDACL); err != nil {
				return DeployRuntimeResult{Steps: steps}, err
			}
		} else if _, err := EnsureSafeDir(filepath.Dir(absTarget)); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
	}

	// Read-only ownership check BEFORE trusting/reusing absTarget:
	// if an unprivileged user pre-created EnterpriseVPN/runtime/<fp16> (potentially holding an
	// open write handle), we must NEVER reuse or take ownership in place.
	preExistingTarget := false
	trustedExistingTarget := false
	if _, statErr := os.Lstat(absTarget); statErr == nil {
		preExistingTarget = true
		if err := CheckNotReparsePoint(absTarget); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		if ownerErr := verifyExistingWindowsRuntimeTreeAdminOwned(absTarget, enterpriseRoot, rtRoot, useDefault, verifyOwner, deps.verifyAncestorDACL); ownerErr == nil {
			trustedExistingTarget = true
		} else if !errors.Is(ownerErr, ErrPermissionDenied) && !errors.Is(ownerErr, ErrReparsePoint) {
			// Abort on transient IO/AV/sharing verification errors rather than treating them
			// as hostile pre-creation and deleting an existing runtime directory.
			return DeployRuntimeResult{Steps: steps}, &EnvironmentError{
				Message: fmt.Sprintf("校验已有运行时目录 %s 所有权时发生异常，已中止以避免误删：%v", absTarget, ownerErr),
				Cause:   ownerErr,
			}
		}
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return DeployRuntimeResult{Steps: steps}, statErr
	}

	parentDir := filepath.Dir(absTarget)
	SweepStaleWindowsStagingDirs(parentDir)

	if preExistingTarget && !trustedExistingTarget {
		// Parent DACLs are now locked; remove the untrusted pre-existing target subtree.
		// If an external handle prevents deletion, abort immediately rather than reusing or taking ownership in place.
		if err := SafeRemoveWindowsSubtree(absTarget); err != nil {
			return DeployRuntimeResult{Steps: steps}, &EnvironmentError{
				Message: fmt.Sprintf("检测到非管理员或系统所有的预置运行时目录 %s 且无法安全移除（可能被外部进程占用）：%v", absTarget, err),
				Cause:   err,
			}
		}
		preExistingTarget = false
	}

	reusedExistingRuntime := false
	if preExistingTarget && trustedExistingTarget && HasManagedRuntimeMarker(absTarget) && verifyWindowsRuntimeNoExtraFiles(absTarget, manifest) {
		// Enforce protected DACLs BEFORE verifying SHA-256 so no non-admin writer can race
		// between integrity verification and ACL locking.
		if err := lockExtractedWindowsRuntimeSubtree(absTarget, manifest, acl); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		if verifyWindowsRuntimeDirWithOwner(absTarget, bundle, verifyOwner) {
			_ = WriteRuntimeRoleMarker(absTarget, ManagedServerRuntimeRoleFile, fp)
			_ = acl.RestrictRuntimeFile(filepath.Join(absTarget, ManagedServerRuntimeRoleFile))
			steps = append(steps, fmt.Sprintf("已复用并通过 SHA-256 校验共享 OpenVPN 运行时目录：%s", absTarget))
			reusedExistingRuntime = true
		}
	}
	if !reusedExistingRuntime {
		if err := CheckNotReparsePoint(absTarget); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		stagingDir := filepath.Join(parentDir, fmt.Sprintf(".staging-%d-%s", os.Getpid(), randomWindowsHex(6)))
		cleanupStaging := true
		defer func() {
			if cleanupStaging {
				_ = SafeRemoveWindowsSubtree(stagingDir)
			}
		}()

		if err := createProtectedDirWindows(stagingDir); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		if err := acl.RestrictRuntimeDir(stagingDir); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		if _, _, err := ExtractBundledServerRuntime(stagingDir); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		if err := WriteManagedRuntimeMarker(stagingDir, fp); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		if err := WriteRuntimeRoleMarker(stagingDir, ManagedServerRuntimeRoleFile, fp); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		if err := lockExtractedWindowsRuntimeSubtree(stagingDir, manifest, acl); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		if !verifyWindowsRuntimeDir(stagingDir, bundle) {
			return DeployRuntimeResult{Steps: steps}, &EnvironmentError{Message: "暂存 OpenVPN 运行时目录完整性复核未通过。"}
		}

		_, statErr := os.Lstat(absTarget)
		if errors.Is(statErr, fs.ErrNotExist) {
			if err := os.Rename(stagingDir, absTarget); err != nil {
				if verifyExistingWindowsRuntimeTreeAdminOwned(absTarget, enterpriseRoot, rtRoot, useDefault, verifyOwner, deps.verifyAncestorDACL) == nil &&
					verifyWindowsRuntimeDirWithOwner(absTarget, bundle, verifyOwner) {
					steps = append(steps, fmt.Sprintf("已复用并发就绪的共享 OpenVPN 运行时目录：%s", absTarget))
				} else {
					return DeployRuntimeResult{Steps: steps}, &EnvironmentError{Message: fmt.Sprintf("原子提交运行时目录 %s 失败：%v", absTarget, err), Cause: err}
				}
			} else {
				cleanupStaging = false
				createdRuntimeDir = true
				steps = append(steps, fmt.Sprintf("已原子释放并校验 %d 个官方签名核心文件至 %s", len(manifest.Files), absTarget))
			}
		} else if statErr == nil {
			candidateRetired := filepath.Join(parentDir, fmt.Sprintf(".staging-old-%d-%s", os.Getpid(), randomWindowsHex(6)))
			if err := os.Rename(absTarget, candidateRetired); err != nil {
				return DeployRuntimeResult{Steps: steps}, &EnvironmentError{Message: fmt.Sprintf("原子替换旧运行时目录 %s 失败：%v", absTarget, err), Cause: err}
			}
			if err := os.Rename(stagingDir, absTarget); err != nil {
				_ = os.Rename(candidateRetired, absTarget)
				return DeployRuntimeResult{Steps: steps}, &EnvironmentError{Message: fmt.Sprintf("原子提交新运行时目录 %s 失败：%v", absTarget, err), Cause: err}
			}
			cleanupStaging = false
			retiredDir = candidateRetired
			steps = append(steps, fmt.Sprintf("已原子更新并校验 %d 个官方签名核心文件至 %s", len(manifest.Files), absTarget))
		} else {
			return DeployRuntimeResult{Steps: steps}, statErr
		}
	}

	installDriver := deps.installDriver
	if installDriver == nil {
		installDriver = func(infPath string) (string, error) {
			return installWindowsDriver(infPath, driverMode, defaultDriverCommandRunner)
		}
	}
	infPath := filepath.Join(absTarget, filepath.FromSlash(driverMode.RelDriverInf()))
	drvMsg, err := installDriver(infPath)
	if err != nil {
		return DeployRuntimeResult{Steps: steps}, err
	}
	steps = append(steps, drvMsg)

	ensureAdapter := deps.ensureAdapter
	if ensureAdapter == nil {
		ensureAdapter = func(tapctlExe, openvpnExe string) (string, error) {
			return ensureServerAdapterWindows(tapctlExe, openvpnExe, driverMode, defaultDriverCommandRunner)
		}
	}
	tapctlExe := filepath.Join(absTarget, filepath.FromSlash(bundled.RelTapctlExe))
	openvpnExe := filepath.Join(absTarget, filepath.FromSlash(bundled.RelOpenVPNExe))
	adapterMsg, err := ensureAdapter(tapctlExe, openvpnExe)
	if err != nil {
		return DeployRuntimeResult{Steps: steps}, err
	}
	steps = append(steps, adapterMsg)

	if wasRunning {
		startAttempted = true
		if err := svcCtl.Start(35 * time.Second); err != nil {
			return DeployRuntimeResult{Steps: steps}, err
		}
		steps = append(steps, fmt.Sprintf("已恢复运行系统服务 %s", version.ServiceName))
	}

	committed = true
	if retiredDir != "" {
		_ = SafeRemoveWindowsSubtree(retiredDir)
		retiredDir = ""
	}
	pruneOldWindowsRuntimeFingerprintDirs(parentDir, filepath.Base(absTarget))

	returnedTarget := absTarget
	if useDefault {
		returnedTarget = ""
	}
	drvVer := manifest.DriverVersion
	if driverMode.IsTAP() {
		drvVer = bundled.BundledTapDriverVersion
	}
	return DeployRuntimeResult{
		TargetDir:     returnedTarget,
		DriverVersion: drvVer,
		Fingerprint:   fp,
		Steps:         steps,
	}, nil
}

// BundledOpenVPNVersion reports the embedded OpenVPN version from in-memory metadata
// without extracting or writing any files to disk.
func BundledOpenVPNVersion() string {
	if !serverrt.Available() {
		return ""
	}
	if b, err := serverrt.Runtime(); err == nil && b != nil {
		return bundled.BundledOpenVPNVersion
	}
	return ""
}

func hasCoLocatedClientInstallWindows(enterpriseRoot string) bool {
	if strings.TrimSpace(enterpriseRoot) == "" {
		return false
	}
	if entries, err := os.ReadDir(filepath.Join(enterpriseRoot, "bin")); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			lower := strings.ToLower(entry.Name())
			if strings.HasPrefix(lower, version.ClientBinaryName+"-") && strings.HasSuffix(lower, ".exe") {
				return true
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(enterpriseRoot, "service")); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
				return true
			}
		}
	}
	return false
}

func hasClientAdapterWindows(tapctlOut string) bool {
	for _, a := range parseTapctlListWindows(tapctlOut) {
		if strings.EqualFold(strings.TrimSpace(a.Name), version.WindowsClientAdapterName) {
			return true
		}
	}
	return false
}

type windowsRuntimeCleanupOpts struct {
	enterpriseRootDir  string
	runtimeRootDir     string
	openVPNDir         string
	explicitOpenVPNDir bool
	runCmd             CommandRunner
	bundleFn           func() (*bundled.Bundle, error)
	acl                ACLManager
	verifyAdminOwner   func(target string) error
	verifyAncestorDACL func(target string) error
}

// verifyAdminOwnedWindowsServer verifies (read-only, without mutating NTFS ownership) that target
// has no reparse points in its path chain and is owned by BUILTIN\Administrators or LocalSystem.
func verifyAdminOwnedWindowsServer(target string) error {
	if err := CheckNotReparsePoint(target); err != nil {
		return err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("构造管理员 SID 失败：%v", err), Cause: err}
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("构造系统 SID 失败：%v", err), Cause: err}
	}
	h, err := openVerifiedNonReparseHandle(target, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return &EnvironmentError{Message: fmt.Sprintf("读取对象 NTFS 所有者失败（%s）：%v", target, err), Cause: err}
	}
	owner, _, err := sd.Owner()
	if err != nil || !isTrustedWindowsAdminOwner(owner, adminSID, systemSID) {
		return &EnvironmentError{
			Message: fmt.Sprintf("目标对象非管理员或系统账户所有（%s）", target),
			Cause:   ErrPermissionDenied,
		}
	}
	return nil
}

func findBundleManifestEntry(mf bundled.RuntimeManifest, relPath string) (bundled.RuntimeFileEntry, bool) {
	for _, entry := range mf.Files {
		if entry.Path == relPath {
			return entry, true
		}
	}
	return bundled.RuntimeFileEntry{}, false
}

// resolveTapctlForServerCleanupWindows locates a verified tapctl.exe for removing the dedicated
// EnterpriseVPN-Server adapter during uninstall:
//  1. Prefer tapctl.exe inside already-discovered managedDirs after verifying full reparse chain,
//     Administrators/SYSTEM ownership (when elevated), and embedded manifest SHA-256 (including vcruntime140.dll if bundled).
//  2. Otherwise scan runtimeRootDir subdirectories (skipping dot-prefixed staging/cleanup dirs) with the same checks.
//  3. Otherwise stage tapctl.exe (plus vcruntime140.dll if bundled) ephemerally inside an Administrators/SYSTEM-locked
//     <runtimeRoot>\.cleanup-<pid>-<rand> directory (NEVER %TEMP%), locking BEFORE extracting, locking extracted files,
//     verifying SHA-256 AFTER locking, and pruning empty runtime/EnterpriseVPN parents on cleanup.
func resolveTapctlForServerCleanupWindows(managedDirs []string, rtRoot string, opts windowsRuntimeCleanupOpts) (string, func()) {
	noop := func() {}

	bundleFn := opts.bundleFn
	if bundleFn == nil && serverrt.Available() {
		bundleFn = serverrt.Runtime
	}
	if bundleFn == nil {
		return "", noop
	}
	b, err := bundleFn()
	if err != nil || b == nil {
		return "", noop
	}
	mf := b.Manifest()
	tapEntry, ok := findBundleManifestEntry(mf, bundled.RelTapctlExe)
	if !ok {
		return "", noop
	}
	vcEntry, hasVC := findBundleManifestEntry(mf, bundled.RelVCRuntimeDLL)

	checkAdminOwned := func(target string) bool {
		if opts.verifyAdminOwner != nil {
			return opts.verifyAdminOwner(target) == nil
		}
		if !IsCurrentProcessAdmin() {
			return true
		}
		return verifyAdminOwnedWindowsServer(target) == nil
	}

	trimmedRoot := strings.TrimSpace(rtRoot)
	if trimmedRoot == "" {
		trimmedRoot = strings.TrimSpace(opts.runtimeRootDir)
	}
	enterpriseRoot := strings.TrimSpace(opts.enterpriseRootDir)
	if enterpriseRoot == "" && trimmedRoot != "" && strings.EqualFold(filepath.Base(filepath.Clean(trimmedRoot)), "runtime") {
		enterpriseRoot = filepath.Dir(filepath.Clean(trimmedRoot))
	}

	verifyTapctlDirCandidate := func(dir string) (string, bool) {
		trimmed := strings.TrimSpace(dir)
		if trimmed == "" {
			return "", false
		}
		cleanDir := filepath.Clean(trimmed)
		if strings.HasPrefix(filepath.Base(cleanDir), ".") {
			return "", false
		}
		cand := filepath.Join(cleanDir, filepath.FromSlash(bundled.RelTapctlExe))
		if err := CheckNotReparsePoint(cand); err != nil {
			return "", false
		}
		if !isRegularNonReparseFile(cand) {
			return "", false
		}
		parentDir := filepath.Dir(cleanDir)
		if parentDir != "" && parentDir != cleanDir {
			if err := CheckNotReparsePoint(parentDir); err != nil || !checkAdminOwned(parentDir) {
				return "", false
			}
			grandParent := filepath.Dir(parentDir)
			if grandParent != "" && grandParent != parentDir && strings.EqualFold(filepath.Base(parentDir), "runtime") {
				if err := CheckNotReparsePoint(grandParent); err != nil || !checkAdminOwned(grandParent) {
					return "", false
				}
			}
		}
		if trimmedRoot != "" && !checkAdminOwned(trimmedRoot) {
			return "", false
		}
		if enterpriseRoot != "" && !checkAdminOwned(enterpriseRoot) {
			return "", false
		}
		if !checkAdminOwned(cleanDir) || !checkAdminOwned(filepath.Dir(cand)) || !checkAdminOwned(cand) {
			return "", false
		}
		if !verifyWindowsRuntimeFile(cand, tapEntry.Size, tapEntry.SHA256) {
			return "", false
		}
		if hasVC {
			vcCand := filepath.Join(cleanDir, filepath.FromSlash(bundled.RelVCRuntimeDLL))
			if err := CheckNotReparsePoint(vcCand); err != nil {
				return "", false
			}
			if !checkAdminOwned(vcCand) {
				return "", false
			}
			if !verifyWindowsRuntimeFile(vcCand, vcEntry.Size, vcEntry.SHA256) {
				return "", false
			}
		}
		return cand, true
	}

	for _, dir := range managedDirs {
		if cand, valid := verifyTapctlDirCandidate(dir); valid {
			return cand, noop
		}
	}

	if trimmedRoot != "" {
		if err := CheckNotReparsePoint(trimmedRoot); err == nil && checkAdminOwned(trimmedRoot) {
			if entries, err := os.ReadDir(trimmedRoot); err == nil {
				for _, entry := range entries {
					if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
						continue
					}
					if cand, valid := verifyTapctlDirCandidate(filepath.Join(trimmedRoot, entry.Name())); valid {
						return cand, noop
					}
				}
			}
		}
	}

	runtimeRoot := trimmedRoot
	if runtimeRoot == "" {
		runtimeRoot = DefaultWindowsServerRuntimeRootDir()
	}
	if enterpriseRoot == "" && strings.EqualFold(filepath.Base(filepath.Clean(runtimeRoot)), "runtime") {
		enterpriseRoot = filepath.Dir(filepath.Clean(runtimeRoot))
	}

	pruneEmptyParents := func() {
		_, _ = RemoveDirIfEmpty(runtimeRoot)
		if enterpriseRoot != "" && IsManagedBrandParentDir(enterpriseRoot) {
			_, _ = RemoveDirIfEmpty(enterpriseRoot)
		}
	}

	acl := opts.acl
	if acl == nil {
		acl = NewSystemACLManager()
	}

	// Cleanup tapctl staging MUST NEVER destructively delete an existing non-empty
	// EnterpriseVPN or runtime directory when ownership verification fails.
	for _, existingParent := range []string{enterpriseRoot, runtimeRoot} {
		if strings.TrimSpace(existingParent) == "" {
			continue
		}
		if _, statErr := os.Lstat(existingParent); statErr == nil {
			if err := CheckNotReparsePoint(existingParent); err != nil || !checkAdminOwned(existingParent) {
				return "", noop
			}
		}
	}

	var trustErr error
	if opts.verifyAdminOwner != nil {
		trustErr = ensureTrustedWindowsSystemDirWithDeps(runtimeRoot, false, func() bool { return true }, opts.verifyAdminOwner, opts.verifyAncestorDACL)
	} else {
		trustErr = EnsureTrustedWindowsSystemDir(runtimeRoot, false)
	}
	if trustErr != nil {
		return "", noop
	}

	var parentDirs []string
	if enterpriseRoot != "" && sameWindowsPath(filepath.Dir(filepath.Clean(runtimeRoot)), enterpriseRoot) {
		parentDirs = append(parentDirs, enterpriseRoot)
	}
	parentDirs = append(parentDirs, runtimeRoot)
	for _, parentDir := range parentDirs {
		if err := CheckNotReparsePoint(parentDir); err != nil {
			pruneEmptyParents()
			return "", noop
		}
		if err := acl.RestrictRuntimeDir(parentDir); err != nil {
			pruneEmptyParents()
			return "", noop
		}
	}

	tok, err := randomHex(6)
	if err != nil {
		pruneEmptyParents()
		return "", noop
	}
	stagingDir := filepath.Join(runtimeRoot, fmt.Sprintf(".cleanup-%d-%s", os.Getpid(), tok))
	cleaned := false
	removeTmp := func() {
		if cleaned {
			return
		}
		cleaned = true
		_ = SafeRemoveWindowsSubtree(stagingDir)
		pruneEmptyParents()
	}

	if err := createProtectedDirWindows(stagingDir); err != nil {
		pruneEmptyParents()
		return "", noop
	}
	if err := CheckNotReparsePoint(stagingDir); err != nil {
		removeTmp()
		return "", noop
	}
	if err := acl.LockPrivateDir(stagingDir); err != nil {
		removeTmp()
		return "", noop
	}

	stageVerifiedFile := func(entry bundled.RuntimeFileEntry) (string, error) {
		raw, rerr := b.ReadFile(entry.Path)
		if rerr != nil {
			return "", rerr
		}
		dst := filepath.Join(stagingDir, filepath.Base(filepath.FromSlash(entry.Path)))
		if err := CheckNotReparsePoint(dst); err != nil {
			return "", err
		}
		if err := AtomicWriteBytes(dst, raw, 0o600, acl.LockPrivateFile); err != nil {
			return "", err
		}
		if !verifyWindowsRuntimeFile(dst, entry.Size, entry.SHA256) {
			return "", fmt.Errorf("临时释放文件完整性校验未通过：%s", entry.Path)
		}
		return dst, nil
	}

	if hasVC {
		if _, serr := stageVerifiedFile(vcEntry); serr != nil {
			removeTmp()
			return "", noop
		}
	}
	tapDst, err := stageVerifiedFile(tapEntry)
	if err != nil {
		removeTmp()
		return "", noop
	}
	if err := CheckNotReparsePoint(tapDst); err != nil {
		removeTmp()
		return "", noop
	}
	return tapDst, removeTmp
}

func cleanupBundledServerRuntimeWindows(opts windowsRuntimeCleanupOpts) (RuntimeCleanupResult, error) {
	var res RuntimeCleanupResult

	runner := opts.runCmd
	if runner == nil {
		runner = defaultDriverCommandRunner
	}

	// 1. Discover managed runtime directories to clean (never touching external OpenVPN without marker).
	var managedDirs []string
	seenDir := map[string]struct{}{}
	addManagedDir := func(d string) {
		trimmed := strings.TrimSpace(d)
		if trimmed == "" {
			return
		}
		key := strings.ToLower(filepath.Clean(trimmed))
		if _, ok := seenDir[key]; ok {
			return
		}
		if HasManagedRuntimeMarker(trimmed) {
			seenDir[key] = struct{}{}
			managedDirs = append(managedDirs, trimmed)
		}
	}

	if opts.explicitOpenVPNDir {
		if strings.TrimSpace(opts.openVPNDir) != "" && !HasManagedRuntimeMarker(opts.openVPNDir) {
			// Preserve the unmanaged external OpenVPN installation directory untouched,
			// but still proceed to remove this platform's dedicated EnterpriseVPN-Server adapter.
			res.Steps = append(res.Steps, fmt.Sprintf("检测到 %s 非本平台受管部署目录（缺少受管标记），已安全保留外部 OpenVPN 安装目录", opts.openVPNDir))
		} else {
			addManagedDir(opts.openVPNDir)
		}
	} else {
		rtRoot := strings.TrimSpace(opts.runtimeRootDir)
		if rtRoot != "" {
			if entries, err := os.ReadDir(rtRoot); err == nil {
				for _, entry := range entries {
					if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
						addManagedDir(filepath.Join(rtRoot, entry.Name()))
					}
				}
			}
		}
		addManagedDir(opts.openVPNDir)
	}

	rtRoot := strings.TrimSpace(opts.runtimeRootDir)
	if rtRoot != "" {
		SweepStaleWindowsStagingDirs(rtRoot)
		sweepStaleWindowsCleanupDirs(rtRoot)
	}

	// 2. Locate (or ephemerally stage) tapctl.exe and delete ONLY EnterpriseVPN-Server BEFORE deleting runtime/.
	// Even when len(managedDirs) == 0 (e.g. runtime\ was previously deleted or missing its marker),
	// uninstall MUST still remove EnterpriseVPN-Server. Windows DriverStore packages are intentionally left
	// managed by the OS so uninstall never disrupts co-installed VPN software.
	tapctlExe, cleanupTapctl := resolveTapctlForServerCleanupWindows(managedDirs, rtRoot, opts)
	defer cleanupTapctl()

	if tapctlExe != "" {
		deleted, delErr := deleteServerDCOAdapterWindows(tapctlExe, runner)
		if delErr != nil {
			return res, &ServiceError{Message: delErr.Error(), Cause: delErr}
		}
		if deleted > 0 {
			res.Steps = append(res.Steps, fmt.Sprintf("已移除服务端专属虚拟网卡 %s（共 %d 块）", version.WindowsServerAdapterName, deleted))
		} else {
			res.Steps = append(res.Steps, fmt.Sprintf("未检测到需移除的服务端虚拟网卡 %s", version.WindowsServerAdapterName))
		}
	}

	var remainingTapOut []byte
	if tapctlExe != "" {
		remainingTapOut, _ = runner(tapctlExe, "list")
	}
	cleanupTapctl()

	hasCoLocatedClient := hasCoLocatedClientInstallWindows(opts.enterpriseRootDir) || hasClientAdapterWindows(string(remainingTapOut))

	entRoot := strings.TrimSpace(opts.enterpriseRootDir)
	if entRoot != "" {
		binDir := filepath.Join(entRoot, "bin")
		sweepRetiredWindowsBinarySiblings(binDir, "")
		_, _ = RemoveDirIfEmpty(binDir)
	}

	// 3. Remove managed runtime directories only when no co-located client relies on the shared runtime.
	if hasCoLocatedClient {
		res.Steps = append(res.Steps, "检测到本机存在客户端组件或客户端虚拟网卡，已安全保留共享 OpenVPN 运行时目录")
	} else {
		for _, dir := range managedDirs {
			if err := SafeRemoveWindowsSubtree(dir); err != nil {
				return res, &EnvironmentError{Message: fmt.Sprintf("删除受管运行时目录 %s 失败：%v", dir, err), Cause: err}
			}
			res.Steps = append(res.Steps, "已清理受管 OpenVPN 运行时目录："+dir)
		}
		if rtRoot != "" {
			if removed, _ := RemoveDirIfEmpty(rtRoot); removed {
				res.Steps = append(res.Steps, "已清理空运行时根目录："+rtRoot)
			}
		}
		if entRoot != "" && IsManagedBrandParentDir(entRoot) {
			if removed, _ := RemoveDirIfEmpty(entRoot); removed {
				res.Steps = append(res.Steps, "已清理空上级目录："+entRoot)
			}
		}
	}
	return res, nil
}

const (
	windowsNetClassKeyPath = `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}`
	cmLocateDevNodeNormal  = 0x00000000 // CR_SUCCESS only for currently present (non-phantom) PnP devices
	cmDNHasProblem         = 0x00000400 // DN_HAS_PROBLEM
	cmProbDisabled         = 22         // CM_PROB_DISABLED
)

var (
	modCfgMgr32                         = windows.NewLazySystemDLL("cfgmgr32.dll")
	procCMLocateDevNodeW                = modCfgMgr32.NewProc("CM_Locate_DevNodeW")
	procCMGetDevNodeStatus              = modCfgMgr32.NewProc("CM_Get_DevNode_Status")
	hasWindowsInterfaceAliasFn          = hasWindowsInterfaceAlias
	checkWindowsServerAdapterDisabledFn = CheckWindowsAdapterDisabled
)

// WindowsNetAdapterState describes a live, present Windows network connection adapter resolved
// through the authoritative NetCfg registry table (the same source used by tapctl/OpenVPN) and
// verified via PnP Configuration Manager (cfgmgr32.dll). Using NetCfg + PnP avoids false positives
// from stale/ghost NSI entries retained by iphlpapi.dll (ConvertInterfaceAliasToLuid/GetIfEntry2)
// after tapctl delete on Windows Server 2016, as well as non-disabled hidden or failed-load devices.
type WindowsNetAdapterState struct {
	Present       bool
	Disabled      bool
	GUID          string
	PnPInstanceID string
}

type windowsNetConnEntry struct {
	GUID          string
	Name          string
	PnPInstanceID string
}

func listWindowsNetConnections() ([]windowsNetConnEntry, error) {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, windowsNetClassKeyPath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	subkeys, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	entries := make([]windowsNetConnEntry, 0, len(subkeys))
	for _, guid := range subkeys {
		if !strings.HasPrefix(guid, "{") || !strings.HasSuffix(guid, "}") {
			continue
		}
		connKey, err := registry.OpenKey(registry.LOCAL_MACHINE, windowsNetClassKeyPath+`\`+guid+`\Connection`, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		name, _, nameErr := connKey.GetStringValue("Name")
		pnpID, _, pnpErr := connKey.GetStringValue("PnpInstanceID")
		_ = connKey.Close()
		if nameErr != nil || pnpErr != nil {
			continue
		}
		entries = append(entries, windowsNetConnEntry{
			GUID:          guid,
			Name:          strings.TrimSpace(name),
			PnPInstanceID: strings.TrimSpace(pnpID),
		})
	}
	return entries, nil
}

func queryWindowsPnPDevNode(pnpInstanceID string) (present bool, status uint32, problem uint32) {
	pnpPtr, err := windows.UTF16PtrFromString(pnpInstanceID)
	if err != nil {
		return false, 0, 0
	}
	var devInst uint32
	crLoc, _, _ := procCMLocateDevNodeW.Call(
		uintptr(unsafe.Pointer(&devInst)),
		uintptr(unsafe.Pointer(pnpPtr)),
		cmLocateDevNodeNormal,
	)
	if crLoc != 0 {
		return false, 0, 0
	}
	crStat, _, _ := procCMGetDevNodeStatus.Call(
		uintptr(unsafe.Pointer(&status)),
		uintptr(unsafe.Pointer(&problem)),
		uintptr(devInst),
		0,
	)
	if crStat != 0 {
		return true, 0, 0
	}
	return true, status, problem
}

func inspectWindowsNetAdapterWith(
	alias string,
	listConns func() ([]windowsNetConnEntry, error),
	queryDevNode func(pnpInstanceID string) (present bool, status uint32, problem uint32),
) (WindowsNetAdapterState, error) {
	trimmed := strings.TrimSpace(alias)
	if trimmed == "" {
		return WindowsNetAdapterState{}, nil
	}
	entries, err := listConns()
	if err != nil {
		return WindowsNetAdapterState{}, err
	}
	for _, entry := range entries {
		if !strings.EqualFold(entry.Name, trimmed) || entry.PnPInstanceID == "" {
			continue
		}
		present, status, problem := queryDevNode(entry.PnPInstanceID)
		if !present {
			continue
		}
		disabled := (status&cmDNHasProblem) != 0 && problem == cmProbDisabled
		return WindowsNetAdapterState{
			Present:       true,
			Disabled:      disabled,
			GUID:          entry.GUID,
			PnPInstanceID: entry.PnPInstanceID,
		}, nil
	}
	return WindowsNetAdapterState{}, nil
}

// InspectWindowsNetAdapter returns the live NetCfg + PnP state of the named Windows network adapter.
func InspectWindowsNetAdapter(alias string) (WindowsNetAdapterState, error) {
	return inspectWindowsNetAdapterWith(alias, listWindowsNetConnections, queryWindowsPnPDevNode)
}

// CheckWindowsAdapterDisabled reports whether alias resolves to a currently present Windows
// network adapter whose PnP DevNode has CM_PROB_DISABLED, completely independent of Windows UI
// display language and immune to deleted/ghost NSI entries.
// Returns (disabled, true) when NetCfg/PnP was queried cleanly (including when no present adapter
// matches alias, returning (false, true)), or (false, false) only when the NetCfg table could not
// be read or alias is empty.
func CheckWindowsAdapterDisabled(alias string) (disabled bool, known bool) {
	if strings.TrimSpace(alias) == "" {
		return false, false
	}
	st, err := InspectWindowsNetAdapter(alias)
	if err != nil {
		return false, false
	}
	return st.Present && st.Disabled, true
}

func enableServerAdapterIfDisabledWindows(adapterName string, runner CommandRunner) (bool, error) {
	disabled, known := checkWindowsServerAdapterDisabledFn(adapterName)
	if !known || !disabled {
		return false, nil
	}
	netshExe := ResolveSystem32Exe("netsh.exe")
	out, err := runner(netshExe, "interface", "set", "interface", "name="+adapterName, "admin=enabled")
	if err != nil {
		return false, &ServiceError{
			Message: fmt.Sprintf("检测到服务端虚拟网卡 %s 处于禁用状态，自动启用失败：%s", adapterName, FormatWindowsCmdError(out, err)),
			Cause:   err,
		}
	}
	return true, nil
}

func hasWindowsInterfaceAlias(alias string) bool {
	st, err := InspectWindowsNetAdapter(alias)
	return err == nil && st.Present
}

// HasResidualServerManagedEnv reports whether server-owned runtime artifacts, staged ServiceExe,
// or server virtual adapter remain while no co-located client owns the shared runtime.
// Returns false for user-profile/temp directories so isolated test paths never probe global ProgramData.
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
		ovpnDir := strings.TrimSpace(paths.OpenVPNDir)
		if ovpnDir == "" || !HasManagedRuntimeMarker(ovpnDir) {
			return false
		}
	}
	if hasWindowsInterfaceAliasFn(version.WindowsServerAdapterName) {
		return true
	}
	entRoot := DefaultWindowsEnterpriseRootDir()
	if hasCoLocatedClientInstallWindows(entRoot) || hasWindowsInterfaceAliasFn(version.WindowsClientAdapterName) {
		return false
	}
	if paths.ExplicitOpenVPNDir {
		return true
	}
	rtRoot := DefaultWindowsServerRuntimeRootDir()
	if entries, err := os.ReadDir(rtRoot); err == nil {
		for _, entry := range entries {
			if entry.IsDir() && HasManagedRuntimeMarker(filepath.Join(rtRoot, entry.Name())) {
				return true
			}
		}
	}
	return false
}

// CleanupBundledServerRuntime removes managed Windows server runtime files and the dedicated
// EnterpriseVPN-Server virtual adapter while strictly preserving external user-installed OpenVPN
// installations, co-located client components, and Windows DriverStore driver packages.
func CleanupBundledServerRuntime(paths RuntimePaths) (RuntimeCleanupResult, error) {
	if !IsCurrentProcessAdmin() {
		return RuntimeCleanupResult{}, &EnvironmentError{Message: "卸载服务端运行环境需要管理员权限。", Cause: ErrPermissionDenied}
	}
	return cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		enterpriseRootDir:  DefaultWindowsEnterpriseRootDir(),
		runtimeRootDir:     DefaultWindowsServerRuntimeRootDir(),
		openVPNDir:         paths.OpenVPNDir,
		explicitOpenVPNDir: paths.ExplicitOpenVPNDir,
	})
}
