//go:build windows

package infra

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

func IsReparsePoint(path string) (bool, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, nil
		}
		return false, err
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

func isTransientWindowsReplaceErr(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

// ensureManagedServerDirPlatform enforces admin-only ownership and strict ACL safety on Windows managed server directories (DataDir,
// ConfigDir, PKIDir, LogDir, CCDDir, TmpDir): when elevated outside user-profile dirs, delegates
// to EnsureTrustedWindowsSystemDir AND additionally enforces that the managed directory itself
// has zero non-admin write/create ACEs (rejecting inherited C:\ProgramData Users:(WD,AD) on
// non-empty pre-existing directories, or recreating empty ones with a protected DACL) and that
// every pre-existing direct regular file is already admin/SYSTEM-owned.
func ensureManagedServerDirPlatform(dir string) (string, error) {
	return ensureManagedServerDirWindowsWithDeps(
		dir,
		effectiveWindowsTrustIsAdmin,
		IsUnderUserProfile,
		effectiveVerifyAdminOwnedWindows,
		effectiveVerifyWindowsAncestorNoNonAdminDeleteACE,
		effectiveVerifyWindowsPathNoNonAdminWriteACE,
	)
}

func ensureManagedServerDirWindowsWithDeps(
	dir string,
	isAdminFn func() bool,
	isUserProfileFn func(string) bool,
	verifyOwnerFn func(string) error,
	verifyAncestorDACLFn func(string) error,
	verifyWriteDACLFn func(string) error,
) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", &EnvironmentError{Message: "目录路径为空。"}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", &EnvironmentError{Message: fmt.Sprintf("解析目录路径失败 %s：%v", dir, err), Cause: err}
	}
	abs = filepath.Clean(abs)
	if isAdminFn == nil {
		isAdminFn = IsCurrentProcessAdmin
	}
	if isUserProfileFn == nil {
		isUserProfileFn = IsUnderUserProfile
	}
	if !isAdminFn() || isUserProfileFn(abs) {
		return EnsureSafeDir(abs)
	}
	if verifyOwnerFn == nil {
		verifyOwnerFn = verifyAdminOwnedWindowsServer
	}
	if verifyAncestorDACLFn == nil {
		verifyAncestorDACLFn = effectiveVerifyWindowsAncestorNoNonAdminDeleteACE
	}
	if verifyWriteDACLFn == nil {
		verifyWriteDACLFn = effectiveVerifyWindowsPathNoNonAdminWriteACE
	}

	if err := ensureTrustedWindowsSystemDirWithDeps(abs, false, isAdminFn, verifyOwnerFn, verifyAncestorDACLFn); err != nil {
		return "", err
	}

	// Unlike C:\ProgramData itself (which legitimately grants Users AD), a managed server
	// directory (DataDir/ConfigDir/PKIDir/LogDir/CCDDir/TmpDir) must NEVER grant non-admins
	// FILE_ADD_FILE/FILE_ADD_SUBDIRECTORY/FILE_WRITE_DATA. If an empty pre-existing directory
	// carries permissive inherited ACEs, remove and recreate it with SE_DACL_PROTECTED; if it
	// already contains files, refuse in-place adoption fail-closed.
	if werr := verifyWriteDACLFn(abs); werr != nil {
		if !errors.Is(werr, ErrPermissionDenied) {
			return "", werr
		}
		entries, rerr := os.ReadDir(abs)
		if rerr != nil {
			return "", &EnvironmentError{
				Message: fmt.Sprintf("检测到服务端受管目录 %s 存在非管理员写/创建权限且无法检查内容，已拒绝就地接管：%v", abs, rerr),
				Cause:   ErrPermissionDenied,
			}
		}
		if len(entries) > 0 {
			return "", &EnvironmentError{
				Message: fmt.Sprintf("检测到服务端受管目录 %s 对非管理员存在写/创建权限且包含既有文件，已拒绝就地接管（请先修复目录权限或清理后重试）：%v", abs, werr),
				Cause:   ErrPermissionDenied,
			}
		}
		if rmErr := SafeRemoveWindowsSubtree(abs); rmErr != nil {
			return "", &EnvironmentError{
				Message: fmt.Sprintf("检测到服务端受管空目录 %s 对非管理员存在写/创建权限且无法安全重建：%v", abs, rmErr),
				Cause:   rmErr,
			}
		}
		if mkErr := createProtectedDirWindows(abs); mkErr != nil {
			return "", mkErr
		}
	}

	// Direct-file defense: verify every pre-existing direct regular file inside the managed
	// directory is already admin/SYSTEM-owned so a standard user's pre-dropped users.csv or
	// server.ovpn can never be silently adopted in-place.
	entries, rerr := os.ReadDir(abs)
	if rerr != nil {
		return "", &EnvironmentError{Message: fmt.Sprintf("枚举服务端受管目录失败 %s：%v", abs, rerr), Cause: rerr}
	}
	for _, entry := range entries {
		child := filepath.Join(abs, entry.Name())
		if err := CheckNotReparsePoint(child); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return "", err
		}
		info, lerr := os.Lstat(child)
		if lerr != nil {
			if errors.Is(lerr, fs.ErrNotExist) {
				continue
			}
			return "", lerr
		}
		if info.Mode().IsRegular() {
			if ownerErr := verifyOwnerFn(child); ownerErr != nil && !errors.Is(ownerErr, fs.ErrNotExist) {
				if errors.Is(ownerErr, ErrReparsePoint) || errors.Is(ownerErr, ErrPermissionDenied) {
					return "", ownerErr
				}
				return "", &EnvironmentError{
					Message: fmt.Sprintf("校验服务端受管目录内直接文件 %s 所有权失败，已拒绝就地接管：%v", child, ownerErr),
					Cause:   ownerErr,
				}
			}
		}
	}
	return abs, nil
}

func atomicReplaceFile(tmpPath, dstPath string) error {
	srcPtr, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dstPath)
	if err != nil {
		return err
	}
	backoffs := []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		75 * time.Millisecond,
		100 * time.Millisecond,
		125 * time.Millisecond,
		150 * time.Millisecond,
		150 * time.Millisecond,
		150 * time.Millisecond,
	}
	var lastErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		lastErr = windows.MoveFileEx(srcPtr, dstPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		if lastErr == nil || !isTransientWindowsReplaceErr(lastErr) {
			return lastErr
		}
		if attempt < len(backoffs) {
			time.Sleep(backoffs[attempt])
		}
	}
	return lastErr
}

func isPathUnderBaseWindows(normPath, base string) bool {
	trimmed := strings.TrimSpace(base)
	if trimmed == "" {
		return false
	}
	baseAbs, err := filepath.Abs(trimmed)
	if err != nil {
		return false
	}
	baseNorm := strings.ToLower(filepath.Clean(baseAbs))
	// Never treat a bare drive root like "c:\" as a user profile base.
	if len(baseNorm) <= 3 && strings.HasSuffix(baseNorm, `:\`) {
		return false
	}
	return normPath == baseNorm || strings.HasPrefix(normPath, baseNorm+string(filepath.Separator))
}

func IsUnderUserProfile(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	norm := strings.ToLower(filepath.Clean(abs))

	var bases []string
	for _, envKey := range []string{"USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "PUBLIC"} {
		if val := strings.TrimSpace(os.Getenv(envKey)); val != "" {
			bases = append(bases, val)
			if envKey == "USERPROFILE" {
				// Guard against cross-account UAC elevation (e.g. C:\Users\alice\Downloads while elevated as admin).
				parent := filepath.Dir(filepath.Clean(val))
				if strings.EqualFold(filepath.Base(parent), "Users") || strings.EqualFold(filepath.Base(parent), "Documents and Settings") {
					bases = append(bases, parent)
				}
			}
		}
	}
	sysRoot := ResolveWindowsSystemRootDir()
	sysDrive := filepath.VolumeName(sysRoot)
	if sysDrive == "" {
		sysDrive = "C:"
	}
	bases = append(bases, filepath.Join(sysDrive+`\`, "Users"))
	bases = append(bases, filepath.Join(sysRoot, "Temp"))

	for _, base := range bases {
		if isPathUnderBaseWindows(norm, base) {
			return true
		}
	}
	return false
}

// isSingleLinkRegularFile verifies via non-reparse handle + Lstat that path is a regular single-link file.
func isSingleLinkRegularFile(path string) (os.FileInfo, bool) {
	h, bhfi, err := openVerifiedNonReparseHandleInfo(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return nil, false
	}
	_ = windows.CloseHandle(h)
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || bhfi.NumberOfLinks > 1 {
		return nil, false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	return info, true
}

// verifyWindowsPathAdminOwnerReadOnly inspects the NTFS owner of target via a non-reparse
// handle without modifying ACLs or ownership, returning true only when owned by
// BUILTIN\Administrators or NT AUTHORITY\SYSTEM.
func verifyWindowsPathAdminOwnerReadOnly(target string, expectFile bool) bool {
	if err := CheckNotReparsePoint(target); err != nil {
		return false
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false
	}
	h, bhfi, err := openVerifiedNonReparseHandleInfo(target, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	isDir := bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if expectFile && (isDir || bhfi.NumberOfLinks > 1) {
		return false
	}
	if !expectFile && !isDir {
		return false
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false
	}
	return isTrustedWindowsAdminOwner(owner, adminSID, systemSID)
}

func verifyManagedMarkerOwnership(markerPath string, _ os.FileInfo) bool {
	if !IsCurrentProcessAdmin() {
		return true
	}
	return verifyWindowsPathAdminOwnerReadOnly(markerPath, true) &&
		verifyWindowsPathAdminOwnerReadOnly(filepath.Dir(markerPath), false)
}
