//go:build windows

package infra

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
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sidAdmins                   = "*S-1-5-32-544"
	sidSystem                   = "*S-1-5-18"
	sidUsers                    = "*S-1-5-32-545"
	defaultOSCommandTimeout     = 20 * time.Second
	driverInstallCommandTimeout = 90 * time.Second
)

type CommandRunner func(exe string, args ...string) ([]byte, error)

func runHiddenCommandWithTimeout(timeout time.Duration, exe string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	out, err := cmd.CombinedOutput()
	decoded := DecodeWindowsCommandOutput(out)
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return decoded, fmt.Errorf("命令执行超时（%s）：%w", timeout, ctx.Err())
	}
	return decoded, err
}

func defaultHiddenCommandRunner(exe string, args ...string) ([]byte, error) {
	return runHiddenCommandWithTimeout(defaultOSCommandTimeout, exe, args...)
}

func defaultDriverCommandRunner(exe string, args ...string) ([]byte, error) {
	return runHiddenCommandWithTimeout(driverInstallCommandTimeout, exe, args...)
}

// WindowsACLManager tightens NTFS ACLs via icacls.exe with Well-Known SIDs and /L (never /T).
// Because EnterpriseVPN-Server runs under LocalSystem (S-1-5-18), all server data, config, log,
// managed runtime, and service host paths are locked strictly to Administrators and SYSTEM.
type WindowsACLManager struct {
	IcaclsPath        string
	RunCmd            CommandRunner
	EnsureAdminOwner  func(target string) error
	useNativeFastLock bool
}

var (
	resolveWindowsProgramDataDirFn = resolveWindowsProgramDataDirWin32
	resolveWindowsSystemRootDirFn  = resolveWindowsSystemRootDirWin32
)

func resolveWindowsProgramDataDirWin32() string {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err == nil && strings.TrimSpace(dir) != "" {
		return filepath.Clean(dir)
	}
	return `C:\ProgramData`
}

func resolveWindowsSystemRootDirWin32() string {
	dir, err := windows.GetSystemWindowsDirectory()
	if err == nil && strings.TrimSpace(dir) != "" {
		return filepath.Clean(dir)
	}
	return `C:\Windows`
}

// ResolveWindowsProgramDataDir resolves the authoritative machine ProgramData directory via
// Win32 SHGetKnownFolderPath(FOLDERID_ProgramData), never trusting the %ProgramData% env var.
func ResolveWindowsProgramDataDir() string {
	if resolveWindowsProgramDataDirFn != nil {
		if dir := strings.TrimSpace(resolveWindowsProgramDataDirFn()); dir != "" {
			return filepath.Clean(dir)
		}
	}
	return resolveWindowsProgramDataDirWin32()
}

// ResolveWindowsSystemRootDir resolves the authoritative shared Windows directory via Win32
// GetSystemWindowsDirectory, never trusting the %SystemRoot% env var.
func ResolveWindowsSystemRootDir() string {
	if resolveWindowsSystemRootDirFn != nil {
		if dir := strings.TrimSpace(resolveWindowsSystemRootDirFn()); dir != "" {
			return filepath.Clean(dir)
		}
	}
	return resolveWindowsSystemRootDirWin32()
}

// ResolveSystem32Exe resolves a Windows System32 executable via Win32 GetSystemDirectory
// without trusting the mutable SystemRoot environment variable or falling back to PATH.
func ResolveSystem32Exe(name string) string {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil || strings.TrimSpace(sysDir) == "" {
		sysDir = filepath.Join(ResolveWindowsSystemRootDir(), "System32")
	}
	return filepath.Join(sysDir, filepath.Base(strings.TrimSpace(name)))
}

func NewSystemACLManager() ACLManager {
	return &WindowsACLManager{
		IcaclsPath:        ResolveSystem32Exe("icacls.exe"),
		RunCmd:            defaultHiddenCommandRunner,
		EnsureAdminOwner:  EnsureAdminOwnershipWindows,
		useNativeFastLock: true,
	}
}

func enableWindowsPrivilege(privName string) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()

	privPtr, err := windows.UTF16PtrFromString(privName)
	if err != nil {
		return err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, privPtr, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{{
			Luid:       luid,
			Attributes: windows.SE_PRIVILEGE_ENABLED,
		}},
	}
	return windows.AdjustTokenPrivileges(token, false, &tp, uint32(unsafe.Sizeof(tp)), nil, nil)
}

func openVerifiedNonReparseHandleInfo(target string, access uint32) (windows.Handle, windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	pathPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return windows.InvalidHandle, info, err
	}
	h, err := windows.CreateFile(
		pathPtr,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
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
		return windows.InvalidHandle, info, &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含符号链接或重解析点，已拒绝访问。", target),
			Cause:   ErrReparsePoint,
		}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && info.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, info, &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含多个硬链接，已拒绝访问。", target),
			Cause:   ErrReparsePoint,
		}
	}
	return h, info, nil
}

func openVerifiedNonReparseHandle(target string, access uint32) (windows.Handle, error) {
	h, _, err := openVerifiedNonReparseHandleInfo(target, access)
	return h, err
}

func buildAdminSystemDACL(adminSID, systemSID *windows.SID, isDir bool) (*windows.ACL, error) {
	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(adminSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	runtime.KeepAlive(adminSID)
	runtime.KeepAlive(systemSID)
	return dacl, err
}

func buildRuntimeSharedDACL(adminSID, systemSID, usersSID *windows.SID, isDir bool) (*windows.ACL, error) {
	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(adminSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_READ | windows.GENERIC_EXECUTE,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(usersSID),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	runtime.KeepAlive(adminSID)
	runtime.KeepAlive(systemSID)
	runtime.KeepAlive(usersSID)
	return dacl, err
}

// buildAdminSystemSecurityDescriptor constructs a self-relative SECURITY_DESCRIPTOR with
// SE_DACL_PROTECTED (zero inheritance) granting GENERIC_ALL exclusively to
// BUILTIN\Administrators and NT AUTHORITY\SYSTEM.
func buildAdminSystemSecurityDescriptor(isDir bool) (*windows.SECURITY_DESCRIPTOR, error) {
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("构造管理员 SID 失败：%v", err), Cause: err}
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("构造系统 SID 失败：%v", err), Cause: err}
	}
	dacl, err := buildAdminSystemDACL(adminSID, systemSID, isDir)
	if err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("构造管理员受保护 DACL 失败：%v", err), Cause: err}
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("初始化安全描述符失败：%v", err), Cause: err}
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("设置受保护 DACL 失败：%v", err), Cause: err}
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("启用受保护 DACL 标记失败：%v", err), Cause: err}
	}
	relSD, err := sd.ToSelfRelative()
	if err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("序列化受保护安全描述符失败：%v", err), Cause: err}
	}
	return relSD, nil
}

var trustedInstallerSIDOnce sync.Once
var cachedTrustedInstallerSID *windows.SID

func windowsTrustedInstallerSID() *windows.SID {
	trustedInstallerSIDOnce.Do(func() {
		sid, err := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
		if err == nil {
			cachedTrustedInstallerSID = sid
		}
	})
	return cachedTrustedInstallerSID
}

// isTrustedWindowsAdminOwner checks read-only trust for Administrators, LocalSystem, or
// TrustedInstaller (used strictly for read-only verification of system directories such as
// C:\Program Files and C:\Windows, never for mutating ownership/DACLs).
func isTrustedWindowsAdminOwner(owner *windows.SID, adminSID, systemSID *windows.SID) bool {
	if owner == nil {
		return false
	}
	if owner.Equals(adminSID) || owner.Equals(systemSID) {
		return true
	}
	if ti := windowsTrustedInstallerSID(); ti != nil && owner.Equals(ti) {
		return true
	}
	return false
}

// isWritableWindowsAdminOwner checks whether owner is Administrators or LocalSystem ONLY.
// TrustedInstaller is explicitly excluded on write-DACL/ownership paths so a misdirected path
// can never overwrite system-component servicing permissions.
func isWritableWindowsAdminOwner(owner *windows.SID, adminSID, systemSID *windows.SID) bool {
	if owner == nil {
		return false
	}
	return owner.Equals(adminSID) || owner.Equals(systemSID)
}

func isWindowsTrustedInstallerOwner(owner *windows.SID) bool {
	if owner == nil {
		return false
	}
	ti := windowsTrustedInstallerSID()
	return ti != nil && owner.Equals(ti)
}

// EnsureAdminOwnershipWindows verifies that target is owned by BUILTIN\Administrators or LocalSystem,
// taking ownership and atomically applying a protected Administrators+SYSTEM DACL on the same
// verified non-reparse, non-hardlink handle if a non-admin pre-created the object.
func EnsureAdminOwnershipWindows(target string) error {
	return ensureAdminOwnershipWindowsCore(target, false, false)
}

// LockPrivateFileDirect atomically enforces Administrators/SYSTEM ownership and a protected
// (zero-inheritance) Administrators+SYSTEM DACL directly on a verified non-reparse, single-link
// file handle via Win32 SetSecurityInfo without spawning icacls.exe or leaving stray explicit ACEs.
func LockPrivateFileDirect(file string) error {
	return ensureAdminOwnershipWindowsCore(file, true, true)
}

// LockPrivateDirDirect atomically enforces Administrators/SYSTEM ownership and a protected
// Administrators+SYSTEM DACL directly on a verified non-reparse directory handle, and also
// tightens any pre-existing direct regular child files so pre-existing permissive ACEs cannot linger.
// On elevated machine-level directories outside user profiles, never adopt a non-admin
// pre-created directory or non-admin direct regular file (such as users.csv or server.ovpn)
// in-place — verify existing ownership BEFORE applying ACLs.
func LockPrivateDirDirect(dir string) error {
	enforcePreOwned := effectiveWindowsTrustIsAdmin() && !IsUnderUserProfile(dir)
	if enforcePreOwned {
		if err := effectiveVerifyAdminOwnedWindows(dir); err != nil {
			return err
		}
		preEntries, rerr := os.ReadDir(dir)
		if rerr != nil {
			return &EnvironmentError{Message: fmt.Sprintf("枚举私有目录子项失败（%s）：%v", dir, rerr), Cause: rerr}
		}
		for _, entry := range preEntries {
			child := filepath.Join(dir, entry.Name())
			if err := CheckNotReparsePoint(child); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return err
			}
			info, lerr := os.Lstat(child)
			if lerr != nil {
				if errors.Is(lerr, fs.ErrNotExist) {
					continue
				}
				return lerr
			}
			if info.Mode().IsRegular() {
				if ownerErr := effectiveVerifyAdminOwnedWindows(child); ownerErr != nil && !errors.Is(ownerErr, fs.ErrNotExist) {
					return ownerErr
				}
			}
		}
	}
	if err := lockWindowsObjectDACLDirect(dir, false, false); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("枚举私有目录子项失败（%s）：%v", dir, err), Cause: err}
	}
	for _, entry := range entries {
		child := filepath.Join(dir, entry.Name())
		if err := CheckNotReparsePoint(child); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
		info, lerr := os.Lstat(child)
		if lerr != nil {
			if errors.Is(lerr, fs.ErrNotExist) {
				continue
			}
			return lerr
		}
		if info.Mode().IsRegular() {
			if enforcePreOwned {
				if ownerErr := effectiveVerifyAdminOwnedWindows(child); ownerErr != nil && !errors.Is(ownerErr, fs.ErrNotExist) {
					return ownerErr
				}
			}
			if cerr := LockPrivateFileDirect(child); cerr != nil && !errors.Is(cerr, fs.ErrNotExist) {
				return cerr
			}
		}
	}
	return nil
}

// LockPrivateUserDirDirect locks a non-elevated private directory with a protected (no-inheritance)
// DACL granting full control strictly to Administrators, SYSTEM, and the current token user SID,
// stripping any stray explicit ACEs such as Everyone:F.
func LockPrivateUserDirDirect(dir string) error {
	return lockWindowsCurrentUserBrowserObject(dir, true)
}

var (
	modAdvapi32ACL = windows.NewLazySystemDLL("advapi32.dll")
	procGetAce     = modAdvapi32ACL.NewProc("GetAce")
)

type winACLHeader struct {
	AclRevision byte
	Sbz1        byte
	AclSize     uint16
	AceCount    uint16
	Sbz2        uint16
}

type winACEHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

type winAccessAllowedACE struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
	Mask     uint32
	SidStart uint32
}

const (
	winWriteRightsMask uint32 = windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES |
		windows.DELETE |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.GENERIC_WRITE |
		windows.GENERIC_ALL |
		0x00000040 // FILE_DELETE_CHILD

	// Ancestor directories (such as C:\ProgramData) legitimately allow BUILTIN\Users
	// FILE_ADD_SUBDIRECTORY / FILE_ADD_FILE, but must never grant non-admins delete,
	// delete-child, write-DAC, write-owner, or generic-all rights that enable rename-swap.
	winAncestorDeleteRightsMask uint32 = windows.DELETE |
		0x00000040 | // FILE_DELETE_CHILD
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.GENERIC_ALL
)

// VerifyWindowsPathNoNonAdminWriteACE inspects target's live NTFS DACL read-only and rejects
// null DACLs or any allow ACE granting write/modify/owner/DACL permissions to a SID
// other than Administrators, SYSTEM, TrustedInstaller, or inherit-only CREATOR OWNER.
func VerifyWindowsPathNoNonAdminWriteACE(target string) error {
	return verifyWindowsPathDACLRights(target, winWriteRightsMask, "非管理员可写 ACE", false)
}

// VerifyWindowsAncestorNoNonAdminDeleteACE inspects an ancestor directory's live NTFS DACL
// read-only and rejects null DACLs or any effective (non-inherit-only) non-admin allow ACE
// granting DELETE, FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER, or GENERIC_ALL.
// Inherit-only ACEs (e.g. Windows default C:\ Authenticated Users:(OI)(CI)(IO)(M)) do not grant
// any right on the ancestor container itself under Win32 AccessCheck, while managed children
// enforce protected DACLs directly.
func VerifyWindowsAncestorNoNonAdminDeleteACE(target string) error {
	return verifyWindowsPathDACLRights(target, winAncestorDeleteRightsMask, "非管理员删除或改权 ACE", true)
}

func verifyWindowsPathDACLRights(target string, forbiddenMask uint32, reasonLabel string, skipInheritOnly bool) error {
	if err := CheckNotReparsePoint(target); err != nil {
		return err
	}
	h, _, err := openVerifiedNonReparseHandleInfo(target, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return &EnvironmentError{Message: fmt.Sprintf("读取目标对象 NTFS DACL 失败（%s）：%v", target, err), Cause: err}
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("解析目标对象 NTFS DACL 失败（%s）：%v", target, err), Cause: err}
	}
	if dacl == nil {
		return &EnvironmentError{
			Message: fmt.Sprintf("目标路径 %s 使用空 DACL（允许所有用户写入），已拒绝以高权限执行。", target),
			Cause:   ErrPermissionDenied,
		}
	}

	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	creatorOwnerSID, _ := windows.CreateWellKnownSid(windows.WinCreatorOwnerSid)
	trustedInstallerSID := windowsTrustedInstallerSID()

	const (
		aceTypeAccessAllowed               byte   = 0x00
		aceTypeAccessDenied                byte   = 0x01
		aceTypeSystemAudit                 byte   = 0x02
		aceTypeSystemAlarm                 byte   = 0x03
		aceTypeAccessAllowedCompound       byte   = 0x04
		aceTypeAccessAllowedObject         byte   = 0x05
		aceTypeAccessDeniedObject          byte   = 0x06
		aceTypeSystemAuditObject           byte   = 0x07
		aceTypeSystemAlarmObject           byte   = 0x08
		aceTypeAccessAllowedCallback       byte   = 0x09
		aceTypeAccessDeniedCallback        byte   = 0x0A
		aceTypeAccessAllowedCallbackObject byte   = 0x0B
		aceTypeAccessDeniedCallbackObject  byte   = 0x0C
		aceTypeSystemAuditCallback         byte   = 0x0D
		aceTypeSystemAlarmCallback         byte   = 0x0E
		aceTypeSystemAuditCallbackObject   byte   = 0x0F
		aceTypeSystemAlarmCallbackObject   byte   = 0x10
		aceTypeSystemMandatoryLabel        byte   = 0x11
		aceTypeSystemResourceAttribute     byte   = 0x12
		aceTypeSystemScopedPolicyID        byte   = 0x13
		aceTypeSystemProcessTrustLabel     byte   = 0x14
		aceTypeSystemAccessFilter          byte   = 0x15
		aceFlagInheritOnly                 byte   = 0x08
		minACEHeaderSize                   uint16 = 4
		minACEMaskSize                     uint16 = 8
		minAccessAllowedACESize            uint16 = 16 // Header(4) + Mask(4) + min SID(8)
	)

	aclHdr := (*winACLHeader)(unsafe.Pointer(dacl))
	aclStart := uintptr(unsafe.Pointer(dacl))
	aclEnd := aclStart + uintptr(aclHdr.AclSize)
	if aclHdr.AclSize < 8 || aclEnd < aclStart {
		return &EnvironmentError{
			Message: fmt.Sprintf("目标路径 %s 存在畸形 NTFS DACL（size=%d），已按安全优先拒绝。", target, aclHdr.AclSize),
			Cause:   ErrPermissionDenied,
		}
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var acePtr unsafe.Pointer
		r1, _, callErr := procGetAce.Call(
			uintptr(unsafe.Pointer(dacl)),
			uintptr(i),
			uintptr(unsafe.Pointer(&acePtr)),
		)
		if r1 == 0 || acePtr == nil {
			return &EnvironmentError{Message: fmt.Sprintf("遍历目标对象 DACL 项失败（%s）：%v", target, callErr), Cause: callErr}
		}
		aceAddr := uintptr(acePtr)
		if aceAddr < aclStart+8 || aceAddr+uintptr(minACEHeaderSize) > aclEnd {
			return &EnvironmentError{
				Message: fmt.Sprintf("目标路径 %s 存在越界 DACL 项，已按安全优先拒绝。", target),
				Cause:   ErrPermissionDenied,
			}
		}
		hdr := (*winACEHeader)(acePtr)
		if hdr.AceSize < minACEHeaderSize || aceAddr+uintptr(hdr.AceSize) > aclEnd {
			return &EnvironmentError{
				Message: fmt.Sprintf("目标路径 %s 存在长度异常的 DACL 项（type=0x%02x size=%d），已按安全优先拒绝。", target, hdr.AceType, hdr.AceSize),
				Cause:   ErrPermissionDenied,
			}
		}
		switch hdr.AceType {
		case aceTypeAccessAllowed, aceTypeAccessAllowedCallback:
			// Validate AceSize and SID length within the ACE bounds before reading Mask or SID.
			if hdr.AceSize < minAccessAllowedACESize {
				return &EnvironmentError{
					Message: fmt.Sprintf("目标路径 %s 存在截断的授权 DACL 项（type=0x%02x size=%d），已按安全优先拒绝。", target, hdr.AceType, hdr.AceSize),
					Cause:   ErrPermissionDenied,
				}
			}
			ace := (*winAccessAllowedACE)(acePtr)
			if ace.Mask&forbiddenMask == 0 {
				continue
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.IsValid() || sid.Len() < 8 || int(minACEMaskSize)+sid.Len() > int(hdr.AceSize) {
				return &EnvironmentError{
					Message: fmt.Sprintf("目标路径 %s 存在无效或越界 SID 的授权 DACL 项（type=0x%02x size=%d），已按安全优先拒绝。", target, hdr.AceType, hdr.AceSize),
					Cause:   ErrPermissionDenied,
				}
			}
			if sid.Equals(adminSID) || sid.Equals(systemSID) {
				continue
			}
			if trustedInstallerSID != nil && sid.Equals(trustedInstallerSID) {
				continue
			}
			if creatorOwnerSID != nil && sid.Equals(creatorOwnerSID) && ace.AceFlags&aceFlagInheritOnly != 0 {
				continue
			}
			if skipInheritOnly && ace.AceFlags&aceFlagInheritOnly != 0 {
				continue
			}
			return &EnvironmentError{
				Message: fmt.Sprintf("目标路径 %s 存在%s（type=0x%02x SID=%s mask=0x%08x），已拒绝以高权限使用或执行。", target, reasonLabel, ace.AceType, sid.String(), ace.Mask),
				Cause:   ErrPermissionDenied,
			}
		case aceTypeAccessAllowedCompound, aceTypeAccessAllowedObject, aceTypeAccessAllowedCallbackObject:
			if hdr.AceSize < minACEMaskSize {
				return &EnvironmentError{
					Message: fmt.Sprintf("目标路径 %s 存在截断的非常规授权 DACL 项（type=0x%02x size=%d），已按安全优先拒绝。", target, hdr.AceType, hdr.AceSize),
					Cause:   ErrPermissionDenied,
				}
			}
			ace := (*winAccessAllowedACE)(acePtr)
			if skipInheritOnly && ace.AceFlags&aceFlagInheritOnly != 0 {
				continue
			}
			// Fail closed on compound/object/callback-object allow ACEs carrying any forbidden right.
			if ace.Mask&forbiddenMask != 0 {
				return &EnvironmentError{
					Message: fmt.Sprintf("目标路径 %s 存在非常规可写授权 ACE（type=0x%02x mask=0x%08x），已拒绝以高权限使用或执行。", target, ace.AceType, ace.Mask),
					Cause:   ErrPermissionDenied,
				}
			}
		case aceTypeAccessDenied, aceTypeAccessDeniedObject, aceTypeAccessDeniedCallback, aceTypeAccessDeniedCallbackObject,
			aceTypeSystemAudit, aceTypeSystemAlarm, aceTypeSystemAuditObject, aceTypeSystemAlarmObject,
			aceTypeSystemAuditCallback, aceTypeSystemAlarmCallback, aceTypeSystemAuditCallbackObject, aceTypeSystemAlarmCallbackObject,
			aceTypeSystemMandatoryLabel, aceTypeSystemResourceAttribute, aceTypeSystemScopedPolicyID, aceTypeSystemProcessTrustLabel, aceTypeSystemAccessFilter:
			// Deny/audit/label ACEs do not grant write/delete permissions.
			continue
		default:
			return &EnvironmentError{
				Message: fmt.Sprintf("目标路径 %s 存在未识别的 DACL 项类型（type=0x%02x），已按安全优先拒绝以高权限使用。", target, hdr.AceType),
				Cause:   ErrPermissionDenied,
			}
		}
	}
	runtime.KeepAlive(sd)
	return nil
}

// LockRuntimeDirDirect atomically enforces Administrators/SYSTEM ownership and a protected
// Administrators:F + SYSTEM:F + Users:RX DACL directly via Win32 SetSecurityInfo (clearing any stray explicit ACEs).
func LockRuntimeDirDirect(dir string) error {
	return lockWindowsObjectDACLDirect(dir, false, true)
}

// LockRuntimeFileDirect atomically enforces Administrators/SYSTEM ownership and a protected
// Administrators:F + SYSTEM:F + Users:RX DACL directly via Win32 SetSecurityInfo (clearing any stray explicit ACEs).
func LockRuntimeFileDirect(file string) error {
	return lockWindowsObjectDACLDirect(file, true, true)
}

func lockWindowsObjectDACLDirect(target string, expectFile bool, allowUsersRX bool) error {
	if !allowUsersRX {
		return ensureAdminOwnershipWindowsCore(target, expectFile, true)
	}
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
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("构造 Users SID 失败：%v", err), Cause: err}
	}

	if err := EnsureAdminOwnershipWindows(target); err != nil {
		return err
	}
	h, info, err := openVerifiedNonReparseHandleInfo(target, windows.WRITE_DAC|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("打开目标以写入受保护运行时 DACL 失败（%s）：%v", target, err), Cause: err}
	}
	defer windows.CloseHandle(h)

	isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if expectFile && isDir {
		return &EnvironmentError{Message: fmt.Sprintf("目标路径不是常规文件（%s），已拒绝修改权限。", target), Cause: ErrReparsePoint}
	}
	dacl, err := buildRuntimeSharedDACL(adminSID, systemSID, usersSID, isDir)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("构造受保护运行时 DACL 失败（%s）：%v", target, err), Cause: err}
	}
	if setErr := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); setErr != nil {
		return &EnvironmentError{Message: fmt.Sprintf("应用受保护运行时 DACL 失败（%s）：%v", target, setErr), Cause: setErr}
	}
	return CheckNotReparsePoint(target)
}

// lockPrivateHandleAdminSystemDirect applies a protected (zero-inheritance) Administrators + SYSTEM
// DACL directly onto an already-open verified handle h via Win32 SetSecurityInfo, taking ownership
// on the same handle if needed without reopening the path by string.
func lockPrivateHandleAdminSystemDirect(h windows.Handle, isDir bool) error {
	if h == 0 || h == windows.InvalidHandle {
		return &EnvironmentError{Message: "无效的对象句柄，无法收紧 NTFS 访问权限。"}
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("构造管理员 SID 失败：%v", err), Cause: err}
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("构造系统 SID 失败：%v", err), Cause: err}
	}
	dacl, err := buildAdminSystemDACL(adminSID, systemSID, isDir)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("构造管理员受保护 DACL 失败：%v", err), Cause: err}
	}

	if sd, sdErr := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION); sdErr == nil && sd != nil {
		if owner, _, oErr := sd.Owner(); oErr == nil {
			if isWindowsTrustedInstallerOwner(owner) {
				return &EnvironmentError{
					Message: "目标句柄归 TrustedInstaller 所有，已拒绝修改系统组件权限。",
					Cause:   ErrPermissionDenied,
				}
			}
			if isWritableWindowsAdminOwner(owner, adminSID, systemSID) {
				if setErr := windows.SetSecurityInfo(
					h,
					windows.SE_FILE_OBJECT,
					windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
					nil,
					nil,
					dacl,
					nil,
				); setErr == nil {
					return nil
				}
			}
		}
	}

	_ = enableWindowsPrivilege("SeTakeOwnershipPrivilege")
	_ = enableWindowsPrivilege("SeRestorePrivilege")
	_ = enableWindowsPrivilege("SeBackupPrivilege")

	setErr := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		adminSID,
		nil,
		dacl,
		nil,
	)
	if setErr != nil {
		if ownerErr := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, adminSID, nil, nil, nil); ownerErr != nil {
			setErr = ownerErr
		} else {
			setErr = windows.SetSecurityInfo(
				h,
				windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
				nil,
				nil,
				dacl,
				nil,
			)
		}
	}
	if setErr != nil {
		return &EnvironmentError{
			Message: fmt.Sprintf("接管句柄 NTFS 所有权并收紧受保护 DACL 失败：%v", setErr),
			Cause:   setErr,
		}
	}

	sd, sdErr := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if sdErr != nil || sd == nil {
		return &EnvironmentError{
			Message: fmt.Sprintf("复核句柄 NTFS 所有权失败：%v", sdErr),
			Cause:   sdErr,
		}
	}
	owner, _, oErr := sd.Owner()
	if oErr != nil || !isWritableWindowsAdminOwner(owner, adminSID, systemSID) {
		return &EnvironmentError{
			Message: "目标句柄 NTFS 所有权校验未通过，非管理员或系统账户所有。",
			Cause:   ErrPermissionDenied,
		}
	}
	return nil
}

func lockPrivateFileFast(acl ACLManager, file string) error {
	if acl == nil {
		return LockPrivateFileDirect(file)
	}
	if w, ok := acl.(*WindowsACLManager); ok && w.useNativeFastLock {
		return LockPrivateFileDirect(file)
	}
	return acl.LockPrivateFile(file)
}

func lockServiceReadFast(acl ACLManager, file string) error {
	if acl == nil {
		return LockPrivateFileDirect(file)
	}
	if w, ok := acl.(*WindowsACLManager); ok && w.useNativeFastLock {
		return LockPrivateFileDirect(file)
	}
	return acl.GrantServiceRead(file)
}

func ensureAdminOwnershipWindowsCore(target string, expectFile bool, forceApplyDACL bool) error {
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

	// Fast path: already owned by Administrators or LocalSystem (and verified non-reparse, Nlink <= 1).
	fastAccess := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	if forceApplyDACL {
		fastAccess |= windows.WRITE_DAC
	}
	if h, info, err := openVerifiedNonReparseHandleInfo(target, fastAccess); err == nil {
		isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
		if expectFile && isDir {
			_ = windows.CloseHandle(h)
			return &EnvironmentError{
				Message: fmt.Sprintf("目标路径不是常规文件（%s），已拒绝修改权限。", target),
				Cause:   ErrReparsePoint,
			}
		}
		sd, sdErr := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if sdErr == nil && sd != nil {
			if owner, _, oErr := sd.Owner(); oErr == nil {
				if isWindowsTrustedInstallerOwner(owner) {
					_ = windows.CloseHandle(h)
					return &EnvironmentError{
						Message: fmt.Sprintf("目标路径 %s 归 TrustedInstaller 所有，已拒绝修改系统组件所有权或 NTFS 权限。", target),
						Cause:   ErrPermissionDenied,
					}
				}
				if isWritableWindowsAdminOwner(owner, adminSID, systemSID) {
					if !forceApplyDACL {
						_ = windows.CloseHandle(h)
						return nil
					}
					dacl, dErr := buildAdminSystemDACL(adminSID, systemSID, isDir)
					if dErr != nil {
						_ = windows.CloseHandle(h)
						return &EnvironmentError{
							Message: fmt.Sprintf("构造管理员受保护 DACL 失败（%s）：%v", target, dErr),
							Cause:   dErr,
						}
					}
					setErr := windows.SetSecurityInfo(
						h,
						windows.SE_FILE_OBJECT,
						windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
						nil,
						nil,
						dacl,
						nil,
					)
					_ = windows.CloseHandle(h)
					if setErr == nil {
						return CheckNotReparsePoint(target)
					}
					// Fall through to elevated ownership + DACL path if direct WRITE_DAC update failed.
				} else {
					_ = windows.CloseHandle(h)
				}
			} else {
				_ = windows.CloseHandle(h)
			}
		} else {
			_ = windows.CloseHandle(h)
		}
	} else if _, isEnv := err.(*EnvironmentError); isEnv {
		return err
	} else if forceApplyDACL {
		// Even when direct WRITE_DAC failed (typical on TrustedInstaller-owned system dirs
		// like C:\Program Files), inspect owner read-only BEFORE enabling SeTakeOwnershipPrivilege
		// so we never hijack ownership or overwrite DACLs on Windows servicing directories.
		if roH, _, roErr := openVerifiedNonReparseHandleInfo(target, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES); roErr == nil {
			if sd, sdErr := windows.GetSecurityInfo(roH, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION); sdErr == nil && sd != nil {
				if owner, _, oErr := sd.Owner(); oErr == nil && isWindowsTrustedInstallerOwner(owner) {
					_ = windows.CloseHandle(roH)
					return &EnvironmentError{
						Message: fmt.Sprintf("目标路径 %s 归 TrustedInstaller 所有，已拒绝修改系统组件所有权或 NTFS 权限。", target),
						Cause:   ErrPermissionDenied,
					}
				}
			}
			_ = windows.CloseHandle(roH)
		}
	}

	// Enable ownership-takeover & restore privileges before opening handle with WRITE_OWNER|WRITE_DAC.
	_ = enableWindowsPrivilege("SeTakeOwnershipPrivilege")
	_ = enableWindowsPrivilege("SeRestorePrivilege")
	_ = enableWindowsPrivilege("SeBackupPrivilege")

	hasWriteDAC := true
	h, info, err := openVerifiedNonReparseHandleInfo(target, windows.WRITE_OWNER|windows.WRITE_DAC|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		if _, isEnv := err.(*EnvironmentError); isEnv {
			return err
		}
		h, info, err = openVerifiedNonReparseHandleInfo(target, windows.WRITE_OWNER|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES)
		if err != nil {
			if _, isEnv := err.(*EnvironmentError); isEnv {
				return err
			}
			// Fallback when SeRestorePrivilege is absent: take ownership first, then immediately
			// acquire WRITE_DAC on the verified same-FileID object while h remains pinned open.
			hasWriteDAC = false
			h, info, err = openVerifiedNonReparseHandleInfo(target, windows.WRITE_OWNER|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
			if err != nil {
				if _, isEnv := err.(*EnvironmentError); isEnv {
					return err
				}
				h, info, err = openVerifiedNonReparseHandleInfo(target, windows.WRITE_OWNER|windows.FILE_READ_ATTRIBUTES)
				if err != nil {
					if _, isEnv := err.(*EnvironmentError); isEnv {
						return err
					}
					return &EnvironmentError{
						Message: fmt.Sprintf("打开目标对象以接管 NTFS 所有权失败（%s）：%v", target, err),
						Cause:   err,
					}
				}
			}
		}
	}

	isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if expectFile && isDir {
		_ = windows.CloseHandle(h)
		return &EnvironmentError{
			Message: fmt.Sprintf("目标路径不是常规文件（%s），已拒绝修改权限。", target),
			Cause:   ErrReparsePoint,
		}
	}
	dacl, daclErr := buildAdminSystemDACL(adminSID, systemSID, isDir)
	if daclErr != nil {
		_ = windows.CloseHandle(h)
		return &EnvironmentError{
			Message: fmt.Sprintf("构造管理员受保护 DACL 失败（%s）：%v", target, daclErr),
			Cause:   daclErr,
		}
	}

	var setErr error
	if hasWriteDAC {
		// Atomically transfer owner AND lock protected Administrators+SYSTEM DACL on the same verified handle.
		setErr = windows.SetSecurityInfo(
			h,
			windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			adminSID,
			nil,
			dacl,
			nil,
		)
		if setErr != nil {
			if ownerErr := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, adminSID, nil, nil, nil); ownerErr != nil {
				setErr = ownerErr
			} else {
				setErr = windows.SetSecurityInfo(
					h,
					windows.SE_FILE_OBJECT,
					windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
					nil,
					nil,
					dacl,
					nil,
				)
			}
		}
		_ = windows.CloseHandle(h)
	} else {
		setErr = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, adminSID, nil, nil, nil)
		if setErr == nil {
			dh, dInfo, dErr := openVerifiedNonReparseHandleInfo(target, windows.WRITE_DAC|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
			if dErr != nil {
				_ = windows.CloseHandle(h)
				return &EnvironmentError{
					Message: fmt.Sprintf("接管所有权后打开目标对象以收紧 DACL 失败（%s）：%v", target, dErr),
					Cause:   dErr,
				}
			}
			if dInfo.VolumeSerialNumber != info.VolumeSerialNumber ||
				dInfo.FileIndexHigh != info.FileIndexHigh ||
				dInfo.FileIndexLow != info.FileIndexLow {
				_ = windows.CloseHandle(dh)
				_ = windows.CloseHandle(h)
				return &EnvironmentError{
					Message: fmt.Sprintf("目标对象在接管所有权期间发生替换：%s", target),
					Cause:   ErrReparsePoint,
				}
			}
			setErr = windows.SetSecurityInfo(
				dh,
				windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
				nil,
				nil,
				dacl,
				nil,
			)
			_ = windows.CloseHandle(dh)
		}
		_ = windows.CloseHandle(h)
	}
	if setErr != nil {
		return &EnvironmentError{
			Message: fmt.Sprintf("接管 NTFS 所有权并收紧受保护 DACL 失败（%s）：%v", target, setErr),
			Cause:   setErr,
		}
	}

	// Verify ownership post-takeover on a fresh non-reparse handle.
	vh, _, err := openVerifiedNonReparseHandleInfo(target, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		if _, isEnv := err.(*EnvironmentError); isEnv {
			return err
		}
		return &EnvironmentError{
			Message: fmt.Sprintf("复核 NTFS 所有权失败（%s）：%v", target, err),
			Cause:   err,
		}
	}
	sd, sdErr := windows.GetSecurityInfo(vh, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	_ = windows.CloseHandle(vh)
	if sdErr != nil || sd == nil {
		return &EnvironmentError{
			Message: fmt.Sprintf("读取复核 NTFS 所有权失败（%s）：%v", target, sdErr),
			Cause:   sdErr,
		}
	}
	owner, _, oErr := sd.Owner()
	if oErr != nil || !isWritableWindowsAdminOwner(owner, adminSID, systemSID) {
		return &EnvironmentError{
			Message: fmt.Sprintf("目标对象 NTFS 所有权校验未通过（%s），非管理员或系统账户所有", target),
			Cause:   ErrPermissionDenied,
		}
	}
	return CheckNotReparsePoint(target)
}

func (m *WindowsACLManager) runIcacls(target string, args ...string) error {
	if err := CheckNotReparsePoint(target); err != nil {
		return err
	}
	ownerFn := m.EnsureAdminOwner
	if ownerFn == nil && m.RunCmd == nil {
		ownerFn = EnsureAdminOwnershipWindows
	}
	if ownerFn != nil {
		if err := ownerFn(target); err != nil {
			return err
		}
	}
	exe := m.IcaclsPath
	if exe == "" {
		exe = ResolveSystem32Exe("icacls.exe")
	}
	runner := m.RunCmd
	if runner == nil {
		runner = defaultHiddenCommandRunner
	}

	fullArgs := append([]string{target, "/L"}, args...)
	out, err := runner(exe, fullArgs...)
	if err != nil {
		msg := FormatWindowsCmdError(out, err)
		return &EnvironmentError{
			Message: fmt.Sprintf("收紧访问控制权限失败（%s）：%s", target, msg),
			Cause:   err,
		}
	}
	return nil
}

func (m *WindowsACLManager) LockPrivateDir(dir string) error {
	if m.useNativeFastLock {
		return LockPrivateDirDirect(dir)
	}
	return m.runIcacls(dir,
		"/inheritance:r",
		"/grant:r",
		sidAdmins+":(OI)(CI)F",
		sidSystem+":(OI)(CI)F",
	)
}

func (m *WindowsACLManager) LockPrivateFile(file string) error {
	if m.useNativeFastLock {
		return LockPrivateFileDirect(file)
	}
	return m.runIcacls(file,
		"/inheritance:r",
		"/grant:r",
		sidAdmins+":F",
		sidSystem+":F",
	)
}

func (m *WindowsACLManager) LockDataRootDir(dir string) error {
	return m.LockPrivateDir(dir)
}

func (m *WindowsACLManager) GrantServiceDirTraverse(dir string) error {
	return m.LockPrivateDir(dir)
}

func (m *WindowsACLManager) GrantServiceRead(file string) error {
	return m.LockPrivateFile(file)
}

func (m *WindowsACLManager) GrantServiceExec(file string) error {
	return m.LockPrivateFile(file)
}

func (m *WindowsACLManager) GrantServiceRWDir(dir string) error {
	return m.LockPrivateDir(dir)
}

func (m *WindowsACLManager) EnsureLogDirAccess(dir string) error {
	return m.LockPrivateDir(dir)
}

func (m *WindowsACLManager) RestrictServiceRWFile(file string) error {
	return m.LockPrivateFile(file)
}

// RestrictRuntimeDir locks the shared ProgramData\EnterpriseVPN parent and runtime directories
// so Administrators and SYSTEM have full control while Users retain read/traverse/execute.
func (m *WindowsACLManager) RestrictRuntimeDir(dir string) error {
	if m.useNativeFastLock {
		return LockRuntimeDirDirect(dir)
	}
	return m.runIcacls(dir,
		"/inheritance:r",
		"/grant:r",
		sidAdmins+":(OI)(CI)F",
		sidSystem+":(OI)(CI)F",
		sidUsers+":(OI)(CI)RX",
	)
}

// RestrictRuntimeFile locks a shared runtime or managed client executable file to Administrators:F,
// SYSTEM:F, and Users:RX (read/execute only, non-writable by standard users).
func (m *WindowsACLManager) RestrictRuntimeFile(file string) error {
	if m.useNativeFastLock {
		return LockRuntimeFileDirect(file)
	}
	return m.runIcacls(file,
		"/inheritance:r",
		"/grant:r",
		sidAdmins+":F",
		sidSystem+":F",
		sidUsers+":RX",
	)
}

func buildCurrentUserBrowserDACL(isDir bool) (*windows.ACL, error) {
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("构造管理员 SID 失败：%v", err), Cause: err}
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("构造系统 SID 失败：%v", err), Cause: err}
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tokenUser == nil || tokenUser.User.Sid == nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("读取当前进程令牌用户 SID 失败：%v", err), Cause: err}
	}
	userSID := tokenUser.User.Sid

	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(adminSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		},
	}
	if !userSID.Equals(adminSID) && !userSID.Equals(systemSID) {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID),
			},
		})
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	runtime.KeepAlive(adminSID)
	runtime.KeepAlive(systemSID)
	runtime.KeepAlive(tokenUser)
	if err != nil {
		return nil, &EnvironmentError{Message: fmt.Sprintf("构造 WebView2 用户私有 DACL 失败：%v", err), Cause: err}
	}
	return dacl, nil
}

var (
	aclWindowsIsAdminFn      = IsCurrentProcessAdmin
	browserObjectReadOwnerFn = func(h windows.Handle) (*windows.SID, error) {
		sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil || sd == nil {
			return nil, err
		}
		owner, _, err := sd.Owner()
		return owner, err
	}
)

func isTrustedWindowsBrowserOwner(owner, adminSID, systemSID, currentUserSID *windows.SID) bool {
	if owner == nil {
		return false
	}
	if owner.Equals(adminSID) || owner.Equals(systemSID) {
		return true
	}
	return currentUserSID != nil && owner.Equals(currentUserSID)
}

func lockWindowsCurrentUserBrowserObject(target string, isDir bool) error {
	if err := CheckNotReparsePoint(target); err != nil {
		return err
	}
	dacl, err := buildCurrentUserBrowserDACL(isDir)
	if err != nil {
		return err
	}
	h, info, err := openVerifiedNonReparseHandleInfo(target, windows.WRITE_DAC|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		if _, isEnv := err.(*EnvironmentError); isEnv {
			return err
		}
		return &EnvironmentError{
			Message: fmt.Sprintf("打开浏览器运行路径以收紧访问权限失败（%s）：%v", target, err),
			Cause:   err,
		}
	}
	gotDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if gotDir != isDir {
		_ = windows.CloseHandle(h)
		return &EnvironmentError{
			Message: fmt.Sprintf("路径类型与预期不符（%s），已拒绝修改权限。", target),
			Cause:   ErrReparsePoint,
		}
	}
	if aclWindowsIsAdminFn() {
		adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			_ = windows.CloseHandle(h)
			return &EnvironmentError{Message: fmt.Sprintf("构造管理员 SID 失败：%v", err), Cause: err}
		}
		systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			_ = windows.CloseHandle(h)
			return &EnvironmentError{Message: fmt.Sprintf("构造系统 SID 失败：%v", err), Cause: err}
		}
		tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil || tokenUser == nil || tokenUser.User.Sid == nil {
			_ = windows.CloseHandle(h)
			return &EnvironmentError{Message: fmt.Sprintf("读取当前进程令牌用户 SID 失败：%v", err), Cause: err}
		}
		owner, oErr := browserObjectReadOwnerFn(h)
		if oErr != nil || !isTrustedWindowsBrowserOwner(owner, adminSID, systemSID, tokenUser.User.Sid) {
			_ = windows.CloseHandle(h)
			return &EnvironmentError{
				Message: fmt.Sprintf("检测到浏览器运行路径归属非当前用户或管理员账户（%s），已拒绝收紧权限或接管。", target),
				Cause:   ErrPermissionDenied,
			}
		}
	}
	setErr := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	_ = windows.CloseHandle(h)
	if setErr != nil {
		return &EnvironmentError{
			Message: fmt.Sprintf("收紧浏览器运行路径用户私有权限失败（%s）：%v", target, setErr),
			Cause:   setErr,
		}
	}
	return CheckNotReparsePoint(target)
}

// LockWindowsCurrentUserBrowserDir locks a WebView2/browser user-data directory with a
// protected (no-inheritance) DACL granting full control strictly to Administrators, SYSTEM,
// and the current process token user SID. Including the current user SID matches Microsoft
// Edge's own User Data ACL so de-elevated msedgewebview2.exe / browser child processes spawned
// from an elevated host can read and write EBWebView while blocking other local users/groups.
func LockWindowsCurrentUserBrowserDir(dir string) error {
	return lockWindowsCurrentUserBrowserObject(dir, true)
}

// LockWindowsCurrentUserBrowserFile locks an ephemeral browser redirect file with a protected
// (no-inheritance) DACL granting full control strictly to Administrators, SYSTEM, and the
// current process token user SID so de-elevated Edge/Chrome processes can read it safely.
func LockWindowsCurrentUserBrowserFile(file string) error {
	return lockWindowsCurrentUserBrowserObject(file, false)
}
