//go:build windows

package clientengine

import (
	"fmt"
	"sync"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/infra"
)

func openVerifiedNonReparseHandle(target string, access uint32) (windows.Handle, error) {
	pathPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return windows.InvalidHandle, err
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
		return windows.InvalidHandle, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, target)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && info.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, target)
	}
	return h, nil
}

var (
	clientTrustedInstallerSIDOnce sync.Once
	clientTrustedInstallerSID     *windows.SID
)

func windowsClientTrustedInstallerSID() *windows.SID {
	clientTrustedInstallerSIDOnce.Do(func() {
		sid, err := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
		if err == nil {
			clientTrustedInstallerSID = sid
		}
	})
	return clientTrustedInstallerSID
}

func isTrustedWindowsAdminOwner(owner, adminSID, systemSID *windows.SID) bool {
	if owner == nil {
		return false
	}
	if owner.Equals(adminSID) || owner.Equals(systemSID) {
		return true
	}
	if ti := windowsClientTrustedInstallerSID(); ti != nil && owner.Equals(ti) {
		return true
	}
	return false
}

// EnsureAdminOwnershipWindows delegates to infra.EnsureAdminOwnershipWindows, which
// rejects reparse points and hardlinked regular files (NumberOfLinks > 1) and atomically
// writes OWNER | DACL | PROTECTED_DACL on the same verified handle.
func EnsureAdminOwnershipWindows(target string) error {
	return infra.EnsureAdminOwnershipWindows(target)
}
