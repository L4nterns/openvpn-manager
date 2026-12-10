//go:build windows

package infra

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

const windowsDataFileLockTimeout = 15 * time.Second

func verifyWindowsLockPathMatchesHandle(lockPath string, expected windows.ByHandleFileInformation) bool {
	pathPtr, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var cur windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &cur); err != nil {
		return false
	}
	if cur.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		cur.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		cur.NumberOfLinks > 1 {
		return false
	}
	return sameWindowsFileID(expected, cur)
}

func acquireDataFileLockPlatform(dataDir, lockFileName, label string, acl ACLManager) (func(), error) {
	lockPath := filepath.Join(dataDir, lockFileName)
	if err := CheckNotReparsePoint(lockPath); err != nil {
		return nil, err
	}
	pathPtr, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	baseAccess := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE)
	flags := uint32(windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_OPEN_REPARSE_POINT)
	var accessAttempts []uint32
	if IsCurrentProcessAdmin() {
		_ = enableWindowsPrivilege("SeTakeOwnershipPrivilege")
		_ = enableWindowsPrivilege("SeRestorePrivilege")
		_ = enableWindowsPrivilege("SeBackupPrivilege")
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		accessAttempts = []uint32{
			baseAccess | windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER,
			baseAccess | windows.READ_CONTROL | windows.WRITE_DAC,
			baseAccess,
		}
	} else {
		accessAttempts = []uint32{
			baseAccess | windows.READ_CONTROL | windows.WRITE_DAC,
			baseAccess,
		}
	}

	deadline := time.Now().Add(windowsDataFileLockTimeout)
	for {
		h := windows.InvalidHandle
		for _, access := range accessAttempts {
			// Omit FILE_SHARE_DELETE so no other process can delete or rename-replace the lock file while held.
			h, err = windows.CreateFile(
				pathPtr,
				access,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
				nil,
				windows.OPEN_ALWAYS,
				flags,
				0,
			)
			if err == nil {
				break
			}
		}
		if err != nil {
			if (errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)) && time.Now().Before(deadline) {
				time.Sleep(30 * time.Millisecond)
				continue
			}
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("打开 %s 文件失败（%s）：%v", label, lockPath, err),
				Cause:   err,
			}
		}

		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			_ = windows.CloseHandle(h)
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("检查 %s 文件属性失败（%s）：%v", label, lockPath, err),
				Cause:   err,
			}
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			_ = windows.CloseHandle(h)
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("路径 %s 包含符号链接或重解析点，已拒绝访问。", lockPath),
				Cause:   ErrReparsePoint,
			}
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			_ = windows.CloseHandle(h)
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("%s 路径不是常规文件：%s", label, lockPath),
				Cause:   ErrReparsePoint,
			}
		}
		if info.NumberOfLinks > 1 {
			_ = windows.CloseHandle(h)
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("路径 %s 包含多个硬链接，已拒绝访问。", lockPath),
				Cause:   ErrReparsePoint,
			}
		}

		// Bounded non-blocking exclusive lock acquisition so a stuck holder cannot stall SCM forever.
		locked := false
		for {
			var ov windows.Overlapped
			lerr := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)
			if lerr == nil {
				locked = true
				break
			}
			if !errors.Is(lerr, windows.ERROR_LOCK_VIOLATION) && !errors.Is(lerr, windows.ERROR_IO_PENDING) {
				_ = windows.CloseHandle(h)
				return nil, &EnvironmentError{
					Message: fmt.Sprintf("获取 %s 失败（%s）：%v", label, lockPath, lerr),
					Cause:   lerr,
				}
			}
			if !time.Now().Before(deadline) {
				_ = windows.CloseHandle(h)
				return nil, &EnvironmentError{
					Message: fmt.Sprintf("等待 %s 超时（%s）：%s", label, windowsDataFileLockTimeout, lockPath),
					Cause:   lerr,
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		if !locked {
			_ = windows.CloseHandle(h)
			continue
		}

		// Post-lock identity verification: ensure lockPath still refers to the exact same NTFS file ID.
		if !verifyWindowsLockPathMatchesHandle(lockPath, info) {
			var unlockOv windows.Overlapped
			_ = windows.UnlockFileEx(h, 0, 1, 0, &unlockOv)
			_ = windows.CloseHandle(h)
			if !time.Now().Before(deadline) {
				return nil, &EnvironmentError{
					Message: fmt.Sprintf("获取 %s 时锁文件发生并发替换且重试超时：%s", label, lockPath),
				}
			}
			time.Sleep(25 * time.Millisecond)
			continue
		}

		if acl != nil {
			var aclErr error
			if w, ok := acl.(*WindowsACLManager); ok && w.useNativeFastLock {
				aclErr = lockPrivateHandleAdminSystemDirect(h, false)
			} else {
				aclErr = acl.LockPrivateFile(lockPath)
			}
			if aclErr != nil {
				var unlockOv windows.Overlapped
				_ = windows.UnlockFileEx(h, 0, 1, 0, &unlockOv)
				_ = windows.CloseHandle(h)
				return nil, aclErr
			}
		}

		var once sync.Once
		return func() {
			once.Do(func() {
				var unlockOv windows.Overlapped
				_ = windows.UnlockFileEx(h, 0, 1, 0, &unlockOv)
				_ = windows.CloseHandle(h)
			})
		}, nil
	}
}
