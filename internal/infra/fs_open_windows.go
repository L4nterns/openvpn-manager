//go:build windows

package infra

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openRegularDiskFileNoFollowWindows(path string, access uint32) (*os.File, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		pathPtr,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含符号链接或重解析点，已拒绝访问。", path),
			Cause:   ErrReparsePoint,
		}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, &EnvironmentError{Message: fmt.Sprintf("路径不是常规文件：%s", path)}
	}
	if info.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return nil, &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含多个硬链接，已拒绝访问。", path),
			Cause:   ErrReparsePoint,
		}
	}
	if ft, ftErr := windows.GetFileType(h); ftErr != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, &EnvironmentError{Message: fmt.Sprintf("路径不是常规文件：%s", path)}
	}
	return os.NewFile(uintptr(h), path), nil
}

func openFileNoFollow(path string) (*os.File, error) {
	return openRegularDiskFileNoFollowWindows(path, windows.GENERIC_READ)
}

func openFileWriteNoFollow(path string) (*os.File, error) {
	return openRegularDiskFileNoFollowWindows(path, windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES)
}

// CreateTempProtectedFile atomically creates a new exclusive temporary file inside dir using
// CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT. When adminOnly is true and the current process is
// elevated, the kernel creates the file directly with a protected Administrators+SYSTEM DACL
// (SE_DACL_PROTECTED, zero inheritance) and exclusive share mode (0) so no unprivileged caller
// can ever open a handle between creation and ACL tightening.
func CreateTempProtectedFile(dir, prefix string, adminOnly bool) (*os.File, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, &EnvironmentError{Message: "临时文件目录不能为空。"}
	}
	if err := CheckNotReparsePoint(trimmed); err != nil {
		return nil, err
	}
	var sa *windows.SecurityAttributes
	if adminOnly && IsCurrentProcessAdmin() {
		sd, err := buildAdminSystemSecurityDescriptor(false)
		if err != nil {
			return nil, err
		}
		sa = &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		}
	}
	for attempt := 0; attempt < 64; attempt++ {
		suffix, err := randomHex(8)
		if err != nil {
			return nil, err
		}
		candidate := filepath.Join(trimmed, prefix+suffix+".tmp")
		ptr, err := windows.UTF16PtrFromString(candidate)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(
			ptr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, // Exclusive share while creating/holding the protected temp handle.
			sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
				continue
			}
			return nil, &os.PathError{Op: "create", Path: candidate, Err: err}
		}
		return os.NewFile(uintptr(h), candidate), nil
	}
	return nil, &os.PathError{Op: "create", Path: trimmed, Err: windows.ERROR_FILE_EXISTS}
}

// createProtectedDirWindows creates a brand-new directory via CreateDirectory (failing if it
// already exists) under a protected Administrators+SYSTEM SECURITY_DESCRIPTOR when elevated.
func createProtectedDirWindows(dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return &EnvironmentError{Message: "目录路径不能为空。"}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	if err := CheckNotReparsePoint(abs); err != nil {
		return err
	}
	parent := filepath.Dir(abs)
	if parent != "" && parent != abs {
		if _, err := EnsureSafeDir(parent); err != nil {
			return err
		}
	}
	var sa *windows.SecurityAttributes
	if IsCurrentProcessAdmin() {
		sd, err := buildAdminSystemSecurityDescriptor(true)
		if err != nil {
			return err
		}
		sa = &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		}
	}
	ptr, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(ptr, sa); err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("创建受保护目录失败 %s：%v", abs, err), Cause: err}
	}
	return CheckNotReparsePoint(abs)
}

func formatWindowsFileID(info windows.ByHandleFileInformation) string {
	return fmt.Sprintf("%08x:%08x:%08x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
}

// OpenProtectedAppendLogWindows opens or creates a regular disk log file for atomic append without
// following reparse points or hardlinks. When creating a new file while elevated, the kernel applies
// a protected Administrators+SYSTEM DACL (SE_DACL_PROTECTED, zero inheritance) via SECURITY_ATTRIBUTES
// so no unprivileged caller can open a handle before post-create ACL verification.
// It returns the opened file, whether it was newly created, and a stable fileID derived from
// VolumeSerialNumber + FileIndexHigh + FileIndexLow.
func OpenProtectedAppendLogWindows(path string) (f *os.File, created bool, fileID string, err error) {
	if err := CheckNotReparsePoint(path); err != nil {
		return nil, false, "", err
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, "", err
	}
	const (
		access    = windows.FILE_APPEND_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
		shareMode = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
		flags     = windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_OPEN_REPARSE_POINT
	)
	var createSA *windows.SecurityAttributes
	if IsCurrentProcessAdmin() {
		sd, sdErr := buildAdminSystemSecurityDescriptor(false)
		if sdErr != nil {
			return nil, false, "", sdErr
		}
		createSA = &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		}
	}
	h, err := windows.CreateFile(pathPtr, access, shareMode, createSA, windows.CREATE_NEW, flags, 0)
	if err == nil {
		created = true
	} else if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		h, err = windows.CreateFile(pathPtr, access, shareMode, nil, windows.OPEN_EXISTING, flags, 0)
		if err != nil {
			return nil, false, "", &os.PathError{Op: "open", Path: path, Err: err}
		}
	} else {
		return nil, false, "", &os.PathError{Op: "open", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, false, "", &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, false, "", &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含符号链接或重解析点，已拒绝访问。", path),
			Cause:   ErrReparsePoint,
		}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, false, "", &EnvironmentError{Message: fmt.Sprintf("路径不是常规文件：%s", path)}
	}
	if info.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return nil, false, "", &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含多个硬链接，已拒绝访问。", path),
			Cause:   ErrReparsePoint,
		}
	}
	if ft, ftErr := windows.GetFileType(h); ftErr != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, false, "", &EnvironmentError{Message: fmt.Sprintf("路径不是常规文件：%s", path)}
	}
	return os.NewFile(uintptr(h), path), created, formatWindowsFileID(info), nil
}
