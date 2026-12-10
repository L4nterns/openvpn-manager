//go:build windows

package authverify

import (
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/infra"
)

func openFileNoFollow(path string) (*os.File, error) {
	if err := infra.CheckNotReparsePoint(path); err != nil {
		return nil, err
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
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
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return nil, errIrregularFile
	}
	if ft, ftErr := windows.GetFileType(h); ftErr != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, errIrregularFile
	}
	return os.NewFile(uintptr(h), path), nil
}

func openFileWriteNoFollow(path string, _ os.FileMode) (*os.File, error) {
	if err := infra.CheckNotReparsePoint(path); err != nil {
		return nil, err
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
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
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return nil, errIrregularFile
	}
	if ft, ftErr := windows.GetFileType(h); ftErr != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, errIrregularFile
	}
	f := os.NewFile(uintptr(h), path)
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func defaultSpawnEvict(selfExe, dataDir, openvpnDir, username, controlFile, excludeRealAddr string) error {
	args := []string{
		EvictSubcommand,
		"--data-dir", dataDir,
		"--user", username,
		"--control-file", controlFile,
	}
	if strings.TrimSpace(openvpnDir) != "" {
		args = append(args, "--openvpn-dir", strings.TrimSpace(openvpnDir))
	}
	if strings.TrimSpace(excludeRealAddr) != "" {
		args = append(args, "--exclude-real-addr", strings.TrimSpace(excludeRealAddr))
	}
	cmd := exec.Command(selfExe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.DETACHED_PROCESS,
	}
	return cmd.Start()
}
