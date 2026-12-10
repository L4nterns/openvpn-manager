//go:build linux || darwin

package infra

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func openFileNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, &EnvironmentError{
			Message: fmt.Sprintf("路径不是常规文件：%s", path),
			Cause:   ErrReparsePoint,
		}
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil && st.Nlink > 1 {
		_ = f.Close()
		return nil, &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含多个硬链接，已拒绝访问。", path),
			Cause:   ErrReparsePoint,
		}
	}
	return f, nil
}

func openFileWriteNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, &EnvironmentError{
			Message: fmt.Sprintf("路径不是常规文件：%s", path),
			Cause:   ErrReparsePoint,
		}
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil && st.Nlink > 1 {
		_ = f.Close()
		return nil, &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含多个硬链接，已拒绝访问。", path),
			Cause:   ErrReparsePoint,
		}
	}
	return f, nil
}

// CreateTempProtectedFile atomically creates a new 0600 temporary file inside dir using
// O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC (and fchown(0, 0) when adminOnly && euid == 0).
func CreateTempProtectedFile(dir, prefix string, adminOnly bool) (*os.File, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, &EnvironmentError{Message: "临时文件目录不能为空。"}
	}
	if err := CheckNotReparsePoint(trimmed); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 64; attempt++ {
		suffix, err := randomHex(8)
		if err != nil {
			return nil, err
		}
		candidate := filepath.Join(trimmed, prefix+suffix+".tmp")
		f, err := os.OpenFile(candidate, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return nil, err
		}
		if adminOnly && os.Geteuid() == 0 {
			if err := unix.Fchown(int(f.Fd()), 0, 0); err != nil {
				_ = f.Close()
				_ = os.Remove(candidate)
				return nil, &os.PathError{Op: "chown", Path: candidate, Err: err}
			}
		}
		return f, nil
	}
	return nil, &os.PathError{Op: "create", Path: trimmed, Err: os.ErrExist}
}
