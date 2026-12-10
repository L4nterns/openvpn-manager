//go:build linux || darwin

package infra

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

func acquireDataFileLockPlatform(dataDir, lockFileName, label string, acl ACLManager) (func(), error) {
	lockPath := filepath.Join(dataDir, lockFileName)
	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := CheckNotReparsePoint(lockPath); err != nil {
			return nil, err
		}
		fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			if errors.Is(err, unix.ELOOP) {
				return nil, &EnvironmentError{
					Message: fmt.Sprintf("路径 %s 包含符号链接或重解析点，已拒绝访问。", lockPath),
					Cause:   ErrReparsePoint,
				}
			}
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("打开 %s 文件失败（%s）：%v", label, lockPath, err),
				Cause:   err,
			}
		}

		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = unix.Close(fd)
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("检查 %s 文件状态失败（%s）：%v", label, lockPath, err),
				Cause:   err,
			}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			_ = unix.Close(fd)
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("%s 路径不是常规文件：%s", label, lockPath),
				Cause:   ErrReparsePoint,
			}
		}
		if st.Nlink > 1 {
			_ = unix.Close(fd)
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("路径 %s 包含多个硬链接，已拒绝访问。", lockPath),
				Cause:   ErrReparsePoint,
			}
		}
		if os.Geteuid() == 0 {
			for {
				err = unix.Fchown(fd, 0, 0)
				if !errors.Is(err, unix.EINTR) {
					break
				}
			}
			if err != nil {
				_ = unix.Close(fd)
				return nil, &EnvironmentError{
					Message: fmt.Sprintf("设置 %s 文件属主为 root 失败（%s）：%v", label, lockPath, err),
					Cause:   err,
				}
			}
		}
		for {
			err = unix.Fchmod(fd, 0o600)
			if !errors.Is(err, unix.EINTR) {
				break
			}
		}
		if err != nil {
			_ = unix.Close(fd)
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("收紧 %s 文件权限失败（%s）：%v", label, lockPath, err),
				Cause:   err,
			}
		}

		for {
			err = unix.Flock(fd, unix.LOCK_EX)
			if !errors.Is(err, unix.EINTR) {
				break
			}
		}
		if err != nil {
			_ = unix.Close(fd)
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("获取 %s 失败（%s）：%v", label, lockPath, err),
				Cause:   err,
			}
		}

		var curSt unix.Stat_t
		lerr := unix.Lstat(lockPath, &curSt)
		if lerr == nil && curSt.Mode&unix.S_IFMT == unix.S_IFREG && curSt.Nlink <= 1 && curSt.Dev == st.Dev && curSt.Ino == st.Ino {
			if acl != nil {
				if aclErr := acl.LockPrivateFile(lockPath); aclErr != nil {
					_ = unix.Flock(fd, unix.LOCK_UN)
					_ = unix.Close(fd)
					return nil, aclErr
				}
			}
			var once sync.Once
			return func() {
				once.Do(func() {
					_ = unix.Flock(fd, unix.LOCK_UN)
					_ = unix.Close(fd)
				})
			}, nil
		}

		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
		if lerr == nil && (curSt.Mode&unix.S_IFMT != unix.S_IFREG || curSt.Nlink > 1) {
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("%s 路径在加锁期间变更为非常规文件或硬链接：%s", label, lockPath),
				Cause:   ErrReparsePoint,
			}
		}
		if lerr != nil && !errors.Is(lerr, unix.ENOENT) {
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("复核 %s 文件失败（%s）：%v", label, lockPath, lerr),
				Cause:   lerr,
			}
		}
	}
	return nil, &EnvironmentError{Message: fmt.Sprintf("获取 %s 竞争重试超限：%s", label, lockPath)}
}
