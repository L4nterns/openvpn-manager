//go:build linux || darwin

package infra

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

type UnixACLManager struct{}

func NewSystemACLManager() ACLManager {
	return &UnixACLManager{}
}

func (m *UnixACLManager) chmodChecked(path string, mode os.FileMode) error {
	if err := CheckNotReparsePoint(path); err != nil {
		return err
	}
	var (
		fd  int
		err error
	)
	for {
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return &EnvironmentError{
				Message: fmt.Sprintf("路径 %s 包含符号链接，已拒绝修改权限。", path),
				Cause:   ErrReparsePoint,
			}
		}
		return &EnvironmentError{Message: fmt.Sprintf("打开路径以设置权限失败 %s：%v", path, err), Cause: err}
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("读取路径属性失败 %s：%v", path, err), Cause: err}
	}
	fileType := uint32(st.Mode) & unix.S_IFMT
	if fileType != unix.S_IFREG && fileType != unix.S_IFDIR {
		return &EnvironmentError{
			Message: fmt.Sprintf("路径不是常规文件或目录，已拒绝修改权限：%s", path),
			Cause:   ErrReparsePoint,
		}
	}
	if fileType == unix.S_IFREG && st.Nlink > 1 {
		return &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含多个硬链接，已拒绝修改权限。", path),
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
			return &EnvironmentError{Message: fmt.Sprintf("设置属主为 root 失败 %s：%v", path, err), Cause: err}
		}
	}
	for {
		err = unix.Fchmod(fd, uint32(mode.Perm()))
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("设置权限失败 %s：%v", path, err), Cause: err}
	}
	return nil
}

func (m *UnixACLManager) LockPrivateDir(dir string) error          { return m.chmodChecked(dir, 0o700) }
func (m *UnixACLManager) LockPrivateFile(file string) error        { return m.chmodChecked(file, 0o600) }
func (m *UnixACLManager) LockDataRootDir(dir string) error         { return m.chmodChecked(dir, 0o700) }
func (m *UnixACLManager) GrantServiceDirTraverse(dir string) error { return m.chmodChecked(dir, 0o700) }
func (m *UnixACLManager) GrantServiceRead(file string) error       { return m.chmodChecked(file, 0o600) }
func (m *UnixACLManager) GrantServiceExec(file string) error       { return m.chmodChecked(file, 0o755) }
func (m *UnixACLManager) GrantServiceRWDir(dir string) error       { return m.chmodChecked(dir, 0o700) }
func (m *UnixACLManager) EnsureLogDirAccess(dir string) error      { return m.chmodChecked(dir, 0o700) }
func (m *UnixACLManager) RestrictServiceRWFile(file string) error  { return m.chmodChecked(file, 0o600) }
func (m *UnixACLManager) RestrictRuntimeDir(dir string) error      { return m.chmodChecked(dir, 0o755) }
func (m *UnixACLManager) RestrictRuntimeFile(file string) error    { return m.chmodChecked(file, 0o644) }

func lockPrivateFileFast(acl ACLManager, file string) error {
	if acl == nil {
		acl = NewSystemACLManager()
	}
	return acl.LockPrivateFile(file)
}

func lockServiceReadFast(acl ACLManager, file string) error {
	if acl == nil {
		acl = NewSystemACLManager()
	}
	return acl.GrantServiceRead(file)
}
