//go:build linux || darwin

package infra

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func expectedTrustedSystemRootSymlinkTarget(goos, cleanPath string) (string, bool) {
	switch goos {
	case "darwin":
		switch cleanPath {
		case "/var":
			return "private/var", true
		case "/tmp":
			return "private/tmp", true
		case "/etc":
			return "private/etc", true
		}
	case "linux":
		switch cleanPath {
		case "/bin":
			return "usr/bin", true
		case "/sbin":
			return "usr/sbin", true
		case "/lib":
			return "usr/lib", true
		case "/lib64":
			return "usr/lib64", true
		case "/lib32":
			return "usr/lib32", true
		case "/var/run":
			return "run", true
		case "/var/lock":
			return "run/lock", true
		}
	}
	return "", false
}

func trustedSystemRootSymlinkTargetMatches(cleanPath, expectedTarget, rawTarget string) bool {
	cleanTarget := strings.TrimRight(rawTarget, "/")
	if cleanTarget == expectedTarget || cleanTarget == "/"+expectedTarget {
		return true
	}
	// On Linux, /var/run -> ../run and /var/lock -> ../run/lock are standard relative targets.
	if filepath.Dir(cleanPath) != "/" && cleanTarget == "../"+expectedTarget {
		return true
	}
	return false
}

func isTrustedSystemRootSymlink(path string, info os.FileInfo) bool {
	clean := filepath.Clean(path)
	expectedTarget, ok := expectedTrustedSystemRootSymlinkTarget(runtime.GOOS, clean)
	if !ok {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil || st.Uid != 0 {
		return false
	}
	target, err := os.Readlink(clean)
	if err != nil {
		return false
	}
	return trustedSystemRootSymlinkTargetMatches(clean, expectedTarget, target)
}

func IsReparsePoint(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return false, nil
	}
	if isTrustedSystemRootSymlink(path, info) {
		return false, nil
	}
	return true, nil
}

func atomicReplaceFile(tmpPath, dstPath string) error {
	return os.Rename(tmpPath, dstPath)
}

func ensureManagedServerDirPlatform(dir string) (string, error) {
	abs, err := EnsureSafeDir(dir)
	if err != nil {
		return "", err
	}
	if err := verifyManagedServerDirOwnership(abs); err != nil {
		return "", err
	}
	return abs, nil
}

// verifyManagedServerDirOwnership enforces root ownership and safe permissions on Unix managed server directories without
// touching generic export/temp directories (such as /tmp). It opens abs with O_NOFOLLOW|O_DIRECTORY,
// inspects ownership via Fstat, refuses sticky shared directories (e.g., /tmp 1777) and non-root
// owners, and tightens group/world write bits on the pinned fd via Fchmod.
func verifyManagedServerDirOwnership(abs string) error {
	return verifyManagedServerDirOwnershipForEUID(abs, os.Geteuid())
}

// verifyUnixRootAncestorChainForEUID verifies every ancestor directory above abs (up to '/')
// is root-owned, non-symlink (except trusted macOS system root symlinks), and cannot allow
// non-root users to rename/replace child entries (no non-sticky group/world write bits).
// It is strictly read-only and never chmods any ancestor directory.
func verifyUnixRootAncestorChainForEUID(abs string, euid int) error {
	if euid != 0 {
		return nil
	}
	cur := filepath.Dir(filepath.Clean(abs))
	for cur != "" && cur != "/" && cur != "." {
		info, err := os.Lstat(cur)
		if err != nil {
			return &EnvironmentError{
				Message: fmt.Sprintf("检查受管路径父目录 %s 失败：%v", cur, err),
				Cause:   err,
			}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !isTrustedSystemRootSymlink(cur, info) {
				return &EnvironmentError{
					Message: fmt.Sprintf("检测到不安全的符号链接父目录：%s", cur),
					Cause:   ErrReparsePoint,
				}
			}
			realInfo, rerr := os.Stat(cur)
			if rerr != nil {
				return &EnvironmentError{
					Message: fmt.Sprintf("检查系统父目录 %s 失败：%v", cur, rerr),
					Cause:   rerr,
				}
			}
			info = realInfo
		}
		if !info.IsDir() {
			return &EnvironmentError{
				Message: fmt.Sprintf("父路径不是常规目录：%s", cur),
				Cause:   ErrReparsePoint,
			}
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st == nil {
			return &EnvironmentError{
				Message: fmt.Sprintf("无法读取父目录 %s 的 Unix 所有权元数据，已拒绝以 root 权限访问。", cur),
				Cause:   ErrPermissionDenied,
			}
		}
		if st.Uid != 0 {
			return &EnvironmentError{
				Message: fmt.Sprintf("检测到非 root 所有的父目录 %s（uid=%d），拒绝以 root 权限访问受管路径。", cur, st.Uid),
				Cause:   ErrPermissionDenied,
			}
		}
		mode := uint32(st.Mode)
		if (mode&0o022) != 0 && (mode&syscall.S_ISVTX) == 0 {
			return &EnvironmentError{
				Message: fmt.Sprintf("检测到存在组或全局写权限的父目录 %s（mode=%#o），拒绝以 root 权限访问受管路径。", cur, mode&0o7777),
				Cause:   ErrPermissionDenied,
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func verifyManagedServerDirOwnershipForEUID(abs string, euid int) error {
	if euid != 0 {
		return nil
	}
	if err := verifyUnixRootAncestorChainForEUID(abs, euid); err != nil {
		return err
	}
	fd, err := syscall.Open(abs, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return &EnvironmentError{
			Message: fmt.Sprintf("安全打开受管目录 %s 失败：%v", abs, err),
			Cause:   err,
		}
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return &EnvironmentError{
			Message: fmt.Sprintf("读取受管目录 %s 元数据失败：%v", abs, err),
			Cause:   err,
		}
	}
	if st.Uid != 0 {
		return &EnvironmentError{
			Message: fmt.Sprintf("检测到非 root 所有的受管目录 %s（uid=%d），拒绝以 root 权限读取或写入配置。", abs, st.Uid),
			Cause:   ErrPermissionDenied,
		}
	}
	mode := uint32(st.Mode)
	if mode&syscall.S_ISVTX != 0 {
		return &EnvironmentError{
			Message: fmt.Sprintf("检测到共享粘滞位目录 %s（mode=%#o），拒绝将其作为受管服务端目录或修改其权限。", abs, mode&0o7777),
			Cause:   ErrPermissionDenied,
		}
	}
	perm := mode & 0o777
	if perm&0o022 != 0 {
		if err := syscall.Fchmod(fd, perm&^0o022); err != nil {
			return &EnvironmentError{
				Message: fmt.Sprintf("受管目录 %s 存在组或全局写权限且收紧失败：%v", abs, err),
				Cause:   err,
			}
		}
	}
	return nil
}

// verifyUnixRootPathSafety checks that path exists with the expected file/directory type,
// contains no symlinks along its chain, and when running as root (euid==0) is owned by uid 0,
// has no group/world write bits (mode & 0o022 == 0), and (for files) has Nlink <= 1.
func verifyUnixRootPathSafety(path string, expectDir bool) error {
	return verifyUnixRootPathSafetyForEUID(path, expectDir, os.Geteuid())
}

func verifyUnixRootPathSafetyForEUID(path string, expectDir bool, euid int) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return &EnvironmentError{Message: "服务端受控路径不能为空。", Cause: ErrPermissionDenied}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	if err := CheckNotReparsePoint(abs); err != nil {
		return err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return err
	}
	if expectDir {
		if !info.IsDir() {
			return &EnvironmentError{
				Message: fmt.Sprintf("路径 %s 不是常规目录，已拒绝访问。", abs),
				Cause:   ErrReparsePoint,
			}
		}
	} else {
		if !info.Mode().IsRegular() {
			return &EnvironmentError{
				Message: fmt.Sprintf("路径 %s 不是常规文件，已拒绝访问。", abs),
				Cause:   ErrReparsePoint,
			}
		}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		if euid == 0 {
			return &EnvironmentError{
				Message: fmt.Sprintf("无法读取路径 %s 的 Unix 所有权元数据，已拒绝以 root 权限访问。", abs),
				Cause:   ErrPermissionDenied,
			}
		}
		return nil
	}
	if !expectDir && st.Nlink > 1 {
		return &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含多个硬链接，已拒绝访问。", abs),
			Cause:   ErrReparsePoint,
		}
	}
	if euid != 0 {
		return nil
	}
	if err := verifyUnixRootAncestorChainForEUID(abs, euid); err != nil {
		return err
	}
	if st.Uid != 0 {
		return &EnvironmentError{
			Message: fmt.Sprintf("检测到非 root 所有的路径 %s（uid=%d），拒绝以 root 权限读取或执行。", abs, st.Uid),
			Cause:   ErrPermissionDenied,
		}
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 存在组或全局写权限（mode=%#o），拒绝以 root 权限读取或执行。", abs, perm),
			Cause:   ErrPermissionDenied,
		}
	}
	return nil
}

func verifyManagedMarkerOwnership(markerPath string, info os.FileInfo) bool {
	return verifyManagedMarkerOwnershipForEUID(markerPath, info, os.Geteuid())
}

func verifyManagedMarkerOwnershipForEUID(markerPath string, info os.FileInfo, euid int) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil || st.Nlink > 1 {
		return false
	}
	if euid != 0 {
		return true
	}
	if st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		return false
	}
	parentInfo, err := os.Lstat(filepath.Dir(markerPath))
	if err != nil || !parentInfo.IsDir() {
		return false
	}
	pSt, ok := parentInfo.Sys().(*syscall.Stat_t)
	if !ok || pSt == nil || pSt.Uid != 0 || parentInfo.Mode().Perm()&0o022 != 0 {
		return false
	}
	return true
}

func isPathUnderBaseUnix(normPath, base string) bool {
	trimmed := strings.TrimSpace(base)
	if trimmed == "" || trimmed == "/" {
		return false
	}
	baseAbs, err := filepath.Abs(trimmed)
	if err != nil {
		return false
	}
	baseNorm := filepath.Clean(baseAbs)
	if baseNorm == "/" {
		return false
	}
	return normPath == baseNorm || strings.HasPrefix(normPath, baseNorm+string(filepath.Separator))
}

func IsUnderUserProfile(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	norm := filepath.Clean(abs)

	// Always block standard user home and temporary/runtime directories,
	// including when invoked via sudo or osascript (where HOME may be reset to root).
	var bases []string
	if runtime.GOOS == "darwin" {
		bases = []string{
			"/Users",
			"/tmp",
			"/private/tmp",
			"/var/tmp",
			"/private/var/tmp",
			"/var/folders",
			"/private/var/folders",
		}
		if consoleInfo, cerr := os.Stat("/dev/console"); cerr == nil {
			if st, ok := consoleInfo.Sys().(*syscall.Stat_t); ok && st != nil && st.Uid > 0 {
				if u, uerr := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10)); uerr == nil && u != nil &&
					u.HomeDir != "" && u.HomeDir != "/" && u.HomeDir != "/var/root" {
					bases = append(bases, u.HomeDir)
				}
			}
		}
	} else {
		bases = []string{"/home", "/tmp", "/var/tmp", "/run/user", "/dev/shm"}
	}

	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" && home != "/" && home != "/root" && home != "/var/root" {
		bases = append(bases, home)
	}
	for _, envKey := range []string{"TMPDIR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"} {
		if val := strings.TrimSpace(os.Getenv(envKey)); val != "" && val != "/" {
			bases = append(bases, val)
		}
	}
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		if u, err := user.Lookup(sudoUser); err == nil && u != nil && u.HomeDir != "" && u.HomeDir != "/" && u.HomeDir != "/root" && u.HomeDir != "/var/root" {
			bases = append(bases, u.HomeDir)
		}
	}

	for _, base := range bases {
		if isPathUnderBaseUnix(norm, base) {
			return true
		}
	}
	return false
}

// isSingleLinkRegularFile verifies via Lstat that path is a regular non-symlink file with Nlink <= 1.
func isSingleLinkRegularFile(path string) (os.FileInfo, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil || st.Nlink > 1 {
		return nil, false
	}
	return info, true
}
