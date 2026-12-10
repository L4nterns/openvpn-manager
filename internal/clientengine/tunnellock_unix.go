//go:build linux || darwin

package clientengine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/version"
)

// TunnelLock holds a cross-process non-blocking Unix flock on the tunnel lock file.
type TunnelLock struct {
	once          sync.Once
	fd            int
	path          string
	dev           uint64
	ino           uint64
	cleanupParent bool
}

func resolveUnixTunnelLockPath(tempBaseDir string) string {
	base := strings.TrimSpace(tempBaseDir)
	if base == "" {
		base = defaultSessionTempBaseDir()
	}
	abs, err := filepath.Abs(base)
	if err != nil {
		abs = base
	}
	return filepath.Join(abs, "tunnel.lock")
}

func openUnixTunnelLockFile(tempBaseDir string) (int, int, string, unix.Stat_t, error) {
	var zero unix.Stat_t
	dirFD, rootPath, err := openAnchoredSessionRoot(tempBaseDir, true)
	if err != nil {
		return -1, -1, "", zero, err
	}
	lockPath := filepath.Join(rootPath, "tunnel.lock")
	wantUID := uint32(os.Geteuid())

	var lstat unix.Stat_t
	if err := unix.Fstatat(dirFD, "tunnel.lock", &lstat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if lstat.Mode&unix.S_IFMT != unix.S_IFREG || lstat.Nlink > 1 || lstat.Uid != wantUID {
			_ = unix.Close(dirFD)
			return -1, -1, lockPath, zero, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, lockPath)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		_ = unix.Close(dirFD)
		return -1, -1, lockPath, zero, err
	}

	fd, err := unix.Openat(dirFD, "tunnel.lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		_ = unix.Close(dirFD)
		if errors.Is(err, unix.ELOOP) {
			return -1, -1, lockPath, zero, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, lockPath)
		}
		return -1, -1, lockPath, zero, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		_ = unix.Close(dirFD)
		return -1, -1, lockPath, zero, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink > 1 || st.Uid != wantUID {
		_ = unix.Close(fd)
		_ = unix.Close(dirFD)
		return -1, -1, lockPath, zero, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, lockPath)
	}
	_ = unix.Fchmod(fd, 0o600)
	return dirFD, fd, lockPath, st, nil
}

func readUnixTunnelLockHolderFD(fd int) TunnelLockHolder {
	if _, err := unix.Seek(fd, 0, io.SeekStart); err != nil {
		return TunnelLockHolder{}
	}
	buf := make([]byte, 4096)
	n, err := unix.Read(fd, buf)
	if err != nil || n <= 0 {
		return TunnelLockHolder{}
	}
	return parseTunnelLockHolder(buf[:n])
}

func acquireUnixTunnelLock(tempBaseDir string, holder TunnelLockHolder, writeHolder bool) (*TunnelLock, error) {
	trimmedBase := strings.TrimSpace(tempBaseDir)
	isDefaultBase := trimmedBase == ""
	if !isDefaultBase {
		if abs, err := filepath.Abs(trimmedBase); err == nil {
			isDefaultBase = normalizeUnixAnchoredPath(abs) == normalizeUnixAnchoredPath(defaultSessionTempBaseDir())
		}
	}
	wantUID := uint32(os.Geteuid())
	fallbackLockPath := resolveUnixTunnelLockPath(tempBaseDir)

	for attempt := 0; attempt < 5; attempt++ {
		dirFD, fd, lockPath, _, err := openUnixTunnelLockFile(tempBaseDir)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			if lockPath == "" {
				lockPath = fallbackLockPath
			}
			return nil, fmt.Errorf("打开隧道锁文件失败 (%s): %w", lockPath, err)
		}
		if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
				cur := readUnixTunnelLockHolderFD(fd)
				_ = unix.Close(fd)
				_ = unix.Close(dirFD)
				return nil, &TunnelBusyError{Holder: cur}
			}
			_ = unix.Close(fd)
			_ = unix.Close(dirFD)
			return nil, fmt.Errorf("获取隧道锁失败 (%s): %w", lockPath, err)
		}

		// Verify the locked descriptor and anchored directory are still live (prevents flock+unlink/rmdir races).
		var dirSt, fdSt, pathSt, liveSt unix.Stat_t
		if err := unix.Fstat(dirFD, &dirSt); err != nil || dirSt.Nlink == 0 {
			_ = unix.Flock(fd, unix.LOCK_UN)
			_ = unix.Close(fd)
			_ = unix.Close(dirFD)
			continue
		}
		if err := unix.Fstat(fd, &fdSt); err != nil || fdSt.Nlink == 0 || fdSt.Uid != wantUID {
			_ = unix.Flock(fd, unix.LOCK_UN)
			_ = unix.Close(fd)
			_ = unix.Close(dirFD)
			continue
		}
		if err := unix.Fstatat(dirFD, "tunnel.lock", &pathSt, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
			pathSt.Mode&unix.S_IFMT != unix.S_IFREG ||
			pathSt.Dev != fdSt.Dev ||
			pathSt.Ino != fdSt.Ino ||
			pathSt.Nlink != 1 ||
			pathSt.Uid != wantUID {
			_ = unix.Flock(fd, unix.LOCK_UN)
			_ = unix.Close(fd)
			_ = unix.Close(dirFD)
			continue
		}
		if err := unix.Lstat(lockPath, &liveSt); err != nil ||
			liveSt.Dev != fdSt.Dev ||
			liveSt.Ino != fdSt.Ino ||
			liveSt.Uid != wantUID {
			_ = unix.Flock(fd, unix.LOCK_UN)
			_ = unix.Close(fd)
			_ = unix.Close(dirFD)
			continue
		}
		_ = unix.Close(dirFD)

		if writeHolder {
			if holder.PID <= 0 {
				holder.PID = os.Getpid()
			}
			data := marshalTunnelLockHolder(holder)
			if len(data) > 0 {
				_ = unix.Ftruncate(fd, 0)
				_, _ = unix.Seek(fd, 0, io.SeekStart)
				_, _ = unix.Write(fd, data)
				_ = unix.Fsync(fd)
			}
		}
		return &TunnelLock{
			fd:            fd,
			path:          lockPath,
			dev:           uint64(fdSt.Dev),
			ino:           fdSt.Ino,
			cleanupParent: isDefaultBase,
		}, nil
	}
	return nil, fmt.Errorf("获取隧道锁失败 (%s): 并发释放重试次数耗尽", fallbackLockPath)
}

// AcquireTunnelLock acquires the cross-process non-blocking Unix flock tunnel lock.
func AcquireTunnelLock(tempBaseDir string, holder TunnelLockHolder) (*TunnelLock, error) {
	return acquireUnixTunnelLock(tempBaseDir, holder, true)
}

// Release unlinks the verified lock inode while holding LOCK_EX, releases the flock,
// and prunes empty default run/ or enterprise-vpn-sess-<uid> directories cleanly.
func (l *TunnelLock) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		if l.fd >= 0 {
			if l.path != "" {
				var pathSt unix.Stat_t
				if err := unix.Lstat(l.path, &pathSt); err == nil &&
					pathSt.Mode&unix.S_IFMT == unix.S_IFREG &&
					pathSt.Uid == uint32(os.Geteuid()) &&
					uint64(pathSt.Dev) == l.dev &&
					pathSt.Ino == l.ino {
					_ = os.Remove(l.path)
				}
			}
			_ = unix.Flock(l.fd, unix.LOCK_UN)
			_ = unix.Close(l.fd)
			l.fd = -1
		}
		if l.cleanupParent && l.path != "" {
			cleanupEmptyUnixSessionAncestors(filepath.Dir(l.path))
		}
	})
}

func probeUnixTunnelLockForOwner(tempBaseDir string, expectedUID, expectedGID int) (bool, TunnelLockHolder) {
	dirFD, _, err := openAnchoredSessionRootForOwner(tempBaseDir, expectedUID, expectedGID, false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOENT) {
			return false, TunnelLockHolder{}
		}
		// Fail closed on permission/symlink/unexpected errors so uninstall preserves shared assets.
		return true, TunnelLockHolder{}
	}
	defer unix.Close(dirFD)

	fd, err := unix.Openat(dirFD, "tunnel.lock", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, TunnelLockHolder{}
		}
		return true, TunnelLockHolder{}
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Nlink > 1 ||
		st.Uid != uint32(expectedUID) {
		return true, TunnelLockHolder{}
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return true, readUnixTunnelLockHolderFD(fd)
		}
		return true, TunnelLockHolder{}
	}
	_ = unix.Flock(fd, unix.LOCK_UN)
	return false, TunnelLockHolder{}
}

// ProbeTunnelLock checks non-blockingly whether another process holds the Unix tunnel lock.
// Strictly read-only: never creates directories or lock files on disk.
func ProbeTunnelLock(tempBaseDir string) (bool, TunnelLockHolder) {
	return probeUnixTunnelLockForOwner(tempBaseDir, os.Geteuid(), os.Getegid())
}

func cleanupStaleUnixTunnelLockAt(dirFD int, lockName string, expectedUID uint32) bool {
	var lstat unix.Stat_t
	if err := unix.Fstatat(dirFD, lockName, &lstat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	if lstat.Mode&unix.S_IFMT != unix.S_IFREG || lstat.Nlink != 1 || lstat.Uid != expectedUID {
		return false
	}
	fd, err := unix.Openat(dirFD, lockName, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	var fdSt unix.Stat_t
	if err := unix.Fstat(fd, &fdSt); err != nil ||
		fdSt.Mode&unix.S_IFMT != unix.S_IFREG ||
		fdSt.Nlink != 1 ||
		fdSt.Uid != expectedUID ||
		fdSt.Dev != lstat.Dev ||
		fdSt.Ino != lstat.Ino {
		_ = unix.Close(fd)
		return false
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return false
	}
	removed := false
	var curSt unix.Stat_t
	if err := unix.Fstatat(dirFD, lockName, &curSt, unix.AT_SYMLINK_NOFOLLOW); err == nil &&
		curSt.Mode&unix.S_IFMT == unix.S_IFREG &&
		curSt.Dev == fdSt.Dev &&
		curSt.Ino == fdSt.Ino &&
		curSt.Nlink == 1 &&
		curSt.Uid == expectedUID {
		if unix.Unlinkat(dirFD, lockName, 0) == nil {
			removed = true
		}
	}
	_ = unix.Flock(fd, unix.LOCK_UN)
	_ = unix.Close(fd)
	return removed
}

// CleanupStaleUnixTunnelLock attempts a non-blocking flock on lockPath (without creating it);
// if acquired and inode-verified, unlinks the stale lock file and prunes empty managed parent dirs.
func CleanupStaleUnixTunnelLock(lockPath string) {
	trimmed := strings.TrimSpace(lockPath)
	if trimmed == "" {
		return
	}
	absLock, err := filepath.Abs(trimmed)
	if err != nil {
		return
	}
	absLock = normalizeUnixAnchoredPath(absLock)
	dir := filepath.Dir(absLock)
	baseName := filepath.Base(absLock)
	if baseName == "" || baseName == "." || baseName == ".." {
		return
	}
	uid, gid := os.Geteuid(), os.Getegid()
	dirFD, _, err := openAnchoredSessionRootForOwner(dir, uid, gid, false)
	if err != nil {
		return
	}
	cleanupStaleUnixTunnelLockAt(dirFD, baseName, uint32(uid))
	_ = unix.Close(dirFD)
	cleanupEmptyUnixSessionAncestorsForOwner(dir, uid, gid)
}

func parseLinuxProcCmdlineArgv0(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if idx := bytes.IndexByte(raw, 0); idx >= 0 {
		raw = raw[:idx]
	}
	return strings.TrimSpace(string(raw))
}

func readUnixProcessIdentity(pid int) (string, bool) {
	if pid <= 1 {
		return "", false
	}
	switch runtime.GOOS {
	case "linux":
		if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
			if argv0 := parseLinuxProcCmdlineArgv0(raw); argv0 != "" {
				return argv0, true
			}
		}
		if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
			exe = strings.TrimSpace(strings.TrimSuffix(exe, " (deleted)"))
			if exe != "" {
				return exe, true
			}
		}
		return "", false
	case "darwin":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
		if err != nil {
			return "", false
		}
		comm := strings.TrimSpace(string(out))
		if comm == "" {
			return "", false
		}
		return comm, true
	default:
		return "", false
	}
}

func isEnterpriseVPNClientProcess(identity string) bool {
	cleaned := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(identity), " (deleted)"))
	if cleaned == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(cleaned))
	return strings.Contains(base, strings.ToLower(version.ClientBinaryName))
}

var (
	unixReadProcessIdentityFn = readUnixProcessIdentity
	unixKillFn                = unix.Kill
)

func signalGracefulProcessStop(pid int) error {
	if pid <= 1 || pid == os.Getpid() {
		return nil
	}
	readID := unixReadProcessIdentityFn
	if readID == nil {
		readID = readUnixProcessIdentity
	}
	identity, ok := readID(pid)
	if !ok || !isEnterpriseVPNClientProcess(identity) {
		return fmt.Errorf("拒绝向非 %s 进程 (PID=%d) 发送停止信号", version.ClientBinaryName, pid)
	}
	killFn := unixKillFn
	if killFn == nil {
		killFn = unix.Kill
	}
	return killFn(pid, syscall.SIGTERM)
}
