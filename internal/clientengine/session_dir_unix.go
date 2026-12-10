//go:build linux || darwin

package clientengine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	sessionPIDFileName      = "session.pid"
	staleSessionGracePeriod = time.Minute
	linuxRootSessionRunDir  = "/var/lib/enterprise-vpn/run"
	darwinRootSessionRunDir = "/Library/Application Support/EnterpriseVPN/run"
)

func unixUserSessionTempBaseDir(uid int) string {
	return filepath.Join("/tmp", fmt.Sprintf("enterprise-vpn-sess-%d", uid))
}

func defaultSessionTempBaseDirForUID(uid int) string {
	if uid == 0 {
		if runtime.GOOS == "darwin" {
			return darwinRootSessionRunDir
		}
		return linuxRootSessionRunDir
	}
	return unixUserSessionTempBaseDir(uid)
}

func defaultSessionTempBaseDir() string {
	return defaultSessionTempBaseDirForUID(os.Geteuid())
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func openAnchoredSessionRootForOwner(baseDir string, uid, gid int, createMissing bool) (int, string, error) {
	rootDir := strings.TrimSpace(baseDir)
	usingDefault := rootDir == ""
	if usingDefault {
		rootDir = defaultSessionTempBaseDirForUID(uid)
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return -1, "", err
	}
	absRoot = normalizeUnixAnchoredPath(absRoot)
	defaultAbs := normalizeUnixAnchoredPath(defaultSessionTempBaseDirForUID(uid))
	isDefaultRoot := usingDefault || absRoot == defaultAbs

	if createMissing && isDefaultRoot && uid == 0 {
		parentDir := filepath.Dir(absRoot)
		parentFD, pErr := OpenAnchoredUnixDir(parentDir, 0, 0, true, 0o755, 0o022)
		if pErr != nil {
			if errors.Is(pErr, ErrVaultUnsafePath) {
				return -1, "", fmt.Errorf("%w: %v", ErrUnsafeRuntimePath, pErr)
			}
			return -1, "", pErr
		}
		_ = unix.Close(parentFD)
	}

	leafDisallow := fs.FileMode(0o077)
	if !isDefaultRoot {
		leafDisallow = 0o022
	}
	fd, err := OpenAnchoredUnixDir(absRoot, uid, gid, createMissing, 0o700, leafDisallow)
	if err != nil {
		if errors.Is(err, ErrVaultUnsafePath) {
			return -1, "", fmt.Errorf("%w: %v", ErrUnsafeRuntimePath, err)
		}
		return -1, "", err
	}
	if isDefaultRoot {
		var st unix.Stat_t
		if fErr := unix.Fstat(fd, &st); fErr != nil || st.Uid != uint32(uid) {
			_ = unix.Close(fd)
			return -1, "", fmt.Errorf("%w: 会话运行目录属主不匹配 %s", ErrUnsafeRuntimePath, absRoot)
		}
	}
	return fd, absRoot, nil
}

func openAnchoredSessionRoot(baseDir string, createMissing bool) (int, string, error) {
	return openAnchoredSessionRootForOwner(baseDir, os.Geteuid(), os.Getegid(), createMissing)
}

func readDirNamesFromFD(dirFD int, displayPath string) ([]string, error) {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dupFD), displayPath)
	names, readErr := f.Readdirnames(-1)
	_ = f.Close()
	return names, readErr
}

func safeRemoveSessionDirAt(parentFD int, name, displayPath string) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return
	}
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return
	}
	childFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	names, readErr := readDirNamesFromFD(childFD, displayPath)
	if readErr != nil {
		_ = unix.Close(childFD)
		return
	}
	for _, entry := range names {
		var cst unix.Stat_t
		if err := unix.Fstatat(childFD, entry, &cst, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			_ = unix.Close(childFD)
			return
		}
		ftype := cst.Mode & unix.S_IFMT
		if ftype == unix.S_IFLNK {
			_ = unix.Close(childFD)
			return
		}
		if ftype == unix.S_IFDIR {
			continue
		}
		_ = unix.Unlinkat(childFD, entry, 0)
	}
	_ = unix.Close(childFD)
	_ = unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
}

func cleanupEmptyUnixSessionAncestorsForOwner(rootPath string, expectedUID, expectedGID int) {
	cleaned := filepath.Clean(strings.TrimSpace(rootPath))
	if cleaned == "" || cleaned == "/" {
		return
	}
	base := filepath.Base(cleaned)
	if base != "run" && !strings.HasPrefix(base, "enterprise-vpn-sess-") {
		return
	}
	if !RemoveDirIfEmptyUnixAnchored(cleaned, expectedUID, expectedGID) {
		return
	}
	if base == "run" {
		parent := filepath.Dir(cleaned)
		pbase := filepath.Base(parent)
		if pbase == "enterprise-vpn" || pbase == "EnterpriseVPN" {
			RemoveDirIfEmptyUnixAnchored(parent, expectedUID, expectedGID)
		}
	}
}

func cleanupEmptyUnixSessionAncestors(rootPath string) {
	cleanupEmptyUnixSessionAncestorsForOwner(rootPath, os.Geteuid(), os.Getegid())
}

func safeRemoveFlatSessionDir(dir string) {
	absDir, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil || absDir == "/" {
		return
	}
	absDir = normalizeUnixAnchoredPath(absDir)
	parentDir := filepath.Dir(absDir)
	baseName := filepath.Base(absDir)
	parentFD, err := OpenAnchoredUnixDir(parentDir, os.Geteuid(), os.Getegid(), false, 0o700, 0o022)
	if err != nil {
		return
	}
	safeRemoveSessionDirAt(parentFD, baseName, absDir)
	_ = unix.Close(parentFD)
	cleanupEmptyUnixSessionAncestors(parentDir)
}

func readSessionPIDAt(sessFD int) (int, bool) {
	fd, err := unix.Openat(sessFD, sessionPIDFileName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, false
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return 0, false
	}
	f := os.NewFile(uintptr(fd), sessionPIDFileName)
	raw, rerr := io.ReadAll(io.LimitReader(f, 64))
	_ = f.Close()
	if rerr != nil {
		return 0, false
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if convErr != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func statModTimeFromFD(dirFD int, displayPath string) (time.Time, bool) {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return time.Time{}, false
	}
	f := os.NewFile(uintptr(dupFD), displayPath)
	info, serr := f.Stat()
	_ = f.Close()
	if serr != nil {
		return time.Time{}, false
	}
	return info.ModTime(), true
}

// CleanupStaleSessionDirs safely removes leftover ovpn-sess-* directories from dead processes
// strictly via dirfd-anchored syscalls (openat/fstatat/unlinkat) with zero Lstat->Remove TOCTOU,
// removes any stale unlocked tunnel.lock, and prunes an empty managed session root directory
// and brand parent when applicable.
func CleanupStaleSessionDirs(baseDir string) {
	cleanupStaleSessionDirs(baseDir, true)
}

// CleanupStaleSessionDirsForUninstall removes leftover ovpn-sess-* directories from dead
// processes as well as PID-less ovpn-sess-* directories immediately (without waiting for the
// 60-second grace period) when no live tunnel lock holder is active, then removes any stale
// unlocked tunnel.lock and prunes empty managed ancestors. If a live tunnel lock is detected,
// it safely falls back to the grace-period sweep.
func CleanupStaleSessionDirsForUninstall(baseDir string) {
	forcePIDLess := true
	if busy, _ := ProbeTunnelLock(baseDir); busy {
		forcePIDLess = false
	}
	cleanupStaleSessionDirsForOwner(baseDir, os.Geteuid(), os.Getegid(), true, forcePIDLess)
}

func cleanupStaleSessionDirs(baseDir string, pruneEmptyRoot bool) {
	cleanupStaleSessionDirsForOwner(baseDir, os.Geteuid(), os.Getegid(), pruneEmptyRoot, false)
}

func cleanupStaleSessionDirsForOwner(baseDir string, expectedUID, expectedGID int, pruneEmptyRoot bool, forcePIDLess bool) {
	trimmedBase := strings.TrimSpace(baseDir)
	rootFD, rootPath, err := openAnchoredSessionRootForOwner(trimmedBase, expectedUID, expectedGID, false)
	if err != nil {
		return
	}

	names, err := readDirNamesFromFD(rootFD, rootPath)
	if err != nil {
		_ = unix.Close(rootFD)
		return
	}
	wantUID := uint32(expectedUID)
	for _, name := range names {
		if !strings.HasPrefix(name, "ovpn-sess-") {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(rootFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != wantUID {
			continue
		}
		sessFD, oerr := unix.Openat(rootFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil {
			continue
		}
		pid, hasPID := readSessionPIDAt(sessFD)
		modTime, hasModTime := statModTimeFromFD(sessFD, filepath.Join(rootPath, name))
		_ = unix.Close(sessFD)
		if hasPID {
			if isProcessAlive(pid) {
				continue
			}
			safeRemoveSessionDirAt(rootFD, name, filepath.Join(rootPath, name))
			continue
		}
		if forcePIDLess || (hasModTime && time.Since(modTime) >= staleSessionGracePeriod) {
			safeRemoveSessionDirAt(rootFD, name, filepath.Join(rootPath, name))
		}
	}
	if pruneEmptyRoot {
		cleanupStaleUnixTunnelLockAt(rootFD, "tunnel.lock", wantUID)
	}
	_ = unix.Close(rootFD)
	if pruneEmptyRoot {
		cleanupEmptyUnixSessionAncestorsForOwner(rootPath, expectedUID, expectedGID)
	}
}

// CleanupDesktopUserSessionDir safely cleans stale session dirs, unlocked tunnel.lock,
// and prunes the empty /tmp/enterprise-vpn-sess-<owner.UID> directory for the originating
// desktop user during elevated cleanup, skipping completely when that user's tunnel.lock is active.
func CleanupDesktopUserSessionDir(owner *DesktopVaultOwner, baseDir string) {
	if owner == nil || owner.UID <= 0 {
		return
	}
	dir := strings.TrimSpace(baseDir)
	if dir == "" {
		dir = unixUserSessionTempBaseDir(owner.UID)
	}
	_ = RunAsDesktopUserFS(owner, func() error {
		if busy, _ := probeUnixTunnelLockForOwner(dir, owner.UID, owner.GID); busy {
			return nil
		}
		cleanupStaleSessionDirsForOwner(dir, owner.UID, owner.GID, true, true)
		return nil
	})
}

func writeSessionSecretFileAt(sessFD int, fileName, displayPath string, data []byte) error {
	if fileName == "" || fileName == "." || fileName == ".." || strings.ContainsRune(fileName, '/') {
		return fmt.Errorf("%w: 非法会话文件名 %q", ErrUnsafeRuntimePath, fileName)
	}
	fd, err := unix.Openat(sessFD, fileName, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(sessFD, fileName, 0)
		return err
	}
	f := os.NewFile(uintptr(fd), displayPath)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = unix.Unlinkat(sessFD, fileName, 0)
		return err
	}
	if err := f.Close(); err != nil {
		_ = unix.Unlinkat(sessFD, fileName, 0)
		return err
	}
	return nil
}

func prepareSessionDir(_ context.Context, baseDir string) (string, error) {
	rootFD, rootPath, err := openAnchoredSessionRoot(baseDir, true)
	if err != nil {
		return "", fmt.Errorf("准备安全会话运行目录失败: %w", err)
	}
	defer unix.Close(rootFD)

	cleanupStaleSessionDirs(rootPath, false)

	var sessName string
	var sessFD int = -1
	for attempt := 0; attempt < 16; attempt++ {
		var rnd [8]byte
		if _, rerr := rand.Read(rnd[:]); rerr != nil {
			return "", fmt.Errorf("生成随机运行目录名失败: %w", rerr)
		}
		cand := "ovpn-sess-" + hex.EncodeToString(rnd[:])
		if mkErr := unix.Mkdirat(rootFD, cand, 0o700); mkErr != nil {
			if errors.Is(mkErr, unix.EEXIST) {
				continue
			}
			return "", fmt.Errorf("创建临时运行目录失败: %w", mkErr)
		}
		fd, oerr := unix.Openat(rootFD, cand, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil {
			_ = unix.Unlinkat(rootFD, cand, unix.AT_REMOVEDIR)
			return "", fmt.Errorf("%w: %v", ErrUnsafeRuntimePath, oerr)
		}
		if cerr := unix.Fchmod(fd, 0o700); cerr != nil {
			_ = unix.Close(fd)
			safeRemoveSessionDirAt(rootFD, cand, filepath.Join(rootPath, cand))
			return "", cerr
		}
		sessName = cand
		sessFD = fd
		break
	}
	if sessFD < 0 {
		return "", errors.New("创建唯一临时运行目录失败")
	}
	defer unix.Close(sessFD)

	sessDir := filepath.Join(rootPath, sessName)
	_ = writeSessionSecretFileAt(sessFD, sessionPIDFileName, filepath.Join(sessDir, sessionPIDFileName), []byte(strconv.Itoa(os.Getpid())+"\n"))
	return sessDir, nil
}

func writeSessionSecretFile(sessDir, fileName string, data []byte) (string, error) {
	absSessDir, err := filepath.Abs(strings.TrimSpace(sessDir))
	if err != nil {
		return "", err
	}
	absSessDir = normalizeUnixAnchoredPath(absSessDir)
	sessFD, err := OpenAnchoredUnixDir(absSessDir, os.Geteuid(), os.Getegid(), false, 0o700, 0o077)
	if err != nil {
		if errors.Is(err, ErrVaultUnsafePath) {
			return "", fmt.Errorf("%w: %v", ErrUnsafeRuntimePath, err)
		}
		return "", err
	}
	defer unix.Close(sessFD)

	dst := filepath.Join(absSessDir, fileName)
	if err := writeSessionSecretFileAt(sessFD, fileName, dst, data); err != nil {
		return "", err
	}
	return dst, nil
}
