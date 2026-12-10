//go:build linux || darwin

package clientengine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var (
	unixShortWakeSocketBaseDir = defaultUnixShortWakeSocketBaseDir()
	unixTempPIDAliveFn         = defaultUnixTempPIDAlive
)

func defaultUnixShortWakeSocketBaseDir() string {
	if runtime.GOOS == "darwin" {
		return "/private/tmp"
	}
	return "/tmp"
}

func resolvedUnixShortWakeSocketDir(expectedUID int) string {
	base := strings.TrimSpace(unixShortWakeSocketBaseDir)
	if base == "" {
		base = defaultUnixShortWakeSocketBaseDir()
	}
	return filepath.Join(base, fmt.Sprintf("evpn-u%d", expectedUID))
}

func defaultUnixTempPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	err := unix.Kill(pid, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

func isUnixTempPIDAlive(pid int) bool {
	fn := unixTempPIDAliveFn
	if fn == nil {
		fn = defaultUnixTempPIDAlive
	}
	return fn(pid)
}

func parseManagedUnixTempPID(lowerName, matchedPrefix string) (int, bool) {
	rest := strings.TrimSuffix(strings.TrimPrefix(lowerName, matchedPrefix), ".tmp")
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 {
		return 0, false
	}
	pidStr := rest[:dash]
	for i := 0; i < len(pidStr); i++ {
		if pidStr[i] < '0' || pidStr[i] > '9' {
			return 0, false
		}
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func parseUnixPrefixedDirPID(name, prefix string) (int, bool) {
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	rest := strings.TrimPrefix(name, prefix)
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 || dash >= len(rest)-1 {
		return 0, false
	}
	pidStr := rest[:dash]
	for i := 0; i < len(pidStr); i++ {
		if pidStr[i] < '0' || pidStr[i] > '9' {
			return 0, false
		}
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func parseUnixAuthRedirectDirPID(name string) (int, bool) {
	return parseUnixPrefixedDirPID(name, "enterprisevpn-auth-")
}

func sweepManagedUnixTempFilesAtFD(dirFD int, displayDir string, prefixes []string) {
	if dirFD < 0 || len(prefixes) == 0 {
		return
	}
	names, err := readDirNamesFromFD(dirFD, displayDir)
	if err != nil {
		return
	}
	for _, name := range names {
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".tmp") {
			continue
		}
		matchedPrefix := ""
		for _, prefix := range prefixes {
			if strings.HasPrefix(lower, prefix) {
				matchedPrefix = prefix
				break
			}
		}
		if matchedPrefix == "" {
			continue
		}
		if pid, ok := parseManagedUnixTempPID(lower, matchedPrefix); ok && isUnixTempPIDAlive(pid) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			continue
		}
		_ = unix.Unlinkat(dirFD, name, 0)
	}
}

func sweepManagedUnixTempFilesInDir(dir string, prefixes []string) {
	if strings.TrimSpace(dir) == "" || len(prefixes) == 0 {
		return
	}
	absDir, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil {
		return
	}
	normDir := normalizeUnixAnchoredPath(absDir)
	dirFD, err := unix.Open(normDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(dirFD)
	sweepManagedUnixTempFilesAtFD(dirFD, normDir, prefixes)
}

func sweepManagedUnixTempFilesAnchored(dir string, expectedUID, expectedGID int, leafDisallow fs.FileMode, prefixes []string) {
	if strings.TrimSpace(dir) == "" || len(prefixes) == 0 {
		return
	}
	dirFD, err := OpenAnchoredUnixDir(dir, expectedUID, expectedGID, false, 0o700, leafDisallow)
	if err != nil {
		return
	}
	defer unix.Close(dirFD)
	sweepManagedUnixTempFilesAtFD(dirFD, dir, prefixes)
}

func sweepStaleUnixAuthRedirectDirs(baseDir string, allowedUIDs ...int) {
	trimmed := strings.TrimSpace(baseDir)
	if trimmed == "" || len(allowedUIDs) == 0 {
		return
	}
	absBase, err := filepath.Abs(trimmed)
	if err != nil {
		return
	}
	normBase := normalizeUnixAnchoredPath(absBase)
	baseFD, err := unix.Open(normBase, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(baseFD)

	var baseSt unix.Stat_t
	if err := unix.Fstat(baseFD, &baseSt); err != nil || baseSt.Mode&unix.S_IFMT != unix.S_IFDIR {
		return
	}
	names, err := readDirNamesFromFD(baseFD, normBase)
	if err != nil {
		return
	}
	uidAllowed := func(uid int) bool {
		for _, a := range allowedUIDs {
			if a >= 0 && uid == a {
				return true
			}
		}
		return false
	}
	for _, name := range names {
		if !strings.HasPrefix(name, "enterprisevpn-auth-") {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(baseFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || !uidAllowed(int(st.Uid)) {
			continue
		}
		pid, hasPID := parseUnixAuthRedirectDirPID(name)
		if !hasPID || isUnixTempPIDAlive(pid) {
			continue
		}
		childFD, oerr := unix.Openat(baseFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil {
			continue
		}
		var openSt unix.Stat_t
		if ferr := unix.Fstat(childFD, &openSt); ferr != nil ||
			openSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
			openSt.Dev != st.Dev || openSt.Ino != st.Ino {
			_ = unix.Close(childFD)
			continue
		}
		var launchSt unix.Stat_t
		if ferr := unix.Fstatat(childFD, "launch.html", &launchSt, unix.AT_SYMLINK_NOFOLLOW); ferr == nil &&
			launchSt.Mode&unix.S_IFMT == unix.S_IFREG {
			_ = unix.Unlinkat(childFD, "launch.html", 0)
		}
		_ = unix.Close(childFD)
		_ = unix.Unlinkat(baseFD, name, unix.AT_REMOVEDIR)
	}
}

func isBrandVaultParentDir(dir string, expectedUID int) bool {
	base := filepath.Base(filepath.Clean(strings.TrimSpace(dir)))
	if strings.EqualFold(base, "enterprise-vpn") || strings.EqualFold(base, "EnterpriseVPN") {
		return true
	}
	if expectedUID >= 0 && base == fmt.Sprintf("enterprise-vpn-uid-%d", expectedUID) {
		return true
	}
	return false
}

// RemoveDirIfEmptyUnixAnchored removes dir only if it is an empty real directory (not a symlink)
// anchored from "/" via OpenAnchoredUnixDir.
func RemoveDirIfEmptyUnixAnchored(dir string, expectedUID, expectedGID int) bool {
	absDir, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil || absDir == "/" {
		return false
	}
	absDir = normalizeUnixAnchoredPath(absDir)
	parentDir := filepath.Dir(absDir)
	baseName := filepath.Base(absDir)
	parentMask := os.FileMode(0o002)
	if parentDir == "/tmp" || parentDir == "/private/tmp" {
		parentMask = 0
	}
	parentFD, err := OpenAnchoredUnixDir(parentDir, expectedUID, expectedGID, false, 0o755, parentMask)
	if err != nil {
		return false
	}
	defer unix.Close(parentFD)
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, baseName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	if int(st.Uid) != expectedUID && int(st.Uid) != 0 {
		return false
	}
	return unix.Unlinkat(parentFD, baseName, unix.AT_REMOVEDIR) == nil
}

func cleanupUnixShortWakeSocketAt(shortTmpDir, key string, expectedUID, expectedGID int) {
	if strings.TrimSpace(shortTmpDir) == "" || strings.TrimSpace(key) == "" {
		return
	}
	tmpFD, err := OpenAnchoredUnixDir(shortTmpDir, expectedUID, expectedGID, false, 0o700, 0o077)
	if err != nil {
		return
	}
	shortKey := key
	if len(shortKey) > 16 {
		shortKey = shortKey[:16]
	}
	shortSockName := "w-" + shortKey + ".sock"
	var sockSt unix.Stat_t
	if fErr := unix.Fstatat(tmpFD, shortSockName, &sockSt, unix.AT_SYMLINK_NOFOLLOW); fErr == nil &&
		sockSt.Mode&unix.S_IFMT == unix.S_IFSOCK {
		_ = unix.Unlinkat(tmpFD, shortSockName, 0)
	}
	_ = unix.Close(tmpFD)
	RemoveDirIfEmptyUnixAnchored(shortTmpDir, expectedUID, expectedGID)
}

func unlinkOrphanSocketAt(dirFD int, sockName string) {
	if dirFD < 0 || strings.TrimSpace(sockName) == "" {
		return
	}
	var sockSt unix.Stat_t
	if err := unix.Fstatat(dirFD, sockName, &sockSt, unix.AT_SYMLINK_NOFOLLOW); err == nil &&
		sockSt.Mode&unix.S_IFMT == unix.S_IFSOCK {
		_ = unix.Unlinkat(dirFD, sockName, 0)
	}
}

// CleanupUnlockedInstanceLockUnix removes instance-<key>.lock (and matching stale socket,
// including orphaned sockets when the lock file is already absent) inside vaultDir only when
// no active GUI process holds an flock on it.
func CleanupUnlockedInstanceLockUnix(vaultDir, key string, expectedUID, expectedGID int) {
	shortTmpDir := resolvedUnixShortWakeSocketDir(expectedUID)
	cleanupUnlockedInstanceLockUnixWithShortTmp(vaultDir, shortTmpDir, key, expectedUID, expectedGID)
}

func cleanupUnlockedInstanceLockUnixWithShortTmp(vaultDir, shortTmpDir, key string, expectedUID, expectedGID int) {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(key) == "" {
		return
	}
	dirFD, err := OpenAnchoredUnixDir(vaultDir, expectedUID, expectedGID, false, 0o700, 0o077)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && shortTmpDir != "" {
			cleanupUnixShortWakeSocketAt(shortTmpDir, key, expectedUID, expectedGID)
		}
		return
	}
	defer unix.Close(dirFD)

	lockName := "instance-" + key + ".lock"
	sockName := "instance-" + key + ".sock"

	var lstat unix.Stat_t
	if err := unix.Fstatat(dirFD, lockName, &lstat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			// Lock file is already absent: no live instance holds it, so safely remove
			// any orphaned wake sockets and prune empty short-socket container dir.
			unlinkOrphanSocketAt(dirFD, sockName)
			if shortTmpDir != "" {
				cleanupUnixShortWakeSocketAt(shortTmpDir, key, expectedUID, expectedGID)
			}
		}
		return
	}
	if lstat.Mode&unix.S_IFMT != unix.S_IFREG {
		return
	}

	fd, err := unix.Openat(dirFD, lockName, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			var checkSt unix.Stat_t
			if errors.Is(unix.Fstatat(dirFD, lockName, &checkSt, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT) {
				unlinkOrphanSocketAt(dirFD, sockName)
				if shortTmpDir != "" {
					cleanupUnixShortWakeSocketAt(shortTmpDir, key, expectedUID, expectedGID)
				}
			}
		}
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev != lstat.Dev || st.Ino != lstat.Ino {
		_ = unix.Close(fd)
		return
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return
		}
		return
	}

	var curSt unix.Stat_t
	if err := unix.Fstatat(dirFD, lockName, &curSt, unix.AT_SYMLINK_NOFOLLOW); err == nil &&
		curSt.Mode&unix.S_IFMT == unix.S_IFREG && curSt.Dev == st.Dev && curSt.Ino == st.Ino {
		unlinkOrphanSocketAt(dirFD, sockName)
		if shortTmpDir != "" {
			cleanupUnixShortWakeSocketAt(shortTmpDir, key, expectedUID, expectedGID)
		}
		_ = unix.Unlinkat(dirFD, lockName, 0)
	}

	_ = unix.Flock(fd, unix.LOCK_UN)
	_ = unix.Close(fd)
}

// CleanupEmptyVaultDirsOnlyUnix removes vaultDir and its brand parent directory if empty.
func CleanupEmptyVaultDirsOnlyUnix(vaultDir string) {
	if strings.TrimSpace(vaultDir) == "" {
		return
	}
	owner := DesktopOwnerForPath(vaultDir)
	expUID, expGID := os.Geteuid(), os.Getegid()
	if owner != nil {
		expUID, expGID = owner.UID, owner.GID
	}
	_ = RunAsDesktopUserFS(owner, func() error {
		RemoveDirIfEmptyUnixAnchored(vaultDir, expUID, expGID)
		parent := filepath.Dir(filepath.Clean(vaultDir))
		if isBrandVaultParentDir(parent, expUID) {
			RemoveDirIfEmptyUnixAnchored(parent, expUID, expGID)
		}
		return nil
	})
}

// CleanupEmptyVaultDirsUnix sweeps dead-PID .vault-*.tmp files, removes any unlocked instance
// lock and orphaned wake socket for profile inside vaultDir, then removes vaultDir and its
// brand parent directory (including /tmp/enterprise-vpn-uid-<uid> fallback parent) if empty.
func CleanupEmptyVaultDirsUnix(vaultDir string, profile LoadedProfile) {
	if strings.TrimSpace(vaultDir) == "" {
		return
	}
	owner := DesktopOwnerForPath(vaultDir)
	expUID, expGID := os.Geteuid(), os.Getegid()
	if owner != nil {
		expUID, expGID = owner.UID, owner.GID
	}
	key := "unbound"
	if profile.Bound && strings.TrimSpace(profile.ProfileHash) != "" {
		key = strings.TrimSpace(profile.ProfileHash)
	}
	_ = RunAsDesktopUserFS(owner, func() error {
		sweepManagedUnixTempFilesAnchored(vaultDir, expUID, expGID, 0o077, []string{".vault-"})
		CleanupUnlockedInstanceLockUnix(vaultDir, key, expUID, expGID)
		RemoveDirIfEmptyUnixAnchored(vaultDir, expUID, expGID)
		parent := filepath.Dir(filepath.Clean(vaultDir))
		if isBrandVaultParentDir(parent, expUID) {
			RemoveDirIfEmptyUnixAnchored(parent, expUID, expGID)
		}
		RemoveDirIfEmptyUnixAnchored(resolvedUnixShortWakeSocketDir(expUID), expUID, expGID)
		if runtime.GOOS == "darwin" {
			RemoveDirIfEmptyUnixAnchored(filepath.Join("/private/tmp", fmt.Sprintf("enterprise-vpn-uid-%d", expUID)), expUID, expGID)
		} else {
			RemoveDirIfEmptyUnixAnchored(filepath.Join("/tmp", fmt.Sprintf("enterprise-vpn-uid-%d", expUID)), expUID, expGID)
		}
		return nil
	})
}
