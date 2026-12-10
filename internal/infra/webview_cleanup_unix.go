//go:build linux || darwin

package infra

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var (
	unixProcessAliveFn       = defaultUnixProcessAlive
	unixGetEUIDFn            = os.Geteuid
	unixLookupUserByIDFn     = user.LookupId
	unixUserHomeDirFn        = os.UserHomeDir
	unixServerBinTmpGraceDur = 2 * time.Minute
)

func allowedUnixTempBrowserUIDs() map[uint32]struct{} {
	euidFn := unixGetEUIDFn
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	euid := euidFn()
	allowed := map[uint32]struct{}{}
	if euid >= 0 {
		allowed[uint32(euid)] = struct{}{}
	}
	if euid == 0 {
		for _, envKey := range []string{"SUDO_UID", "PKEXEC_UID"} {
			raw := strings.TrimSpace(os.Getenv(envKey))
			if raw == "" {
				continue
			}
			uid, err := strconv.ParseUint(raw, 10, 32)
			if err == nil && uid > 0 {
				allowed[uint32(uid)] = struct{}{}
			}
		}
	}
	return allowed
}

func defaultUnixProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	err := unix.Kill(pid, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

func parseUnixPrefixPID(name, prefix string) (int, bool) {
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	rest := strings.TrimPrefix(name, prefix)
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

func parseUnixMarkerPID(name, marker string) (int, bool) {
	idx := strings.Index(name, marker)
	if idx < 0 {
		return 0, false
	}
	return parseUnixPrefixPID(name[idx:], marker)
}

func readDirNamesFromUnixFD(dirFD int, label string) ([]string, error) {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dupFD), label)
	defer f.Close()
	return f.Readdirnames(-1)
}

func removeAnchoredUnixSubtree(parentFD int, name string, expectedUID uint32, depth int) bool {
	if parentFD < 0 || name == "" || name == "." || name == ".." || depth > 32 {
		return false
	}
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	if st.Uid != expectedUID {
		return false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		if st.Nlink > 1 {
			return false
		}
		return unix.Unlinkat(parentFD, name, 0) == nil
	}
	childFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	var openSt unix.Stat_t
	if ferr := unix.Fstat(childFD, &openSt); ferr != nil ||
		openSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
		openSt.Dev != st.Dev || openSt.Ino != st.Ino ||
		openSt.Uid != expectedUID {
		_ = unix.Close(childFD)
		return false
	}
	dirUid := openSt.Uid
	names, rerr := readDirNamesFromUnixFD(childFD, name)
	if rerr == nil {
		for _, childName := range names {
			if childName == "." || childName == ".." {
				continue
			}
			var cst unix.Stat_t
			if serr := unix.Fstatat(childFD, childName, &cst, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
				continue
			}
			if cst.Uid != dirUid {
				continue
			}
			if cst.Mode&unix.S_IFMT == unix.S_IFDIR {
				removeAnchoredUnixSubtree(childFD, childName, dirUid, depth+1)
			} else {
				if cst.Nlink > 1 {
					continue
				}
				_ = unix.Unlinkat(childFD, childName, 0)
			}
		}
	}
	_ = unix.Close(childFD)
	return unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR) == nil
}

func sweepUnixBrowserDirFD(baseFD int, baseLabel string, allowedUIDs map[uint32]struct{}, aliveFn func(int) bool) []string {
	names, rerr := readDirNamesFromUnixFD(baseFD, baseLabel)
	if rerr != nil {
		return nil
	}
	var steps []string
	for _, name := range names {
		var matchedPrefix string
		switch {
		case strings.HasPrefix(name, "enterprisevpn-auth-"):
			matchedPrefix = "enterprisevpn-auth-"
		case strings.HasPrefix(name, "enterprisevpn-console-browser-"):
			matchedPrefix = "enterprisevpn-console-browser-"
		default:
			continue
		}
		var st unix.Stat_t
		if serr := unix.Fstatat(baseFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		if _, ok := allowedUIDs[st.Uid]; !ok {
			continue
		}
		pid, hasPID := parseUnixPrefixPID(name, matchedPrefix)
		if !hasPID || aliveFn(pid) {
			continue
		}
		if removeAnchoredUnixSubtree(baseFD, name, st.Uid, 0) {
			steps = append(steps, "已清理临时浏览器目录："+filepath.Join(baseLabel, name))
		}
	}
	return steps
}

func openAnchoredUnixDirChain(absPath string) (int, unix.Stat_t, error) {
	clean := filepath.Clean(strings.TrimSpace(absPath))
	if clean == "" || !filepath.IsAbs(clean) {
		return -1, unix.Stat_t{}, errors.New("path must be absolute")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, errors.New("root directory check failed")
	}
	if clean == "/" {
		return fd, st, nil
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, errors.New("invalid path segment")
		}
		childFD, oerr := unix.Openat(fd, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if oerr != nil {
			return -1, unix.Stat_t{}, oerr
		}
		if serr := unix.Fstat(childFD, &st); serr != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(childFD)
			return -1, unix.Stat_t{}, errors.New("non-directory segment")
		}
		// Reject non-sticky world-writable intermediate directories to prevent ancestor swaps.
		if i < len(parts)-1 && st.Mode&0o002 != 0 && st.Mode&0o1000 == 0 {
			_ = unix.Close(childFD)
			return -1, unix.Stat_t{}, errors.New("unsafe world-writable ancestor directory")
		}
		fd = childFD
	}
	return fd, st, nil
}

func isSafeOwnedUnixSnapDir(st *unix.Stat_t, expectedUID uint32) bool {
	if st == nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	if st.Uid != expectedUID {
		return false
	}
	if st.Mode&0o6002 != 0 {
		return false
	}
	return true
}

type unixSnapHomeTarget struct {
	uid     uint32
	homeDir string
}

func resolveUnixSnapTargetHomes(allowedUIDs map[uint32]struct{}) []unixSnapHomeTarget {
	uids := make([]uint32, 0, len(allowedUIDs))
	for uid := range allowedUIDs {
		if uid == 0 {
			continue
		}
		uids = append(uids, uid)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })

	lookupFn := unixLookupUserByIDFn
	if lookupFn == nil {
		lookupFn = user.LookupId
	}
	homeDirFn := unixUserHomeDirFn
	if homeDirFn == nil {
		homeDirFn = os.UserHomeDir
	}
	euidFn := unixGetEUIDFn
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	euid := euidFn()

	seen := map[string]struct{}{}
	var targets []unixSnapHomeTarget
	for _, uid := range uids {
		var home string
		if u, err := lookupFn(strconv.FormatUint(uint64(uid), 10)); err == nil && u != nil {
			home = strings.TrimSpace(u.HomeDir)
		}
		if home == "" && euid > 0 && uint32(euid) == uid {
			if h, err := homeDirFn(); err == nil {
				home = strings.TrimSpace(h)
			}
		}
		if home == "" || !filepath.IsAbs(home) {
			continue
		}
		clean := filepath.Clean(home)
		if clean == "/" {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		targets = append(targets, unixSnapHomeTarget{uid: uid, homeDir: clean})
	}
	return targets
}

func sweepUnixSnapBrowserDirsInHome(homeDir string, expectedUID uint32, allowedUIDs map[uint32]struct{}, aliveFn func(int) bool) []string {
	cleanHome := filepath.Clean(strings.TrimSpace(homeDir))
	if cleanHome == "" || !filepath.IsAbs(cleanHome) || cleanHome == "/" {
		return nil
	}
	homeFD, homeSt, err := openAnchoredUnixDirChain(cleanHome)
	if err != nil {
		return nil
	}
	defer unix.Close(homeFD)
	if !isSafeOwnedUnixSnapDir(&homeSt, expectedUID) {
		return nil
	}

	snapFD, err := unix.Openat(homeFD, "snap", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(snapFD)
	var snapSt unix.Stat_t
	if err := unix.Fstat(snapFD, &snapSt); err != nil || !isSafeOwnedUnixSnapDir(&snapSt, expectedUID) {
		return nil
	}

	snapAllowed := map[uint32]struct{}{expectedUID: {}}
	if _, rootOK := allowedUIDs[0]; rootOK {
		snapAllowed[0] = struct{}{}
	}

	snapDir := filepath.Join(cleanHome, "snap")
	pkgNames, err := readDirNamesFromUnixFD(snapFD, snapDir)
	if err != nil {
		return nil
	}
	var steps []string
	for _, pkgName := range pkgNames {
		if pkgName == "" || pkgName == "." || pkgName == ".." || strings.HasPrefix(pkgName, ".") || strings.ContainsRune(pkgName, '/') {
			continue
		}
		pkgFD, perr := unix.Openat(snapFD, pkgName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if perr != nil {
			continue
		}
		var pkgSt unix.Stat_t
		if ferr := unix.Fstat(pkgFD, &pkgSt); ferr != nil || !isSafeOwnedUnixSnapDir(&pkgSt, expectedUID) {
			_ = unix.Close(pkgFD)
			continue
		}
		commonFD, cerr := unix.Openat(pkgFD, "common", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(pkgFD)
		if cerr != nil {
			continue
		}
		var commonSt unix.Stat_t
		if ferr := unix.Fstat(commonFD, &commonSt); ferr != nil || !isSafeOwnedUnixSnapDir(&commonSt, expectedUID) {
			_ = unix.Close(commonFD)
			continue
		}
		commonPath := filepath.Join(snapDir, pkgName, "common")
		steps = append(steps, sweepUnixBrowserDirFD(commonFD, commonPath, snapAllowed, aliveFn)...)
		_ = unix.Close(commonFD)
	}
	return steps
}

// SweepUnixEnterpriseTempBrowserDirs sweeps dead-PID /tmp/enterprisevpn-auth-* and
// /tmp/enterprisevpn-console-browser-* (plus /private/tmp on darwin, os.TempDir(), and
// ~/snap/<pkg>/common/ on Linux when no explicit extraBases override is provided)
// using O_DIRECTORY|O_NOFOLLOW anchored Openat/Fstatat/Unlinkat operations.
func SweepUnixEnterpriseTempBrowserDirs(extraBases ...string) []string {
	var bases []string
	seen := map[string]struct{}{}
	addBase := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return
		}
		resolved := abs
		if runtime.GOOS == "darwin" && (abs == "/tmp" || strings.HasPrefix(abs, "/tmp/")) {
			resolved = "/private" + abs
		} else if realPath, rerr := filepath.EvalSymlinks(abs); rerr == nil && realPath != "" {
			resolved = realPath
		}
		clean := filepath.Clean(resolved)
		if _, dup := seen[clean]; dup {
			return
		}
		seen[clean] = struct{}{}
		bases = append(bases, clean)
	}
	if len(extraBases) > 0 {
		for _, b := range extraBases {
			addBase(b)
		}
	} else {
		if runtime.GOOS == "darwin" {
			addBase("/private/tmp")
		}
		addBase("/tmp")
		addBase(os.TempDir())
	}

	aliveFn := unixProcessAliveFn
	if aliveFn == nil {
		aliveFn = defaultUnixProcessAlive
	}
	allowedUIDs := allowedUnixTempBrowserUIDs()
	var steps []string
	for _, base := range bases {
		baseFD, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		var baseSt unix.Stat_t
		if ferr := unix.Fstat(baseFD, &baseSt); ferr != nil || baseSt.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(baseFD)
			continue
		}
		steps = append(steps, sweepUnixBrowserDirFD(baseFD, base, allowedUIDs, aliveFn)...)
		_ = unix.Close(baseFD)
	}
	if len(extraBases) == 0 && runtime.GOOS == "linux" {
		for _, target := range resolveUnixSnapTargetHomes(allowedUIDs) {
			steps = append(steps, sweepUnixSnapBrowserDirsInHome(target.homeDir, target.uid, allowedUIDs, aliveFn)...)
		}
	}
	return steps
}

// isUnixEnterpriseTunnelLockActive checks non-blockingly whether <enterpriseRoot>/run/tunnel.lock
// is currently locked via flock(LOCK_EX) by an active interactive client tunnel.
// Strictly read-only: never creates directories or lock files, and refuses symlinks.
func isUnixEnterpriseTunnelLockActive(enterpriseRoot string) bool {
	root := strings.TrimSpace(enterpriseRoot)
	if root == "" {
		return false
	}
	runDir := filepath.Join(filepath.Clean(root), "run")
	lockPath := filepath.Join(runDir, "tunnel.lock")
	if err := CheckNotReparsePoint(runDir); err != nil {
		return false
	}
	if err := CheckNotReparsePoint(lockPath); err != nil {
		return false
	}
	dirFD, err := unix.Open(runDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(dirFD)

	fd, err := unix.Openat(dirFD, "tunnel.lock", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN)
	}
	_ = unix.Flock(fd, unix.LOCK_UN)
	return false
}

// sweepStaleUnixServerBinTemps removes dead-PID .bak-* and aged .ovpn-*.tmp temporary files inside binDir.
func sweepStaleUnixServerBinTemps(binDir string) {
	dir := strings.TrimSpace(binDir)
	if dir == "" {
		return
	}
	if err := CheckNotReparsePoint(dir); err != nil {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	aliveFn := unixProcessAliveFn
	if aliveFn == nil {
		aliveFn = defaultUnixProcessAlive
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		isBak := strings.Contains(name, ".bak-")
		isTmp := strings.HasPrefix(name, ".ovpn-") && strings.HasSuffix(name, ".tmp")
		if !isBak && !isTmp {
			continue
		}
		if isBak {
			if pid, ok := parseUnixMarkerPID(name, ".bak-"); ok && aliveFn(pid) {
				continue
			}
		}
		full := filepath.Join(dir, name)
		if err := CheckNotReparsePoint(full); err != nil {
			continue
		}
		info, ok := isSingleLinkRegularFile(full)
		if !ok {
			continue
		}
		if isTmp && time.Since(info.ModTime()) < unixServerBinTmpGraceDur {
			continue
		}
		_ = os.Remove(full)
	}
}

// CleanupWindowsServerWebViewDirs sweeps dead-PID Unix browser/auth temp directories on uninstall.
func CleanupWindowsServerWebViewDirs(_ string) []string {
	return SweepUnixEnterpriseTempBrowserDirs()
}

// CleanupWindowsEnterpriseWebViewDirs sweeps dead-PID Unix browser/auth temp directories on uninstall.
func CleanupWindowsEnterpriseWebViewDirs(_, _ string) []string {
	return SweepUnixEnterpriseTempBrowserDirs()
}

// RemoveOrRetireBinary removes a managed binary after verifying it is not a symlink.
func RemoveOrRetireBinary(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil
	}
	if err := CheckNotReparsePoint(trimmed); err != nil {
		return err
	}
	if err := os.Remove(trimmed); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
