//go:build linux || darwin

package bundled

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// LinuxRootRuntimeBaseDir is the root-locked base directory used on Linux when euid == 0.
	LinuxRootRuntimeBaseDir = "/var/lib/enterprise-vpn/runtime"
	// DarwinRootRuntimeBaseDir is the root-locked base directory used on macOS when euid == 0.
	DarwinRootRuntimeBaseDir = "/Library/Application Support/EnterpriseVPN/runtime"
	unixFingerprintDirLen    = 16
)

// UnixRootRuntimeBaseDir returns the platform root-owned runtime directory base.
func UnixRootRuntimeBaseDir() string {
	if runtime.GOOS == "darwin" {
		return DarwinRootRuntimeBaseDir
	}
	return LinuxRootRuntimeBaseDir
}

func shortBundleFingerprint(fp string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(fp))
	if len(s) < unixFingerprintDirLen {
		return "", fmt.Errorf("%w: invalid bundle fingerprint %q", ErrInvalidManifest, fp)
	}
	prefix := s[:unixFingerprintDirLen]
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("%w: non-hex bundle fingerprint %q", ErrInvalidManifest, fp)
		}
	}
	return prefix, nil
}

// normalizeDarwinSystemPath rewrites immutable Apple OS root symlinks (/var -> /private/var,
// /tmp -> /private/tmp, /etc -> /private/etc) only after verifying they are root-owned and point
// to their exact canonical private/* target. Every user/application path component still fails
// closed on any symlink.
func normalizeDarwinSystemPath(absPath string) string {
	if runtime.GOOS != "darwin" {
		return absPath
	}
	cleaned := filepath.Clean(absPath)
	for _, pair := range []struct {
		prefix string
		link   string
		target string
		canon  string
	}{
		{"/var/", "/var", "private/var", "/private/var/"},
		{"/tmp/", "/tmp", "private/tmp", "/private/tmp/"},
		{"/etc/", "/etc", "private/etc", "/private/etc/"},
	} {
		if !strings.HasPrefix(cleaned, pair.prefix) && cleaned != pair.link {
			continue
		}
		info, err := os.Lstat(pair.link)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			return cleaned
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st == nil || st.Uid != 0 {
			return cleaned
		}
		dest, err := os.Readlink(pair.link)
		if err != nil || dest != pair.target {
			return cleaned
		}
		if cleaned == pair.link {
			return "/" + pair.target
		}
		return pair.canon + strings.TrimPrefix(cleaned, pair.prefix)
	}
	return cleaned
}

// DefaultUnixRuntimeDir returns the privilege-appropriate default extraction directory
// for a given effective UID and bundle fingerprint on Linux and macOS.
func DefaultUnixRuntimeDir(euid int, fingerprint string) (string, error) {
	shortFP, err := shortBundleFingerprint(fingerprint)
	if err != nil {
		return "", err
	}
	if euid == 0 {
		return filepath.Join(UnixRootRuntimeBaseDir(), shortFP), nil
	}
	brandDir := "enterprise-vpn"
	if runtime.GOOS == "darwin" {
		brandDir = "EnterpriseVPN"
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && filepath.IsAbs(cacheDir) {
		return filepath.Join(cacheDir, brandDir, "runtime", shortFP), nil
	}
	if homeDir, err := os.UserHomeDir(); err == nil && filepath.IsAbs(homeDir) {
		if runtime.GOOS == "darwin" {
			return filepath.Join(homeDir, "Library", "Caches", brandDir, "runtime", shortFP), nil
		}
		return filepath.Join(homeDir, ".cache", brandDir, "runtime", shortFP), nil
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("enterprise-vpn-uid-%d", euid), "runtime", shortFP), nil
}

func splitAbsUnixComponents(absPath string) ([]string, error) {
	cleaned := normalizeDarwinSystemPath(filepath.Clean(absPath))
	if !filepath.IsAbs(cleaned) || cleaned == "/" {
		return nil, fmt.Errorf("%w: 非法运行时目标目录 %q", ErrUnsafeBundlePath, absPath)
	}
	trimmed := strings.TrimPrefix(cleaned, "/")
	parts := strings.Split(trimmed, "/")
	chain := make([]string, 0, len(parts)+1)
	chain = append(chain, "/")
	cur := "/"
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("%w: 路径包含非法段 %q", ErrUnsafeBundlePath, absPath)
		}
		cur = filepath.Join(cur, p)
		chain = append(chain, cur)
	}
	return chain, nil
}

func verifyUnixDirComponent(path string, euid int, strictLeaf bool) error {
	linfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
		return fmt.Errorf("%w: 路径组件非真实目录或包含符号链接: %s", ErrUnsafeBundlePath, path)
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: O_NOFOLLOW 打开目录失败 %s: %v", ErrUnsafeBundlePath, path, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%w: 读取目录状态失败 %s: %v", ErrUnsafeBundlePath, path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: 路径不是目录: %s", ErrUnsafeBundlePath, path)
	}

	perm := fs.FileMode(st.Mode & 0o777)
	specialBits := st.Mode & 0o7000
	if euid == 0 {
		// Root execution boundary: every component from / down MUST be owned by root,
		// have no SUID/SGID bits, and MUST NOT grant group or world write permissions
		// (rejects /tmp, /private/tmp, /var/tmp, and any non-root/user-writable directory).
		if st.Uid != 0 {
			return fmt.Errorf("%w: root 运行时路径组件属主非 root (uid=%d): %s", ErrUnsafeBundlePath, st.Uid, path)
		}
		if st.Mode&0o6022 != 0 {
			return fmt.Errorf("%w: root 运行时路径组件存在组/全局写权限或特权位 (%#o): %s", ErrUnsafeBundlePath, st.Mode&0o7777, path)
		}
		if strictLeaf && specialBits != 0 {
			return fmt.Errorf("%w: root 运行时目录存在异常特殊权限位 (%#o): %s", ErrUnsafeBundlePath, st.Mode&0o7777, path)
		}
		return nil
	}

	wantUID := uint32(euid)
	if strictLeaf {
		if st.Uid != wantUID {
			return fmt.Errorf("%w: 运行时目录属主不匹配 (got=%d want=%d): %s", ErrUnsafeBundlePath, st.Uid, wantUID, path)
		}
		if perm&0o077 != 0 || specialBits != 0 {
			return fmt.Errorf("%w: 非 root 运行时目录必须锁定为 0700 (actual=%#o): %s", ErrUnsafeBundlePath, st.Mode&0o7777, path)
		}
		return nil
	}

	// Non-root ancestors above the user's 0700 directory must be owned by root or the effective UID,
	// and non-writable by others unless they are a root-owned sticky system directory (e.g. /tmp).
	if st.Uid != 0 && st.Uid != wantUID {
		return fmt.Errorf("%w: 祖先目录属主不受信任 (uid=%d): %s", ErrUnsafeBundlePath, st.Uid, path)
	}
	if perm&0o022 != 0 {
		if !(st.Uid == 0 && st.Mode&unix.S_ISVTX != 0) {
			return fmt.Errorf("%w: 祖先目录存在不安全写权限 (%#o): %s", ErrUnsafeBundlePath, perm, path)
		}
	}
	return nil
}

// ensureUnixSecureDir validates every ancestor from / down to dir and creates any missing
// leaf directories under the privilege boundary for euid.
func ensureUnixSecureDir(dir string, euid int, strictLeafFrom string) error {
	chain, err := splitAbsUnixComponents(dir)
	if err != nil {
		return err
	}
	strictClean := normalizeDarwinSystemPath(filepath.Clean(strictLeafFrom))
	createPerm := fs.FileMode(0o700)
	if euid == 0 {
		createPerm = 0o755
	}

	inStrictSubtree := false
	for _, comp := range chain {
		if comp == strictClean {
			inStrictSubtree = true
		}
		err := verifyUnixDirComponent(comp, euid, inStrictSubtree)
		if err == nil {
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if comp == "/" {
			return err
		}
		if mkErr := os.Mkdir(comp, createPerm); mkErr != nil && !errors.Is(mkErr, fs.ErrExist) {
			return fmt.Errorf("创建安全运行时目录失败 %s: %w", comp, mkErr)
		}
		fd, openErr := unix.Open(comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			return fmt.Errorf("%w: 验证新建目录失败 %s: %v", ErrUnsafeBundlePath, comp, openErr)
		}
		chmodErr := unix.Fchmod(fd, uint32(createPerm))
		var chownErr error
		if chmodErr == nil && euid == 0 {
			chownErr = unix.Fchown(fd, 0, 0)
		}
		_ = unix.Close(fd)
		if chmodErr != nil {
			return fmt.Errorf("设置安全运行时目录权限失败 %s: %w", comp, chmodErr)
		}
		if chownErr != nil {
			return fmt.Errorf("设置安全运行时目录属主失败 %s: %w", comp, chownErr)
		}
		if vErr := verifyUnixDirComponent(comp, euid, inStrictSubtree); vErr != nil {
			return vErr
		}
	}
	return nil
}

func unixEntryMode(role string) fs.FileMode {
	if role == "engine" {
		return 0o755
	}
	return 0o644
}

func verifyUnixRegularFile(targetPath string, expectedSize int64, expectedSHA256 string, wantMode fs.FileMode, expectedUID int) bool {
	linfo, err := os.Lstat(targetPath)
	if err != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return false
	}
	fd, err := unix.Open(targetPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), targetPath)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false
	}
	if st.Uid != uint32(expectedUID) {
		return false
	}
	fullMode := fs.FileMode(st.Mode & 0o7777)
	if fullMode&0o022 != 0 || fullMode != wantMode {
		return false
	}
	if st.Size != expectedSize {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil || n != expectedSize {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), expectedSHA256)
}

func verifyUnixPathChainExisting(dir string, expectedUID int) error {
	chain, err := splitAbsUnixComponents(dir)
	if err != nil {
		return err
	}
	targetClean := normalizeDarwinSystemPath(filepath.Clean(dir))
	inStrict := false
	for _, comp := range chain {
		if comp == targetClean {
			inStrict = true
		}
		if err := verifyUnixDirComponent(comp, expectedUID, inStrict); err != nil {
			return err
		}
	}
	return nil
}

// VerifyUnixRuntimeDir checks without mutating disk whether destDir already contains a complete,
// privilege-compliant, SHA-256 verified Unix (Linux/macOS) OpenVPN runtime for expectedUID.
func VerifyUnixRuntimeDir(destDir string, b *Bundle, expectedUID int) (string, bool) {
	if b == nil || strings.TrimSpace(destDir) == "" {
		return "", false
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", false
	}
	normDest := normalizeDarwinSystemPath(absDest)
	if err := verifyUnixPathChainExisting(normDest, expectedUID); err != nil {
		return "", false
	}

	mf := b.Manifest()
	if len(mf.Files) == 0 {
		return "", false
	}
	seenDir := map[string]bool{normDest: true}
	for _, entry := range mf.Files {
		target := filepath.Join(normDest, filepath.FromSlash(entry.Path))
		rel, rerr := filepath.Rel(normDest, target)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			return "", false
		}
		parent := filepath.Dir(target)
		if !seenDir[parent] {
			if err := verifyUnixDirComponent(parent, expectedUID, true); err != nil {
				return "", false
			}
			seenDir[parent] = true
		}
		if !verifyUnixRegularFile(target, entry.Size, entry.SHA256, unixEntryMode(entry.Role), expectedUID) {
			return "", false
		}
	}

	ovpnPath := filepath.Join(absDest, filepath.FromSlash(RelLinuxOpenVPNBin))
	return ovpnPath, true
}

func randomTempName(dir string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf(".ovpn-rt-%d-%s.tmp", os.Getpid(), hex.EncodeToString(buf[:]))), nil
}

func syncUnixDirBestEffort(dir string) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	_ = unix.Fsync(fd)
	_ = unix.Close(fd)
}

func atomicStreamWriteUnixEntry(b *Bundle, entry RuntimeFileEntry, targetPath string, wantMode fs.FileMode, euid int) error {
	if linfo, err := os.Lstat(targetPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return fmt.Errorf("%w: 目标路径为符号链接或非常规文件: %s", ErrUnsafeBundlePath, targetPath)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	rc, _, err := b.OpenEntry(entry.Path)
	if err != nil {
		return err
	}
	defer rc.Close()

	parentDir := filepath.Dir(targetPath)
	tmpPath, err := randomTempName(parentDir)
	if err != nil {
		return err
	}
	tmpFile, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("创建临时运行时文件失败 %s: %w", tmpPath, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, h), io.LimitReader(rc, entry.Size+1))
	if copyErr != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("写入运行时文件失败 %s: %w", entry.Path, copyErr)
	}
	if written != entry.Size {
		_ = tmpFile.Close()
		return fmt.Errorf("%w: %s 写入长度不匹配（期望 %d，实际 %d）", ErrIntegrityFailed, entry.Path, entry.Size, written)
	}
	gotHex := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotHex, entry.SHA256) {
		_ = tmpFile.Close()
		return fmt.Errorf("%w: %s 流式 SHA-256 校验失败", ErrIntegrityFailed, entry.Path)
	}
	if err := tmpFile.Chmod(wantMode); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("设置运行时文件权限失败 %s: %w", entry.Path, err)
	}
	if euid == 0 {
		if err := tmpFile.Chown(0, 0); err != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("设置运行时文件属主失败 %s: %w", entry.Path, err)
		}
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("同步运行时文件至磁盘失败 %s: %w", entry.Path, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("关闭临时运行时文件失败 %s: %w", entry.Path, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("原子替换运行时文件失败 %s: %w", targetPath, err)
	}
	cleanup = false
	syncUnixDirBestEffort(parentDir)

	if !verifyUnixRegularFile(targetPath, entry.Size, entry.SHA256, wantMode, euid) {
		return fmt.Errorf("%w: 落盘后复核失败 %s", ErrIntegrityFailed, targetPath)
	}
	return nil
}

func atomicWriteUnixManifest(destDir string, manifest RuntimeManifest, euid int) error {
	mfBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	mfBytes = append(mfBytes, '\n')
	sum := sha256.Sum256(mfBytes)
	wantHex := hex.EncodeToString(sum[:])
	targetPath := filepath.Join(destDir, ManifestFilename)
	if verifyUnixRegularFile(targetPath, int64(len(mfBytes)), wantHex, 0o644, euid) {
		return nil
	}
	if linfo, err := os.Lstat(targetPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return fmt.Errorf("%w: manifest 路径不安全: %s", ErrUnsafeBundlePath, targetPath)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	tmpPath, err := randomTempName(destDir)
	if err != nil {
		return err
	}
	tmpFile, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(mfBytes); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if euid == 0 {
		if err := tmpFile.Chown(0, 0); err != nil {
			_ = tmpFile.Close()
			return err
		}
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	syncUnixDirBestEffort(destDir)
	return nil
}

// SweepStaleUnixStagingDirs removes orphaned `.staging-*` directories in parentDir whose
// creator PID is no longer alive.
func SweepStaleUnixStagingDirs(parentDir string) {
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || !strings.HasPrefix(name, ".staging-") {
			continue
		}
		if isLiveStagingDirName(name) {
			continue
		}
		cand := filepath.Join(parentDir, name)
		if info, lerr := os.Lstat(cand); lerr == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			_ = os.RemoveAll(cand)
		}
	}
}

func isLiveStagingDirName(name string) bool {
	// Format: .staging-<pid>-<hex> or .staging-old-<pid>-<hex>
	rest := strings.TrimPrefix(name, ".staging-")
	rest = strings.TrimPrefix(rest, "old-")
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 {
		return false
	}
	pid := 0
	for i := 0; i < dash; i++ {
		c := rest[i]
		if c < '0' || c > '9' {
			return false
		}
		pid = pid*10 + int(c-'0')
	}
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	err := unix.Kill(pid, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

func randomStagingDirName(parentDir, prefix string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return filepath.Join(parentDir, fmt.Sprintf("%s-%d-%s", prefix, os.Getpid(), hex.EncodeToString(buf[:]))), nil
}

func verifyExistingDestSafeToHeal(normDest string, mf RuntimeManifest, euid int) (exists bool, err error) {
	linfo, lerr := os.Lstat(normDest)
	if lerr != nil {
		if errors.Is(lerr, fs.ErrNotExist) {
			return false, nil
		}
		return false, lerr
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
		return true, fmt.Errorf("%w: 目标运行时路径不是真实目录或包含符号链接: %s", ErrUnsafeBundlePath, normDest)
	}
	if err := verifyUnixDirComponent(normDest, euid, true); err != nil {
		return true, err
	}
	for _, entry := range mf.Files {
		target := filepath.Join(normDest, filepath.FromSlash(entry.Path))
		rel, rerr := filepath.Rel(normDest, target)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			return true, fmt.Errorf("%w: %s", ErrUnsafeBundlePath, entry.Path)
		}
		if tinfo, terr := os.Lstat(target); terr == nil {
			if tinfo.Mode()&os.ModeSymlink != 0 || !tinfo.Mode().IsRegular() {
				return true, fmt.Errorf("%w: 目标路径为符号链接或非常规文件: %s", ErrUnsafeBundlePath, target)
			}
		} else if !errors.Is(terr, fs.ErrNotExist) {
			return true, terr
		}
	}
	return true, nil
}

func isHexFingerprint16(name string) bool {
	if len(name) != unixFingerprintDirLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func pruneOldUnixRuntimeFingerprintDirs(parentDir, activeBase, preserveOtherMarker string) {
	if !isHexFingerprint16(activeBase) {
		return
	}
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return
	}
	preserveOtherMarker = strings.TrimSpace(preserveOtherMarker)
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(name, ".staging-") {
			continue
		}
		if !isHexFingerprint16(name) || strings.EqualFold(name, activeBase) {
			continue
		}
		cand := filepath.Join(parentDir, name)
		if preserveOtherMarker != "" {
			if _, merr := os.Lstat(filepath.Join(cand, preserveOtherMarker)); merr == nil {
				continue
			}
		}
		if info, lerr := os.Lstat(cand); lerr == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			_ = os.RemoveAll(cand)
		}
	}
}

func atomicWriteUnixMarker(destDir, markerName, markerContent string, euid int) error {
	name := strings.TrimSpace(markerName)
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return fmt.Errorf("%w: 非法运行时标记文件名 %q", ErrUnsafeBundlePath, markerName)
	}
	raw := []byte(markerContent)
	sum := sha256.Sum256(raw)
	wantHex := hex.EncodeToString(sum[:])
	targetPath := filepath.Join(destDir, name)
	if verifyUnixRegularFile(targetPath, int64(len(raw)), wantHex, 0o644, euid) {
		return nil
	}
	if linfo, err := os.Lstat(targetPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return fmt.Errorf("%w: 运行时标记路径不安全: %s", ErrUnsafeBundlePath, targetPath)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	tmpPath, err := randomTempName(destDir)
	if err != nil {
		return err
	}
	tmpFile, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if euid == 0 {
		if err := tmpFile.Chown(0, 0); err != nil {
			_ = tmpFile.Close()
			return err
		}
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	syncUnixDirBestEffort(destDir)
	return nil
}

// EnsureUnixRuntime verifies and (when absent or mismatched) atomically extracts the embedded
// Unix (Linux/macOS) OpenVPN runtime via a sibling `.staging-<pid>-<rand>` directory before
// renaming into destDir (or DefaultUnixRuntimeDir when destDir is empty).
// When existing files match owner, permissions, and SHA-256, they are reused directly without
// overwriting in place (preventing ETXTBSY while active openvpn processes are running).
func EnsureUnixRuntime(b *Bundle, destDir string, euid int) (openvpnPath string, extracted bool, err error) {
	return EnsureUnixRuntimeWithMarkers(b, destDir, euid, nil, "")
}

// EnsureUnixRuntimeWithMarkers behaves like EnsureUnixRuntime, atomically writes optional
// marker files inside the staging directory before committing into destDir, and prunes stale
// sibling 16-hex fingerprint runtime directories while preserving any sibling carrying
// preserveOtherMarker (e.g. a co-located client/server runtime on the same host).
func EnsureUnixRuntimeWithMarkers(b *Bundle, destDir string, euid int, markers map[string]string, preserveOtherMarker string) (openvpnPath string, extracted bool, err error) {
	if b == nil {
		return "", false, ErrRuntimeNotBundled
	}
	if strings.TrimSpace(destDir) == "" {
		destDir, err = DefaultUnixRuntimeDir(euid, b.Fingerprint())
		if err != nil {
			return "", false, err
		}
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", false, err
	}
	normDest := normalizeDarwinSystemPath(absDest)
	parentDir := filepath.Dir(normDest)

	writeMarkers := func(dir string) error {
		for markerName, markerContent := range markers {
			if strings.TrimSpace(markerName) == "" {
				continue
			}
			if err := atomicWriteUnixMarker(dir, markerName, markerContent, euid); err != nil {
				return err
			}
		}
		return nil
	}

	// Fast path: reuse verified existing directory with zero disk writes (except optional missing markers).
	if existingExe, ok := VerifyUnixRuntimeDir(absDest, b, euid); ok {
		if err := writeMarkers(normDest); err != nil {
			return "", false, err
		}
		SweepStaleUnixStagingDirs(parentDir)
		pruneOldUnixRuntimeFingerprintDirs(parentDir, filepath.Base(normDest), preserveOtherMarker)
		return existingExe, false, nil
	}

	// Validate and ensure parent directory chain before creating any staging directory.
	if err := ensureUnixSecureDir(parentDir, euid, normDest); err != nil {
		return "", false, err
	}
	SweepStaleUnixStagingDirs(parentDir)

	mf := b.Manifest()
	if len(mf.Files) == 0 {
		return "", false, ErrInvalidManifest
	}

	destExists, err := verifyExistingDestSafeToHeal(normDest, mf, euid)
	if err != nil {
		return "", false, err
	}

	stagingDir, err := randomStagingDirName(parentDir, ".staging")
	if err != nil {
		return "", false, err
	}
	cleanupStaging := true
	defer func() {
		if cleanupStaging {
			_ = os.RemoveAll(stagingDir)
		}
	}()

	if err := ensureUnixSecureDir(stagingDir, euid, stagingDir); err != nil {
		return "", false, err
	}

	for _, entry := range mf.Files {
		target := filepath.Join(stagingDir, filepath.FromSlash(entry.Path))
		rel, rerr := filepath.Rel(stagingDir, target)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			return "", false, fmt.Errorf("%w: %s", ErrUnsafeBundlePath, entry.Path)
		}
		parent := filepath.Dir(target)
		if err := ensureUnixSecureDir(parent, euid, stagingDir); err != nil {
			return "", false, err
		}
		wantMode := unixEntryMode(entry.Role)
		if err := atomicStreamWriteUnixEntry(b, entry, target, wantMode, euid); err != nil {
			return "", false, err
		}
	}

	if err := atomicWriteUnixManifest(stagingDir, mf, euid); err != nil {
		return "", false, err
	}
	if err := writeMarkers(stagingDir); err != nil {
		return "", false, err
	}
	if _, ok := VerifyUnixRuntimeDir(stagingDir, b, euid); !ok {
		return "", false, fmt.Errorf("%w: 暂存运行时目录完整性复核未通过 %s", ErrIntegrityFailed, stagingDir)
	}

	if !destExists {
		if err := os.Rename(stagingDir, normDest); err != nil {
			// Concurrent installer race: if target is now verified intact, reuse it and drop our staging dir.
			if raceExe, ok := VerifyUnixRuntimeDir(absDest, b, euid); ok {
				_ = writeMarkers(normDest)
				pruneOldUnixRuntimeFingerprintDirs(parentDir, filepath.Base(normDest), preserveOtherMarker)
				return raceExe, false, nil
			}
			return "", false, fmt.Errorf("原子提交运行时目录失败 %s: %w", normDest, err)
		}
		cleanupStaging = false
	} else {
		retiredDir, rerr := randomStagingDirName(parentDir, ".staging-old")
		if rerr != nil {
			return "", false, rerr
		}
		if err := os.Rename(normDest, retiredDir); err != nil {
			if raceExe, ok := VerifyUnixRuntimeDir(absDest, b, euid); ok {
				_ = writeMarkers(normDest)
				pruneOldUnixRuntimeFingerprintDirs(parentDir, filepath.Base(normDest), preserveOtherMarker)
				return raceExe, false, nil
			}
			return "", false, fmt.Errorf("原子替换受损运行时目录失败 %s: %w", normDest, err)
		}
		if err := os.Rename(stagingDir, normDest); err != nil {
			_ = os.Rename(retiredDir, normDest)
			return "", false, fmt.Errorf("原子提交新运行时目录失败 %s: %w", normDest, err)
		}
		cleanupStaging = false
		_ = os.RemoveAll(retiredDir)
	}
	syncUnixDirBestEffort(parentDir)

	ovpnPath, ok := VerifyUnixRuntimeDir(absDest, b, euid)
	if !ok {
		return "", false, fmt.Errorf("%w: 提取后运行时完整性复核未通过 %s", ErrIntegrityFailed, absDest)
	}
	pruneOldUnixRuntimeFingerprintDirs(parentDir, filepath.Base(normDest), preserveOtherMarker)
	return ovpnPath, true, nil
}
