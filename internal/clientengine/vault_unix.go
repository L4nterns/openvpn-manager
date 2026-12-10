//go:build linux || darwin

package clientengine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const vaultProtectionUnix0600 = "file-0600"

type unixVaultEnvelope struct {
	Version    int       `json:"version"`
	Protection string    `json:"protection"`
	Data       VaultData `json:"data"`
}

// DesktopVaultOwner describes a verified non-root desktop user whose user config
// directory is shared safely across pkexec/sudo/osascript elevation boundaries.
type DesktopVaultOwner struct {
	Username string
	UID      int
	GID      int
	HomeDir  string
}

func VaultProtectionMode() string {
	return vaultProtectionUnix0600
}

// DesktopOwnerForPath returns the verified originating desktop user when running as
// euid == 0 and targetPath lies within that user's home directory.
func DesktopOwnerForPath(targetPath string) *DesktopVaultOwner {
	if os.Geteuid() != 0 {
		return nil
	}
	owner := ResolveDesktopVaultOwner(0, os.Getenv)
	if owner == nil {
		return nil
	}
	absTarget, err := filepath.Abs(strings.TrimSpace(targetPath))
	if err != nil {
		return nil
	}
	cleanTarget := normalizeUnixAnchoredPath(absTarget)
	cleanHome := normalizeUnixAnchoredPath(owner.HomeDir)
	prefix := cleanHome + string(filepath.Separator)
	if cleanTarget == cleanHome || strings.HasPrefix(cleanTarget, prefix) {
		return owner
	}
	return nil
}

func isSafeUserHomeDir(homeDir string, expectedUID, expectedGID int) bool {
	cleaned := filepath.Clean(strings.TrimSpace(homeDir))
	if !filepath.IsAbs(cleaned) || cleaned == "/" {
		return false
	}
	fd, err := OpenAnchoredUnixDir(cleaned, expectedUID, expectedGID, false, 0o700, 0o002)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != expectedUID {
		return false
	}
	if st.Mode&0o002 != 0 {
		return false
	}
	if st.Mode&0o020 != 0 && int(st.Gid) != expectedGID {
		return false
	}
	return true
}

func DefaultVaultDir() string {
	return resolveDefaultVaultDir(os.Geteuid(), os.Getenv)
}

func splitAbsUnixChain(absPath string) ([]string, error) {
	cleaned := filepath.Clean(absPath)
	if !filepath.IsAbs(cleaned) || cleaned == "/" {
		return nil, fmt.Errorf("%w: %s", ErrVaultUnsafePath, absPath)
	}
	trimmed := strings.TrimPrefix(cleaned, "/")
	parts := strings.Split(trimmed, "/")
	chain := make([]string, 0, len(parts)+1)
	chain = append(chain, "/")
	cur := "/"
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("%w: %s", ErrVaultUnsafePath, absPath)
		}
		cur = filepath.Join(cur, p)
		chain = append(chain, cur)
	}
	return chain, nil
}

func splitAbsUnixSegments(absPath string) ([]string, error) {
	cleaned := filepath.Clean(absPath)
	if !filepath.IsAbs(cleaned) || cleaned == "/" {
		return nil, fmt.Errorf("%w: %s", ErrVaultUnsafePath, absPath)
	}
	trimmed := strings.TrimPrefix(cleaned, "/")
	parts := strings.Split(trimmed, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("%w: %s", ErrVaultUnsafePath, absPath)
		}
	}
	return parts, nil
}

func verifyUnixDirStat(st *unix.Stat_t, displayPath string, expectedUID, expectedGID int, strictLeaf bool, leafDisallowMask fs.FileMode) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: %s", ErrVaultUnsafePath, displayPath)
	}
	uid := int(st.Uid)
	perm := fs.FileMode(st.Mode & 0o777)
	if strictLeaf {
		if uid != expectedUID && uid != 0 {
			return fmt.Errorf("%w: 凭据目录属主不匹配 %s (uid=%d)", ErrVaultUnsafePath, displayPath, uid)
		}
		if perm&leafDisallowMask != 0 || st.Mode&0o6000 != 0 {
			return fmt.Errorf("%w: 凭据目录权限过宽 %s (%#o)", ErrVaultUnsafePath, displayPath, st.Mode&0o7777)
		}
		return nil
	}
	if uid != 0 && uid != expectedUID {
		return fmt.Errorf("%w: 凭据祖先目录属主不受信任 %s (uid=%d)", ErrVaultUnsafePath, displayPath, uid)
	}
	if perm&0o002 != 0 && !(uid == 0 && st.Mode&unix.S_ISVTX != 0) {
		return fmt.Errorf("%w: 凭据祖先目录存在全局写权限 %s (%#o)", ErrVaultUnsafePath, displayPath, perm)
	}
	if perm&0o020 != 0 && !(uid == expectedUID && int(st.Gid) == expectedGID) && !(uid == 0 && st.Mode&unix.S_ISVTX != 0) {
		return fmt.Errorf("%w: 凭据祖先目录存在不安全组写权限 %s (%#o)", ErrVaultUnsafePath, displayPath, perm)
	}
	return nil
}

// OpenAnchoredUnixDir walks from "/" down to absDir strictly via openat(O_NOFOLLOW|O_DIRECTORY),
// rejecting any symlink, untrusted owner, or excessive permission along the chain.
// When createMissing is true, missing segments are created via mkdirat on the anchored parent fd.
// Caller is responsible for closing the returned directory file descriptor.
func OpenAnchoredUnixDir(absDir string, expectedUID, expectedGID int, createMissing bool, leafMode uint32, leafDisallowMask fs.FileMode) (int, error) {
	absClean, err := filepath.Abs(strings.TrimSpace(absDir))
	if err != nil {
		return -1, err
	}
	absClean = normalizeUnixAnchoredPath(absClean)
	segments, err := splitAbsUnixSegments(absClean)
	if err != nil {
		return -1, err
	}

	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var rootSt unix.Stat_t
	if err := unix.Fstat(curFD, &rootSt); err != nil {
		_ = unix.Close(curFD)
		return -1, err
	}
	if err := verifyUnixDirStat(&rootSt, "/", expectedUID, expectedGID, false, leafDisallowMask); err != nil {
		_ = unix.Close(curFD)
		return -1, err
	}

	curPath := "/"
	for i, seg := range segments {
		curPath = filepath.Join(curPath, seg)
		isLeaf := i == len(segments)-1
		nextFD, openErr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			if errors.Is(openErr, unix.ENOENT) {
				if !createMissing {
					_ = unix.Close(curFD)
					return -1, fs.ErrNotExist
				}
				mkMode := uint32(0o700)
				if isLeaf && leafMode != 0 {
					mkMode = leafMode
				}
				mkErr := unix.Mkdirat(curFD, seg, mkMode)
				if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
					_ = unix.Close(curFD)
					return -1, fmt.Errorf("创建目录 %s 失败: %w", curPath, mkErr)
				}
				nextFD, openErr = unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if openErr != nil {
					_ = unix.Close(curFD)
					return -1, fmt.Errorf("%w: %s", ErrVaultUnsafePath, curPath)
				}
				if mkErr == nil {
					var createdSt unix.Stat_t
					if fErr := unix.Fstat(nextFD, &createdSt); fErr != nil ||
						createdSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
						(int(createdSt.Uid) != os.Geteuid() && int(createdSt.Uid) != expectedUID) {
						_ = unix.Close(nextFD)
						_ = unix.Close(curFD)
						return -1, fmt.Errorf("%w: %s", ErrVaultUnsafePath, curPath)
					}
					_ = unix.Fchmod(nextFD, mkMode)
					if os.Geteuid() == 0 && expectedUID > 0 {
						_ = unix.Fchown(nextFD, expectedUID, expectedGID)
					}
				}
			} else if errors.Is(openErr, unix.ELOOP) || errors.Is(openErr, unix.ENOTDIR) {
				_ = unix.Close(curFD)
				return -1, fmt.Errorf("%w: %s", ErrVaultUnsafePath, curPath)
			} else {
				_ = unix.Close(curFD)
				return -1, fmt.Errorf("%w: %s (%v)", ErrVaultUnsafePath, curPath, openErr)
			}
		}

		var st unix.Stat_t
		if err := unix.Fstat(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, fmt.Errorf("%w: %s", ErrVaultUnsafePath, curPath)
		}
		if createMissing && isLeaf && leafMode != 0 && int(st.Uid) == expectedUID && st.Mode&0o6002 == 0 && fs.FileMode(st.Mode&0o777)&leafDisallowMask != 0 {
			if err := unix.Fchmod(nextFD, leafMode); err == nil {
				_ = unix.Fstat(nextFD, &st)
			}
		}
		if err := verifyUnixDirStat(&st, curPath, expectedUID, expectedGID, isLeaf, leafDisallowMask); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, err
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}
	return curFD, nil
}

func (s *VaultStore) targetOwnershipForUnix() (expectedUID int, expectedGID int, owner *DesktopVaultOwner) {
	if ow := DesktopOwnerForPath(s.BaseDir); ow != nil {
		return ow.UID, ow.GID, ow
	}
	return os.Geteuid(), os.Getegid(), nil
}

func (s *VaultStore) Load(profileHash string) (VaultData, error) {
	p, err := s.filePath(profileHash)
	if err != nil {
		return VaultData{}, err
	}
	leafName := filepath.Base(p)
	expectedUID, expectedGID, owner := s.targetOwnershipForUnix()

	var result VaultData
	runErr := RunAsDesktopUserFS(owner, func() error {
		dirFD, dirErr := OpenAnchoredUnixDir(s.BaseDir, expectedUID, expectedGID, false, 0o700, 0o077)
		if dirErr != nil {
			if errors.Is(dirErr, fs.ErrNotExist) {
				return nil
			}
			return dirErr
		}
		defer unix.Close(dirFD)

		var lstat unix.Stat_t
		if err := unix.Fstatat(dirFD, leafName, &lstat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			return fmt.Errorf("读取凭据文件属性失败: %w", err)
		}
		if lstat.Mode&unix.S_IFMT != unix.S_IFREG {
			return fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
		}

		fd, err := unix.Openat(dirFD, leafName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) {
				return fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
			}
			return fmt.Errorf("打开本机凭据配置失败: %w", err)
		}
		f := os.NewFile(uintptr(fd), p)
		defer f.Close()

		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return fmt.Errorf("读取凭据文件状态失败: %w", err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
		}
		if int(st.Uid) != expectedUID && int(st.Uid) != 0 {
			return fmt.Errorf("%w: 凭据文件属主不匹配 %s (uid=%d)", ErrVaultUnsafePath, p, st.Uid)
		}
		// Reject group/world readable or writable plaintext credential files.
		if st.Mode&0o077 != 0 {
			return fmt.Errorf("%w: 凭据文件权限过宽 %s (%#o)", ErrVaultUnsafePath, p, st.Mode&0o7777)
		}

		raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err != nil {
			return fmt.Errorf("读取本机凭据配置失败: %w", err)
		}
		var env unixVaultEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return fmt.Errorf("解析本机凭据配置失败: %w", err)
		}
		if env.Version != 1 {
			return errors.New("本机凭据配置版本不受支持")
		}
		if strings.TrimSpace(env.Protection) != vaultProtectionUnix0600 {
			return fmt.Errorf("本机凭据保护格式不受支持: %q", env.Protection)
		}
		result = env.Data.Sanitized()
		return nil
	})
	if runErr != nil {
		return VaultData{}, runErr
	}
	return result, nil
}

func randomVaultTempName() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf(".vault-%d-%s.tmp", os.Getpid(), hex.EncodeToString(buf[:])), nil
}

func (s *VaultStore) Save(profileHash string, data VaultData) error {
	p, err := s.filePath(profileHash)
	if err != nil {
		return err
	}
	leafName := filepath.Base(p)
	expectedUID, expectedGID, owner := s.targetOwnershipForUnix()

	env := unixVaultEnvelope{
		Version:    1,
		Protection: vaultProtectionUnix0600,
		Data:       data.Sanitized(),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')

	tmpName, err := randomVaultTempName()
	if err != nil {
		return err
	}

	return RunAsDesktopUserFS(owner, func() error {
		dirFD, err := OpenAnchoredUnixDir(s.BaseDir, expectedUID, expectedGID, true, 0o700, 0o077)
		if err != nil {
			return err
		}
		defer unix.Close(dirFD)

		var existingSt unix.Stat_t
		if err := unix.Fstatat(dirFD, leafName, &existingSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			if existingSt.Mode&unix.S_IFMT != unix.S_IFREG {
				return fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
			}
			if existingSt.Nlink > 1 {
				return fmt.Errorf("%w: 凭据文件存在硬链接 %s", ErrVaultUnsafePath, p)
			}
			if int(existingSt.Uid) != expectedUID && int(existingSt.Uid) != 0 {
				return fmt.Errorf("%w: 凭据文件属主不匹配 %s", ErrVaultUnsafePath, p)
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return err
		}

		tmpFD, err := unix.Openat(dirFD, tmpName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return fmt.Errorf("创建凭据临时文件失败: %w", err)
		}
		tmpFile := os.NewFile(uintptr(tmpFD), filepath.Join(s.BaseDir, tmpName))
		cleanup := true
		defer func() {
			if cleanup {
				_ = unix.Unlinkat(dirFD, tmpName, 0)
			}
		}()

		if os.Geteuid() == 0 && expectedUID > 0 {
			if err := unix.Fchown(tmpFD, expectedUID, expectedGID); err != nil {
				_ = tmpFile.Close()
				return fmt.Errorf("设置凭据临时文件属主失败: %w", err)
			}
		}
		if err := unix.Fchmod(tmpFD, 0o600); err != nil {
			_ = tmpFile.Close()
			return err
		}
		if _, err := tmpFile.Write(out); err != nil {
			_ = tmpFile.Close()
			return err
		}
		if err := tmpFile.Sync(); err != nil {
			_ = tmpFile.Close()
			return err
		}
		if err := tmpFile.Close(); err != nil {
			return err
		}
		if err := unix.Renameat(dirFD, tmpName, dirFD, leafName); err != nil {
			return fmt.Errorf("保存凭据配置失败: %w", err)
		}
		cleanup = false
		_ = unix.Fsync(dirFD)
		return nil
	})
}

func (s *VaultStore) deletePlatformFile(profileHash string) error {
	p, err := s.filePath(profileHash)
	if err != nil {
		return err
	}
	leafName := filepath.Base(p)
	expectedUID, expectedGID, owner := s.targetOwnershipForUnix()

	return RunAsDesktopUserFS(owner, func() error {
		dirFD, dirErr := OpenAnchoredUnixDir(s.BaseDir, expectedUID, expectedGID, false, 0o700, 0o077)
		if dirErr != nil {
			if errors.Is(dirErr, fs.ErrNotExist) {
				return nil
			}
			return dirErr
		}
		defer unix.Close(dirFD)

		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, leafName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
		}
		if err := unix.Unlinkat(dirFD, leafName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		return nil
	})
}
