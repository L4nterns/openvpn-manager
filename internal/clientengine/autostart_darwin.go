//go:build darwin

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
	"strings"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/version"
)

type DarwinAutostartManager struct {
	UserHomeDir string
	TargetUID   int
	TargetGID   int
	EnvLookupFn func(string) string
	GetEUIDFn   func() int
	RunCmdFn    func(ctx context.Context, name string, args ...string) ([]byte, int, error)
}

func NewAutostartManager() AutostartManager {
	return NewDarwinAutostartManager()
}

func NewDarwinAutostartManager() *DarwinAutostartManager {
	return &DarwinAutostartManager{
		TargetUID:   -1,
		TargetGID:   -1,
		EnvLookupFn: os.Getenv,
		GetEUIDFn:   os.Geteuid,
		RunCmdFn:    runDarwinLaunchctlCmd,
	}
}

func (m *DarwinAutostartManager) envLookup() func(string) string {
	if m.EnvLookupFn != nil {
		return m.EnvLookupFn
	}
	return os.Getenv
}

func (m *DarwinAutostartManager) euid() int {
	if m.GetEUIDFn != nil {
		return m.GetEUIDFn()
	}
	return os.Geteuid()
}

func (m *DarwinAutostartManager) resolveContext() (homeDir string, uid int, gid int, err error) {
	if strings.TrimSpace(m.UserHomeDir) != "" {
		homeDir = filepath.Clean(m.UserHomeDir)
		uid = m.TargetUID
		gid = m.TargetGID
		if uid < 0 {
			uid = os.Geteuid()
		}
		if gid < 0 {
			gid = os.Getegid()
		}
		return homeDir, uid, gid, nil
	}
	euid := m.euid()
	lookup := m.envLookup()
	if euid == 0 {
		ow := ResolveDesktopVaultOwner(0, lookup)
		if ow == nil {
			return "", 0, 0, errors.New("未能识别当前桌面登录用户，无法配置用户级 LaunchAgent 开机自启")
		}
		return ow.HomeDir, ow.UID, ow.GID, nil
	}
	home, herr := os.UserHomeDir()
	if herr != nil || !filepath.IsAbs(home) {
		return "", 0, 0, errors.New("无法定位当前用户主目录")
	}
	return filepath.Clean(home), os.Geteuid(), os.Getegid(), nil
}

func (m *DarwinAutostartManager) EntryName(profile LoadedProfile) string {
	return version.DarwinClientAgentPrefix + ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
}

func (m *DarwinAutostartManager) ManagedBinaryPath(profile LoadedProfile) (string, error) {
	homeDir, _, _, err := m.resolveContext()
	if err != nil {
		return "", err
	}
	return filepath.Join(homeDir, "Library", "Application Support", "EnterpriseVPN", "bin", version.ClientBinaryName+"-"+ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)), nil
}

func (m *DarwinAutostartManager) PlistPath(profile LoadedProfile) (string, error) {
	homeDir, _, _, err := m.resolveContext()
	if err != nil {
		return "", err
	}
	return filepath.Join(homeDir, "Library", "LaunchAgents", m.EntryName(profile)+".plist"), nil
}

func randomDarwinAutostartTmpName(prefix string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf(".%s-%d-%s.tmp", prefix, os.Getpid(), hex.EncodeToString(buf[:])), nil
}

func writeAnchoredDarwinFile(
	dir string,
	leafName string,
	data []byte,
	dirMode uint32,
	dirDisallowMask fs.FileMode,
	fileMode uint32,
	uid, gid int,
	tmpPrefix string,
	verifyTmp func(tmpPath string) error,
) error {
	dirFD, err := OpenAnchoredUnixDir(dir, uid, gid, true, dirMode, dirDisallowMask)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	fullDst := filepath.Join(dir, leafName)
	var existingSt unix.Stat_t
	if err := unix.Fstatat(dirFD, leafName, &existingSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if existingSt.Mode&unix.S_IFMT != unix.S_IFREG || existingSt.Nlink > 1 || (int(existingSt.Uid) != uid && int(existingSt.Uid) != 0) {
			return fmt.Errorf("%w: %s", ErrVaultUnsafePath, fullDst)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}

	tmpName, err := randomDarwinAutostartTmpName(tmpPrefix)
	if err != nil {
		return err
	}
	tmpFD, err := unix.Openat(dirFD, tmpName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, fileMode)
	if err != nil {
		return err
	}
	tmpFull := filepath.Join(dir, tmpName)
	tmpFile := os.NewFile(uintptr(tmpFD), tmpFull)
	cleanup := true
	defer func() {
		if cleanup {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()

	if os.Geteuid() == 0 && uid > 0 {
		if err := unix.Fchown(tmpFD, uid, gid); err != nil {
			_ = tmpFile.Close()
			return err
		}
	}
	if err := unix.Fchmod(tmpFD, fileMode); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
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
	if verifyTmp != nil {
		if err := verifyTmp(tmpFull); err != nil {
			return err
		}
	}
	if err := unix.Renameat(dirFD, tmpName, dirFD, leafName); err != nil {
		return err
	}
	cleanup = false
	_ = unix.Fsync(dirFD)
	return nil
}

func (m *DarwinAutostartManager) Enable(ctx context.Context, opts AutostartEnableOptions) (retErr error) {
	if !opts.Profile.Bound {
		return errors.New("当前客户端未绑定网关配置，无法开启开机自启")
	}
	if err := validateProfileHash(opts.Profile.ProfileHash); err != nil {
		return err
	}
	homeDir, uid, gid, err := m.resolveContext()
	if err != nil {
		return err
	}
	exePath := strings.TrimSpace(opts.ExecutablePath)
	if exePath == "" {
		exePath, err = ResolveSelfExecutable()
		if err != nil {
			return err
		}
	}

	slug := ProfileSlug(opts.Profile.Profile.ProfileName, opts.Profile.ProfileHash)
	binDir := filepath.Join(homeDir, "Library", "Application Support", "EnterpriseVPN", "bin")
	binName := version.ClientBinaryName + "-" + slug
	managedExe := filepath.Join(binDir, binName)
	agentsDir := filepath.Join(homeDir, "Library", "LaunchAgents")
	label := m.EntryName(opts.Profile)
	plistName := label + ".plist"
	plistPath := filepath.Join(agentsDir, plistName)

	_, binExisted := os.Lstat(managedExe)
	_, plistExisted := os.Lstat(plistPath)
	stagedBin := false
	wrotePlist := false
	defer func() {
		if retErr == nil {
			return
		}
		if wrotePlist && errors.Is(plistExisted, fs.ErrNotExist) {
			if dirFD, dErr := OpenAnchoredUnixDir(agentsDir, uid, gid, false, 0o755, 0o022); dErr == nil {
				var st unix.Stat_t
				if fErr := unix.Fstatat(dirFD, plistName, &st, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
					_ = unix.Unlinkat(dirFD, plistName, 0)
				}
				_ = unix.Close(dirFD)
			}
		}
		if stagedBin && errors.Is(binExisted, fs.ErrNotExist) {
			if dirFD, dErr := OpenAnchoredUnixDir(binDir, uid, gid, false, 0o700, 0o077); dErr == nil {
				var st unix.Stat_t
				if fErr := unix.Fstatat(dirFD, binName, &st, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
					_ = unix.Unlinkat(dirFD, binName, 0)
				}
				_ = unix.Close(dirFD)
			}
			RemoveDirIfEmptyUnixAnchored(binDir, uid, gid)
			RemoveDirIfEmptyUnixAnchored(filepath.Join(homeDir, "Library", "Application Support", "EnterpriseVPN"), uid, gid)
		}
	}()

	sameBin := false
	if srcInfo, err1 := os.Stat(exePath); err1 == nil {
		if dstInfo, err2 := os.Stat(managedExe); err2 == nil && os.SameFile(srcInfo, dstInfo) {
			sameBin = true
		}
	}
	if sameBin {
		if err := verifyStagedClientBinary(managedExe, opts.Profile.ProfileHash); err != nil {
			return err
		}
	} else {
		payload, err := readBoundClientExecutable(exePath, opts.Profile)
		if err != nil {
			return err
		}
		if err := writeAnchoredDarwinFile(
			binDir, binName, payload,
			0o700, 0o077, 0o700,
			uid, gid, "ovpn-auto-bin",
			func(tmpPath string) error {
				return verifyStagedClientBinary(tmpPath, opts.Profile.ProfileHash)
			},
		); err != nil {
			return fmt.Errorf("部署 macOS 开机自启托管副本失败: %w", err)
		}
		stagedBin = true
	}

	plistContent, err := RenderDarwinClientLaunchAgentPlist(label, managedExe)
	if err != nil {
		return err
	}
	var lintFn func(string) error
	if m.RunCmdFn != nil {
		lintFn = func(tmpPath string) error {
			if out, code, lerr := m.RunCmdFn(ctx, "/usr/bin/plutil", "-lint", tmpPath); lerr != nil || code != 0 {
				return fmt.Errorf("macOS LaunchAgent plist 校验失败: %s", strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	if err := writeAnchoredDarwinFile(
		agentsDir, plistName, []byte(plistContent),
		0o755, 0o022, 0o644,
		uid, gid, "ovpn-auto-plist",
		lintFn,
	); err != nil {
		return fmt.Errorf("写入 macOS LaunchAgent 配置失败: %w", err)
	}
	wrotePlist = true
	return nil
}

func (m *DarwinAutostartManager) sweepUserTempArtifacts() {
	homeDir, uid, gid, err := m.resolveContext()
	if err != nil {
		return
	}
	agentsDir := filepath.Join(homeDir, "Library", "LaunchAgents")
	binDir := filepath.Join(homeDir, "Library", "Application Support", "EnterpriseVPN", "bin")
	sweepManagedUnixTempFilesAnchored(agentsDir, uid, gid, 0o022, []string{".ovpn-auto-plist-"})
	sweepManagedUnixTempFilesAnchored(binDir, uid, gid, 0o077, []string{".ovpn-auto-bin-"})
	RemoveDirIfEmptyUnixAnchored(binDir, uid, gid)
	RemoveDirIfEmptyUnixAnchored(filepath.Join(homeDir, "Library", "Application Support", "EnterpriseVPN"), uid, gid)
}

func (m *DarwinAutostartManager) Disable(_ context.Context, profile LoadedProfile) error {
	if !profile.Bound {
		return nil
	}
	homeDir, uid, gid, err := m.resolveContext()
	if err != nil {
		return err
	}
	slug := ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
	agentsDir := filepath.Join(homeDir, "Library", "LaunchAgents")
	plistName := m.EntryName(profile) + ".plist"
	binDir := filepath.Join(homeDir, "Library", "Application Support", "EnterpriseVPN", "bin")
	binName := version.ClientBinaryName + "-" + slug

	if dirFD, dErr := OpenAnchoredUnixDir(agentsDir, uid, gid, false, 0o755, 0o022); dErr == nil {
		var st unix.Stat_t
		if fErr := unix.Fstatat(dirFD, plistName, &st, unix.AT_SYMLINK_NOFOLLOW); fErr == nil {
			if st.Mode&unix.S_IFMT == unix.S_IFREG {
				if uErr := unix.Unlinkat(dirFD, plistName, 0); uErr != nil && !errors.Is(uErr, unix.ENOENT) {
					_ = unix.Close(dirFD)
					return fmt.Errorf("移除 macOS 开机自启配置 (%s) 失败: %w", plistName, uErr)
				}
			} else {
				_ = unix.Close(dirFD)
				return fmt.Errorf("%w: 开机自启配置路径非常规文件: %s", ErrUnsafeRuntimePath, filepath.Join(agentsDir, plistName))
			}
		}
		sweepManagedUnixTempFilesAtFD(dirFD, agentsDir, []string{".ovpn-auto-plist-"})
		_ = unix.Close(dirFD)
	}
	if dirFD, dErr := OpenAnchoredUnixDir(binDir, uid, gid, false, 0o700, 0o077); dErr == nil {
		var st unix.Stat_t
		if fErr := unix.Fstatat(dirFD, binName, &st, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
			if uErr := unix.Unlinkat(dirFD, binName, 0); uErr != nil && !errors.Is(uErr, unix.ENOENT) {
				_ = unix.Close(dirFD)
				return fmt.Errorf("移除 macOS 开机自启托管程序 (%s) 失败: %w", binName, uErr)
			}
		}
		sweepManagedUnixTempFilesAtFD(dirFD, binDir, []string{".ovpn-auto-bin-"})
		_ = unix.Close(dirFD)
	}
	RemoveDirIfEmptyUnixAnchored(binDir, uid, gid)
	RemoveDirIfEmptyUnixAnchored(filepath.Join(homeDir, "Library", "Application Support", "EnterpriseVPN"), uid, gid)
	return nil
}

func (m *DarwinAutostartManager) Status(_ context.Context, profile LoadedProfile) (AutostartStatusInfo, error) {
	info := AutostartStatusInfo{Enabled: false}
	if !profile.Bound {
		return info, nil
	}
	homeDir, uid, gid, err := m.resolveContext()
	if err != nil {
		return info, nil
	}
	slug := ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
	label := m.EntryName(profile)
	agentsDir := filepath.Join(homeDir, "Library", "LaunchAgents")
	plistName := label + ".plist"
	info.Name = label
	info.ConfigPath = filepath.Join(agentsDir, plistName)
	info.TargetPath = filepath.Join(homeDir, "Library", "Application Support", "EnterpriseVPN", "bin", version.ClientBinaryName+"-"+slug)

	dirFD, dErr := OpenAnchoredUnixDir(agentsDir, uid, gid, false, 0o755, 0o022)
	if dErr != nil {
		return info, nil
	}
	defer unix.Close(dirFD)

	var lstat unix.Stat_t
	if err := unix.Fstatat(dirFD, plistName, &lstat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return info, nil
	}
	if lstat.Mode&unix.S_IFMT != unix.S_IFREG || lstat.Nlink > 1 || (int(lstat.Uid) != uid && int(lstat.Uid) != 0) {
		return info, nil
	}
	fd, oErr := unix.Openat(dirFD, plistName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if oErr != nil {
		return info, nil
	}
	f := os.NewFile(uintptr(fd), info.ConfigPath)
	defer f.Close()
	raw, rErr := io.ReadAll(io.LimitReader(f, 64*1024))
	if rErr != nil {
		return info, nil
	}
	info.Enabled = ParseDarwinLaunchAgentEnabled(string(raw))
	return info, nil
}
