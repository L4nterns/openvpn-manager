//go:build linux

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

type LinuxAutostartManager struct {
	UserConfigDir string
	TargetUID     int
	TargetGID     int
	EnvLookupFn   func(string) string
	GetEUIDFn     func() int
}

func NewAutostartManager() AutostartManager {
	return NewLinuxAutostartManager()
}

func NewLinuxAutostartManager() *LinuxAutostartManager {
	return &LinuxAutostartManager{
		TargetUID:   -1,
		TargetGID:   -1,
		EnvLookupFn: os.Getenv,
		GetEUIDFn:   os.Geteuid,
	}
}

func (m *LinuxAutostartManager) envLookup() func(string) string {
	if m.EnvLookupFn != nil {
		return m.EnvLookupFn
	}
	return os.Getenv
}

func (m *LinuxAutostartManager) euid() int {
	if m.GetEUIDFn != nil {
		return m.GetEUIDFn()
	}
	return os.Geteuid()
}

func (m *LinuxAutostartManager) resolveContext() (cfgDir string, uid int, gid int, owner *DesktopVaultOwner, err error) {
	if strings.TrimSpace(m.UserConfigDir) != "" {
		cfgDir = filepath.Clean(m.UserConfigDir)
		uid = m.TargetUID
		gid = m.TargetGID
		if uid < 0 {
			uid = os.Geteuid()
		}
		if gid < 0 {
			gid = os.Getegid()
		}
		return cfgDir, uid, gid, DesktopOwnerForPath(cfgDir), nil
	}
	euid := m.euid()
	lookup := m.envLookup()
	if euid == 0 {
		ow := ResolveDesktopVaultOwner(0, lookup)
		if ow == nil {
			return "", 0, 0, nil, errors.New("未能识别当前桌面登录用户，无法配置桌面开机自启")
		}
		return filepath.Join(ow.HomeDir, ".config"), ow.UID, ow.GID, ow, nil
	}
	if xdg := strings.TrimSpace(lookup("XDG_CONFIG_HOME")); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Clean(xdg), os.Geteuid(), os.Getegid(), nil, nil
	}
	if dir, uerr := os.UserConfigDir(); uerr == nil && filepath.IsAbs(dir) {
		return filepath.Clean(dir), os.Geteuid(), os.Getegid(), nil, nil
	}
	home, herr := os.UserHomeDir()
	if herr != nil || !filepath.IsAbs(home) {
		return "", 0, 0, nil, errors.New("无法定位当前用户配置目录")
	}
	return filepath.Join(filepath.Clean(home), ".config"), os.Geteuid(), os.Getegid(), nil, nil
}

func (m *LinuxAutostartManager) EntryName(profile LoadedProfile) string {
	return version.LinuxClientServicePrefix + ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash) + ".desktop"
}

func (m *LinuxAutostartManager) ManagedBinaryPath(profile LoadedProfile) (string, error) {
	cfgDir, _, _, _, err := m.resolveContext()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, "enterprise-vpn", "bin", version.ClientBinaryName+"-"+ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)), nil
}

func (m *LinuxAutostartManager) DesktopFilePath(profile LoadedProfile) (string, error) {
	cfgDir, _, _, _, err := m.resolveContext()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, "autostart", m.EntryName(profile)), nil
}

func randomLinuxAutostartTmpName(prefix string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf(".%s-%d-%s.tmp", prefix, os.Getpid(), hex.EncodeToString(buf[:])), nil
}

func writeAnchoredUnixFile(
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

	tmpName, err := randomLinuxAutostartTmpName(tmpPrefix)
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

func (m *LinuxAutostartManager) Enable(_ context.Context, opts AutostartEnableOptions) error {
	if !opts.Profile.Bound {
		return errors.New("当前客户端未绑定网关配置，无法开启开机自启")
	}
	if err := validateProfileHash(opts.Profile.ProfileHash); err != nil {
		return err
	}
	cfgDir, uid, gid, owner, err := m.resolveContext()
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
	binDir := filepath.Join(cfgDir, "enterprise-vpn", "bin")
	binName := version.ClientBinaryName + "-" + slug
	managedExe := filepath.Join(binDir, binName)
	autostartDir := filepath.Join(cfgDir, "autostart")
	desktopName := m.EntryName(opts.Profile)

	return RunAsDesktopUserFS(owner, func() (retErr error) {
		_, binExisted := os.Lstat(managedExe)
		stagedBin := false
		defer func() {
			if retErr == nil || !stagedBin || !errors.Is(binExisted, fs.ErrNotExist) {
				return
			}
			if dirFD, dErr := OpenAnchoredUnixDir(binDir, uid, gid, false, 0o700, 0o077); dErr == nil {
				var st unix.Stat_t
				if fErr := unix.Fstatat(dirFD, binName, &st, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
					_ = unix.Unlinkat(dirFD, binName, 0)
				}
				_ = unix.Close(dirFD)
			}
			RemoveDirIfEmptyUnixAnchored(binDir, uid, gid)
			RemoveDirIfEmptyUnixAnchored(filepath.Join(cfgDir, "enterprise-vpn"), uid, gid)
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
			if err := writeAnchoredUnixFile(
				binDir, binName, payload,
				0o700, 0o077, 0o700,
				uid, gid, "ovpn-auto-bin",
				func(tmpPath string) error {
					return verifyStagedClientBinary(tmpPath, opts.Profile.ProfileHash)
				},
			); err != nil {
				return fmt.Errorf("部署开机自启托管副本失败: %w", err)
			}
			stagedBin = true
		}

		desktopContent, err := RenderLinuxDesktopAutostart(opts.Profile.Profile.ProfileName, managedExe)
		if err != nil {
			return err
		}
		if err := writeAnchoredUnixFile(
			autostartDir, desktopName, []byte(desktopContent),
			0o700, 0o002, 0o600,
			uid, gid, "ovpn-auto-desktop",
			nil,
		); err != nil {
			return fmt.Errorf("写入 XDG 开机自启配置失败: %w", err)
		}
		return nil
	})
}

func (m *LinuxAutostartManager) sweepUserTempArtifacts() {
	cfgDir, uid, gid, owner, err := m.resolveContext()
	if err != nil {
		return
	}
	autostartDir := filepath.Join(cfgDir, "autostart")
	binDir := filepath.Join(cfgDir, "enterprise-vpn", "bin")
	_ = RunAsDesktopUserFS(owner, func() error {
		sweepManagedUnixTempFilesAnchored(autostartDir, uid, gid, 0o002, []string{".ovpn-auto-desktop-"})
		sweepManagedUnixTempFilesAnchored(binDir, uid, gid, 0o077, []string{".ovpn-auto-bin-"})
		RemoveDirIfEmptyUnixAnchored(binDir, uid, gid)
		RemoveDirIfEmptyUnixAnchored(filepath.Join(cfgDir, "enterprise-vpn"), uid, gid)
		return nil
	})
}

func (m *LinuxAutostartManager) Disable(_ context.Context, profile LoadedProfile) error {
	if !profile.Bound {
		return nil
	}
	cfgDir, uid, gid, owner, err := m.resolveContext()
	if err != nil {
		return err
	}
	slug := ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
	autostartDir := filepath.Join(cfgDir, "autostart")
	desktopName := m.EntryName(profile)
	binDir := filepath.Join(cfgDir, "enterprise-vpn", "bin")
	binName := version.ClientBinaryName + "-" + slug

	return RunAsDesktopUserFS(owner, func() error {
		if dirFD, dErr := OpenAnchoredUnixDir(autostartDir, uid, gid, false, 0o700, 0o002); dErr == nil {
			var st unix.Stat_t
			if fErr := unix.Fstatat(dirFD, desktopName, &st, unix.AT_SYMLINK_NOFOLLOW); fErr == nil {
				if st.Mode&unix.S_IFMT == unix.S_IFREG {
					if uErr := unix.Unlinkat(dirFD, desktopName, 0); uErr != nil && !errors.Is(uErr, unix.ENOENT) {
						_ = unix.Close(dirFD)
						return fmt.Errorf("移除 Linux 开机自启配置 (%s) 失败: %w", desktopName, uErr)
					}
				} else {
					_ = unix.Close(dirFD)
					return fmt.Errorf("%w: 开机自启配置路径非常规文件: %s", ErrUnsafeRuntimePath, filepath.Join(autostartDir, desktopName))
				}
			}
			sweepManagedUnixTempFilesAtFD(dirFD, autostartDir, []string{".ovpn-auto-desktop-"})
			_ = unix.Close(dirFD)
		}
		if dirFD, dErr := OpenAnchoredUnixDir(binDir, uid, gid, false, 0o700, 0o077); dErr == nil {
			var st unix.Stat_t
			if fErr := unix.Fstatat(dirFD, binName, &st, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
				if uErr := unix.Unlinkat(dirFD, binName, 0); uErr != nil && !errors.Is(uErr, unix.ENOENT) {
					_ = unix.Close(dirFD)
					return fmt.Errorf("移除 Linux 开机自启托管程序 (%s) 失败: %w", binName, uErr)
				}
			}
			sweepManagedUnixTempFilesAtFD(dirFD, binDir, []string{".ovpn-auto-bin-"})
			_ = unix.Close(dirFD)
		}
		RemoveDirIfEmptyUnixAnchored(binDir, uid, gid)
		RemoveDirIfEmptyUnixAnchored(filepath.Join(cfgDir, "enterprise-vpn"), uid, gid)
		return nil
	})
}

func (m *LinuxAutostartManager) Status(_ context.Context, profile LoadedProfile) (AutostartStatusInfo, error) {
	info := AutostartStatusInfo{Enabled: false}
	if !profile.Bound {
		return info, nil
	}
	cfgDir, uid, gid, owner, err := m.resolveContext()
	if err != nil {
		return info, nil
	}
	slug := ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
	desktopName := m.EntryName(profile)
	autostartDir := filepath.Join(cfgDir, "autostart")
	info.Name = desktopName
	info.ConfigPath = filepath.Join(autostartDir, desktopName)
	info.TargetPath = filepath.Join(cfgDir, "enterprise-vpn", "bin", version.ClientBinaryName+"-"+slug)

	_ = RunAsDesktopUserFS(owner, func() error {
		dirFD, dErr := OpenAnchoredUnixDir(autostartDir, uid, gid, false, 0o700, 0o002)
		if dErr != nil {
			return nil
		}
		defer unix.Close(dirFD)

		var lstat unix.Stat_t
		if err := unix.Fstatat(dirFD, desktopName, &lstat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil
		}
		if lstat.Mode&unix.S_IFMT != unix.S_IFREG || lstat.Nlink > 1 || (int(lstat.Uid) != uid && int(lstat.Uid) != 0) {
			return nil
		}
		fd, oErr := unix.Openat(dirFD, desktopName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oErr != nil {
			return nil
		}
		f := os.NewFile(uintptr(fd), info.ConfigPath)
		defer f.Close()
		raw, rErr := io.ReadAll(io.LimitReader(f, 64*1024))
		if rErr != nil {
			return nil
		}
		info.Enabled = ParseLinuxDesktopAutostartEnabled(string(raw))
		return nil
	})
	return info, nil
}
