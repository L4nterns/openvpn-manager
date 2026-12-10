//go:build linux

package clientengine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

const defaultLinuxServiceBinDir = "/var/lib/enterprise-vpn/bin"

type LinuxServiceManager struct {
	UnitDir         string
	CredDir         string
	BinDir          string
	GetEUIDFn       func() int
	RunCmdFn        func(ctx context.Context, name string, args ...string) ([]byte, error)
	EnsureOpenVPNFn func(ctx context.Context) error
	VerifyRootDirFn func(dir string, mode fs.FileMode) error
}

func NewServiceManager() ServiceManager {
	return NewLinuxServiceManager()
}

func NewLinuxServiceManager() *LinuxServiceManager {
	return &LinuxServiceManager{
		UnitDir:         "/etc/systemd/system",
		CredDir:         "/etc/enterprise-vpn/service",
		BinDir:          defaultLinuxServiceBinDir,
		GetEUIDFn:       os.Geteuid,
		RunCmdFn:        runLinuxSystemctlCmd,
		EnsureOpenVPNFn: defaultLinuxEnsureOpenVPN,
		VerifyRootDirFn: ensureLinuxRootSecureDir,
	}
}

func runLinuxSystemctlCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" {
		for _, cand := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				name = cand
				break
			}
		}
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func defaultLinuxEnsureOpenVPN(ctx context.Context) error {
	_, err := NewLinuxRuntime().Prepare(ctx, nil)
	return err
}

func (m *LinuxServiceManager) binDir() string {
	if strings.TrimSpace(m.BinDir) != "" {
		return m.BinDir
	}
	return defaultLinuxServiceBinDir
}

func (m *LinuxServiceManager) ServiceName(profile LoadedProfile) string {
	return version.LinuxClientServicePrefix + ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash) + ".service"
}

// ManagedBinaryPath returns the root-controlled executable copy path used by systemd ExecStart.
func (m *LinuxServiceManager) ManagedBinaryPath(profile LoadedProfile) string {
	return filepath.Join(m.binDir(), version.ClientBinaryName+"-"+ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash))
}

func (m *LinuxServiceManager) unitPath(profile LoadedProfile) string {
	return filepath.Join(m.UnitDir, m.ServiceName(profile))
}

func sanitizeSystemdLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.ReplaceAll(s, "%", "%%")
}

func quoteSystemdExecArg(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "%", "%%")
	s = strings.ReplaceAll(s, "$", "$$")
	return `"` + s + `"`
}

func RenderSystemdUnit(exePath, profileName string) string {
	lines := []string{
		"[Unit]",
		fmt.Sprintf("Description=Enterprise VPN Client (%s)", sanitizeSystemdLine(profileName)),
		"After=network-online.target",
		"Wants=network-online.target",
		"",
		"[Service]",
		"Type=simple",
		fmt.Sprintf("ExecStart=%s service run", quoteSystemdExecArg(exePath)),
		"Restart=on-failure",
		"RestartSec=5",
		"User=root",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	}
	return strings.Join(lines, "\n")
}

func (m *LinuxServiceManager) requireRoot() error {
	if m.GetEUIDFn == nil || m.GetEUIDFn() != 0 {
		return ErrElevationRequired
	}
	return nil
}

func verifyLinuxRootDirComponent(path string, strictLeaf bool) error {
	linfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
		return fmt.Errorf("%w: 系统目录组件包含符号链接或非目录: %s", ErrUnsafeRuntimePath, path)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: O_NOFOLLOW 打开系统目录失败 %s: %v", ErrUnsafeRuntimePath, path, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%w: 读取系统目录属性失败 %s: %v", ErrUnsafeRuntimePath, path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: 路径不是目录: %s", ErrUnsafeRuntimePath, path)
	}
	if st.Uid != 0 || (strictLeaf && st.Gid != 0) {
		return fmt.Errorf("%w: 系统服务目录属主必须为 root:root (uid=%d gid=%d): %s", ErrUnsafeRuntimePath, st.Uid, st.Gid, path)
	}
	// Reject group/world write bits and SUID/SGID on every component from / down.
	if st.Mode&0o6022 != 0 {
		return fmt.Errorf("%w: 系统服务目录存在组/全局写权限或特权位 (%#o): %s", ErrUnsafeRuntimePath, st.Mode&0o7777, path)
	}
	if strictLeaf && st.Mode&0o7000 != 0 {
		return fmt.Errorf("%w: 系统服务目录存在异常特殊权限位 (%#o): %s", ErrUnsafeRuntimePath, st.Mode&0o7777, path)
	}
	return nil
}

// ensureLinuxRootSecureDir validates every component from "/" down to dir has no symlinks,
// is owned by root, and has no group/world write permissions, creating missing leaf dirs safely.
func ensureLinuxRootSecureDir(dir string, leafMode fs.FileMode) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	chain, err := splitAbsUnixChain(absDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeRuntimePath, err)
	}
	for i, comp := range chain {
		strict := i == len(chain)-1
		err := verifyLinuxRootDirComponent(comp, strict)
		if err == nil {
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if comp == "/" {
			return err
		}
		createMode := fs.FileMode(0o755)
		if strict {
			createMode = leafMode
		}
		if mkErr := os.Mkdir(comp, createMode); mkErr != nil && !errors.Is(mkErr, fs.ErrExist) {
			return fmt.Errorf("创建系统托管目录失败 %s: %w", comp, mkErr)
		}
		fd, openErr := unix.Open(comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			return fmt.Errorf("%w: 验证新建系统目录失败 %s: %v", ErrUnsafeRuntimePath, comp, openErr)
		}
		chmodErr := unix.Fchmod(fd, uint32(createMode))
		var chownErr error
		if chmodErr == nil && os.Geteuid() == 0 {
			chownErr = unix.Fchown(fd, 0, 0)
		}
		_ = unix.Close(fd)
		if chmodErr != nil {
			return chmodErr
		}
		if chownErr != nil {
			return chownErr
		}
		if vErr := verifyLinuxRootDirComponent(comp, strict); vErr != nil {
			return vErr
		}
	}
	return nil
}

func syncLinuxDir(dir string) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	_ = unix.Fsync(fd)
	_ = unix.Close(fd)
}

func randomLinuxServiceTmp(dir, prefix string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf(".%s-%d-%s.tmp", prefix, os.Getpid(), hex.EncodeToString(buf[:]))), nil
}

func (m *LinuxServiceManager) writeServiceCreds(creds ServiceCredentials) (string, error) {
	if err := validateProfileHash(creds.ProfileHash); err != nil {
		return "", err
	}
	verifyDir := m.VerifyRootDirFn
	if verifyDir == nil {
		verifyDir = ensureLinuxRootSecureDir
	}
	if err := verifyDir(m.CredDir, 0o700); err != nil {
		return "", err
	}
	if dirFD, err := unix.Open(m.CredDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
		_ = unix.Fchmod(dirFD, 0o700)
		if os.Geteuid() == 0 {
			_ = unix.Fchown(dirFD, 0, 0)
		}
		_ = unix.Close(dirFD)
	}
	dst := filepath.Join(m.CredDir, creds.ProfileHash+".json")
	if info, err := os.Lstat(dst); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: %s", ErrVaultUnsafePath, dst)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	tmpPath, err := randomLinuxServiceTmp(m.CredDir, "svc-cred")
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", fmt.Errorf("创建 Linux 服务凭据临时文件失败: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", err
	}
	if os.Geteuid() == 0 {
		if err := f.Chown(0, 0); err != nil {
			_ = f.Close()
			return "", err
		}
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return "", err
	}
	cleanup = false
	syncLinuxDir(m.CredDir)
	return dst, nil
}

func (m *LinuxServiceManager) stageManagedBinary(profile LoadedProfile, srcExe string) (string, error) {
	binDir := m.binDir()
	dstExe := m.ManagedBinaryPath(profile)

	verifyDir := m.VerifyRootDirFn
	if verifyDir == nil {
		verifyDir = ensureLinuxRootSecureDir
	}
	if err := verifyDir(binDir, 0o755); err != nil {
		return "", err
	}

	if linfo, err := os.Lstat(dstExe); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return "", fmt.Errorf("%w: 系统托管副本路径包含符号链接或非常规文件: %s", ErrUnsafeRuntimePath, dstExe)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}

	// If installing from the already-managed copy itself, verify overlay and enforce 0755 root:root.
	if srcInfo, err1 := os.Stat(srcExe); err1 == nil {
		if dstInfo, err2 := os.Stat(dstExe); err2 == nil && os.SameFile(srcInfo, dstInfo) {
			if err := verifyStagedClientBinary(dstExe, profile.ProfileHash); err != nil {
				return "", err
			}
			_ = os.Chmod(dstExe, 0o755)
			if os.Geteuid() == 0 {
				_ = os.Chown(dstExe, 0, 0)
			}
			return dstExe, nil
		}
	}

	payload, err := readBoundClientExecutable(srcExe, profile)
	if err != nil {
		return "", err
	}

	tmpPath, err := randomLinuxServiceTmp(binDir, "ovpn-bin")
	if err != nil {
		return "", err
	}
	tmp, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", fmt.Errorf("创建系统托管程序临时文件失败: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("写入系统托管程序副本失败: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(0, 0); err != nil {
			_ = tmp.Close()
			return "", err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := verifyStagedClientBinary(tmpPath, profile.ProfileHash); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, dstExe); err != nil {
		return "", fmt.Errorf("原子替换系统托管程序副本失败: %w", err)
	}
	cleanup = false
	syncLinuxDir(binDir)

	if err := verifyStagedClientBinary(dstExe, profile.ProfileHash); err != nil {
		return "", err
	}
	return dstExe, nil
}

func isSameUnixPathFile(a, b string) bool {
	fiA, errA := os.Stat(a)
	fiB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fiA, fiB)
}

func snapshotLinuxRegularFileToBackup(srcPath string) (backupPath string, existed bool, err error) {
	linfo, err := os.Lstat(srcPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return "", true, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, srcPath)
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return "", true, err
	}
	defer in.Close()
	bak, err := randomLinuxServiceTmp(filepath.Dir(srcPath), "ovpn-bin-bak")
	if err != nil {
		return "", true, err
	}
	out, err := os.OpenFile(bak, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", true, err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(bak)
		return "", true, err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(bak)
		return "", true, err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(bak)
		return "", true, err
	}
	return bak, true, nil
}

func restoreLinuxBinaryBackup(backupPath, dstPath string) bool {
	if backupPath == "" || dstPath == "" {
		return false
	}
	if linfo, err := os.Lstat(dstPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return false
		}
	}
	_ = os.Chmod(backupPath, 0o755)
	if os.Geteuid() == 0 {
		_ = os.Chown(backupPath, 0, 0)
	}
	if err := os.Rename(backupPath, dstPath); err != nil {
		return false
	}
	syncLinuxDir(filepath.Dir(dstPath))
	return true
}

func atomicRestoreLinuxFile(dstPath string, data []byte, mode fs.FileMode, prefix string) {
	if strings.TrimSpace(dstPath) == "" || len(data) == 0 {
		return
	}
	if linfo, err := os.Lstat(dstPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return
		}
	}
	tmpPath, err := randomLinuxServiceTmp(filepath.Dir(dstPath), prefix)
	if err != nil {
		return
	}
	f, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return
	}
	_ = f.Chmod(mode)
	if os.Geteuid() == 0 {
		_ = f.Chown(0, 0)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return
	}
	if err := f.Close(); err != nil {
		return
	}
	if err := os.Rename(tmpPath, dstPath); err == nil {
		cleanup = false
		syncLinuxDir(filepath.Dir(dstPath))
	}
}

func isLinuxSystemdEnabledOutput(out string, err error) bool {
	state := strings.ToLower(strings.TrimSpace(out))
	switch state {
	case "enabled", "enabled-runtime", "static", "alias":
		return true
	case "disabled", "masked", "masked-runtime", "indirect", "generated", "transient", "not-found", "bad":
		return false
	default:
		return err == nil
	}
}

func linuxCleanupCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx != nil && ctx.Err() == nil {
		return ctx, func() {}
	}
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func (m *LinuxServiceManager) Install(ctx context.Context, opts ServiceInstallOptions) (retErr error) {
	if err := m.requireRoot(); err != nil {
		return err
	}
	creds, err := validateServiceInstallOptions(opts)
	if err != nil {
		return err
	}
	if m.EnsureOpenVPNFn != nil {
		if err := m.EnsureOpenVPNFn(ctx); err != nil {
			return err
		}
	}
	exePath := strings.TrimSpace(opts.ExecutablePath)
	if exePath == "" {
		exePath, err = ResolveSelfExecutable()
		if err != nil {
			return err
		}
	}

	dstBin := m.ManagedBinaryPath(opts.Profile)
	credDst := filepath.Join(m.CredDir, creds.ProfileHash+".json")
	up := m.unitPath(opts.Profile)
	unit := m.ServiceName(opts.Profile)

	var priorUnitRaw []byte
	serviceExisted := false
	wasRunning := false
	wasEnabled := true
	if uinfo, uerr := os.Lstat(up); uerr == nil && uinfo.Mode()&os.ModeSymlink == 0 && uinfo.Mode().IsRegular() {
		if raw, rerr := readRegularFileVerified(up); rerr == nil {
			priorUnitRaw = raw
			serviceExisted = true
		}
		if out, actErr := m.RunCmdFn(ctx, "systemctl", "is-active", unit); actErr == nil || strings.TrimSpace(string(out)) == "activating" || strings.TrimSpace(string(out)) == "reloading" {
			state := strings.TrimSpace(string(out))
			if state == "active" || state == "activating" || state == "reloading" {
				wasRunning = true
			}
		}
		enOut, enErr := m.RunCmdFn(ctx, "systemctl", "is-enabled", unit)
		wasEnabled = isLinuxSystemdEnabledOutput(string(enOut), enErr)
	}

	_, binStatErr := os.Lstat(dstBin)
	binExisted := binStatErr == nil
	binBackupPath := ""
	if binExisted && !isSameUnixPathFile(exePath, dstBin) {
		if bak, ok, bakErr := snapshotLinuxRegularFileToBackup(dstBin); bakErr == nil && ok {
			binBackupPath = bak
		}
	}

	var priorCredRaw []byte
	credExisted := false
	if raw, rerr := readRegularFileVerified(credDst); rerr == nil {
		priorCredRaw = raw
		credExisted = true
	}
	defer func() {
		zeroBytes(priorCredRaw)
		if binBackupPath != "" {
			_ = os.Remove(binBackupPath)
		}
	}()

	stagedBin := false
	wroteCred := false
	wroteUnit := false
	reloadedDaemon := false
	enabledUnit := false
	startAttempted := false

	defer func() {
		if retErr == nil {
			return
		}
		cleanupCtx, cancelCleanup := linuxCleanupCtx(ctx)
		defer cancelCleanup()
		if serviceExisted {
			if startAttempted && !wasRunning {
				_, _ = m.RunCmdFn(cleanupCtx, "systemctl", "stop", unit)
			}
			if wroteUnit && len(priorUnitRaw) > 0 {
				atomicRestoreLinuxFile(up, priorUnitRaw, 0o644, "ovpn-unit")
			}
			if wroteCred {
				if credExisted && len(priorCredRaw) > 0 {
					atomicRestoreLinuxFile(credDst, priorCredRaw, 0o600, "svc-cred")
				} else if !credExisted {
					if info, lerr := os.Lstat(credDst); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
						_ = os.Remove(credDst)
					}
				}
			}
			if stagedBin {
				if binExisted && binBackupPath != "" {
					if restoreLinuxBinaryBackup(binBackupPath, dstBin) {
						binBackupPath = ""
					}
				} else if !binExisted {
					if info, lerr := os.Lstat(dstBin); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
						_ = os.Remove(dstBin)
					}
				}
			}
			if wroteUnit || reloadedDaemon {
				_, _ = m.RunCmdFn(cleanupCtx, "systemctl", "daemon-reload")
			}
			if wasRunning {
				_, _ = m.RunCmdFn(cleanupCtx, "systemctl", "restart", unit)
			}
			return
		}
		if startAttempted {
			_, _ = m.RunCmdFn(cleanupCtx, "systemctl", "stop", unit)
		}
		if enabledUnit {
			_, _ = m.RunCmdFn(cleanupCtx, "systemctl", "disable", "--now", unit)
		}
		if wroteUnit {
			if info, lerr := os.Lstat(up); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
				_ = os.Remove(up)
			}
			_, _ = m.RunCmdFn(cleanupCtx, "systemctl", "daemon-reload")
		}
		if wroteCred {
			if credExisted && len(priorCredRaw) > 0 {
				atomicRestoreLinuxFile(credDst, priorCredRaw, 0o600, "svc-cred")
			} else if !credExisted {
				if info, lerr := os.Lstat(credDst); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
					_ = os.Remove(credDst)
				}
				_ = os.Remove(m.CredDir)
			}
		}
		if stagedBin {
			if binExisted && binBackupPath != "" {
				if restoreLinuxBinaryBackup(binBackupPath, dstBin) {
					binBackupPath = ""
				}
			} else if !binExisted {
				if info, lerr := os.Lstat(dstBin); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
					_ = os.Remove(dstBin)
				}
				_ = os.Remove(filepath.Dir(dstBin))
			}
		}
		for _, subDir := range []string{filepath.Dir(dstBin), m.CredDir} {
			parent := filepath.Dir(subDir)
			if filepath.Base(parent) == "enterprise-vpn" {
				_ = os.Remove(parent)
			}
		}
	}()

	managedExe, err := m.stageManagedBinary(opts.Profile, exePath)
	if err != nil {
		return err
	}
	stagedBin = true
	if _, err := m.writeServiceCreds(creds); err != nil {
		return err
	}
	wroteCred = true
	verifyDir := m.VerifyRootDirFn
	if verifyDir == nil {
		verifyDir = ensureLinuxRootSecureDir
	}
	if err := verifyDir(m.UnitDir, 0o755); err != nil {
		return err
	}
	if info, err := os.Lstat(up); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: systemd 单元路径不安全: %s", ErrUnsafeRuntimePath, up)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	unitContent := RenderSystemdUnit(managedExe, opts.Profile.Profile.ProfileName)
	tmpUnit, err := randomLinuxServiceTmp(m.UnitDir, "ovpn-unit")
	if err != nil {
		return err
	}
	uf, err := os.OpenFile(tmpUnit, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return fmt.Errorf("创建 systemd 服务单元临时文件失败: %w", err)
	}
	cleanupUnit := true
	defer func() {
		if cleanupUnit {
			_ = os.Remove(tmpUnit)
		}
	}()
	if _, err := uf.WriteString(unitContent); err != nil {
		_ = uf.Close()
		return fmt.Errorf("写入 systemd 服务单元失败: %w", err)
	}
	if err := uf.Chmod(0o644); err != nil {
		_ = uf.Close()
		return err
	}
	if os.Geteuid() == 0 {
		if err := uf.Chown(0, 0); err != nil {
			_ = uf.Close()
			return err
		}
	}
	if err := uf.Sync(); err != nil {
		_ = uf.Close()
		return fmt.Errorf("同步 systemd 服务单元失败: %w", err)
	}
	if err := uf.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpUnit, up); err != nil {
		return fmt.Errorf("落盘 systemd 服务单元失败: %w", err)
	}
	cleanupUnit = false
	syncLinuxDir(m.UnitDir)
	wroteUnit = true

	if out, err := m.RunCmdFn(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload 失败: %s", strings.TrimSpace(string(out)))
	}
	reloadedDaemon = true
	if !serviceExisted || wasEnabled {
		if out, err := m.RunCmdFn(ctx, "systemctl", "enable", unit); err != nil {
			return fmt.Errorf("启用 systemd 服务自启失败: %s", strings.TrimSpace(string(out)))
		}
		enabledUnit = true
	}
	if !serviceExisted || wasRunning {
		startAttempted = true
		if out, err := m.RunCmdFn(ctx, "systemctl", "restart", unit); err != nil {
			return fmt.Errorf("启动 systemd 服务失败: %s", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (m *LinuxServiceManager) Uninstall(ctx context.Context, profile LoadedProfile) error {
	if err := m.requireRoot(); err != nil {
		return err
	}
	unit := m.ServiceName(profile)
	up := m.unitPath(profile)
	_, unitStatErr := os.Lstat(up)
	unitExists := unitStatErr == nil

	out, stopErr := m.RunCmdFn(ctx, "systemctl", "disable", "--now", unit)
	if stopErr != nil && unitExists {
		// Fail closed — only delete unit/binary/credentials when systemctl is-active
		// explicitly confirms the unit is inactive/failed/dead/not-found.
		activeOut, activeErr := m.RunCmdFn(ctx, "systemctl", "is-active", unit)
		activeState := strings.TrimSpace(string(activeOut))
		confirmedStopped := activeErr != nil && (activeState == "inactive" || activeState == "failed" || activeState == "dead" || activeState == "unknown" || activeState == "not-found")
		if !confirmedStopped {
			return fmt.Errorf("停止 systemd 服务失败，已中止卸载以避免残留运行中隧道: %s", strings.TrimSpace(string(out)))
		}
	}
	CleanupStaleTunnelDNS()
	if info, err := os.Lstat(up); err == nil && info.Mode()&os.ModeSymlink == 0 {
		_ = os.Remove(up)
	}
	credPath := filepath.Join(m.CredDir, profile.ProfileHash+".json")
	if info, err := os.Lstat(credPath); err == nil && info.Mode()&os.ModeSymlink == 0 {
		_ = os.Remove(credPath)
	}
	binPath := m.ManagedBinaryPath(profile)
	if info, err := os.Lstat(binPath); err == nil && info.Mode()&os.ModeSymlink == 0 {
		_ = os.Remove(binPath)
	}
	_ = os.Remove(m.CredDir)
	_ = os.Remove(filepath.Dir(binPath))
	for _, subDir := range []string{filepath.Dir(binPath), m.CredDir} {
		parent := filepath.Dir(subDir)
		if filepath.Base(parent) == "enterprise-vpn" {
			_ = os.Remove(parent)
		}
	}
	_, _ = m.RunCmdFn(ctx, "systemctl", "daemon-reload")
	return nil
}

func (m *LinuxServiceManager) Start(ctx context.Context, profile LoadedProfile) error {
	if err := m.requireRoot(); err != nil {
		return err
	}
	out, err := m.RunCmdFn(ctx, "systemctl", "start", m.ServiceName(profile))
	if err != nil {
		return fmt.Errorf("启动 systemd 服务失败: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LinuxServiceManager) Stop(ctx context.Context, profile LoadedProfile) error {
	if err := m.requireRoot(); err != nil {
		return err
	}
	out, err := m.RunCmdFn(ctx, "systemctl", "stop", m.ServiceName(profile))
	if err != nil {
		return fmt.Errorf("停止 systemd 服务失败: %s", strings.TrimSpace(string(out)))
	}
	CleanupStaleTunnelDNS()
	return nil
}

func (m *LinuxServiceManager) Restart(ctx context.Context, profile LoadedProfile) error {
	if err := m.requireRoot(); err != nil {
		return err
	}
	out, err := m.RunCmdFn(ctx, "systemctl", "restart", m.ServiceName(profile))
	if err != nil {
		return fmt.Errorf("重启 systemd 服务失败: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LinuxServiceManager) Status(ctx context.Context, profile LoadedProfile) (ServiceStatusInfo, error) {
	unit := m.ServiceName(profile)
	up := m.unitPath(profile)
	info := ServiceStatusInfo{
		Installed:   false,
		State:       domain.ServiceNotInstalled,
		ServiceName: unit,
		ConfigPath:  up,
	}
	if _, err := os.Stat(up); err != nil {
		return info, nil
	}
	info.Installed = true
	out, err := m.RunCmdFn(ctx, "systemctl", "is-active", unit)
	state := strings.TrimSpace(string(out))
	if err == nil && state == "active" {
		info.State = domain.ServiceRunning
	} else if state == "activating" {
		info.State = domain.ServiceStartPending
	} else if state == "deactivating" {
		info.State = domain.ServiceStopPending
	} else {
		info.State = domain.ServiceStopped
	}
	return info, nil
}

func (m *LinuxServiceManager) Run(ctx context.Context, profile LoadedProfile, engine *SessionEngine, logf func(string)) error {
	if !profile.Bound {
		return errors.New("未绑定网关配置，无法以服务模式运行")
	}
	if _, err := readUnixServiceCreds(m.CredDir, profile.ProfileHash); err != nil {
		return err
	}
	loadCreds := func() (ServiceCredentials, error) {
		return readUnixServiceCreds(m.CredDir, profile.ProfileHash)
	}
	return runServiceDaemonWithLoader(ctx, engine, profile.Profile, loadCreds, defaultDaemonTiming(), logf)
}
