//go:build darwin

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
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

const (
	defaultDarwinServicePlistDir         = "/Library/LaunchDaemons"
	defaultDarwinServiceRootDir          = "/Library/Application Support/EnterpriseVPN"
	defaultDarwinServiceBinDir           = defaultDarwinServiceRootDir + "/bin"
	defaultDarwinServiceCredDir          = defaultDarwinServiceRootDir + "/client-service"
	defaultDarwinClientServiceMaxLogSize = int64(5 * 1024 * 1024)
)

type DarwinServiceManager struct {
	PlistDir            string
	CredDir             string
	BinDir              string
	SessionTempDir      string
	GetEUIDFn           func() int
	RunCmdFn            func(ctx context.Context, name string, args ...string) ([]byte, int, error)
	EnsureOpenVPNFn     func(ctx context.Context) error
	VerifyRootDirFn     func(dir string, mode fs.FileMode) error
	bootoutTimeout      time.Duration
	bootoutPollInterval time.Duration
}

var darwinProbeTunnelLockFn = ProbeTunnelLock

func isSameProfileTunnelLockActive(tempBaseDir, profileHash string) bool {
	wantHash := strings.TrimSpace(profileHash)
	if wantHash == "" {
		return false
	}
	probe := darwinProbeTunnelLockFn
	if probe == nil {
		probe = ProbeTunnelLock
	}
	busy, holder := probe(tempBaseDir)
	if !busy {
		return false
	}
	holderHash := strings.TrimSpace(holder.ProfileHash)
	return holderHash == "" || holderHash == wantHash
}

func clearDarwinProfileTunnelDNSIfInactive(tempBaseDir, profileHash, dnsSlug string) bool {
	if isSameProfileTunnelLockActive(tempBaseDir, profileHash) {
		return false
	}
	if clearPlatformTunnelDNSFn != nil {
		clearPlatformTunnelDNSFn(dnsSlug)
	} else {
		clearPlatformTunnelDNS(dnsSlug)
	}
	return true
}

func (m *DarwinServiceManager) clearProfileTunnelDNSIfInactive(profile LoadedProfile) {
	dnsSlug := ProfileDNSSlug(profile.Profile.ProfileName, profile.ProfileHash)
	clearDarwinProfileTunnelDNSIfInactive(m.SessionTempDir, profile.ProfileHash, dnsSlug)
}

func isDarwinLaunchctlNotFound(ctx context.Context, out []byte, code int, err error) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	if code == 113 {
		return true
	}
	if code > 0 && strings.Contains(strings.ToLower(string(out)), "could not find service") {
		return true
	}
	return false
}

func formatDarwinCmdFailure(out []byte, err error) string {
	msg := strings.TrimSpace(string(out))
	if msg != "" {
		return msg
	}
	if err != nil {
		return err.Error()
	}
	return "unknown error"
}

func darwinCleanupCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx != nil && ctx.Err() == nil {
		return ctx, func() {}
	}
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func NewServiceManager() ServiceManager {
	return NewDarwinServiceManager()
}

func NewDarwinServiceManager() *DarwinServiceManager {
	return &DarwinServiceManager{
		PlistDir:        defaultDarwinServicePlistDir,
		CredDir:         defaultDarwinServiceCredDir,
		BinDir:          defaultDarwinServiceBinDir,
		GetEUIDFn:       os.Geteuid,
		RunCmdFn:        runDarwinLaunchctlCmd,
		EnsureOpenVPNFn: defaultDarwinEnsureOpenVPN,
		VerifyRootDirFn: ensureDarwinRootSecureDir,
	}
}

func runDarwinLaunchctlCmd(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err == nil {
		return out, 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return out, exitErr.ExitCode(), err
	}
	return out, -1, err
}

func defaultDarwinEnsureOpenVPN(ctx context.Context) error {
	_, err := NewDarwinRuntime().Prepare(ctx, nil)
	return err
}

func (m *DarwinServiceManager) binDir() string {
	if strings.TrimSpace(m.BinDir) != "" {
		return m.BinDir
	}
	return defaultDarwinServiceBinDir
}

func (m *DarwinServiceManager) plistDir() string {
	if strings.TrimSpace(m.PlistDir) != "" {
		return m.PlistDir
	}
	return defaultDarwinServicePlistDir
}

func (m *DarwinServiceManager) credDir() string {
	if strings.TrimSpace(m.CredDir) != "" {
		return m.CredDir
	}
	return defaultDarwinServiceCredDir
}

func (m *DarwinServiceManager) ServiceName(profile LoadedProfile) string {
	return version.DarwinClientDaemonPrefix + ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
}

func (m *DarwinServiceManager) ManagedBinaryPath(profile LoadedProfile) string {
	return filepath.Join(m.binDir(), version.ClientBinaryName+"-"+ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash))
}

func (m *DarwinServiceManager) plistPath(profile LoadedProfile) string {
	return filepath.Join(m.plistDir(), m.ServiceName(profile)+".plist")
}

func (m *DarwinServiceManager) credPath(profile LoadedProfile) string {
	// Key credentials strictly by full ProfileHash so profiles with identical names never share auth files.
	if err := validateProfileHash(profile.ProfileHash); err == nil {
		return filepath.Join(m.credDir(), profile.ProfileHash+".auth")
	}
	return filepath.Join(m.credDir(), ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)+".auth")
}

// ServiceLogPath returns the size-rotated log file path for a macOS LaunchDaemon client service.
func (m *DarwinServiceManager) ServiceLogPath(profile LoadedProfile) string {
	slug := ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
	return filepath.Join(filepath.Dir(m.credDir()), "logs", version.ClientBinaryName+"-"+slug+".log")
}

func (m *DarwinServiceManager) requireRoot() error {
	if m.GetEUIDFn == nil || m.GetEUIDFn() != 0 {
		return ErrElevationRequired
	}
	return nil
}

func verifyDarwinRootDirComponent(path string, strictLeaf bool) error {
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
	// Note: macOS /Library/Application Support is owned by root:admin (0:80) with mode 0755 (not group-writable).
	// Ancestors require root UID and no group/world write; strict leaf requires root:wheel (0:0).
	if st.Uid != 0 || (strictLeaf && st.Gid != 0) {
		return fmt.Errorf("%w: 系统服务目录属主不符合要求 (uid=%d gid=%d): %s", ErrUnsafeRuntimePath, st.Uid, st.Gid, path)
	}
	if st.Mode&0o6022 != 0 {
		return fmt.Errorf("%w: 系统服务目录存在组/全局写权限或特权位 (%#o): %s", ErrUnsafeRuntimePath, st.Mode&0o7777, path)
	}
	if strictLeaf && st.Mode&0o7000 != 0 {
		return fmt.Errorf("%w: 系统服务目录存在异常特殊权限位 (%#o): %s", ErrUnsafeRuntimePath, st.Mode&0o7777, path)
	}
	return nil
}

func ensureDarwinRootSecureDir(dir string, leafMode fs.FileMode) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	absDir = normalizeUnixAnchoredPath(absDir)
	chain, err := splitAbsUnixChain(absDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeRuntimePath, err)
	}
	for i, comp := range chain {
		strict := i == len(chain)-1
		err := verifyDarwinRootDirComponent(comp, strict)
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
		if vErr := verifyDarwinRootDirComponent(comp, strict); vErr != nil {
			return vErr
		}
	}
	return nil
}

func randomDarwinServiceTmp(dir, prefix string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf(".%s-%d-%s.tmp", prefix, os.Getpid(), hex.EncodeToString(buf[:]))), nil
}

func (m *DarwinServiceManager) writeAuthCreds(profile LoadedProfile, creds ServiceCredentials) (string, error) {
	cDir := m.credDir()
	verifyDir := m.VerifyRootDirFn
	if verifyDir == nil {
		verifyDir = ensureDarwinRootSecureDir
	}
	if err := verifyDir(cDir, 0o700); err != nil {
		return "", err
	}
	dst := m.credPath(profile)
	if info, err := os.Lstat(dst); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: %s", ErrVaultUnsafePath, dst)
		}
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')

	tmpPath, err := randomDarwinServiceTmp(cDir, "ovpn-auth")
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", fmt.Errorf("创建 macOS 服务凭据临时文件失败: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if os.Geteuid() == 0 {
		_ = f.Chown(0, 0)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", err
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
	return dst, nil
}

func (m *DarwinServiceManager) readAuthCreds(profile LoadedProfile) (ServiceCredentials, error) {
	p := m.credPath(profile)
	if info, err := os.Lstat(p); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return ServiceCredentials{}, fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return ServiceCredentials{}, fmt.Errorf("%w: macOS 服务凭据文件权限过宽 %s (%#o)", ErrVaultUnsafePath, p, info.Mode().Perm())
		}
	}
	raw, err := readRegularFileVerified(p)
	if err != nil {
		if errors.Is(err, ErrVaultUnsafePath) {
			return ServiceCredentials{}, err
		}
		return ServiceCredentials{}, fmt.Errorf("读取 macOS 服务凭据文件失败: %w", err)
	}
	var creds ServiceCredentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return ServiceCredentials{}, fmt.Errorf("解析 macOS 服务凭据失败: %w", err)
	}
	if strings.TrimSpace(creds.ProfileHash) != profile.ProfileHash {
		return ServiceCredentials{}, errors.New("服务凭据配置哈希与当前客户端不匹配")
	}
	return creds, nil
}

func (m *DarwinServiceManager) stageManagedBinary(profile LoadedProfile, srcExe string) (string, error) {
	binDir := m.binDir()
	dstExe := m.ManagedBinaryPath(profile)

	verifyDir := m.VerifyRootDirFn
	if verifyDir == nil {
		verifyDir = ensureDarwinRootSecureDir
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

	tmpPath, err := randomDarwinServiceTmp(binDir, "ovpn-bin")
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
	if err := verifyStagedClientBinary(dstExe, profile.ProfileHash); err != nil {
		return "", err
	}
	return dstExe, nil
}

func isSameDarwinPathFile(a, b string) bool {
	fiA, errA := os.Stat(a)
	fiB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fiA, fiB)
}

func snapshotDarwinRegularFileToBackup(srcPath string) (backupPath string, existed bool, err error) {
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
	bak, err := randomDarwinServiceTmp(filepath.Dir(srcPath), "ovpn-bin-bak")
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

func restoreDarwinBinaryBackup(backupPath, dstPath string) bool {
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
	return os.Rename(backupPath, dstPath) == nil
}

func atomicRestoreDarwinFile(dstPath string, data []byte, mode fs.FileMode, prefix string) {
	if strings.TrimSpace(dstPath) == "" || len(data) == 0 {
		return
	}
	if linfo, err := os.Lstat(dstPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return
		}
	}
	tmpPath, err := randomDarwinServiceTmp(filepath.Dir(dstPath), prefix)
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
	}
}

func (m *DarwinServiceManager) bootoutIdempotent(ctx context.Context, label, plistPath string) error {
	target := "system/" + label
	out, code, err := m.RunCmdFn(ctx, "/bin/launchctl", "bootout", target)
	if err != nil && code != 0 && code != 3 && code != 113 {
		out2, code2, err2 := m.RunCmdFn(ctx, "/bin/launchctl", "bootout", "system", plistPath)
		if err2 != nil && code2 != 0 && code2 != 3 && code2 != 113 {
			msg := strings.TrimSpace(string(out))
			if m2 := strings.TrimSpace(string(out2)); m2 != "" {
				msg = m2
			}
			return fmt.Errorf("launchctl bootout 失败 (exit=%d): %s", code2, msg)
		}
	}
	timeout := m.bootoutTimeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	pollInterval := m.bootoutPollInterval
	if pollInterval <= 0 {
		pollInterval = 150 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	for {
		pout, pcode, perr := m.RunCmdFn(ctx, "/bin/launchctl", "print", target)
		if perr != nil || pcode != 0 {
			if isDarwinLaunchctlNotFound(ctx, pout, pcode, perr) {
				return nil
			}
			if ctx != nil && ctx.Err() != nil {
				return fmt.Errorf("等待 launchd 服务 %s 停止卸载被取消: %w", label, ctx.Err())
			}
			if errors.Is(perr, context.DeadlineExceeded) || errors.Is(perr, context.Canceled) {
				return fmt.Errorf("等待 launchd 服务 %s 停止卸载失败: %w", label, perr)
			}
		}
		if time.Now().After(deadline) {
			break
		}
		if ctx != nil && ctx.Err() != nil {
			return fmt.Errorf("等待 launchd 服务 %s 停止卸载被取消: %w", label, ctx.Err())
		}
		time.Sleep(pollInterval)
	}
	return fmt.Errorf("等待 launchd 服务 %s 停止卸载超时", label)
}

func (m *DarwinServiceManager) Install(ctx context.Context, opts ServiceInstallOptions) (retErr error) {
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

	label := m.ServiceName(opts.Profile)
	dstBin := m.ManagedBinaryPath(opts.Profile)
	credDst := m.credPath(opts.Profile)
	pPath := m.plistPath(opts.Profile)

	var priorPlistRaw []byte
	serviceExisted := false
	wasLoaded := false
	wasRunning := false
	runAtLoad := true
	if pinfo, perr := os.Lstat(pPath); perr == nil && pinfo.Mode()&os.ModeSymlink == 0 && pinfo.Mode().IsRegular() {
		if raw, rerr := readRegularFileVerified(pPath); rerr == nil {
			priorPlistRaw = raw
			serviceExisted = true
			if prevRunAtLoad, parsed := ParseDarwinLaunchdRunAtLoad(string(raw)); parsed {
				runAtLoad = prevRunAtLoad
			}
		}
		out, code, printErr := m.RunCmdFn(ctx, "/bin/launchctl", "print", "system/"+label)
		if printErr == nil && code == 0 {
			wasLoaded = true
			outText := string(out)
			if strings.Contains(outText, "state = running") || strings.Contains(outText, "state = spawning") {
				wasRunning = true
			}
		} else if !isDarwinLaunchctlNotFound(ctx, out, code, printErr) {
			detail := formatDarwinCmdFailure(out, printErr)
			if printErr != nil {
				return fmt.Errorf("查询已有 launchd 服务状态失败 (exit=%d, %s): %w", code, detail, printErr)
			}
			return fmt.Errorf("查询已有 launchd 服务状态失败 (exit=%d): %s", code, detail)
		}
	}

	_, binStatErr := os.Lstat(dstBin)
	binExisted := binStatErr == nil
	binBackupPath := ""
	if binExisted && !isSameDarwinPathFile(exePath, dstBin) {
		if bak, ok, bakErr := snapshotDarwinRegularFileToBackup(dstBin); bakErr == nil && ok {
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
	wrotePlist := false
	bootedOut := false
	bootstrapped := false

	defer func() {
		if retErr == nil {
			return
		}
		cleanupCtx, cancelCleanup := darwinCleanupCtx(ctx)
		defer cancelCleanup()
		if serviceExisted {
			if bootstrapped {
				_ = m.bootoutIdempotent(cleanupCtx, label, pPath)
			}
			if wrotePlist && len(priorPlistRaw) > 0 {
				atomicRestoreDarwinFile(pPath, priorPlistRaw, 0o644, "ovpn-plist")
			}
			if wroteCred {
				if credExisted && len(priorCredRaw) > 0 {
					atomicRestoreDarwinFile(credDst, priorCredRaw, 0o600, "ovpn-auth")
				} else if !credExisted {
					if info, lerr := os.Lstat(credDst); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
						_ = os.Remove(credDst)
					}
				}
			}
			if stagedBin {
				if binExisted && binBackupPath != "" {
					if restoreDarwinBinaryBackup(binBackupPath, dstBin) {
						binBackupPath = ""
					}
				} else if !binExisted {
					if info, lerr := os.Lstat(dstBin); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
						_ = os.Remove(dstBin)
					}
				}
			}
			if (bootedOut || bootstrapped) && wasRunning {
				if _, code, err := m.RunCmdFn(cleanupCtx, "/bin/launchctl", "bootstrap", "system", pPath); err == nil && code == 0 {
					_, _, _ = m.RunCmdFn(cleanupCtx, "/bin/launchctl", "kickstart", "-k", "system/"+label)
				}
			}
			return
		}
		if bootstrapped {
			_ = m.bootoutIdempotent(cleanupCtx, label, pPath)
		}
		if wrotePlist {
			if info, lerr := os.Lstat(pPath); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
				_ = os.Remove(pPath)
			}
		}
		if wroteCred {
			if credExisted && len(priorCredRaw) > 0 {
				atomicRestoreDarwinFile(credDst, priorCredRaw, 0o600, "ovpn-auth")
			} else if !credExisted {
				if info, lerr := os.Lstat(credDst); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
					_ = os.Remove(credDst)
				}
				removeDirIfEmptyDarwinAnchored(m.credDir(), 0, 0)
			}
		}
		if stagedBin {
			if binExisted && binBackupPath != "" {
				if restoreDarwinBinaryBackup(binBackupPath, dstBin) {
					binBackupPath = ""
				}
			} else if !binExisted {
				if info, lerr := os.Lstat(dstBin); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
					_ = os.Remove(dstBin)
				}
				removeDirIfEmptyDarwinAnchored(filepath.Dir(dstBin), 0, 0)
			}
		}
		for _, subDir := range []string{filepath.Dir(dstBin), m.credDir()} {
			parent := filepath.Dir(subDir)
			if filepath.Base(parent) == "EnterpriseVPN" {
				removeDirIfEmptyDarwinAnchored(parent, 0, 0)
			}
		}
	}()

	managedExe, err := m.stageManagedBinary(opts.Profile, exePath)
	if err != nil {
		return err
	}
	stagedBin = true
	if _, err := m.writeAuthCreds(opts.Profile, creds); err != nil {
		return err
	}
	wroteCred = true
	if err := os.MkdirAll(m.plistDir(), 0o755); err != nil {
		return err
	}

	if info, err := os.Lstat(pPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: launchd plist 路径不安全: %s", ErrUnsafeRuntimePath, pPath)
		}
	}
	plistContent, err := RenderDarwinClientLaunchdPlistWithAutoStart(label, managedExe, runAtLoad)
	if err != nil {
		return err
	}

	tmpPlist, err := randomDarwinServiceTmp(m.plistDir(), "ovpn-plist")
	if err != nil {
		return err
	}
	pf, err := os.OpenFile(tmpPlist, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return fmt.Errorf("创建 launchd plist 临时文件失败: %w", err)
	}
	cleanupPlist := true
	defer func() {
		if cleanupPlist {
			_ = os.Remove(tmpPlist)
		}
	}()
	if _, err := pf.WriteString(plistContent); err != nil {
		_ = pf.Close()
		return err
	}
	_ = pf.Chmod(0o644)
	if os.Geteuid() == 0 {
		_ = pf.Chown(0, 0)
	}
	if err := pf.Sync(); err != nil {
		_ = pf.Close()
		return err
	}
	if err := pf.Close(); err != nil {
		return err
	}
	if out, code, err := m.RunCmdFn(ctx, "/usr/bin/plutil", "-lint", tmpPlist); err != nil || code != 0 {
		return fmt.Errorf("launchd plist 校验失败: %s", strings.TrimSpace(string(out)))
	}
	if err := os.Rename(tmpPlist, pPath); err != nil {
		return fmt.Errorf("落盘 launchd plist 失败: %w", err)
	}
	cleanupPlist = false
	wrotePlist = true

	if !serviceExisted || wasRunning {
		if err := m.bootoutIdempotent(ctx, label, pPath); err != nil {
			return err
		}
		bootedOut = true
		if out, code, err := m.RunCmdFn(ctx, "/bin/launchctl", "bootstrap", "system", pPath); err != nil || code != 0 {
			return fmt.Errorf("launchctl bootstrap 加载客户端服务失败 (exit=%d): %s", code, formatDarwinCmdFailure(out, err))
		}
		bootstrapped = true
		if out, code, err := m.RunCmdFn(ctx, "/bin/launchctl", "kickstart", "-k", "system/"+label); err != nil || code != 0 {
			return fmt.Errorf("launchctl kickstart 启动客户端服务失败 (exit=%d): %s", code, formatDarwinCmdFailure(out, err))
		}
	} else if wasLoaded {
		if err := m.bootoutIdempotent(ctx, label, pPath); err != nil {
			return err
		}
		bootedOut = true
	}
	return nil
}

func (m *DarwinServiceManager) Uninstall(ctx context.Context, profile LoadedProfile) error {
	if err := m.requireRoot(); err != nil {
		return err
	}
	label := m.ServiceName(profile)
	pPath := m.plistPath(profile)
	// Abort uninstall if launchd bootout fails so plist/binary/credentials are never removed
	// while the background tunnel service is still loaded and running.
	if err := m.bootoutIdempotent(ctx, label, pPath); err != nil {
		return fmt.Errorf("停止 macOS 客户端服务失败，已中止卸载以避免残留运行中隧道: %w", err)
	}
	m.clearProfileTunnelDNSIfInactive(profile)

	logBase := m.ServiceLogPath(profile)
	logDir := filepath.Dir(logBase)
	binPath := m.ManagedBinaryPath(profile)
	for _, fpath := range []string{pPath, m.credPath(profile), binPath, logBase, logBase + ".1"} {
		if info, err := os.Lstat(fpath); err == nil && info.Mode()&os.ModeSymlink == 0 {
			_ = os.Remove(fpath)
		}
	}
	removeDirIfEmptyDarwinAnchored(logDir, 0, 0)
	removeDirIfEmptyDarwinAnchored(m.credDir(), 0, 0)
	removeDirIfEmptyDarwinAnchored(filepath.Dir(binPath), 0, 0)
	for _, subDir := range []string{filepath.Dir(binPath), m.credDir(), logDir} {
		parent := filepath.Dir(subDir)
		if filepath.Base(parent) == "EnterpriseVPN" {
			removeDirIfEmptyDarwinAnchored(parent, 0, 0)
		}
	}
	return nil
}

func (m *DarwinServiceManager) Start(ctx context.Context, profile LoadedProfile) error {
	if err := m.requireRoot(); err != nil {
		return err
	}
	label := m.ServiceName(profile)
	pPath := m.plistPath(profile)
	if _, err := os.Stat(pPath); err != nil {
		return fmt.Errorf("客户端 launchd 服务尚未安装: %s", label)
	}
	pout, pcode, perr := m.RunCmdFn(ctx, "/bin/launchctl", "print", "system/"+label)
	bootstrapped := false
	if perr != nil || pcode != 0 {
		if !isDarwinLaunchctlNotFound(ctx, pout, pcode, perr) {
			detail := formatDarwinCmdFailure(pout, perr)
			if perr != nil {
				return fmt.Errorf("查询 launchd 服务状态失败 (exit=%d, %s): %w", pcode, detail, perr)
			}
			return fmt.Errorf("查询 launchd 服务状态失败 (exit=%d): %s", pcode, detail)
		}
		if out, code, err := m.RunCmdFn(ctx, "/bin/launchctl", "bootstrap", "system", pPath); err != nil || code != 0 {
			return fmt.Errorf("launchctl bootstrap 失败 (exit=%d): %s", code, formatDarwinCmdFailure(out, err))
		}
		bootstrapped = true
	}
	if out, code, err := m.RunCmdFn(ctx, "/bin/launchctl", "kickstart", "-k", "system/"+label); err != nil || code != 0 {
		if bootstrapped {
			cleanupCtx, cancelCleanup := darwinCleanupCtx(ctx)
			_ = m.bootoutIdempotent(cleanupCtx, label, pPath)
			cancelCleanup()
		}
		return fmt.Errorf("launchctl kickstart 失败 (exit=%d): %s", code, formatDarwinCmdFailure(out, err))
	}
	return nil
}

func (m *DarwinServiceManager) Stop(ctx context.Context, profile LoadedProfile) error {
	if err := m.requireRoot(); err != nil {
		return err
	}
	err := m.bootoutIdempotent(ctx, m.ServiceName(profile), m.plistPath(profile))
	m.clearProfileTunnelDNSIfInactive(profile)
	return err
}

func (m *DarwinServiceManager) Restart(ctx context.Context, profile LoadedProfile) error {
	if err := m.Stop(ctx, profile); err != nil {
		return err
	}
	return m.Start(ctx, profile)
}

func (m *DarwinServiceManager) Status(ctx context.Context, profile LoadedProfile) (ServiceStatusInfo, error) {
	label := m.ServiceName(profile)
	pPath := m.plistPath(profile)
	info := ServiceStatusInfo{
		Installed:   false,
		State:       domain.ServiceNotInstalled,
		ServiceName: label,
		ConfigPath:  pPath,
	}
	if _, err := os.Stat(pPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return info, nil
		}
		return info, fmt.Errorf("检查 launchd plist 文件失败: %w", err)
	}
	info.Installed = true
	out, code, err := m.RunCmdFn(ctx, "/bin/launchctl", "print", "system/"+label)
	if err != nil || code != 0 {
		if isDarwinLaunchctlNotFound(ctx, out, code, err) {
			info.State = domain.ServiceStopped
			return info, nil
		}
		detail := formatDarwinCmdFailure(out, err)
		info.State = domain.ServiceUnknown
		info.Detail = detail
		if err != nil {
			return info, fmt.Errorf("查询 launchd 服务状态失败 (exit=%d, %s): %w", code, detail, err)
		}
		return info, fmt.Errorf("查询 launchd 服务状态失败 (exit=%d): %s", code, detail)
	}
	outText := string(out)
	switch {
	case strings.Contains(outText, "state = running"):
		info.State = domain.ServiceRunning
	case strings.Contains(outText, "state = spawning"):
		info.State = domain.ServiceStartPending
	case strings.Contains(outText, "state = terminating"):
		info.State = domain.ServiceStopPending
	default:
		info.State = domain.ServiceStopped
	}
	return info, nil
}

func (m *DarwinServiceManager) appendRotatedServiceLog(logPath, msg string, maxBytes int64) {
	trimmedPath := strings.TrimSpace(logPath)
	trimmedMsg := strings.TrimSpace(msg)
	if trimmedPath == "" || trimmedMsg == "" {
		return
	}
	if maxBytes <= 0 {
		maxBytes = defaultDarwinClientServiceMaxLogSize
	}
	logDir := filepath.Dir(trimmedPath)
	verifyDir := m.VerifyRootDirFn
	if verifyDir == nil {
		verifyDir = ensureDarwinRootSecureDir
	}
	if err := verifyDir(logDir, 0o700); err != nil {
		return
	}
	if dirFD, err := unix.Open(logDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
		_ = unix.Fchmod(dirFD, 0o700)
		if os.Geteuid() == 0 {
			_ = unix.Fchown(dirFD, 0, 0)
		}
		_ = unix.Close(dirFD)
	}

	backupPath := trimmedPath + ".1"
	if binfo, err := os.Lstat(backupPath); err == nil {
		if binfo.Mode()&os.ModeSymlink != 0 || !binfo.Mode().IsRegular() {
			return
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return
	}

	if linfo, err := os.Lstat(trimmedPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return
		}
		if linfo.Size() >= maxBytes {
			if binfo, berr := os.Lstat(backupPath); berr == nil {
				if binfo.Mode()&os.ModeSymlink != 0 || !binfo.Mode().IsRegular() {
					return
				}
				_ = os.Remove(backupPath)
			}
			if os.Rename(trimmedPath, backupPath) == nil {
				if bfd, berr := unix.Open(backupPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); berr == nil {
					var bst unix.Stat_t
					if unix.Fstat(bfd, &bst) == nil && bst.Mode&unix.S_IFMT == unix.S_IFREG {
						_ = unix.Fchmod(bfd, 0o600)
						if os.Geteuid() == 0 {
							_ = unix.Fchown(bfd, 0, 0)
						}
					}
					_ = unix.Close(bfd)
				}
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return
	}

	f, err := os.OpenFile(trimmedPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink > 1 {
		return
	}
	_ = unix.Fchmod(int(f.Fd()), 0o600)
	if os.Geteuid() == 0 {
		_ = unix.Fchown(int(f.Fd()), 0, 0)
	}
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), trimmedMsg)
}

func (m *DarwinServiceManager) Run(ctx context.Context, profile LoadedProfile, engine *SessionEngine, logf func(string)) error {
	if !profile.Bound {
		return errors.New("未绑定网关配置，无法以服务模式运行")
	}
	if _, err := m.readAuthCreds(profile); err != nil {
		return err
	}
	loadCreds := func() (ServiceCredentials, error) {
		return m.readAuthCreds(profile)
	}
	logPath := m.ServiceLogPath(profile)
	var logMu sync.Mutex
	combinedLogf := func(msg string) {
		if logf != nil {
			logf(msg)
		}
		logMu.Lock()
		m.appendRotatedServiceLog(logPath, msg, defaultDarwinClientServiceMaxLogSize)
		logMu.Unlock()
	}
	return runServiceDaemonWithLoader(ctx, engine, profile.Profile, loadCreds, defaultDaemonTiming(), combinedLogf)
}
