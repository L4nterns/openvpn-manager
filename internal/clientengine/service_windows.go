//go:build windows

package clientengine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

const (
	vaultProtectionMachineDPAPI = "windows-dpapi-local-machine"
	windowsServicePrefix        = version.WindowsClientServicePrefix
)

type windowsServiceCredEnvelope struct {
	Version    int    `json:"version"`
	Protection string `json:"protection"`
	PayloadB64 string `json:"payload_b64"`
}

type windowsSCM interface {
	OpenService(name string) (windowsSCMService, error)
	CreateService(name, exepath string, c mgr.Config, args ...string) (windowsSCMService, error)
	Disconnect() error
}

type windowsSCMService interface {
	Config() (mgr.Config, error)
	UpdateConfig(c mgr.Config) error
	SetRecoveryActions(recoveryActions []mgr.RecoveryAction, resetPeriod uint32) error
	SetRecoveryActionsOnNonCrashFailures(flag bool) error
	Start(args ...string) error
	Control(c svc.Cmd) (svc.Status, error)
	Query() (svc.Status, error)
	Delete() error
	Close() error
}

type realWindowsSCM struct {
	m *mgr.Mgr
}

func connectRealWindowsSCM() (windowsSCM, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	return &realWindowsSCM{m: m}, nil
}

func (r *realWindowsSCM) OpenService(name string) (windowsSCMService, error) {
	s, err := r.m.OpenService(name)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (r *realWindowsSCM) CreateService(name, exepath string, c mgr.Config, args ...string) (windowsSCMService, error) {
	s, err := r.m.CreateService(name, exepath, c, args...)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (r *realWindowsSCM) Disconnect() error {
	return r.m.Disconnect()
}

// ProtectMachineBytes encrypts credentials using machine-scoped DPAPI so LocalSystem services can decrypt them.
func ProtectMachineBytes(plain, entropy []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("待加密服务凭据为空")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(plain)),
		Data: &plain[0],
	}
	var entropyBlob *windows.DataBlob
	if len(entropy) > 0 {
		entropyBlob = &windows.DataBlob{
			Size: uint32(len(entropy)),
			Data: &entropy[0],
		}
	}
	desc, _ := windows.UTF16PtrFromString("EnterpriseVPN Client Service")

	var outBlob windows.DataBlob
	err := windows.CryptProtectData(
		&inBlob,
		desc,
		entropyBlob,
		0,
		nil,
		windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN,
		&outBlob,
	)
	runtime.KeepAlive(plain)
	runtime.KeepAlive(entropy)
	if err != nil {
		return nil, fmt.Errorf("Windows DPAPI (LOCAL_MACHINE) 加密失败: %w", err)
	}
	defer func() {
		if outBlob.Data != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
		}
	}()
	src := unsafe.Slice(outBlob.Data, outBlob.Size)
	out := make([]byte, len(src))
	copy(out, src)
	return out, nil
}

func UnprotectMachineBytes(cipher, entropy []byte) ([]byte, error) {
	return UnprotectBytes(cipher, entropy)
}

type WindowsServiceManager struct {
	ServiceCredDir     string
	ServiceBinDir      string
	IsElevatedFn       func() bool
	RunCmdFn           func(ctx context.Context, name string, args ...string) ([]byte, int, error)
	OpenSCMFn          func() (windowsSCM, error)
	EnsureAdminOwnerFn func(target string) error
	EnsureTrustedDirFn func(dir string, allowReplaceNonEmpty bool) error
	SelfExePathFn      func() (string, error)
	PrepareRuntimeFn   func(ctx context.Context) error
	HasAutostartTaskFn func(ctx context.Context, profile LoadedProfile) bool

	removePathFn    func(string) error
	renamePathFn    func(string, string) error
	chmodPathFn     func(string, os.FileMode) error
	retrySleepFn    func(time.Duration)
	svcStartTimeout time.Duration
	svcStopTimeout  time.Duration
	svcPollInterval time.Duration
}

func NewServiceManager() ServiceManager {
	return NewWindowsServiceManager()
}

func NewWindowsServiceManager() *WindowsServiceManager {
	progData := infra.ResolveWindowsProgramDataDir()
	return &WindowsServiceManager{
		ServiceCredDir:     filepath.Join(progData, "EnterpriseVPN", "service"),
		ServiceBinDir:      filepath.Join(progData, "EnterpriseVPN", "bin"),
		IsElevatedFn:       isCurrentProcessElevated,
		RunCmdFn:           runWindowsCommand,
		EnsureAdminOwnerFn: EnsureAdminOwnershipWindows,
		EnsureTrustedDirFn: infra.EnsureTrustedWindowsSystemDir,
	}
}

func (m *WindowsServiceManager) binDir() string {
	if strings.TrimSpace(m.ServiceBinDir) != "" {
		return m.ServiceBinDir
	}
	if strings.TrimSpace(m.ServiceCredDir) != "" {
		return filepath.Join(filepath.Dir(m.ServiceCredDir), "bin")
	}
	return filepath.Join(infra.ResolveWindowsProgramDataDir(), "EnterpriseVPN", "bin")
}

func (m *WindowsServiceManager) openSCM() (windowsSCM, error) {
	if m.OpenSCMFn != nil {
		return m.OpenSCMFn()
	}
	return connectRealWindowsSCM()
}

func (m *WindowsServiceManager) ServiceName(profile LoadedProfile) string {
	return windowsServicePrefix + ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
}

// ManagedBinaryPath returns the hardened system-managed copy path used by Windows SCM.
func (m *WindowsServiceManager) ManagedBinaryPath(profile LoadedProfile) string {
	return filepath.Join(m.binDir(), version.ClientBinaryName+"-"+ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)+".exe")
}

func (m *WindowsServiceManager) CredFilePath(profileHash string) (string, error) {
	if err := validateProfileHash(profileHash); err != nil {
		return "", err
	}
	return filepath.Join(m.ServiceCredDir, profileHash+".json"), nil
}

func (m *WindowsServiceManager) ensureAdminOwner(target string) error {
	return ensureWindowsAdminOwner(target, m.EnsureAdminOwnerFn, m.RunCmdFn)
}

func (m *WindowsServiceManager) ensureTrustedSystemDir(dir string) error {
	if m.EnsureTrustedDirFn != nil {
		return m.EnsureTrustedDirFn(dir, false)
	}
	return infra.EnsureTrustedWindowsSystemDir(dir, false)
}

func (m *WindowsServiceManager) lockEnterpriseParentACL(ctx context.Context, childDir string) error {
	if err := m.ensureTrustedSystemDir(childDir); err != nil {
		return err
	}
	if err := ensureNoReparseInChain(childDir); err != nil {
		return err
	}
	return lockWindowsEnterpriseParentACL(ctx, childDir, m.ensureAdminOwner, m.RunCmdFn)
}

func (m *WindowsServiceManager) lockAdminSystemDirACL(ctx context.Context, dir, label string) error {
	return lockWindowsPathACL(ctx, dir, true, windowsACLAdminOnly, m.ensureAdminOwner, m.RunCmdFn, "锁定"+label+"目录 ACL 失败")
}

func (m *WindowsServiceManager) lockAdminSystemFileACL(ctx context.Context, targetFile, label string) error {
	if targetFile == "" {
		return nil
	}
	return lockWindowsPathACL(ctx, targetFile, false, windowsACLAdminOnly, m.ensureAdminOwner, m.RunCmdFn, "锁定"+label+"文件 ACL 失败")
}

func (m *WindowsServiceManager) lockSharedBinDirACL(ctx context.Context, dir string) error {
	return lockWindowsPathACL(ctx, dir, true, windowsACLSharedRX, m.ensureAdminOwner, m.RunCmdFn, "锁定系统托管程序目录 ACL 失败")
}

func (m *WindowsServiceManager) lockSharedBinFileACL(ctx context.Context, targetFile string) error {
	if targetFile == "" {
		return nil
	}
	return lockWindowsPathACL(ctx, targetFile, false, windowsACLSharedRX, m.ensureAdminOwner, m.RunCmdFn, "锁定系统托管程序文件 ACL 失败")
}

func (m *WindowsServiceManager) lockServiceDirACL(ctx context.Context) error {
	if err := m.lockEnterpriseParentACL(ctx, m.ServiceCredDir); err != nil {
		return err
	}
	// LocalMachine DPAPI secrets must be readable only by Administrators and LocalSystem.
	return m.lockAdminSystemDirACL(ctx, m.ServiceCredDir, "服务凭据")
}

func (m *WindowsServiceManager) lockServiceFileACL(ctx context.Context, credFile string) error {
	return m.lockAdminSystemFileACL(ctx, credFile, "服务凭据")
}

func (m *WindowsServiceManager) ensureAndLockManagedBinDir(ctx context.Context) error {
	binDir := m.binDir()
	if err := ensureNoReparseInChain(binDir); err != nil {
		return err
	}
	// Verify/create EnterpriseVPN and binDir top-down (never adopting non-admin pre-created dirs in place),
	// then lock EnterpriseVPN root and shared bin directory ACL (Admins:F, SYSTEM:F, Users:RX)
	// BEFORE snapshotting existing backups or writing executable bytes.
	if err := m.lockEnterpriseParentACL(ctx, binDir); err != nil {
		return err
	}
	if err := m.lockSharedBinDirACL(ctx, binDir); err != nil {
		return err
	}
	return ensureNoReparseInChain(binDir)
}

func (m *WindowsServiceManager) stageManagedBinary(ctx context.Context, profile LoadedProfile, srcExe string) (string, error) {
	binDir := m.binDir()
	dstExe := m.ManagedBinaryPath(profile)

	if err := m.ensureAndLockManagedBinDir(ctx); err != nil {
		return "", err
	}
	if isRP, err := hasReparsePoint(dstExe); err != nil {
		return "", err
	} else if isRP {
		return "", fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, dstExe)
	}

	// If installing from the already-managed copy itself, verify integrity and refresh ACLs in place.
	if srcInfo, err1 := os.Stat(srcExe); err1 == nil {
		if dstInfo, err2 := os.Stat(dstExe); err2 == nil && os.SameFile(srcInfo, dstInfo) {
			if err := verifyStagedClientBinary(dstExe, profile.ProfileHash); err != nil {
				return "", err
			}
			if err := m.lockSharedBinFileACL(ctx, dstExe); err != nil {
				return "", err
			}
			return dstExe, nil
		}
	}

	payload, err := readBoundClientExecutable(srcExe, profile)
	if err != nil {
		return "", err
	}

	tmp, err := os.CreateTemp(binDir, fmt.Sprintf(".ovpn-bin-%d-*.tmp", os.Getpid()))
	if err != nil {
		return "", fmt.Errorf("创建系统托管程序临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("写入系统托管程序副本失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("同步系统托管程序副本至磁盘失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := m.lockSharedBinFileACL(ctx, tmpName); err != nil {
		return "", err
	}
	if err := verifyStagedClientBinary(tmpName, profile.ProfileHash); err != nil {
		return "", err
	}
	if err := replaceWindowsManagedBinary(tmpName, dstExe, m.renamePathFn, m.chmodPathFn, m.retrySleepFn); err != nil {
		return "", fmt.Errorf("原子替换系统托管程序副本失败: %w", err)
	}
	cleanup = false

	if err := verifyStagedClientBinary(dstExe, profile.ProfileHash); err != nil {
		return "", err
	}
	return dstExe, nil
}

func (m *WindowsServiceManager) SaveServiceCreds(ctx context.Context, creds ServiceCredentials, lockACL bool) (string, error) {
	dst, err := m.CredFilePath(creds.ProfileHash)
	if err != nil {
		return "", err
	}
	if err := ensureNoReparseInChain(m.ServiceCredDir); err != nil {
		return "", err
	}
	// Verify/create EnterpriseVPN and service directory top-down (never adopting non-admin pre-created dirs in place)
	// and lock parent/service directory ACL BEFORE writing any Machine-DPAPI ciphertext to disk.
	if lockACL {
		if err := m.lockServiceDirACL(ctx); err != nil {
			return "", err
		}
	} else {
		if err := m.ensureTrustedSystemDir(m.ServiceCredDir); err != nil {
			return "", fmt.Errorf("创建服务凭据目录失败: %w", err)
		}
	}
	if err := ensureNoReparseInChain(m.ServiceCredDir); err != nil {
		return "", err
	}
	if isRP, err := hasReparsePoint(dst); err != nil {
		return "", err
	} else if isRP {
		return "", fmt.Errorf("%w: %s", ErrVaultUnsafePath, dst)
	}

	plain, err := json.Marshal(creds)
	if err != nil {
		return "", err
	}
	defer zeroBytes(plain)

	cipher, err := ProtectMachineBytes(plain, serviceEntropy(creds.ProfileHash))
	if err != nil {
		return "", err
	}
	env := windowsServiceCredEnvelope{
		Version:    1,
		Protection: vaultProtectionMachineDPAPI,
		PayloadB64: base64.StdEncoding.EncodeToString(cipher),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", err
	}
	out = append(out, '\n')

	var lockFn func(string) error
	if lockACL {
		lockFn = func(tmpPath string) error {
			return m.lockServiceFileACL(ctx, tmpPath)
		}
	}
	// infra.AtomicWriteBytes creates the empty temp file, locks its ACL BEFORE opening with
	// FILE_FLAG_OPEN_REPARSE_POINT (rejecting reparse points / hardlinks) to write bytes, then atomically replaces dst.
	if err := infra.AtomicWriteBytes(dst, out, 0o600, lockFn); err != nil {
		return "", err
	}
	return dst, nil
}

func (m *WindowsServiceManager) LoadServiceCreds(profileHash string) (ServiceCredentials, error) {
	p, err := m.CredFilePath(profileHash)
	if err != nil {
		return ServiceCredentials{}, err
	}
	if err := ensureNoReparseInChain(m.ServiceCredDir); err != nil {
		return ServiceCredentials{}, err
	}
	if isRP, err := hasReparsePoint(p); err != nil {
		return ServiceCredentials{}, err
	} else if isRP {
		return ServiceCredentials{}, fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
	}
	raw, err := readRegularFileVerified(p)
	if err != nil {
		if errors.Is(err, ErrVaultUnsafePath) {
			return ServiceCredentials{}, err
		}
		return ServiceCredentials{}, fmt.Errorf("读取 Windows 服务凭据失败: %w", err)
	}
	var env windowsServiceCredEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return ServiceCredentials{}, fmt.Errorf("解析服务凭据格式失败: %w", err)
	}
	if env.Version != 1 || env.Protection != vaultProtectionMachineDPAPI || env.PayloadB64 == "" {
		return ServiceCredentials{}, errors.New("服务凭据加密格式不受支持")
	}
	cipher, err := base64.StdEncoding.DecodeString(env.PayloadB64)
	if err != nil {
		return ServiceCredentials{}, err
	}
	plain, err := UnprotectMachineBytes(cipher, serviceEntropy(profileHash))
	if err != nil {
		return ServiceCredentials{}, err
	}
	defer zeroBytes(plain)

	var creds ServiceCredentials
	if err := json.Unmarshal(plain, &creds); err != nil {
		return ServiceCredentials{}, err
	}
	if strings.TrimSpace(creds.ProfileHash) != "" && !strings.EqualFold(strings.TrimSpace(creds.ProfileHash), strings.TrimSpace(profileHash)) {
		return ServiceCredentials{}, errors.New("服务凭据与当前配置标识不匹配，已拒绝使用")
	}
	return creds, nil
}

func mapWindowsSvcState(s svc.State) domain.ServiceState {
	switch s {
	case svc.Running:
		return domain.ServiceRunning
	case svc.Stopped:
		return domain.ServiceStopped
	case svc.StartPending:
		return domain.ServiceStartPending
	case svc.StopPending:
		return domain.ServiceStopPending
	case svc.Paused, svc.PausePending, svc.ContinuePending:
		return domain.ServicePaused
	default:
		return domain.ServiceUnknown
	}
}

func (m *WindowsServiceManager) startTimeout() time.Duration {
	if m.svcStartTimeout > 0 {
		return m.svcStartTimeout
	}
	return 20 * time.Second
}

func (m *WindowsServiceManager) stopTimeout() time.Duration {
	if m.svcStopTimeout > 0 {
		return m.svcStopTimeout
	}
	return 15 * time.Second
}

func (m *WindowsServiceManager) pollInterval() time.Duration {
	if m.svcPollInterval > 0 {
		return m.svcPollInterval
	}
	return 200 * time.Millisecond
}

func openWindowsVerifiedWriteNoFollow(path string) (*os.File, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, path)
	}
	if ft, ftErr := windows.GetFileType(h); ftErr != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, path)
	}
	return os.NewFile(uintptr(h), path), nil
}

func snapshotWindowsRegularFileToBackup(srcPath string, lockBackupFile func(string) error) (backupPath string, existed bool, err error) {
	if strings.TrimSpace(srcPath) == "" {
		return "", false, nil
	}
	absSrc, err := filepath.Abs(srcPath)
	if err != nil {
		return "", false, err
	}
	if err := ensureNoReparseInChain(absSrc); err != nil {
		return "", false, err
	}
	srcPtr, err := windows.UTF16PtrFromString(absSrc)
	if err != nil {
		return "", false, err
	}
	inHandle, err := windows.CreateFile(
		srcPtr,
		windows.GENERIC_READ|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return "", false, nil
		}
		return "", false, err
	}
	var srcInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(inHandle, &srcInfo); err != nil {
		_ = windows.CloseHandle(inHandle)
		return "", true, err
	}
	if srcInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		srcInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		srcInfo.NumberOfLinks > 1 {
		_ = windows.CloseHandle(inHandle)
		return "", true, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, absSrc)
	}
	if ft, ftErr := windows.GetFileType(inHandle); ftErr != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(inHandle)
		return "", true, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, absSrc)
	}
	in := os.NewFile(uintptr(inHandle), absSrc)
	defer in.Close()

	tok, err := randomWindowsTempHex()
	if err != nil {
		return "", true, err
	}
	bak := filepath.Join(filepath.Dir(absSrc), fmt.Sprintf(".ovpn-bin-bak-%d-%s.tmp", os.Getpid(), tok))
	cleanupBak := true
	defer func() {
		if cleanupBak {
			_ = os.Remove(bak)
		}
	}()

	emptyOut, err := os.OpenFile(bak, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", true, err
	}
	createdInfo, statErr := emptyOut.Stat()
	closeErr := emptyOut.Close()
	if statErr != nil {
		return "", true, statErr
	}
	if closeErr != nil {
		return "", true, closeErr
	}

	// Lock the empty backup file strictly to Administrators/SYSTEM BEFORE copying bytes into it.
	if lockBackupFile == nil {
		lockBackupFile = func(p string) error {
			return infra.NewSystemACLManager().LockPrivateFile(p)
		}
	}
	if err := lockBackupFile(bak); err != nil {
		return "", true, err
	}

	out, err := openWindowsVerifiedWriteNoFollow(bak)
	if err != nil {
		return "", true, err
	}
	outInfo, statErr := out.Stat()
	if statErr != nil || !outInfo.Mode().IsRegular() || !os.SameFile(createdInfo, outInfo) {
		_ = out.Close()
		return "", true, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, bak)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return "", true, err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return "", true, err
	}
	if err := out.Close(); err != nil {
		return "", true, err
	}
	cleanupBak = false
	return bak, true, nil
}

func (m *WindowsServiceManager) restoreRawCredFile(ctx context.Context, credDst string, raw []byte) {
	if strings.TrimSpace(credDst) == "" || len(raw) == 0 {
		return
	}
	if err := ensureNoReparseInChain(filepath.Dir(credDst)); err != nil {
		return
	}
	if isRP, rerr := hasReparsePoint(credDst); rerr != nil || isRP {
		return
	}
	_ = infra.AtomicWriteBytes(credDst, raw, 0o600, func(tmpPath string) error {
		return m.lockServiceFileACL(ctx, tmpPath)
	})
}

func buildWindowsServiceBinaryPath(exePath string, args ...string) string {
	cleanExe := strings.ReplaceAll(strings.TrimSpace(exePath), `"`, "")
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, `"`+cleanExe+`"`)
	for _, a := range args {
		parts = append(parts, quoteWindowsArg(a))
	}
	return strings.Join(parts, " ")
}

func (m *WindowsServiceManager) hasCoLocatedAutostart(ctx context.Context, profile LoadedProfile) bool {
	if m.HasAutostartTaskFn != nil {
		return m.HasAutostartTaskFn(ctx, profile)
	}
	if m.OpenSCMFn != nil {
		return false
	}
	// Check task existence (not just Enabled) so uninstalling a co-located service
	// never deletes the managed binary referenced by an existing disabled scheduled task.
	am := NewWindowsAutostartManager()
	exists, _, qerr := am.queryTaskXMLWithStatus(ctx, am.EntryName(profile))
	if qerr != nil {
		// Fail closed on transient schtasks query errors so uninstall never deletes
		// a shared managed binary while a scheduled task may still reference it.
		return true
	}
	return exists
}

func (m *WindowsServiceManager) Install(ctx context.Context, opts ServiceInstallOptions) (retErr error) {
	if m.IsElevatedFn == nil || !m.IsElevatedFn() {
		return ErrElevationRequired
	}
	creds, err := validateServiceInstallOptions(opts)
	if err != nil {
		return err
	}
	if m.PrepareRuntimeFn != nil {
		if err := m.PrepareRuntimeFn(ctx); err != nil {
			return err
		}
	} else if m.OpenSCMFn == nil {
		if _, err := NewWindowsRuntime().Prepare(ctx, nil); err != nil {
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

	scm, err := m.openSCM()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败: %w", err)
	}
	defer scm.Disconnect()

	svcName := m.ServiceName(opts.Profile)
	displayName := fmt.Sprintf("安全接入客户端 (%s)", opts.Profile.Profile.ProfileName)
	desc := fmt.Sprintf("自动维持 %s 的加密安全接入隧道。", opts.Profile.Profile.ProfileName)

	// If the service already exists, snapshot its config & running state and stop it BEFORE
	// replacing the managed binary so Windows releases the file lock.
	existing, openErr := scm.OpenService(svcName)
	serviceExisted := openErr == nil
	var priorConfig mgr.Config
	hasPriorConfig := false
	wasRunning := false
	if serviceExisted {
		defer existing.Close()
		if cfg, cfgErr := existing.Config(); cfgErr == nil {
			priorConfig = cfg
			hasPriorConfig = true
		}
		if st, qerr := existing.Query(); qerr == nil {
			wasRunning = st.State == svc.Running || st.State == svc.StartPending
		}
		if stopErr := stopWindowsServiceHandleWithTiming(existing, m.stopTimeout(), m.pollInterval()); stopErr != nil {
			return fmt.Errorf("停止旧 Windows 服务失败: %w", stopErr)
		}
	}

	dstBin := m.ManagedBinaryPath(opts.Profile)
	credDst, _ := m.CredFilePath(creds.ProfileHash)
	var (
		binExisted    bool
		binBackupPath string
		priorCredRaw  []byte
		credExisted   bool
		stagedBin     bool
		wroteCred     bool
		updatedConfig bool
		createdSvc    windowsSCMService
	)
	defer func() {
		zeroBytes(priorCredRaw)
		if binBackupPath != "" {
			_ = os.Remove(binBackupPath)
		}
	}()

	defer func() {
		if createdSvc != nil {
			if retErr != nil {
				_ = stopWindowsServiceHandleWithTiming(createdSvc, m.stopTimeout(), m.pollInterval())
				_ = createdSvc.Delete()
			}
			_ = createdSvc.Close()
		}
		if retErr == nil {
			return
		}
		if serviceExisted {
			_ = stopWindowsServiceHandleWithTiming(existing, m.stopTimeout(), m.pollInterval())
			if wroteCred {
				if credExisted && len(priorCredRaw) > 0 {
					m.restoreRawCredFile(ctx, credDst, priorCredRaw)
				} else if !credExisted && credDst != "" {
					if isRP, rerr := hasReparsePoint(credDst); rerr == nil && !isRP {
						_ = removeWindowsPathWithRetry(credDst, m.removePathFn, m.chmodPathFn, m.retrySleepFn)
					}
				}
			}
			if stagedBin {
				if binExisted && binBackupPath != "" {
					_ = m.lockSharedBinFileACL(ctx, binBackupPath)
					if err := replaceWindowsManagedBinary(binBackupPath, dstBin, m.renamePathFn, m.chmodPathFn, m.retrySleepFn); err == nil {
						binBackupPath = ""
					}
				} else if !binExisted && !m.hasCoLocatedAutostart(ctx, opts.Profile) {
					selfFn := m.SelfExePathFn
					if selfFn == nil {
						selfFn = ResolveSelfExecutable
					}
					_ = removeOrRetireWindowsManagedBinary(dstBin, selfFn, m.removePathFn, m.renamePathFn, m.chmodPathFn, m.retrySleepFn)
				}
			}
			if updatedConfig && hasPriorConfig {
				_ = existing.UpdateConfig(priorConfig)
			}
			if wasRunning {
				_ = startWindowsServiceHandleWithTiming(existing, m.startTimeout(), m.pollInterval())
			}
			return
		}
		if wroteCred {
			if credExisted && len(priorCredRaw) > 0 {
				m.restoreRawCredFile(ctx, credDst, priorCredRaw)
			} else if !credExisted && credDst != "" {
				if isRP, rerr := hasReparsePoint(credDst); rerr == nil && !isRP {
					_ = removeWindowsPathWithRetry(credDst, m.removePathFn, m.chmodPathFn, m.retrySleepFn)
				}
				removeDirIfEmptyWindows(m.ServiceCredDir)
			}
		}
		if stagedBin {
			if binExisted && binBackupPath != "" {
				_ = m.lockSharedBinFileACL(ctx, binBackupPath)
				if err := renameWindowsPathWithRetry(binBackupPath, dstBin, m.renamePathFn, m.chmodPathFn, m.retrySleepFn); err == nil {
					binBackupPath = ""
				}
			} else if !binExisted && !m.hasCoLocatedAutostart(ctx, opts.Profile) {
				selfFn := m.SelfExePathFn
				if selfFn == nil {
					selfFn = ResolveSelfExecutable
				}
				_ = removeOrRetireWindowsManagedBinary(dstBin, selfFn, m.removePathFn, m.renamePathFn, m.chmodPathFn, m.retrySleepFn)
				removeDirIfEmptyWindows(filepath.Dir(dstBin))
			}
		} else if !binExisted && !m.hasCoLocatedAutostart(ctx, opts.Profile) {
			removeDirIfEmptyWindows(filepath.Dir(dstBin))
		}
		for _, subDir := range []string{filepath.Dir(dstBin), m.ServiceCredDir} {
			parent := filepath.Dir(subDir)
			if strings.EqualFold(filepath.Base(parent), "EnterpriseVPN") {
				removeDirIfEmptyWindows(parent)
			}
		}
	}()

	// Lock EnterpriseVPN & binDir and verify reparse chain BEFORE inspecting or snapshotting dstBin.
	if err := m.ensureAndLockManagedBinDir(ctx); err != nil {
		return err
	}
	if isRP, rerr := hasReparsePoint(dstBin); rerr != nil {
		return rerr
	} else if isRP {
		return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, dstBin)
	}
	_, binStatErr := os.Lstat(dstBin)
	binExisted = binStatErr == nil
	if binExisted && !isSameWindowsPathFile(exePath, dstBin) {
		bak, ok, bakErr := snapshotWindowsRegularFileToBackup(dstBin, func(p string) error {
			return m.lockAdminSystemFileACL(ctx, p, "托管程序备份")
		})
		if bakErr != nil {
			return fmt.Errorf("备份现有系统托管程序副本失败: %w", bakErr)
		}
		if ok {
			binBackupPath = bak
		}
	}
	if credDst != "" {
		if err := ensureNoReparseInChain(m.ServiceCredDir); err == nil {
			if raw, rerr := readRegularFileVerified(credDst); rerr == nil {
				priorCredRaw = raw
				credExisted = true
			}
		}
	}

	managedExe, err := m.stageManagedBinary(ctx, opts.Profile, exePath)
	if err != nil {
		return err
	}
	stagedBin = true
	if _, err := m.SaveServiceCreds(ctx, creds, true); err != nil {
		return err
	}
	wroteCred = true

	var s windowsSCMService
	if serviceExisted {
		cfg := priorConfig
		if !hasPriorConfig {
			cfg = mgr.Config{
				ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
				StartType:    mgr.StartAutomatic,
				ErrorControl: mgr.ErrorNormal,
			}
		}
		if cfg.ServiceType == 0 {
			cfg.ServiceType = windows.SERVICE_WIN32_OWN_PROCESS
		}
		// Preserve existing StartType on upgrade (e.g. StartManual / StartDisabled) instead of
		// unconditionally overwriting administrator AutoStart preferences with StartAutomatic.
		if cfg.StartType != mgr.StartAutomatic && cfg.StartType != mgr.StartManual && cfg.StartType != mgr.StartDisabled {
			cfg.StartType = mgr.StartAutomatic
		}
		cfg.BinaryPathName = buildWindowsServiceBinaryPath(managedExe, "service", "run")
		cfg.DisplayName = displayName
		cfg.Description = desc
		hasTcpip := false
		for _, dep := range cfg.Dependencies {
			if strings.EqualFold(strings.TrimSpace(dep), "Tcpip") {
				hasTcpip = true
				break
			}
		}
		if !hasTcpip {
			cfg.Dependencies = append(cfg.Dependencies, "Tcpip")
		}
		if err := existing.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("更新 Windows 服务配置失败: %w", err)
		}
		updatedConfig = true
		s = existing
	} else {
		created, err := scm.CreateService(svcName, managedExe, mgr.Config{
			StartType:    mgr.StartAutomatic,
			DisplayName:  displayName,
			Description:  desc,
			Dependencies: []string{"Tcpip"},
		}, "service", "run")
		if err != nil {
			return fmt.Errorf("注册 Windows 服务失败: %w", err)
		}
		createdSvc = created
		s = created
	}

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)

	// Fresh installs always start immediately; upgrades preserve prior stopped state.
	if !serviceExisted || wasRunning {
		if err := startWindowsServiceHandleWithTiming(s, m.startTimeout(), m.pollInterval()); err != nil {
			return fmt.Errorf("服务已注册但启动失败: %w", err)
		}
	}
	return nil
}

func waitForWindowsServiceState(s windowsSCMService, want svc.State, timeout, pollInterval time.Duration) error {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	if pollInterval <= 0 {
		pollInterval = 200 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	seenPending := false
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running {
			if st.State == svc.StartPending {
				seenPending = true
			} else if st.State == svc.Stopped && (seenPending || st.Win32ExitCode != 0) {
				return fmt.Errorf("服务启动后意外退出（Win32 退出码：%d），请查看客户端服务运行日志", st.Win32ExitCode)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待 Windows 服务状态收敛超时（当前状态：%s）", mapWindowsSvcState(st.State))
		}
		time.Sleep(pollInterval)
	}
}

func startWindowsServiceHandleWithTiming(s windowsSCMService, timeout, pollInterval time.Duration) error {
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("读取 Windows 服务状态失败: %w", err)
	}
	if st.State == svc.Running {
		return nil
	}
	if st.State == svc.StartPending {
		return waitForWindowsServiceState(s, svc.Running, timeout, pollInterval)
	}
	if st.State == svc.StopPending {
		if err := waitForWindowsServiceState(s, svc.Stopped, timeout, pollInterval); err != nil {
			return err
		}
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return waitForWindowsServiceState(s, svc.Running, timeout, pollInterval)
}

func stopWindowsServiceHandleWithTiming(s windowsSCMService, timeout, pollInterval time.Duration) error {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if pollInterval <= 0 {
		pollInterval = 200 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	stopSent := false

	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		switch st.State {
		case svc.Stopped:
			return nil
		case svc.StopPending:
			stopSent = true
		case svc.StartPending:
			// Service cannot accept Stop while StartPending; wait for it to finish starting or stop.
		default:
			if !stopSent {
				_, ctrlErr := s.Control(svc.Stop)
				if ctrlErr == nil {
					stopSent = true
				} else if errors.Is(ctrlErr, windows.ERROR_SERVICE_NOT_ACTIVE) {
					return nil
				} else if errors.Is(ctrlErr, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
					// Service is in a transient SCM state; re-query and retry until timeout.
				} else {
					return ctrlErr
				}
			}
		}
		if stopSent {
			if st2, qerr := s.Query(); qerr == nil && st2.State == svc.Stopped {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待 Windows 服务停止超时（当前状态：%s）", mapWindowsSvcState(st.State))
		}
		time.Sleep(pollInterval)
	}
}

func (m *WindowsServiceManager) Uninstall(ctx context.Context, profile LoadedProfile) error {
	if m.IsElevatedFn == nil || !m.IsElevatedFn() {
		return ErrElevationRequired
	}
	scm, err := m.openSCM()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败: %w", err)
	}
	defer scm.Disconnect()

	svcName := m.ServiceName(profile)
	if s, err := scm.OpenService(svcName); err == nil {
		if stopErr := stopWindowsServiceHandleWithTiming(s, m.stopTimeout(), m.pollInterval()); stopErr != nil {
			_ = s.Close()
			return fmt.Errorf("停止 Windows 服务失败，已中止卸载以避免残留运行中隧道: %w", stopErr)
		}
		delErr := s.Delete()
		_ = s.Close()
		if delErr != nil {
			return fmt.Errorf("卸载 Windows 服务失败: %w", delErr)
		}
	}
	if p, err := m.CredFilePath(profile.ProfileHash); err == nil {
		if isRP, rerr := hasReparsePoint(p); rerr == nil && !isRP {
			_ = removeWindowsPathWithRetry(p, m.removePathFn, m.chmodPathFn, m.retrySleepFn)
		}
	}
	binPath := m.ManagedBinaryPath(profile)
	if !m.hasCoLocatedAutostart(ctx, profile) {
		selfFn := m.SelfExePathFn
		if selfFn == nil {
			selfFn = ResolveSelfExecutable
		}
		if err := removeOrRetireWindowsManagedBinary(binPath, selfFn, m.removePathFn, m.renamePathFn, m.chmodPathFn, m.retrySleepFn); err != nil {
			return fmt.Errorf("清理系统托管客户端副本 (%s) 失败: %w", binPath, err)
		}
		sweepRetiredWindowsBinaries(filepath.Dir(binPath))
		removeDirIfEmptyWindows(filepath.Dir(binPath))
	}
	if logPath := m.ServiceLogPath(profile); logPath != "" {
		for _, p := range []string{logPath, logPath + ".1"} {
			if isRP, rerr := hasReparsePoint(p); rerr == nil && !isRP {
				_ = removeWindowsPathWithRetry(p, m.removePathFn, m.chmodPathFn, m.retrySleepFn)
			}
		}
		removeDirIfEmptyWindows(filepath.Dir(logPath))
	}
	removeDirIfEmptyWindows(m.ServiceCredDir)
	for _, subDir := range []string{filepath.Dir(binPath), m.ServiceCredDir} {
		parent := filepath.Dir(subDir)
		if strings.EqualFold(filepath.Base(parent), "EnterpriseVPN") {
			removeDirIfEmptyWindows(parent)
		}
	}
	return nil
}

func (m *WindowsServiceManager) Start(_ context.Context, profile LoadedProfile) error {
	if m.IsElevatedFn == nil || !m.IsElevatedFn() {
		return ErrElevationRequired
	}
	scm, err := m.openSCM()
	if err != nil {
		return err
	}
	defer scm.Disconnect()
	s, err := scm.OpenService(m.ServiceName(profile))
	if err != nil {
		return fmt.Errorf("服务未安装: %w", err)
	}
	defer s.Close()
	return startWindowsServiceHandleWithTiming(s, m.startTimeout(), m.pollInterval())
}

func (m *WindowsServiceManager) Stop(_ context.Context, profile LoadedProfile) error {
	if m.IsElevatedFn == nil || !m.IsElevatedFn() {
		return ErrElevationRequired
	}
	scm, err := m.openSCM()
	if err != nil {
		return err
	}
	defer scm.Disconnect()
	s, err := scm.OpenService(m.ServiceName(profile))
	if err != nil {
		return fmt.Errorf("服务未安装: %w", err)
	}
	defer s.Close()
	return stopWindowsServiceHandleWithTiming(s, m.stopTimeout(), m.pollInterval())
}

func (m *WindowsServiceManager) Restart(ctx context.Context, profile LoadedProfile) error {
	if err := m.Stop(ctx, profile); err != nil {
		return err
	}
	return m.Start(ctx, profile)
}

func queryRealWindowsServiceReadOnly(svcName string) (installed bool, state domain.ServiceState, err error) {
	scmHandle, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, domain.ServiceUnknown, err
	}
	defer windows.CloseServiceHandle(scmHandle)

	namePtr, err := windows.UTF16PtrFromString(svcName)
	if err != nil {
		return false, domain.ServiceUnknown, err
	}
	svcHandle, err := windows.OpenService(scmHandle, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, domain.ServiceNotInstalled, nil
		}
		return false, domain.ServiceUnknown, err
	}
	defer windows.CloseServiceHandle(svcHandle)

	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svcHandle, &st); err != nil {
		return true, domain.ServiceUnknown, nil
	}
	return true, mapWindowsSvcState(svc.State(st.CurrentState)), nil
}

func (m *WindowsServiceManager) Status(_ context.Context, profile LoadedProfile) (ServiceStatusInfo, error) {
	svcName := m.ServiceName(profile)
	credPath, _ := m.CredFilePath(profile.ProfileHash)
	info := ServiceStatusInfo{
		Installed:   false,
		State:       domain.ServiceNotInstalled,
		ServiceName: svcName,
		ConfigPath:  credPath,
	}

	// Production path: use least-privilege read-only SCM handle so non-admin users can inspect status.
	if m.OpenSCMFn == nil {
		installed, state, err := queryRealWindowsServiceReadOnly(svcName)
		if err != nil {
			info.State = domain.ServiceUnknown
			info.Detail = "无法查询服务控制管理器状态"
			return info, nil
		}
		info.Installed = installed
		info.State = state
		return info, nil
	}

	scm, err := m.openSCM()
	if err != nil {
		info.State = domain.ServiceUnknown
		info.Detail = "无法查询服务控制管理器状态"
		return info, nil
	}
	defer scm.Disconnect()

	s, err := scm.OpenService(svcName)
	if err != nil {
		return info, nil
	}
	defer s.Close()

	st, err := s.Query()
	if err != nil {
		info.Installed = true
		info.State = domain.ServiceUnknown
		return info, nil
	}
	info.Installed = true
	info.State = mapWindowsSvcState(st.State)
	return info, nil
}

type windowsSvcHandler struct {
	engine    *SessionEngine
	profile   domain.ClientOverlayProfile
	loadCreds func() (ServiceCredentials, error)
	logf      func(string)
	runDaemon func(ctx context.Context) error
}

func (h *windowsSvcHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending, WaitHint: 15000}

	logf := h.logf
	if logf == nil {
		logf = func(string) {}
	}
	if h.loadCreds == nil {
		logf("服务启动前校验失败：服务凭据加载器未配置")
		changes <- svc.Status{State: svc.Stopped}
		return false, uint32(windows.ERROR_GEN_FAILURE)
	}
	initCreds, err := h.loadCreds()
	if err != nil {
		logf("服务启动前加载凭据失败：" + err.Error())
		changes <- svc.Status{State: svc.Stopped}
		return false, uint32(windows.ERROR_GEN_FAILURE)
	}
	eff, err := EffectiveProfile(h.profile, initCreds.OverrideHost, initCreds.OverridePort)
	if err != nil {
		logf("服务启动前校验网关配置失败：" + err.Error())
		changes <- svc.Status{State: svc.Stopped}
		return false, uint32(windows.ERROR_GEN_FAILURE)
	}
	if strings.TrimSpace(eff.ServerHost) == "" {
		logf("服务启动前校验失败：未配置有效网关地址")
		changes <- svc.Status{State: svc.Stopped}
		return false, uint32(windows.ERROR_GEN_FAILURE)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	daemonErrCh := make(chan error, 1)
	go func() {
		if h.runDaemon != nil {
			daemonErrCh <- h.runDaemon(ctx)
			return
		}
		daemonErrCh <- runServiceDaemonWithLoader(ctx, h.engine, h.profile, h.loadCreds, defaultDaemonTiming(), logf)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				cancel()
				<-daemonErrCh
				changes <- svc.Status{State: svc.Stopped}
				return false, 0
			}
		case daemonErr := <-daemonErrCh:
			changes <- svc.Status{State: svc.Stopped}
			if daemonErr != nil {
				logf("服务守护异常退出：" + daemonErr.Error())
				return false, uint32(windows.ERROR_GEN_FAILURE)
			}
			return false, 0
		}
	}
}

// ServiceLogPath returns the size-rotated log file path for a Windows client background service.
func (m *WindowsServiceManager) ServiceLogPath(profile LoadedProfile) string {
	if strings.TrimSpace(m.ServiceCredDir) == "" {
		return ""
	}
	return filepath.Join(m.ServiceCredDir, "logs", version.ClientBinaryName+"-"+ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)+".log")
}

type windowsServiceLogHooks struct {
	isElevatedFn       func() bool
	ensureTrustedDirFn func(dir string, allowReplaceNonEmpty bool) error
	ensureAdminOwnerFn func(target string) error
	restrictRootDirFn  func(dir string) error
	lockPrivateDirFn   func(dir string) error
	lockPrivateFileFn  func(file string) error
}

var (
	windowsClientServiceLogMu   sync.Mutex
	lockedClientServiceLogDirs  = map[string]os.FileInfo{}
	lockedClientServiceLogFiles = map[string]string{}
)

func defaultWindowsServiceLogHooks() windowsServiceLogHooks {
	acl := infra.NewSystemACLManager()
	return windowsServiceLogHooks{
		isElevatedFn:       isCurrentProcessElevated,
		ensureTrustedDirFn: infra.EnsureTrustedWindowsSystemDir,
		ensureAdminOwnerFn: infra.EnsureAdminOwnershipWindows,
		restrictRootDirFn:  acl.RestrictRuntimeDir,
		lockPrivateDirFn:   acl.LockPrivateDir,
		lockPrivateFileFn:  acl.LockPrivateFile,
	}
}

func verifyWindowsExistingRegularSingleLink(path string) error {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(h)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.NumberOfLinks > 1 {
		return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, path)
	}
	if ft, ftErr := windows.GetFileType(h); ftErr != nil || ft != windows.FILE_TYPE_DISK {
		return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, path)
	}
	return nil
}

func openSafeWindowsAppendLogFile(logPath string) (f *os.File, created bool, fileID string, err error) {
	return infra.OpenProtectedAppendLogWindows(logPath)
}

func appendRotatedWindowsClientServiceLog(logPath, msg string, maxBytes int64) {
	appendRotatedWindowsClientServiceLogWith(logPath, msg, maxBytes, defaultWindowsServiceLogHooks())
}

func appendRotatedWindowsClientServiceLogWith(logPath, msg string, maxBytes int64, hooks windowsServiceLogHooks) {
	if strings.TrimSpace(logPath) == "" || strings.TrimSpace(msg) == "" {
		return
	}
	if maxBytes <= 0 {
		maxBytes = infra.DefaultMaxLogFileBytes
	}

	windowsClientServiceLogMu.Lock()
	defer windowsClientServiceLogMu.Unlock()

	logDir := filepath.Dir(logPath)
	if err := ensureNoReparseInChain(logDir); err != nil {
		return
	}
	absLogDir, absDirErr := filepath.Abs(logDir)
	if absDirErr != nil {
		absLogDir = logDir
	}
	dirKey := strings.ToLower(filepath.Clean(absLogDir))

	elevated := hooks.isElevatedFn != nil && hooks.isElevatedFn()
	ensureAndLockElevatedDirs := func() bool {
		ensureTrustedFn := hooks.ensureTrustedDirFn
		if ensureTrustedFn == nil {
			ensureTrustedFn = infra.EnsureTrustedWindowsSystemDir
		}
		if err := ensureTrustedFn(logDir, false); err != nil {
			return false
		}
		if err := ensureNoReparseInChain(logDir); err != nil {
			return false
		}
		parentDir := filepath.Dir(logDir)
		if strings.EqualFold(filepath.Base(parentDir), "service") {
			grandParent := filepath.Dir(parentDir)
			if strings.EqualFold(filepath.Base(grandParent), "EnterpriseVPN") {
				if hooks.ensureAdminOwnerFn != nil {
					if err := hooks.ensureAdminOwnerFn(grandParent); err != nil {
						return false
					}
				}
				if hooks.restrictRootDirFn != nil {
					if err := hooks.restrictRootDirFn(grandParent); err != nil {
						return false
					}
				}
			}
			if hooks.ensureAdminOwnerFn != nil {
				if err := hooks.ensureAdminOwnerFn(parentDir); err != nil {
					return false
				}
			}
			if hooks.lockPrivateDirFn != nil {
				if err := hooks.lockPrivateDirFn(parentDir); err != nil {
					return false
				}
			}
		}
		if hooks.ensureAdminOwnerFn != nil {
			if err := hooks.ensureAdminOwnerFn(logDir); err != nil {
				return false
			}
		}
		if hooks.lockPrivateDirFn != nil {
			if err := hooks.lockPrivateDirFn(logDir); err != nil {
				return false
			}
		}
		if err := ensureNoReparseInChain(logDir); err != nil {
			return false
		}
		if info, err := os.Lstat(logDir); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			lockedClientServiceLogDirs[dirKey] = info
		}
		return true
	}

	if elevated {
		dirCached := false
		if cachedInfo, ok := lockedClientServiceLogDirs[dirKey]; ok && cachedInfo != nil {
			if curInfo, err := os.Lstat(logDir); err == nil && curInfo.IsDir() && curInfo.Mode()&os.ModeSymlink == 0 && os.SameFile(cachedInfo, curInfo) {
				dirCached = true
			} else {
				delete(lockedClientServiceLogDirs, dirKey)
			}
		}
		if !dirCached {
			if !ensureAndLockElevatedDirs() {
				return
			}
		}
	} else {
		if err := os.MkdirAll(logDir, 0o700); err != nil {
			return
		}
		if err := ensureNoReparseInChain(logDir); err != nil {
			return
		}
	}

	if isRP, err := hasReparsePoint(logPath); err != nil || isRP {
		return
	}
	if err := verifyWindowsExistingRegularSingleLink(logPath); err != nil {
		return
	}
	if err := verifyWindowsExistingRegularSingleLink(logPath + ".1"); err != nil {
		return
	}
	var aclHook func(string) error
	if elevated && hooks.lockPrivateFileFn != nil {
		aclHook = hooks.lockPrivateFileFn
	}
	rotated, rotErr := infra.RotateLogFileIfNeeded(logPath, maxBytes, false, aclHook)
	if rotErr != nil {
		return
	}
	if rotated && elevated {
		delete(lockedClientServiceLogDirs, dirKey)
		if !ensureAndLockElevatedDirs() {
			return
		}
	}
	f, created, fileID, err := openSafeWindowsAppendLogFile(logPath)
	if err != nil {
		return
	}
	defer f.Close()
	if elevated && hooks.lockPrivateFileFn != nil {
		absLogPath, absErr := filepath.Abs(logPath)
		if absErr != nil {
			absLogPath = logPath
		}
		logKey := strings.ToLower(filepath.Clean(absLogPath))
		prevID, ok := lockedClientServiceLogFiles[logKey]
		alreadyLocked := ok && prevID != "" && prevID == fileID
		if created || rotated || !alreadyLocked {
			if err := hooks.lockPrivateFileFn(logPath); err != nil {
				return
			}
			lockedClientServiceLogFiles[logKey] = fileID
		}
	}
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), strings.TrimSpace(msg))
}

func (m *WindowsServiceManager) Run(ctx context.Context, profile LoadedProfile, engine *SessionEngine, logf func(string)) error {
	if !profile.Bound {
		return errors.New("未绑定网关配置，无法以服务模式运行")
	}
	loadCreds := func() (ServiceCredentials, error) {
		return m.LoadServiceCreds(profile.ProfileHash)
	}
	logPath := m.ServiceLogPath(profile)
	combinedLogf := func(msg string) {
		if logf != nil {
			logf(msg)
		}
		appendRotatedWindowsClientServiceLog(logPath, msg, infra.DefaultMaxLogFileBytes)
	}
	isSvc, _ := svc.IsWindowsService()
	if isSvc {
		// Enter svc.Run before loading creds so credential corruption is logged to the
		// rotated service log via windowsSvcHandler instead of causing a silent SCM crash loop.
		return svc.Run(m.ServiceName(profile), &windowsSvcHandler{
			engine:    engine,
			profile:   profile.Profile,
			loadCreds: loadCreds,
			logf:      combinedLogf,
		})
	}
	if _, err := loadCreds(); err != nil {
		return err
	}
	return runServiceDaemonWithLoader(ctx, engine, profile.Profile, loadCreds, defaultDaemonTiming(), combinedLogf)
}
