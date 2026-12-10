//go:build windows

package clientengine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

const (
	windowsAutostartTaskPrefix     = version.WindowsAutostartTaskPrefix
	windowsAutostartTaskFolderName = "EnterpriseVPN"
)

var (
	modOle32Task       = windows.NewLazySystemDLL("ole32.dll")
	modOleAut32Task    = windows.NewLazySystemDLL("oleaut32.dll")
	procCoInitEx       = modOle32Task.NewProc("CoInitializeEx")
	procCoUninit       = modOle32Task.NewProc("CoUninitialize")
	procCoCreateInst   = modOle32Task.NewProc("CoCreateInstance")
	procSysAllocString = modOleAut32Task.NewProc("SysAllocString")
	procSysFreeString  = modOleAut32Task.NewProc("SysFreeString")

	clsidTaskScheduler = windows.GUID{
		Data1: 0x0F87369F,
		Data2: 0xA4E5,
		Data3: 0x4CFC,
		Data4: [8]byte{0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD},
	}
	iidITaskService = windows.GUID{
		Data1: 0x2FABA4C7,
		Data2: 0x4DA9,
		Data3: 0x4013,
		Data4: [8]byte{0x96, 0x97, 0x20, 0xCC, 0x3F, 0xD4, 0x0F, 0x85},
	}
)

type comTaskVtbl struct {
	methods [16]uintptr
}

type comTaskObj struct {
	vtbl *comTaskVtbl
}

type winVariant [3]uintptr

// deleteEmptyWindowsTaskFolderCOM removes an empty Task Scheduler subfolder under `\`
// (e.g. `\EnterpriseVPN`) via pure Go Win32 COM (`Schedule.Service` -> `ITaskFolder::DeleteFolder(name, 0)`).
// With flags=0, Windows atomically refuses deletion if the folder still contains any tasks.
func deleteEmptyWindowsTaskFolderCOM(folderName string) error {
	trimmed := strings.TrimSpace(strings.Trim(folderName, `\`))
	if trimmed == "" {
		return nil
	}
	if procCoInitEx.Find() != nil || procCoCreateInst.Find() != nil || procSysAllocString.Find() != nil || procSysFreeString.Find() != nil {
		return errors.New("COM runtime unavailable")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	const (
		coinitMultithreaded = 0x0
		clsctxInprocServer  = 0x1
		rpcEChangedMode     = 0x80010106
	)
	hrInit, _, _ := procCoInitEx.Call(0, coinitMultithreaded)
	if int32(hrInit) >= 0 {
		defer procCoUninit.Call()
	} else if uint32(hrInit) != rpcEChangedMode {
		return fmt.Errorf("CoInitializeEx failed: 0x%08x", uint32(hrInit))
	}

	var svc *comTaskObj
	hrCreate, _, _ := procCoCreateInst.Call(
		uintptr(unsafe.Pointer(&clsidTaskScheduler)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidITaskService)),
		uintptr(unsafe.Pointer(&svc)),
	)
	if int32(hrCreate) < 0 || svc == nil || svc.vtbl == nil {
		return fmt.Errorf("CoCreateInstance(TaskScheduler) failed: 0x%08x", uint32(hrCreate))
	}
	defer syscall.SyscallN(svc.vtbl.methods[2], uintptr(unsafe.Pointer(svc)))

	// ITaskService::Connect(VT_EMPTY, VT_EMPTY, VT_EMPTY, VT_EMPTY) -> vtable slot 10.
	var v1, v2, v3, v4 winVariant
	hrConn, _, _ := syscall.SyscallN(
		svc.vtbl.methods[10],
		uintptr(unsafe.Pointer(svc)),
		uintptr(unsafe.Pointer(&v1)),
		uintptr(unsafe.Pointer(&v2)),
		uintptr(unsafe.Pointer(&v3)),
		uintptr(unsafe.Pointer(&v4)),
	)
	if int32(hrConn) < 0 {
		return fmt.Errorf("ITaskService::Connect failed: 0x%08x", uint32(hrConn))
	}

	rootUTF16, err := windows.UTF16PtrFromString(`\`)
	if err != nil {
		return err
	}
	rootBSTR, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(rootUTF16)))
	if rootBSTR == 0 {
		return errors.New("SysAllocString(\\) failed")
	}
	defer procSysFreeString.Call(rootBSTR)

	// ITaskService::GetFolder(`\`, &rootFolder) -> vtable slot 7.
	var rootFolder *comTaskObj
	hrFolder, _, _ := syscall.SyscallN(
		svc.vtbl.methods[7],
		uintptr(unsafe.Pointer(svc)),
		rootBSTR,
		uintptr(unsafe.Pointer(&rootFolder)),
	)
	if int32(hrFolder) < 0 || rootFolder == nil || rootFolder.vtbl == nil {
		return fmt.Errorf("ITaskService::GetFolder(\\) failed: 0x%08x", uint32(hrFolder))
	}
	defer syscall.SyscallN(rootFolder.vtbl.methods[2], uintptr(unsafe.Pointer(rootFolder)))

	subUTF16, err := windows.UTF16PtrFromString(trimmed)
	if err != nil {
		return err
	}
	subBSTR, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(subUTF16)))
	if subBSTR == 0 {
		return errors.New("SysAllocString(folder) failed")
	}
	defer procSysFreeString.Call(subBSTR)

	// ITaskFolder::DeleteFolder(subBSTR, 0) -> vtable slot 12.
	hrDel, _, _ := syscall.SyscallN(
		rootFolder.vtbl.methods[12],
		uintptr(unsafe.Pointer(rootFolder)),
		subBSTR,
		0,
	)
	if int32(hrDel) < 0 {
		return fmt.Errorf("ITaskFolder::DeleteFolder(%s) failed: 0x%08x", trimmed, uint32(hrDel))
	}
	return nil
}

type WindowsAutostartManager struct {
	BinDir                string
	IsElevatedFn          func() bool
	RunCmdFn              func(ctx context.Context, name string, args ...string) ([]byte, int, error)
	EnsureAdminOwnerFn    func(target string) error
	EnsureTrustedDirFn    func(dir string, allowReplaceNonEmpty bool) error
	CurrentUserSIDFn      func() (string, error)
	SelfExePathFn         func() (string, error)
	HasServiceInstalledFn func(ctx context.Context, profile LoadedProfile) bool
	DeleteTaskFolderFn    func(folderName string) error

	removePathFn func(string) error
	renamePathFn func(string, string) error
	chmodPathFn  func(string, os.FileMode) error
	retrySleepFn func(time.Duration)
}

func NewAutostartManager() AutostartManager {
	return NewWindowsAutostartManager()
}

func defaultWindowsHasClientService(_ context.Context, profile LoadedProfile) bool {
	if !profile.Bound {
		return false
	}
	svcName := windowsServicePrefix + ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
	installed, _, err := queryRealWindowsServiceReadOnly(svcName)
	if err != nil {
		// Fail closed on transient SCM query errors so autostart disable never deletes
		// a shared managed binary referenced by an existing Windows service.
		return true
	}
	return installed
}

func NewWindowsAutostartManager() *WindowsAutostartManager {
	progData := infra.ResolveWindowsProgramDataDir()
	return &WindowsAutostartManager{
		BinDir:                filepath.Join(progData, "EnterpriseVPN", "bin"),
		IsElevatedFn:          isCurrentProcessElevated,
		RunCmdFn:              runWindowsCommand,
		EnsureAdminOwnerFn:    EnsureAdminOwnershipWindows,
		EnsureTrustedDirFn:    infra.EnsureTrustedWindowsSystemDir,
		CurrentUserSIDFn:      currentWindowsUserSID,
		SelfExePathFn:         ResolveSelfExecutable,
		HasServiceInstalledFn: defaultWindowsHasClientService,
		DeleteTaskFolderFn:    deleteEmptyWindowsTaskFolderCOM,
	}
}

func currentWindowsUserSID() (string, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("获取当前登录用户 SID 失败: %w", err)
	}
	if tu == nil || tu.User.Sid == nil {
		return "", errors.New("当前登录用户 SID 为空")
	}
	return tu.User.Sid.String(), nil
}

func (m *WindowsAutostartManager) binDir() string {
	if strings.TrimSpace(m.BinDir) != "" {
		return m.BinDir
	}
	return filepath.Join(infra.ResolveWindowsProgramDataDir(), "EnterpriseVPN", "bin")
}

func (m *WindowsAutostartManager) EntryName(profile LoadedProfile) string {
	return windowsAutostartTaskPrefix + ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)
}

func (m *WindowsAutostartManager) ManagedBinaryPath(profile LoadedProfile) string {
	return filepath.Join(m.binDir(), version.ClientBinaryName+"-"+ProfileSlug(profile.Profile.ProfileName, profile.ProfileHash)+".exe")
}

func (m *WindowsAutostartManager) hasCoLocatedService(ctx context.Context, profile LoadedProfile) bool {
	if m.HasServiceInstalledFn != nil {
		return m.HasServiceInstalledFn(ctx, profile)
	}
	return false
}

func (m *WindowsAutostartManager) ensureAdminOwner(target string) error {
	return ensureWindowsAdminOwner(target, m.EnsureAdminOwnerFn, m.RunCmdFn)
}

func (m *WindowsAutostartManager) ensureTrustedSystemDir(dir string) error {
	if m.EnsureTrustedDirFn != nil {
		return m.EnsureTrustedDirFn(dir, false)
	}
	return infra.EnsureTrustedWindowsSystemDir(dir, false)
}

func (m *WindowsAutostartManager) lockAutostartDirACL(ctx context.Context, binDir string) error {
	if err := m.ensureTrustedSystemDir(binDir); err != nil {
		return fmt.Errorf("创建或校验开机自启托管目录失败: %w", err)
	}
	if err := ensureNoReparseInChain(binDir); err != nil {
		return err
	}
	if err := lockWindowsEnterpriseParentACL(ctx, binDir, m.ensureAdminOwner, m.RunCmdFn); err != nil {
		return err
	}
	return lockWindowsPathACL(ctx, binDir, true, windowsACLSharedRX, m.ensureAdminOwner, m.RunCmdFn, "锁定开机自启托管目录 ACL 失败")
}

func (m *WindowsAutostartManager) lockAutostartFileACL(ctx context.Context, targetFile string) error {
	if targetFile == "" {
		return nil
	}
	return lockWindowsPathACL(ctx, targetFile, false, windowsACLSharedRX, m.ensureAdminOwner, m.RunCmdFn, "锁定开机自启托管程序 ACL 失败")
}

func randomWindowsTempHex() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func isManagedWindowsTempArtifact(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".tmp") {
		for _, prefix := range []string{".old-", ".ovpn-retired-", ".ovpn-autostart-", ".ovpn-bin-", ".ovpn-logrot-", ".svc-cred-", ".enterprise-vpn-client-"} {
			if strings.HasPrefix(lower, prefix) {
				return true
			}
		}
	}
	if strings.HasPrefix(lower, ".autostart-") && strings.HasSuffix(lower, ".xml") {
		return true
	}
	return false
}

func isLiveWindowsUpgradeBackupArtifact(name string) bool {
	lower := strings.ToLower(name)
	if !strings.HasPrefix(lower, ".ovpn-bin-bak-") || !strings.HasSuffix(lower, ".tmp") {
		return false
	}
	rest := strings.TrimPrefix(lower, ".ovpn-bin-bak-")
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 {
		return false
	}
	pid := 0
	for i := 0; i < dash; i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
		pid = pid*10 + int(rest[i]-'0')
	}
	return pid > 0 && isProcessAlive(pid)
}

func parseRetiredWindowsExeOldPID(name string) (int, bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	idx := strings.Index(lower, ".exe.old-")
	if idx <= 0 {
		return 0, false
	}
	rest := lower[idx+len(".exe.old-"):]
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 || dash >= len(rest)-1 {
		return 0, false
	}
	pidStr := rest[:dash]
	pid := 0
	for i := 0; i < len(pidStr); i++ {
		if pidStr[i] < '0' || pidStr[i] > '9' {
			return 0, false
		}
		pid = pid*10 + int(pidStr[i]-'0')
	}
	if pid <= 0 {
		return 0, false
	}
	return pid, true
}

func sweepRetiredWindowsBinaries(binDir string) {
	if strings.TrimSpace(binDir) == "" {
		return
	}
	if err := ensureNoReparseInChain(binDir); err != nil {
		return
	}
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		isManagedTemp := isManagedWindowsTempArtifact(name)
		isDeadRetiredExe := false
		if !isManagedTemp {
			if pid, ok := parseRetiredWindowsExeOldPID(name); ok && !isProcessAlive(pid) {
				isDeadRetiredExe = true
			}
		}
		if (!isManagedTemp && !isDeadRetiredExe) || isLiveWindowsUpgradeBackupArtifact(name) {
			continue
		}
		full := filepath.Join(binDir, name)
		if isRP, rerr := hasReparsePoint(full); rerr == nil && !isRP {
			_ = os.Remove(full)
		}
	}
}

func isSameWindowsPathFile(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	if strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) {
		return true
	}
	fiA, errA := os.Stat(a)
	fiB, errB := os.Stat(b)
	if errA == nil && errB == nil && os.SameFile(fiA, fiB) {
		return true
	}
	return false
}

func isWindowsAccessOrSharingDenied(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) ||
		errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return true
	}
	var errno windows.Errno
	if errors.As(err, &errno) {
		return errno == windows.ERROR_ACCESS_DENIED || errno == windows.ERROR_SHARING_VIOLATION
	}
	return false
}

// replaceWindowsManagedBinary atomically replaces dstExe with tmpName inside the same
// admin-locked bin directory. If an existing running dstExe triggers ERROR_ACCESS_DENIED
// or ERROR_SHARING_VIOLATION, Windows allows renaming the running image within the same
// directory: move dstExe aside to .old-<pid>-<tok>.tmp, move tmpName into dstExe (rolling
// back the rename on error), and schedule .old-* for delete-on-reboot.
func replaceWindowsManagedBinary(
	tmpName string,
	dstExe string,
	renameFn func(string, string) error,
	chmodFn func(string, os.FileMode) error,
	sleepFn func(time.Duration),
) error {
	err := renameWindowsPathWithRetry(tmpName, dstExe, renameFn, chmodFn, sleepFn)
	if err == nil {
		return nil
	}
	if !isWindowsAccessOrSharingDenied(err) {
		return err
	}
	if isRP, rerr := hasReparsePoint(dstExe); rerr != nil || isRP {
		return err
	}
	if _, stErr := os.Lstat(dstExe); stErr != nil {
		return err
	}
	tok, terr := randomWindowsTempHex()
	if terr != nil {
		return err
	}
	retiredPath := filepath.Join(filepath.Dir(dstExe), fmt.Sprintf(".old-%d-%s.tmp", os.Getpid(), tok))
	if retireErr := renameWindowsPathWithRetry(dstExe, retiredPath, renameFn, chmodFn, sleepFn); retireErr != nil {
		return fmt.Errorf("%w（原地归档运行中旧程序失败: %v）", err, retireErr)
	}
	if swapErr := renameWindowsPathWithRetry(tmpName, dstExe, renameFn, chmodFn, sleepFn); swapErr != nil {
		_ = renameWindowsPathWithRetry(retiredPath, dstExe, renameFn, chmodFn, sleepFn)
		return swapErr
	}
	if ptr, perr := windows.UTF16PtrFromString(retiredPath); perr == nil {
		_ = windows.MoveFileEx(ptr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	return nil
}

var windowsDelayDeleteOnRebootFn = defaultWindowsDelayDeleteOnReboot

func defaultWindowsDelayDeleteOnReboot(path string) error {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(ptr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

func scheduleWindowsDelayDeleteOnReboot(path string) {
	fn := windowsDelayDeleteOnRebootFn
	if fn == nil {
		fn = defaultWindowsDelayDeleteOnReboot
	}
	_ = fn(path)
}

// removeOrRetireWindowsManagedBinary removes binPath cleanly, or retires it strictly inside
// its admin-locked parent bin directory with MOVEFILE_DELAY_UNTIL_REBOOT (plus binDir and
// managed EnterpriseVPN parent) when the file is executing (either the current process or
// another running process hitting access/sharing denied).
func removeOrRetireWindowsManagedBinary(
	binPath string,
	selfExeFn func() (string, error),
	removeFn func(string) error,
	renameFn func(string, string) error,
	chmodFn func(string, os.FileMode) error,
	sleepFn func(time.Duration),
) error {
	if strings.TrimSpace(binPath) == "" {
		return nil
	}
	if isRP, rerr := hasReparsePoint(binPath); rerr != nil {
		return rerr
	} else if isRP {
		return nil
	}
	if _, err := os.Lstat(binPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	selfRunning := false
	if selfExeFn != nil {
		if selfExe, err := selfExeFn(); err == nil && isSameWindowsPathFile(selfExe, binPath) {
			selfRunning = true
		}
	}

	retire := func() error {
		tok, err := randomWindowsTempHex()
		if err != nil {
			return err
		}
		binDir := filepath.Dir(binPath)
		sameDirRetired := filepath.Join(binDir, fmt.Sprintf(".old-%d-%s.tmp", os.Getpid(), tok))
		if err := renameWindowsPathWithRetry(binPath, sameDirRetired, renameFn, chmodFn, sleepFn); err != nil {
			return err
		}
		scheduleWindowsDelayDeleteOnReboot(sameDirRetired)
		if ensureNoReparseInChain(binDir) == nil {
			scheduleWindowsDelayDeleteOnReboot(binDir)
			if parent := filepath.Dir(binDir); strings.EqualFold(filepath.Base(parent), "EnterpriseVPN") && ensureNoReparseInChain(parent) == nil {
				scheduleWindowsDelayDeleteOnReboot(parent)
			}
		}
		return nil
	}

	if selfRunning {
		return retire()
	}

	rmErr := removeWindowsPathWithRetry(binPath, removeFn, chmodFn, sleepFn)
	if rmErr == nil {
		return nil
	}
	if isWindowsAccessOrSharingDenied(rmErr) {
		if retireErr := retire(); retireErr == nil {
			return nil
		}
	}
	return rmErr
}

func (m *WindowsAutostartManager) stageManagedBinary(ctx context.Context, profile LoadedProfile, srcExe string) (string, error) {
	binDir := m.binDir()
	dstExe := m.ManagedBinaryPath(profile)

	if err := ensureNoReparseInChain(binDir); err != nil {
		return "", err
	}
	if err := m.lockAutostartDirACL(ctx, binDir); err != nil {
		return "", err
	}
	if err := ensureNoReparseInChain(binDir); err != nil {
		return "", err
	}
	sweepRetiredWindowsBinaries(binDir)
	if isRP, err := hasReparsePoint(dstExe); err != nil {
		return "", err
	} else if isRP {
		return "", fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, dstExe)
	}

	if isSameWindowsPathFile(srcExe, dstExe) {
		if err := verifyStagedClientBinary(dstExe, profile.ProfileHash); err != nil {
			return "", err
		}
		if err := m.lockAutostartFileACL(ctx, dstExe); err != nil {
			return "", err
		}
		return dstExe, nil
	}

	payload, err := readBoundClientExecutable(srcExe, profile)
	if err != nil {
		return "", err
	}

	tok, err := randomWindowsTempHex()
	if err != nil {
		return "", err
	}
	tmpName := filepath.Join(binDir, fmt.Sprintf(".ovpn-autostart-%d-%s.tmp", os.Getpid(), tok))
	tmp, err := os.OpenFile(tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("创建开机自启托管临时文件失败: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("写入开机自启托管程序失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("同步开机自启托管程序至磁盘失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := m.lockAutostartFileACL(ctx, tmpName); err != nil {
		return "", err
	}
	if err := verifyStagedClientBinary(tmpName, profile.ProfileHash); err != nil {
		return "", err
	}
	if err := replaceWindowsManagedBinary(tmpName, dstExe, m.renamePathFn, m.chmodPathFn, m.retrySleepFn); err != nil {
		return "", fmt.Errorf("原子替换开机自启托管程序失败: %w", err)
	}
	cleanup = false

	if err := verifyStagedClientBinary(dstExe, profile.ProfileHash); err != nil {
		return "", err
	}
	return dstExe, nil
}

func (m *WindowsAutostartManager) Enable(ctx context.Context, opts AutostartEnableOptions) (retErr error) {
	if m.IsElevatedFn == nil || !m.IsElevatedFn() {
		return ErrElevationRequired
	}
	if !opts.Profile.Bound {
		return errors.New("当前客户端未绑定网关配置，无法开启开机自启")
	}
	if err := validateProfileHash(opts.Profile.ProfileHash); err != nil {
		return err
	}
	exePath := strings.TrimSpace(opts.ExecutablePath)
	if exePath == "" {
		var err error
		if m.SelfExePathFn != nil {
			exePath, err = m.SelfExePathFn()
		} else {
			exePath, err = ResolveSelfExecutable()
		}
		if err != nil {
			return err
		}
	}

	dstBin := m.ManagedBinaryPath(opts.Profile)
	_, binExisted := os.Lstat(dstBin)
	stagedBin := false
	defer func() {
		if retErr == nil {
			return
		}
		if stagedBin && errors.Is(binExisted, os.ErrNotExist) && !m.hasCoLocatedService(ctx, opts.Profile) {
			selfFn := m.SelfExePathFn
			if selfFn == nil {
				selfFn = ResolveSelfExecutable
			}
			_ = removeOrRetireWindowsManagedBinary(dstBin, selfFn, m.removePathFn, m.renamePathFn, m.chmodPathFn, m.retrySleepFn)
			removeDirIfEmptyWindows(m.binDir())
			if parent := filepath.Dir(m.binDir()); strings.EqualFold(filepath.Base(parent), "EnterpriseVPN") {
				removeDirIfEmptyWindows(parent)
			}
		}
	}()

	managedExe, err := m.stageManagedBinary(ctx, opts.Profile, exePath)
	if err != nil {
		return err
	}
	stagedBin = true

	sidFn := m.CurrentUserSIDFn
	if sidFn == nil {
		sidFn = currentWindowsUserSID
	}
	userSID, err := sidFn()
	if err != nil {
		return err
	}

	xmlBytes, err := RenderWindowsAutostartTaskXML(opts.Profile.Profile.ProfileName, userSID, managedExe)
	if err != nil {
		return err
	}

	xmlTok, err := randomWindowsTempHex()
	if err != nil {
		return err
	}
	xmlPath := filepath.Join(m.binDir(), fmt.Sprintf(".autostart-%d-%s.xml", os.Getpid(), xmlTok))
	xf, err := os.OpenFile(xmlPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("创建计划任务临时配置文件失败: %w", err)
	}
	defer func() {
		_ = os.Remove(xmlPath)
	}()
	if _, err := xf.Write(xmlBytes); err != nil {
		_ = xf.Close()
		return fmt.Errorf("写入计划任务配置失败: %w", err)
	}
	if err := xf.Sync(); err != nil {
		_ = xf.Close()
		return fmt.Errorf("同步计划任务配置失败: %w", err)
	}
	if err := xf.Close(); err != nil {
		return err
	}

	schtasksExe := resolveSystem32Exe("schtasks.exe")
	taskName := m.EntryName(opts.Profile)
	out, code, err := m.RunCmdFn(ctx, schtasksExe, "/Create", "/TN", taskName, "/XML", xmlPath, "/F")
	if err != nil || code != 0 {
		return fmt.Errorf("注册 Windows 开机自启计划任务失败 (exit=%d): %s", code, strings.TrimSpace(string(out)))
	}
	return nil
}

func isWindowsSchtasksNotFound(out []byte, code int) bool {
	if code == 0 {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(string(out)))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "cannot find the file") ||
		strings.Contains(lower, "cannot find the path") ||
		strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "not found") ||
		strings.Contains(lower, "找不到指定的文件") ||
		strings.Contains(lower, "找不到指定的路径") ||
		strings.Contains(lower, "系统找不到")
}

func (m *WindowsAutostartManager) queryTaskXMLWithStatus(ctx context.Context, taskName string) (exists bool, enabled bool, queryErr error) {
	if m.RunCmdFn == nil {
		return false, false, errors.New("命令执行器未初始化")
	}
	schtasksExe := resolveSystem32Exe("schtasks.exe")
	out, code, err := m.RunCmdFn(ctx, schtasksExe, "/Query", "/TN", taskName, "/XML")
	if err != nil || code != 0 {
		if isWindowsSchtasksNotFound(out, code) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("查询计划任务状态失败 (exit=%d): %s", code, formatClientWinCmdErr(out, code, err))
	}
	ex, en := ParseWindowsAutostartTaskQueryXML(out)
	return ex, en, nil
}

func (m *WindowsAutostartManager) queryTaskXML(ctx context.Context, taskName string) (exists bool, enabled bool) {
	ex, en, _ := m.queryTaskXMLWithStatus(ctx, taskName)
	return ex, en
}

func (m *WindowsAutostartManager) Disable(ctx context.Context, profile LoadedProfile) error {
	if m.IsElevatedFn == nil || !m.IsElevatedFn() {
		return ErrElevationRequired
	}
	if !profile.Bound {
		return nil
	}
	if m.RunCmdFn == nil {
		return errors.New("移除 Windows 开机自启计划任务失败: 命令执行器未初始化")
	}
	schtasksExe := resolveSystem32Exe("schtasks.exe")
	taskName := m.EntryName(profile)
	out, code, err := m.RunCmdFn(ctx, schtasksExe, "/Delete", "/TN", taskName, "/F")
	if err != nil || code != 0 {
		// Only treat confirmed "task not found" as idempotent disable;
		// never delete the managed binary if /Delete failed AND /Query also errored or confirms task exists.
		if ctx != nil && ctx.Err() != nil {
			return fmt.Errorf("移除 Windows 开机自启计划任务失败 (exit=%d): %s", code, strings.TrimSpace(string(out)))
		}
		if !isWindowsSchtasksNotFound(out, code) {
			exists, _, qerr := m.queryTaskXMLWithStatus(ctx, taskName)
			if qerr != nil || exists {
				return fmt.Errorf("移除 Windows 开机自启计划任务失败 (exit=%d): %s", code, strings.TrimSpace(string(out)))
			}
		}
	}
	// Best-effort removal of empty \EnterpriseVPN Task Scheduler folder (atomically skipped by COM if non-empty).
	if m.DeleteTaskFolderFn != nil {
		_ = m.DeleteTaskFolderFn(windowsAutostartTaskFolderName)
	}

	if !m.hasCoLocatedService(ctx, profile) {
		binPath := m.ManagedBinaryPath(profile)
		selfFn := m.SelfExePathFn
		if selfFn == nil {
			selfFn = ResolveSelfExecutable
		}
		if err := removeOrRetireWindowsManagedBinary(binPath, selfFn, m.removePathFn, m.renamePathFn, m.chmodPathFn, m.retrySleepFn); err != nil {
			return fmt.Errorf("清理开机自启托管程序副本 (%s) 失败: %w", binPath, err)
		}
		sweepRetiredWindowsBinaries(m.binDir())
		removeDirIfEmptyWindows(m.binDir())
		parent := filepath.Dir(m.binDir())
		if strings.EqualFold(filepath.Base(parent), "EnterpriseVPN") {
			removeDirIfEmptyWindows(parent)
		}
	}
	return nil
}

func (m *WindowsAutostartManager) Status(ctx context.Context, profile LoadedProfile) (AutostartStatusInfo, error) {
	info := AutostartStatusInfo{
		Enabled: false,
	}
	if !profile.Bound {
		return info, nil
	}
	taskName := m.EntryName(profile)
	info.Name = taskName
	info.TargetPath = m.ManagedBinaryPath(profile)
	info.ConfigPath = taskName
	exists, enabled := m.queryTaskXML(ctx, taskName)
	if exists && enabled {
		info.Enabled = true
	}
	return info, nil
}
