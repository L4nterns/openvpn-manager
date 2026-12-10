//go:build windows

package infra

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

func IsCurrentProcessAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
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
	return r.m.OpenService(name)
}

func (r *realWindowsSCM) CreateService(name, exepath string, c mgr.Config, args ...string) (windowsSCMService, error) {
	return r.m.CreateService(name, exepath, c, args...)
}

func (r *realWindowsSCM) Disconnect() error {
	return r.m.Disconnect()
}

type WindowsServiceController struct {
	ServiceName         string
	Paths               RuntimePaths
	SelfExePath         string
	ACL                 ACLManager
	isAdminFn           func() bool
	openSCMFn           func() (windowsSCM, error)
	pollIntervalDur     time.Duration
	installOpTimeoutDur time.Duration
}

func NewSystemServiceController(paths RuntimePaths) ServiceController {
	return &WindowsServiceController{
		ServiceName: version.ServiceName,
		Paths:       paths,
		ACL:         NewSystemACLManager(),
	}
}

func (c *WindowsServiceController) serviceName() string {
	if c.ServiceName != "" {
		return c.ServiceName
	}
	return version.ServiceName
}

func (c *WindowsServiceController) IsAdmin() bool {
	if c.isAdminFn != nil {
		return c.isAdminFn()
	}
	return IsCurrentProcessAdmin()
}

func (c *WindowsServiceController) pollInterval() time.Duration {
	if c.pollIntervalDur > 0 {
		return c.pollIntervalDur
	}
	return 200 * time.Millisecond
}

func (c *WindowsServiceController) installOpTimeout(def time.Duration) time.Duration {
	if c.installOpTimeoutDur > 0 {
		return c.installOpTimeoutDur
	}
	return def
}

func (c *WindowsServiceController) openSCM() (windowsSCM, error) {
	if c.openSCMFn != nil {
		return c.openSCMFn()
	}
	return connectRealWindowsSCM()
}

func mapWin32ServiceState(state svc.State) domain.ServiceState {
	switch state {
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

func (c *WindowsServiceController) openServiceRW() (windowsSCM, windowsSCMService, error) {
	m, err := c.openSCM()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(c.serviceName())
	if err != nil {
		_ = m.Disconnect()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, nil, ErrServiceNotInstalled
		}
		return nil, nil, err
	}
	return m, s, nil
}

func buildWindowsServiceBinaryPath(exePath string, args ...string) string {
	cleanExe := strings.ReplaceAll(strings.TrimSpace(exePath), `"`, "")
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, `"`+cleanExe+`"`)
	for _, a := range args {
		parts = append(parts, windows.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

func (c *WindowsServiceController) serviceRunArgs() []string {
	dataDir := strings.TrimSpace(c.Paths.DataDir)
	if dataDir == "" {
		dataDir = DefaultServerDataDir()
	}
	args := []string{"service", "run", "--data-dir", dataDir}
	if c.Paths.ExplicitOpenVPNDir && strings.TrimSpace(c.Paths.OpenVPNDir) != "" {
		args = append(args, "--openvpn-dir", strings.TrimSpace(c.Paths.OpenVPNDir))
	}
	return args
}

// Install stages the hardened enterprise-vpn-server.exe host binary under C:\ProgramData\EnterpriseVPN\bin\enterprise-vpn-server.exe
// and registers/updates the native Go Windows service EnterpriseVPN-Server.
func (c *WindowsServiceController) Install() ([]string, error) {
	if !c.IsAdmin() {
		return nil, &EnvironmentError{Message: "安装服务端系统服务需要管理员权限。", Cause: ErrPermissionDenied}
	}

	selfExe := strings.TrimSpace(c.SelfExePath)
	if selfExe == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, &EnvironmentError{Message: fmt.Sprintf("定位当前服务端可执行文件失败：%v", err), Cause: err}
		}
		selfExe = exe
	}
	if realExe, err := filepath.EvalSymlinks(selfExe); err == nil {
		selfExe = realExe
	}

	dstExe := strings.TrimSpace(c.Paths.ServiceExe)
	if dstExe == "" {
		dstExe = DefaultWindowsServerServiceExe()
	}
	if absDst, aerr := filepath.Abs(dstExe); aerr == nil {
		dstExe = absDst
	}

	acl := c.ACL
	if acl == nil {
		acl = NewSystemACLManager()
	}

	m, err := c.openSCM()
	if err != nil {
		return nil, &ServiceError{Message: fmt.Sprintf("连接 Windows 服务控制管理器失败：%v", err), Cause: err}
	}
	defer m.Disconnect()

	svcName := c.serviceName()
	var logs []string

	// Stop existing service before updating the staged executable to avoid file-lock failures.
	wasRunning := false
	existing, openErr := m.OpenService(svcName)
	if openErr == nil {
		defer existing.Close()
		var stopErr error
		wasRunning, stopErr = c.stopServiceHandle(existing, c.installOpTimeout(30*time.Second))
		if stopErr != nil {
			return logs, &ServiceError{Message: fmt.Sprintf("停止旧系统服务 %s 失败：%v", svcName, stopErr), Cause: stopErr}
		}
		if wasRunning {
			logs = append(logs, fmt.Sprintf("已停止运行中的系统服务 %s 以安全更新宿主副本", svcName))
		}
	}

	dstInfo, existedBefore := os.Lstat(dstExe)
	createdNewExe := errors.Is(existedBefore, os.ErrNotExist)
	var (
		backupExe      string
		origCfg        mgr.Config
		haveOrigCfg    bool
		updatedConfig  bool
		createdSvc     windowsSCMService
		startAttempted bool
		committed      bool
	)
	defer func() {
		if createdSvc != nil {
			if !committed {
				_ = createdSvc.Delete()
			}
			_ = createdSvc.Close()
		}
		if committed {
			if backupExe != "" {
				_ = removeServerWindowsPathWithRetry(backupExe)
			}
			return
		}
		if startAttempted && existing != nil {
			_, _ = c.stopServiceHandle(existing, c.installOpTimeout(30*time.Second))
		}
		if updatedConfig && haveOrigCfg && existing != nil {
			_ = existing.UpdateConfig(origCfg)
		}
		if backupExe != "" {
			if err := AtomicCopyFile(backupExe, dstExe, 0o755, acl.LockPrivateFile); err == nil {
				_ = removeServerWindowsPathWithRetry(backupExe)
			}
		} else if createdNewExe {
			_ = os.Remove(dstExe)
			binDir := filepath.Dir(dstExe)
			_, _ = RemoveDirIfEmpty(binDir)
			if parent := filepath.Dir(binDir); IsManagedBrandParentDir(parent) {
				_, _ = RemoveDirIfEmpty(parent)
			}
		}
		if wasRunning && existing != nil {
			_ = c.startServiceHandle(existing, c.installOpTimeout(35*time.Second))
		}
	}()

	// Back up an existing staged host binary before overwriting so rollback restores the exact prior binary.
	if !createdNewExe && existedBefore == nil && dstInfo.Mode().IsRegular() && !sameWindowsPath(selfExe, dstExe) {
		if err := CheckNotReparsePoint(dstExe); err != nil {
			return logs, err
		}
		candBak := fmt.Sprintf("%s.bak-%d-%s", dstExe, os.Getpid(), randomWindowsHex(6))
		if err := AtomicCopyFile(dstExe, candBak, 0o755, acl.LockPrivateFile); err != nil {
			return logs, err
		}
		backupExe = candBak
	}

	if err := StageWindowsServerServiceExe(selfExe, dstExe, acl); err != nil {
		return logs, err
	}
	logs = append(logs, "已同步并锁定系统服务宿主副本："+dstExe)

	runArgs := c.serviceRunArgs()
	binCmdLine := buildWindowsServiceBinaryPath(dstExe, runArgs...)
	desc := version.ServerProductName + "后台隧道服务"

	var svcHandle windowsSCMService
	var effectiveStartType uint32 = mgr.StartAutomatic
	if openErr == nil {
		cfg, cfgErr := existing.Config()
		if cfgErr == nil {
			origCfg = cfg
			haveOrigCfg = true
		} else {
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
		// unconditionally overwriting user AutoStart preferences with StartAutomatic.
		if cfg.StartType != mgr.StartAutomatic && cfg.StartType != mgr.StartManual && cfg.StartType != mgr.StartDisabled {
			cfg.StartType = mgr.StartAutomatic
		}
		effectiveStartType = cfg.StartType
		cfg.ErrorControl = mgr.ErrorNormal
		cfg.Dependencies = ensureWindowsTcpipDependency(cfg.Dependencies)
		cfg.BinaryPathName = binCmdLine
		cfg.DisplayName = version.WindowsServerDisplayName
		cfg.Description = desc
		if err := existing.UpdateConfig(cfg); err != nil {
			return logs, &ServiceError{Message: fmt.Sprintf("更新系统服务 %s 配置失败：%v", svcName, err), Cause: err}
		}
		updatedConfig = true
		svcHandle = existing
	} else {
		created, err := m.CreateService(svcName, dstExe, mgr.Config{
			ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
			StartType:    mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal,
			Dependencies: []string{"Tcpip"},
			DisplayName:  version.WindowsServerDisplayName,
			Description:  desc,
		}, runArgs...)
		if err != nil {
			return logs, &ServiceError{Message: fmt.Sprintf("创建系统服务 %s 失败：%v", svcName, err), Cause: err}
		}
		createdSvc = created
		svcHandle = created
	}

	_ = svcHandle.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)
	_ = svcHandle.SetRecoveryActionsOnNonCrashFailures(true)

	if wasRunning && svcHandle != nil {
		startAttempted = true
		if err := c.startServiceHandle(svcHandle, c.installOpTimeout(35*time.Second)); err != nil {
			return logs, &ServiceError{Message: fmt.Sprintf("更新后重新启动系统服务 %s 失败：%v", svcName, err), Cause: err}
		}
		logs = append(logs, fmt.Sprintf("已恢复运行系统服务 %s", svcName))
	}

	committed = true
	startTypeText := "自动"
	switch effectiveStartType {
	case mgr.StartManual:
		startTypeText = "手动"
	case mgr.StartDisabled:
		startTypeText = "禁用"
	}
	logs = append(logs, fmt.Sprintf("已注册并配置系统服务 %s（显示名：%s，启动类型：%s）", svcName, version.WindowsServerDisplayName, startTypeText))
	return logs, nil
}

func ensureWindowsTcpipDependency(deps []string) []string {
	out := make([]string, 0, len(deps)+1)
	hasTcpip := false
	for _, d := range deps {
		trimmed := strings.TrimSpace(d)
		if trimmed == "" {
			continue
		}
		if strings.EqualFold(trimmed, "Tcpip") {
			hasTcpip = true
		}
		out = append(out, trimmed)
	}
	if !hasTcpip {
		out = append(out, "Tcpip")
	}
	return out
}

func (c *WindowsServiceController) QueryState() (domain.ServiceState, error) {
	if c.openSCMFn != nil {
		m, s, err := c.openServiceRW()
		if err != nil {
			if errors.Is(err, ErrServiceNotInstalled) {
				return domain.ServiceNotInstalled, nil
			}
			return domain.ServiceUnknown, err
		}
		defer m.Disconnect()
		defer s.Close()
		st, err := s.Query()
		if err != nil {
			return domain.ServiceUnknown, err
		}
		return mapWin32ServiceState(st.State), nil
	}

	sc, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return domain.ServiceUnknown, &ServiceError{Message: fmt.Sprintf("连接 Windows 服务控制管理器失败：%v", err), Cause: err}
	}
	defer windows.CloseServiceHandle(sc)

	namePtr, err := windows.UTF16PtrFromString(c.serviceName())
	if err != nil {
		return domain.ServiceUnknown, err
	}
	hSvc, err := windows.OpenService(sc, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return domain.ServiceNotInstalled, nil
		}
		return domain.ServiceUnknown, &ServiceError{Message: fmt.Sprintf("查询系统服务状态失败：%v", err), Cause: err}
	}
	defer windows.CloseServiceHandle(hSvc)

	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(hSvc, &st); err != nil {
		return domain.ServiceUnknown, &ServiceError{Message: fmt.Sprintf("查询系统服务状态失败：%v", err), Cause: err}
	}
	return mapWin32ServiceState(svc.State(st.CurrentState)), nil
}

func (c *WindowsServiceController) QueryAutoStart() (bool, error) {
	if c.openSCMFn != nil {
		m, s, err := c.openServiceRW()
		if err != nil {
			if errors.Is(err, ErrServiceNotInstalled) {
				return false, nil
			}
			return false, err
		}
		defer m.Disconnect()
		defer s.Close()
		cfg, err := s.Config()
		if err != nil {
			return false, err
		}
		return cfg.StartType == mgr.StartAutomatic, nil
	}

	sc, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, &ServiceError{Message: fmt.Sprintf("连接 Windows 服务控制管理器失败：%v", err), Cause: err}
	}
	defer windows.CloseServiceHandle(sc)

	namePtr, err := windows.UTF16PtrFromString(c.serviceName())
	if err != nil {
		return false, err
	}
	hSvc, err := windows.OpenService(sc, namePtr, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, nil
		}
		return false, &ServiceError{Message: fmt.Sprintf("查询系统服务启动类型失败：%v", err), Cause: err}
	}
	defer windows.CloseServiceHandle(hSvc)

	// Allocate as []uint64 so the buffer is always 8-byte aligned for QUERY_SERVICE_CONFIG pointers.
	buf := make([]uint64, 512)
	bufBytes := uint32(len(buf) * 8)
	var needed uint32
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if err := windows.QueryServiceConfig(hSvc, cfg, bufBytes, &needed); err != nil {
		if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) && needed > bufBytes {
			buf = make([]uint64, (int(needed)+7)/8)
			bufBytes = uint32(len(buf) * 8)
			cfg = (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
			err = windows.QueryServiceConfig(hSvc, cfg, bufBytes, &needed)
		}
		if err != nil {
			return false, &ServiceError{Message: fmt.Sprintf("读取系统服务配置失败：%v", err), Cause: err}
		}
	}
	return cfg.StartType == windows.SERVICE_AUTO_START, nil
}

func (c *WindowsServiceController) SetAutoStart(enabled bool) error {
	if !c.IsAdmin() {
		return &EnvironmentError{Message: "修改系统服务开机自启设置需要管理员权限。", Cause: ErrPermissionDenied}
	}
	m, s, err := c.openServiceRW()
	if err != nil {
		if errors.Is(err, ErrServiceNotInstalled) {
			return &ServiceError{Message: fmt.Sprintf("系统服务 %s 尚未安装，请先部署核心引擎与系统服务。", c.serviceName()), Cause: ErrServiceNotInstalled}
		}
		return &ServiceError{Message: fmt.Sprintf("打开系统服务 %s 失败：%v", c.serviceName(), err), Cause: err}
	}
	defer m.Disconnect()
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return &ServiceError{Message: fmt.Sprintf("读取系统服务 %s 配置失败：%v", c.serviceName(), err), Cause: err}
	}
	if enabled {
		cfg.StartType = mgr.StartAutomatic
	} else {
		cfg.StartType = mgr.StartManual
	}
	if err := s.UpdateConfig(cfg); err != nil {
		return &ServiceError{Message: fmt.Sprintf("更新系统服务 %s 开机自启配置失败：%v", c.serviceName(), err), Cause: err}
	}
	return nil
}

func (c *WindowsServiceController) waitForState(s windowsSCMService, want svc.State, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 35 * time.Second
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
				return fmt.Errorf("服务启动后意外退出（Win32 退出码：%d），请查看服务端运行日志", st.Win32ExitCode)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待服务状态收敛超时（当前状态：%s）", mapWin32ServiceState(st.State))
		}
		time.Sleep(c.pollInterval())
	}
}

func (c *WindowsServiceController) startServiceHandle(s windowsSCMService, timeout time.Duration) error {
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("读取系统服务状态失败：%w", err)
	}
	if st.State == svc.Running {
		return nil
	}
	if st.State == svc.StartPending {
		if err := c.waitForState(s, svc.Running, timeout); err != nil {
			return fmt.Errorf("等待系统服务 %s 进入运行态失败：%w", c.serviceName(), err)
		}
		return nil
	}
	if st.State == svc.StopPending {
		if err := c.waitForState(s, svc.Stopped, timeout); err != nil {
			return err
		}
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("启动系统服务 %s 失败：%w", c.serviceName(), err)
	}
	if err := c.waitForState(s, svc.Running, timeout); err != nil {
		return fmt.Errorf("启动系统服务 %s 未能在超时内进入运行态：%w", c.serviceName(), err)
	}
	return nil
}

func (c *WindowsServiceController) stopServiceHandle(s windowsSCMService, timeout time.Duration) (wasRunning bool, err error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	deadline := time.Now().Add(timeout)

	st, err := s.Query()
	if err != nil {
		return false, fmt.Errorf("读取系统服务状态失败：%w", err)
	}
	if st.State == svc.Stopped {
		return false, nil
	}
	wasRunning = st.State == svc.Running || st.State == svc.StartPending

	for {
		if st.State == svc.Stopped {
			return wasRunning, nil
		}
		if st.State == svc.StopPending {
			break
		}
		if st.State == svc.StartPending {
			if time.Now().After(deadline) {
				return wasRunning, fmt.Errorf("等待系统服务 %s 退出启动中状态超时", c.serviceName())
			}
			time.Sleep(c.pollInterval())
			st, err = s.Query()
			if err != nil {
				return wasRunning, fmt.Errorf("读取系统服务状态失败：%w", err)
			}
			continue
		}

		_, ctrlErr := s.Control(svc.Stop)
		if ctrlErr == nil || errors.Is(ctrlErr, windows.ERROR_SERVICE_NOT_ACTIVE) {
			break
		}
		if errors.Is(ctrlErr, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
			if time.Now().After(deadline) {
				return wasRunning, fmt.Errorf("停止系统服务 %s 超时（服务暂无法接收控制命令）：%w", c.serviceName(), ctrlErr)
			}
			time.Sleep(c.pollInterval())
			st, err = s.Query()
			if err != nil {
				return wasRunning, fmt.Errorf("读取系统服务状态失败：%w", err)
			}
			continue
		}
		return wasRunning, fmt.Errorf("发送停止控制命令至系统服务 %s 失败：%w", c.serviceName(), ctrlErr)
	}

	remain := time.Until(deadline)
	if remain <= 0 {
		if finalSt, qerr := s.Query(); qerr == nil && finalSt.State == svc.Stopped {
			return wasRunning, nil
		}
		return wasRunning, fmt.Errorf("等待服务状态收敛超时（当前状态：%s）", mapWin32ServiceState(st.State))
	}
	if err := c.waitForState(s, svc.Stopped, remain); err != nil {
		return wasRunning, err
	}
	return wasRunning, nil
}

func (c *WindowsServiceController) Start(timeout time.Duration) error {
	m, s, err := c.openServiceRW()
	if err != nil {
		return &ServiceError{Message: fmt.Sprintf("打开系统服务 %s 失败：%v", c.serviceName(), err), Cause: err}
	}
	defer m.Disconnect()
	defer s.Close()

	if err := c.startServiceHandle(s, timeout); err != nil {
		return &ServiceError{Message: err.Error(), Cause: err}
	}
	return nil
}

func (c *WindowsServiceController) Stop(timeout time.Duration) error {
	m, s, err := c.openServiceRW()
	if err != nil {
		if errors.Is(err, ErrServiceNotInstalled) {
			return nil
		}
		return &ServiceError{Message: fmt.Sprintf("打开系统服务 %s 失败：%v", c.serviceName(), err), Cause: err}
	}
	defer m.Disconnect()
	defer s.Close()

	if _, err := c.stopServiceHandle(s, timeout); err != nil {
		return &ServiceError{Message: fmt.Sprintf("停止系统服务 %s 失败：%v", c.serviceName(), err), Cause: err}
	}
	return nil
}

func (c *WindowsServiceController) Restart(timeout time.Duration) error {
	if err := c.Stop(timeout); err != nil {
		return err
	}
	return c.Start(timeout)
}

func (c *WindowsServiceController) Uninstall(timeout time.Duration) error {
	if err := c.Stop(timeout); err != nil {
		return err
	}
	cleanupStagedExe := func() {
		dstExe := strings.TrimSpace(c.Paths.ServiceExe)
		if dstExe == "" && c.openSCMFn == nil {
			dstExe = DefaultWindowsServerServiceExe()
		}
		if dstExe == "" {
			return
		}
		if err := CheckNotReparsePoint(dstExe); err == nil {
			_ = RemoveOrRetireWindowsBinary(dstExe)
			binDir := filepath.Dir(dstExe)
			_, _ = RemoveDirIfEmpty(binDir)
			if parent := filepath.Dir(binDir); IsManagedBrandParentDir(parent) {
				_, _ = RemoveDirIfEmpty(parent)
			}
		}
	}

	m, s, err := c.openServiceRW()
	if err != nil {
		if errors.Is(err, ErrServiceNotInstalled) {
			cleanupStagedExe()
			return nil
		}
		return &ServiceError{Message: fmt.Sprintf("打开系统服务 %s 失败：%v", c.serviceName(), err), Cause: err}
	}
	defer m.Disconnect()
	defer s.Close()

	if err := s.Delete(); err != nil {
		return &ServiceError{Message: fmt.Sprintf("卸载系统服务 %s 失败：%v", c.serviceName(), err), Cause: err}
	}
	cleanupStagedExe()
	return nil
}

const seeMaskFlagNoUI = 0x00000400

var (
	modShell32Server    = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = modShell32Server.NewProc("ShellExecuteExW")
)

type shellExecuteInfoW struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIcon        uintptr
	hProcess     windows.Handle
}

func (c *WindowsServiceController) RequestAdminRelaunch(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	relaunchArgs := buildAdminRelaunchArgs(args, os.Getpid())
	quoted := make([]string, len(relaunchArgs))
	for i, a := range relaunchArgs {
		quoted[i] = windows.EscapeArg(a)
	}
	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	argPtr, err := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	if err != nil {
		return err
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return err
	}
	sei := shellExecuteInfoW{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		fMask:        seeMaskFlagNoUI,
		hwnd:         uintptr(windows.GetForegroundWindow()),
		lpVerb:       verbPtr,
		lpFile:       exePtr,
		lpParameters: argPtr,
		lpDirectory:  dirPtr,
		nShow:        windows.SW_SHOWNORMAL,
	}
	r1, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r1 == 0 {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return &EnvironmentError{Message: "已取消管理员权限授权", Cause: ErrElevationCanceled}
		}
		return &EnvironmentError{Message: fmt.Sprintf("请求管理员权限失败：%v", callErr), Cause: callErr}
	}
	return nil
}
