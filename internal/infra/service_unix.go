//go:build linux

package infra

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

func IsCurrentProcessAdmin() bool {
	return os.Geteuid() == 0
}

type LinuxServiceController struct {
	Paths                   RuntimePaths
	SystemdUnit             string
	SystemdUnitPath         string
	ServiceExe              string
	MgmtPort                int
	NetInspector            NetworkInspector
	systemdAvailableFn      func() bool
	isAdminFn               func() bool
	stageServiceExeFn       func(dstExe string) error
	runCmd                  func(name string, args ...string) ([]byte, error)
	runCmdContext           func(ctx context.Context, name string, args ...string) ([]byte, error)
	readManagedPIDFn        func() (int, bool)
	stopManagedPIDFn        func(timeout time.Duration) (int, bool, error)
	startStandaloneDaemonFn func(timeout time.Duration) error
	startDaemonCmdFn        func(exe string, args ...string) ([]byte, error)
	probeReadyFn            func(paths RuntimePaths, mgmtPort int, insp NetworkInspector) bool
	readProcCmdlineFn       func(pid int) ([]byte, error)
	isPIDOpenVPNFn          func(pid int) bool
	killPIDFn               func(pid int, sig syscall.Signal) error
	pollIntervalDur         time.Duration
}

func NewSystemServiceController(paths RuntimePaths) ServiceController {
	svcExe := strings.TrimSpace(paths.ServiceExe)
	if svcExe == "" {
		svcExe = DefaultLinuxServerServiceExe
	}
	return &LinuxServiceController{
		Paths:           paths,
		SystemdUnit:     ManagedSystemdUnitName,
		SystemdUnitPath: ManagedSystemdUnitPath,
		ServiceExe:      svcExe,
		MgmtPort:        version.MgmtPort,
		NetInspector:    NewSystemNetworkInspector(),
	}
}

func (c *LinuxServiceController) mgmtPort() int {
	if c.MgmtPort > 0 {
		return c.MgmtPort
	}
	return version.MgmtPort
}

func (c *LinuxServiceController) netInspector() NetworkInspector {
	if c.NetInspector != nil {
		return c.NetInspector
	}
	return NewSystemNetworkInspector()
}

func (c *LinuxServiceController) probeReadyForPID(expectedPID int) bool {
	if c.probeReadyFn != nil {
		return c.probeReadyFn(c.Paths, c.mgmtPort(), c.netInspector())
	}
	return probeServerDaemonPortsReadyForPID(c.Paths, c.mgmtPort(), expectedPID, c.netInspector())
}

func (c *LinuxServiceController) serviceExePath() string {
	if strings.TrimSpace(c.ServiceExe) != "" {
		return strings.TrimSpace(c.ServiceExe)
	}
	if strings.TrimSpace(c.Paths.ServiceExe) != "" {
		return strings.TrimSpace(c.Paths.ServiceExe)
	}
	return DefaultLinuxServerServiceExe
}

func (c *LinuxServiceController) stageServiceExe() error {
	dst := c.serviceExePath()
	if c.stageServiceExeFn != nil {
		return c.stageServiceExeFn(dst)
	}
	return StageLinuxServerServiceExe("", dst, NewSystemACLManager())
}

func (c *LinuxServiceController) IsAdmin() bool {
	if c.isAdminFn != nil {
		return c.isAdminFn()
	}
	return IsCurrentProcessAdmin()
}

func (c *LinuxServiceController) execCmdContext(ctx context.Context, name string, args ...string) ([]byte, error) {
	if c.runCmdContext != nil {
		return c.runCmdContext(ctx, name, args...)
	}
	if c.runCmd != nil {
		return c.runCmd(name, args...)
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

const linuxServiceCmdTimeout = 20 * time.Second

func (c *LinuxServiceController) execCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), linuxServiceCmdTimeout)
	defer cancel()
	return c.execCmdContext(ctx, name, args...)
}

func (c *LinuxServiceController) systemdAvailable() bool {
	if c.systemdAvailableFn != nil {
		return c.systemdAvailableFn()
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	info, err := os.Stat("/run/systemd/system")
	return err == nil && info.IsDir()
}

func (c *LinuxServiceController) hasManagedSystemdUnit() bool {
	if !c.systemdAvailable() {
		return false
	}
	_, err := os.Stat(c.SystemdUnitPath)
	return err == nil
}

func (c *LinuxServiceController) pollInterval() time.Duration {
	if c.pollIntervalDur > 0 {
		return c.pollIntervalDur
	}
	return 150 * time.Millisecond
}

func (c *LinuxServiceController) killPID(pid int, sig syscall.Signal) error {
	if c.killPIDFn != nil {
		return c.killPIDFn(pid, sig)
	}
	return unix.Kill(pid, sig)
}

func linuxCmdlineMatchesManagedServer(cmdline []byte, serverOVPN, pidFile string) bool {
	wantOVPN := strings.TrimSpace(serverOVPN)
	wantPID := strings.TrimSpace(pidFile)
	if wantOVPN == "" && wantPID == "" {
		return false
	}
	for _, raw := range bytes.Split(cmdline, []byte{0}) {
		arg := strings.TrimSpace(string(raw))
		if arg == "" {
			continue
		}
		cand := arg
		if strings.HasPrefix(arg, "--config=") {
			cand = strings.TrimPrefix(arg, "--config=")
		} else if strings.HasPrefix(arg, "--writepid=") {
			cand = strings.TrimPrefix(arg, "--writepid=")
		}
		if wantOVPN != "" && sameLinuxPath(cand, wantOVPN) {
			return true
		}
		if wantPID != "" && sameLinuxPath(cand, wantPID) {
			return true
		}
	}
	return false
}

func (c *LinuxServiceController) isPIDOpenVPN(pid int) bool {
	if c.isPIDOpenVPNFn != nil {
		return c.isPIDOpenVPNFn(pid)
	}
	if pid <= 1 {
		return false
	}
	isOvpn := false
	if commRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
		if strings.EqualFold(strings.TrimSpace(string(commRaw)), "openvpn") {
			isOvpn = true
		}
	}
	if !isOvpn {
		if exePath, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
			base := filepath.Base(strings.TrimSuffix(exePath, " (deleted)"))
			if strings.EqualFold(base, "openvpn") {
				isOvpn = true
			}
		}
	}
	if !isOvpn {
		return false
	}
	var (
		cmdline []byte
		err     error
	)
	if c.readProcCmdlineFn != nil {
		cmdline, err = c.readProcCmdlineFn(pid)
	} else {
		cmdline, err = os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	}
	if err != nil {
		return false
	}
	return linuxCmdlineMatchesManagedServer(cmdline, c.Paths.ServerOVPN(), c.Paths.PIDFile())
}

func (c *LinuxServiceController) readManagedPID() (int, bool) {
	if c.readManagedPIDFn != nil {
		return c.readManagedPIDFn()
	}
	data, err := ReadRegularFile(c.Paths.PIDFile(), 64)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		return 0, false
	}
	if err := c.killPID(pid, 0); err != nil {
		return 0, false
	}
	if !c.isPIDOpenVPN(pid) {
		return 0, false
	}
	return pid, true
}

func (c *LinuxServiceController) stopManagedPID(timeout time.Duration) (int, bool, error) {
	if c.stopManagedPIDFn != nil {
		return c.stopManagedPIDFn(timeout)
	}
	pid, alive := c.readManagedPID()
	if !alive {
		_ = os.Remove(c.Paths.PIDFile())
		return 0, false, nil
	}
	if err := c.killPID(pid, syscall.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
		return pid, false, &ServiceError{Message: fmt.Sprintf("停止 openvpn 进程(%d)失败：%v", pid, err), Cause: err}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !c.isPIDOpenVPN(pid) || c.killPID(pid, 0) != nil {
			_ = os.Remove(c.Paths.PIDFile())
			return pid, true, nil
		}
		time.Sleep(c.pollInterval())
	}
	// Escalate to SIGKILL after graceful SIGTERM timeout if this PID is still our managed OpenVPN process.
	if c.isPIDOpenVPN(pid) {
		if err := c.killPID(pid, syscall.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
			return pid, false, &ServiceError{Message: fmt.Sprintf("强制终止 openvpn 进程(%d)失败：%v", pid, err), Cause: err}
		}
		killDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(killDeadline) {
			if !c.isPIDOpenVPN(pid) || c.killPID(pid, 0) != nil {
				_ = os.Remove(c.Paths.PIDFile())
				return pid, true, nil
			}
			time.Sleep(c.pollInterval())
		}
		if c.isPIDOpenVPN(pid) && c.killPID(pid, 0) == nil {
			return pid, false, &ServiceError{Message: fmt.Sprintf("等待 openvpn 进程(%d)强制终止超时。", pid)}
		}
	}
	_ = os.Remove(c.Paths.PIDFile())
	return pid, true, nil
}

func isSystemdActiveOrActivating(out string) bool {
	switch strings.TrimSpace(out) {
	case "active", "activating", "reloading":
		return true
	default:
		return false
	}
}

func (c *LinuxServiceController) startStandaloneDaemon(timeout time.Duration) error {
	if c.startStandaloneDaemonFn != nil {
		return c.startStandaloneDaemonFn(timeout)
	}
	cfgPath := c.Paths.ServerOVPN()
	if cfgPath == "" || !isRegularNonReparseFile(cfgPath) {
		return &ServiceError{Message: "server.ovpn 路径未就绪。"}
	}
	if pid, alive := c.readManagedPID(); alive {
		if c.probeReadyForPID(pid) {
			return nil
		}
		if _, _, err := c.stopManagedPID(timeout); err != nil {
			return err
		}
	}
	if logPath := c.Paths.ServerLog(); logPath != "" {
		_, _ = RotateLogFileIfNeeded(logPath, DefaultMaxLogFileBytes, false, NewSystemACLManager().LockPrivateFile)
	}
	args := []string{"--config", cfgPath, "--writepid", c.Paths.PIDFile(), "--daemon"}
	var (
		out []byte
		err error
	)
	if c.startDaemonCmdFn != nil {
		out, err = c.startDaemonCmdFn(c.Paths.OpenVPNExe, args...)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), linuxServiceCmdTimeout)
		defer cancel()
		out, err = exec.CommandContext(ctx, c.Paths.OpenVPNExe, args...).CombinedOutput()
	}
	if err != nil {
		return &ServiceError{Message: fmt.Sprintf("启动 openvpn 后台进程失败：%s", strings.TrimSpace(string(out))), Cause: err}
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	deadline := time.Now().Add(timeout)
	seenAlive := false
	for {
		pid, alive := c.readManagedPID()
		if alive {
			seenAlive = true
			if c.probeReadyForPID(pid) {
				return nil
			}
		} else if seenAlive {
			_, _, _ = c.stopManagedPID(5 * time.Second)
			return &ServiceError{Message: fmt.Sprintf("openvpn 后台进程在完成端口监听就绪前意外退出，请检查服务端日志：%s", c.Paths.ServerLog())}
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(c.pollInterval())
	}
	_, _, _ = c.stopManagedPID(5 * time.Second)
	return &ServiceError{Message: fmt.Sprintf("等待 openvpn 后台进程端口监听就绪超时（%s），请检查服务端日志：%s", timeout, c.Paths.ServerLog())}
}

func (c *LinuxServiceController) restartSystemdUnitOnly(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if out, err := c.execCmdContext(ctx, "systemctl", "restart", c.SystemdUnit); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return &ServiceError{Message: fmt.Sprintf("重启 systemd 服务 %s 超时（%s）：%s", c.SystemdUnit, timeout, strings.TrimSpace(string(out))), Cause: ctx.Err()}
		}
		return &ServiceError{Message: fmt.Sprintf("重启 systemd 服务失败：%s", strings.TrimSpace(string(out))), Cause: err}
	}
	state, qerr := c.QueryState()
	if qerr != nil {
		return &ServiceError{Message: fmt.Sprintf("确认 systemd 服务 %s 重启后运行状态失败：%v", c.SystemdUnit, qerr), Cause: qerr}
	}
	if state != domain.ServiceRunning {
		return &ServiceError{Message: fmt.Sprintf("systemd 服务 %s 重启后未处于运行状态（当前状态：%s），请检查服务端日志：%s", c.SystemdUnit, state, c.Paths.ServerLog())}
	}
	return nil
}

func (c *LinuxServiceController) syncManagedUnitLocked() error {
	if !c.systemdAvailable() {
		return nil
	}
	pathsForUnit := c.Paths
	pathsForUnit.ServiceExe = c.serviceExePath()
	unitText, err := RenderManagedSystemdUnit(pathsForUnit)
	if err != nil {
		return err
	}
	if err := AtomicWriteText(c.SystemdUnitPath, unitText, 0o644, nil); err != nil {
		return &ServiceError{Message: fmt.Sprintf("写入 systemd 单元失败：%v", err), Cause: err}
	}
	if out, err := c.execCmd("systemctl", "daemon-reload"); err != nil {
		return &ServiceError{Message: fmt.Sprintf("重载 systemd 配置失败：%s", strings.TrimSpace(string(out))), Cause: err}
	}
	return nil
}

// preserveInstalledUnitPaths keeps a previously installed custom --data-dir / --openvpn-dir
// intact when Install() or Start() is invoked with default CLI paths.
func (c *LinuxServiceController) preserveInstalledUnitPaths() {
	if !c.hasManagedSystemdUnit() {
		return
	}
	raw, err := ReadRegularFile(c.SystemdUnitPath, 256*1024)
	if err != nil {
		return
	}
	_, existingData, existingOvpn, ok := ParseSystemdUnitArgs(string(raw))
	if !ok || existingData == "" {
		return
	}
	defaultData := filepath.Clean(DefaultServerDataDir())
	curData := strings.TrimSpace(c.Paths.DataDir)
	if curData == "" || filepath.Clean(curData) == defaultData {
		if filepath.Clean(existingData) != filepath.Clean(curData) {
			c.Paths.DataDir = existingData
			if !c.Paths.ExplicitOpenVPNDir || useDataDirForExplicitUnixOpenVPN(c.Paths.OpenVPNDir) {
				c.Paths.ConfigDir = filepath.Join(existingData, "config")
				c.Paths.LogDir = filepath.Join(existingData, "log")
			}
			c.Paths.UnderUserProfile = IsUnderUserProfile(existingData)
		}
	}
	if !c.Paths.ExplicitOpenVPNDir && existingOvpn != "" {
		resolved := ResolveRuntimePaths(c.Paths.AppDir, c.Paths.DataDir, existingOvpn)
		c.Paths.OpenVPNDir = resolved.OpenVPNDir
		c.Paths.ExplicitOpenVPNDir = true
		c.Paths.ConfigDir = resolved.ConfigDir
		c.Paths.LogDir = resolved.LogDir
		if resolved.OpenVPNInstalled || !c.Paths.OpenVPNInstalled {
			c.Paths.OpenVPNExe = resolved.OpenVPNExe
			c.Paths.BinDir = resolved.BinDir
			c.Paths.OpenVPNInstalled = resolved.OpenVPNInstalled
		}
	}
}

func (c *LinuxServiceController) Install() ([]string, error) {
	if !c.IsAdmin() {
		return nil, &EnvironmentError{Message: "安装服务端系统服务需要 root 权限（请使用 sudo）。", Cause: ErrPermissionDenied}
	}
	if c.systemdAvailable() {
		c.preserveInstalledUnitPaths()
	}
	var logs []string
	if !c.Paths.OpenVPNInstalled {
		overrideDir := ""
		if c.Paths.ExplicitOpenVPNDir {
			overrideDir = c.Paths.OpenVPNDir
		}
		ovpnExe, _, installLogs, err := EnsureLinuxServerOpenVPN(overrideDir)
		if err != nil {
			return nil, err
		}
		c.Paths.OpenVPNExe = ovpnExe
		c.Paths.BinDir = filepath.Dir(ovpnExe)
		c.Paths.OpenVPNInstalled = true
		logs = append(logs, installLogs...)
	}
	if c.Paths.DataDir != "" {
		if _, err := EnsureManagedServerDir(c.Paths.DataDir); err != nil {
			return nil, err
		}
	}
	if c.Paths.ConfigDir != "" {
		if _, err := EnsureManagedServerDir(c.Paths.ConfigDir); err != nil {
			return nil, err
		}
	}
	if c.Paths.LogDir != "" {
		if _, err := EnsureManagedServerDir(c.Paths.LogDir); err != nil {
			return nil, err
		}
	}

	if c.systemdAvailable() {
		dstExe := c.serviceExePath()
		dstInfo, exeBeforeErr := os.Lstat(dstExe)
		createdNewExe := errors.Is(exeBeforeErr, os.ErrNotExist)
		hadUnitBefore := c.hasManagedSystemdUnit()
		shouldEnable := true
		wasRunning := false
		if hadUnitBefore {
			if enabled, qerr := c.QueryAutoStart(); qerr == nil {
				shouldEnable = enabled
			}
			if activeOut, _ := c.execCmd("systemctl", "is-active", c.SystemdUnit); isSystemdActiveOrActivating(string(activeOut)) {
				wasRunning = true
			}
		}
		var (
			backupExe           string
			origUnitBytes       []byte
			haveOrigUnit        bool
			unitAttempted       bool
			hadStandaloneDaemon bool
			startAttempted      bool
			restartAttempted    bool
			committed           bool
		)
		if hadUnitBefore {
			if raw, rerr := ReadRegularFile(c.SystemdUnitPath, 256*1024); rerr == nil {
				origUnitBytes = raw
				haveOrigUnit = true
			}
		}
		defer func() {
			if committed {
				if backupExe != "" {
					_ = os.Remove(backupExe)
				}
				return
			}
			if (!hadUnitBefore && startAttempted) || (hadUnitBefore && restartAttempted) {
				_, _ = c.execCmd("systemctl", "stop", c.SystemdUnit)
			}
			if backupExe != "" {
				restoreHook := func(p string) error {
					_ = os.Chown(p, 0, 0)
					return os.Chmod(p, 0o755)
				}
				if err := AtomicCopyFile(backupExe, dstExe, 0o755, restoreHook); err == nil {
					_ = os.Remove(backupExe)
				}
			}
			if !hadUnitBefore {
				_, _ = c.execCmd("systemctl", "disable", c.SystemdUnit)
				_ = os.Remove(c.SystemdUnitPath)
				_, _ = c.execCmd("systemctl", "daemon-reload")
			} else if unitAttempted {
				if haveOrigUnit {
					_ = AtomicWriteBytes(c.SystemdUnitPath, origUnitBytes, 0o644, nil)
				}
				_, _ = c.execCmd("systemctl", "daemon-reload")
			}
			if backupExe == "" && createdNewExe {
				_ = os.Remove(dstExe)
				binDir := filepath.Dir(dstExe)
				_, _ = RemoveDirIfEmpty(binDir)
				if parent := filepath.Dir(binDir); IsManagedBrandParentDir(parent) {
					_, _ = RemoveDirIfEmpty(parent)
				}
			}
			if hadUnitBefore && wasRunning && restartAttempted {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				_, _ = c.execCmdContext(ctx, "systemctl", "start", c.SystemdUnit)
				cancel()
			} else if !hadUnitBefore && hadStandaloneDaemon {
				_ = c.startStandaloneDaemon(10 * time.Second)
			}
		}()

		// Snapshot prior dstExe into same-dir .bak-<pid>-<rand> before overwriting so upgrade
		// rollback can restore the exact previous executable.
		if !createdNewExe && exeBeforeErr == nil && dstInfo.Mode().IsRegular() {
			if err := CheckNotReparsePoint(dstExe); err != nil {
				return logs, err
			}
			tok, rerr := randomHex(6)
			if rerr != nil {
				return logs, rerr
			}
			candBak := fmt.Sprintf("%s.bak-%d-%s", dstExe, os.Getpid(), tok)
			if err := AtomicCopyFile(dstExe, candBak, 0o700, nil); err != nil {
				return logs, err
			}
			backupExe = candBak
		}

		if err := c.stageServiceExe(); err != nil {
			return logs, err
		}
		logs = append(logs, "已同步 Linux 系统服务宿主程序："+dstExe)

		// Stop any standalone --daemon OpenVPN process before systemd takeover
		// to eliminate port-binding deadlocks.
		if !hadUnitBefore {
			pid, stopped, stopErr := c.stopManagedPID(10 * time.Second)
			if stopErr != nil {
				return logs, stopErr
			}
			if stopped {
				hadStandaloneDaemon = true
				logs = append(logs, fmt.Sprintf("已停止独立运行的受管 OpenVPN 守护进程（PID %d），准备由 systemd 接管", pid))
			}
		}

		unitAttempted = true
		if err := c.syncManagedUnitLocked(); err != nil {
			return nil, err
		}
		logs = append(logs, fmt.Sprintf("已写入托管 systemd 服务单元：%s", c.SystemdUnitPath))
		if !hadUnitBefore || shouldEnable {
			if out, err := c.execCmd("systemctl", "enable", c.SystemdUnit); err != nil {
				return nil, &ServiceError{Message: fmt.Sprintf("启用 systemd 开机自启失败：%s", strings.TrimSpace(string(out))), Cause: err}
			}
			logs = append(logs, fmt.Sprintf("已启用 systemd 开机自启：%s", c.SystemdUnit))
		} else {
			logs = append(logs, fmt.Sprintf("保留已有 systemd 开机自启配置（未启用）：%s", c.SystemdUnit))
		}

		if hadUnitBefore && wasRunning {
			restartAttempted = true
			if err := c.restartSystemdUnitOnly(20 * time.Second); err != nil {
				return logs, err
			}
			logs = append(logs, fmt.Sprintf("已重启运行中的 systemd 服务以应用更新：%s", c.SystemdUnit))
		} else if hadStandaloneDaemon {
			if cfgPath := c.Paths.ServerOVPN(); cfgPath != "" {
				if _, statErr := os.Stat(cfgPath); statErr == nil {
					startAttempted = true
					if err := c.Start(20 * time.Second); err != nil {
						return logs, err
					}
					logs = append(logs, fmt.Sprintf("已由 systemd 接管并恢复运行服务：%s", c.SystemdUnit))
				}
			}
		}
		committed = true
		return logs, nil
	}
	if err := c.stageServiceExe(); err != nil {
		return logs, err
	}
	logs = append(logs, "已同步 Linux 服务端宿主程序："+c.serviceExePath())
	logs = append(logs, "当前环境无 systemd，将使用受控 openvpn 守护进程模式管理隧道服务。")
	return logs, nil
}

func (c *LinuxServiceController) QueryState() (domain.ServiceState, error) {
	hasUnit := c.hasManagedSystemdUnit()
	if hasUnit {
		out, _ := c.execCmd("systemctl", "is-active", c.SystemdUnit)
		switch strings.TrimSpace(string(out)) {
		case "active":
			return domain.ServiceRunning, nil
		case "activating":
			return domain.ServiceStartPending, nil
		case "deactivating":
			return domain.ServiceStopPending, nil
		case "inactive", "failed":
			return domain.ServiceStopped, nil
		}
	}
	if _, alive := c.readManagedPID(); alive {
		return domain.ServiceRunning, nil
	}
	if !c.Paths.OpenVPNInstalled {
		return domain.ServiceNotInstalled, nil
	}
	if c.systemdAvailable() && !hasUnit {
		return domain.ServiceNotInstalled, nil
	}
	return domain.ServiceStopped, nil
}

func (c *LinuxServiceController) QueryAutoStart() (bool, error) {
	if !c.hasManagedSystemdUnit() {
		return false, nil
	}
	out, _ := c.execCmd("systemctl", "is-enabled", c.SystemdUnit)
	switch strings.TrimSpace(string(out)) {
	case "enabled", "enabled-runtime", "static", "alias":
		return true, nil
	default:
		return false, nil
	}
}

func (c *LinuxServiceController) SetAutoStart(enabled bool) error {
	if !c.IsAdmin() {
		return &EnvironmentError{Message: "修改系统服务开机自启设置需要 root 权限（请使用 sudo）。", Cause: ErrPermissionDenied}
	}
	if !c.systemdAvailable() {
		return &ServiceError{Message: "当前环境未运行 systemd，无法配置系统服务开机自启。"}
	}
	if !c.hasManagedSystemdUnit() {
		return &ServiceError{Message: fmt.Sprintf("系统服务 %s 尚未安装，请先部署系统服务。", c.SystemdUnit), Cause: ErrServiceNotInstalled}
	}
	sub := "disable"
	actionText := "关闭"
	if enabled {
		sub = "enable"
		actionText = "开启"
	}
	if out, err := c.execCmd("systemctl", sub, c.SystemdUnit); err != nil {
		return &ServiceError{Message: fmt.Sprintf("%s systemd 开机自启失败：%s", actionText, strings.TrimSpace(string(out))), Cause: err}
	}
	return nil
}

func (c *LinuxServiceController) Start(timeout time.Duration) error {
	if c.hasManagedSystemdUnit() {
		c.preserveInstalledUnitPaths()
	}
	if !c.Paths.OpenVPNInstalled {
		return &ServiceError{Message: "未检测到 openvpn 可执行文件。", Cause: ErrOpenVPNNotReady}
	}
	cfgPath := c.Paths.ServerOVPN()
	if cfgPath == "" {
		return &ServiceError{Message: "server.ovpn 路径未就绪。"}
	}
	if c.hasManagedSystemdUnit() {
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		// If systemd considers the service inactive (never killing while active/activating/reloading),
		// stop any stray standalone daemon PID before starting systemd.
		activeState := ""
		if activeOut, _ := c.execCmd("systemctl", "is-active", c.SystemdUnit); len(activeOut) > 0 {
			activeState = strings.TrimSpace(string(activeOut))
		}
		if activeState != "active" && activeState != "activating" && activeState != "reloading" {
			if _, _, err := c.stopManagedPID(timeout); err != nil {
				return err
			}
		}
		if !isRegularNonReparseFile(c.serviceExePath()) {
			if err := c.stageServiceExe(); err != nil {
				return err
			}
		}
		// Never overwrite an already-installed unit file in Start() so custom --data-dir / --openvpn-dir
		// flags recorded at Install time are preserved when Start is invoked without those CLI flags.
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if out, err := c.execCmdContext(ctx, "systemctl", "start", c.SystemdUnit); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return &ServiceError{Message: fmt.Sprintf("启动 systemd 服务 %s 超时（%s）：%s", c.SystemdUnit, timeout, strings.TrimSpace(string(out))), Cause: ctx.Err()}
			}
			return &ServiceError{Message: fmt.Sprintf("启动 systemd 服务失败：%s", strings.TrimSpace(string(out))), Cause: err}
		}
		state, qerr := c.QueryState()
		if qerr != nil {
			return &ServiceError{Message: fmt.Sprintf("确认 systemd 服务 %s 运行状态失败：%v", c.SystemdUnit, qerr), Cause: qerr}
		}
		if state != domain.ServiceRunning {
			return &ServiceError{Message: fmt.Sprintf("systemd 服务 %s 启动后未处于运行状态（当前状态：%s），请检查服务端日志：%s", c.SystemdUnit, state, c.Paths.ServerLog())}
		}
		return nil
	}
	if pid, alive := c.readManagedPID(); alive {
		if c.probeReadyForPID(pid) {
			return nil
		}
		if _, _, err := c.stopManagedPID(timeout); err != nil {
			return err
		}
	}
	if !isRegularNonReparseFile(c.serviceExePath()) {
		if err := c.stageServiceExe(); err != nil {
			return err
		}
	}
	return c.startStandaloneDaemon(timeout)
}

func (c *LinuxServiceController) Stop(timeout time.Duration) error {
	if c.hasManagedSystemdUnit() {
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if out, err := c.execCmdContext(ctx, "systemctl", "stop", c.SystemdUnit); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return &ServiceError{Message: fmt.Sprintf("停止 systemd 服务 %s 超时（%s）：%s", c.SystemdUnit, timeout, strings.TrimSpace(string(out))), Cause: ctx.Err()}
			}
			return &ServiceError{Message: fmt.Sprintf("停止 systemd 服务失败：%s", strings.TrimSpace(string(out))), Cause: err}
		}
		// Ensure no stray standalone daemon PID remains.
		_, _, _ = c.stopManagedPID(timeout)
		return nil
	}
	_, _, err := c.stopManagedPID(timeout)
	return err
}

func (c *LinuxServiceController) Restart(timeout time.Duration) error {
	if c.hasManagedSystemdUnit() {
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		if !isRegularNonReparseFile(c.serviceExePath()) {
			if err := c.stageServiceExe(); err != nil {
				return err
			}
		}
		// Preserve installed unit arguments (e.g. custom --data-dir / --openvpn-dir) on Restart().
		return c.restartSystemdUnitOnly(timeout)
	}
	if err := c.Stop(timeout); err != nil {
		return err
	}
	return c.Start(timeout)
}

func (c *LinuxServiceController) Uninstall(timeout time.Duration) error {
	if err := c.Stop(timeout); err != nil {
		return err
	}
	if c.hasManagedSystemdUnit() {
		_, _ = c.execCmd("systemctl", "disable", c.SystemdUnit)
		_ = os.Remove(c.SystemdUnitPath)
		_, _ = c.execCmd("systemctl", "daemon-reload")
	} else if unitPath := strings.TrimSpace(c.SystemdUnitPath); unitPath != "" {
		// Unconditionally remove stale unit file even in containers/chroots where systemd is inactive.
		if err := CheckNotReparsePoint(unitPath); err == nil {
			if info, lerr := os.Lstat(unitPath); lerr == nil && info.Mode().IsRegular() {
				_ = os.Remove(unitPath)
			}
		}
	}
	if svcExe := strings.TrimSpace(c.serviceExePath()); svcExe != "" {
		if err := CheckNotReparsePoint(svcExe); err == nil {
			_ = os.Remove(svcExe)
			binDir := filepath.Dir(svcExe)
			sweepStaleUnixServerBinTemps(binDir)
			_, _ = RemoveDirIfEmpty(binDir)
			if parent := filepath.Dir(binDir); IsManagedBrandParentDir(parent) {
				_, _ = RemoveDirIfEmpty(parent)
			}
		}
	}
	return nil
}

func (c *LinuxServiceController) RequestAdminRelaunch([]string) error {
	return &EnvironmentError{
		Message: "请使用 sudo 以 root 权限重新运行管理程序。",
		Cause:   ErrPermissionDenied,
	}
}
