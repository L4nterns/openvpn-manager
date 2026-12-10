//go:build darwin

package infra

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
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

const (
	darwinServiceCmdTimeout     = 20 * time.Second
	darwinInteractiveCmdTimeout = 5 * time.Minute
)

func IsCurrentProcessAdmin() bool {
	return os.Geteuid() == 0
}

type DarwinServiceController struct {
	Paths                   RuntimePaths
	LaunchdLabel            string
	PlistPath               string
	ServiceExe              string
	MgmtPort                int
	NetInspector            NetworkInspector
	isAdminFn               func() bool
	isDesktopFn             func() bool
	getEUIDFn               func() int
	getEGIDFn               func() int
	stageServiceExeFn       func(dstExe string) error
	runCmd                  func(name string, args ...string) ([]byte, int, error)
	readManagedPIDFn        func() (int, bool)
	stopManagedPIDFn        func(timeout time.Duration) (int, bool, error)
	startStandaloneDaemonFn func(timeout time.Duration) error
	probeReadyFn            func(paths RuntimePaths, mgmtPort int, insp NetworkInspector) bool
	pollIntervalDur         time.Duration
	launchGraceDur          time.Duration
}

func NewSystemServiceController(paths RuntimePaths) ServiceController {
	svcExe := strings.TrimSpace(paths.ServiceExe)
	if svcExe == "" {
		svcExe = DefaultDarwinServerServiceExe
	}
	return &DarwinServiceController{
		Paths:        paths,
		LaunchdLabel: ManagedDarwinLaunchdLabel,
		PlistPath:    ManagedDarwinLaunchdPlistPath,
		ServiceExe:   svcExe,
		MgmtPort:     version.MgmtPort,
		NetInspector: NewSystemNetworkInspector(),
	}
}

func (c *DarwinServiceController) mgmtPort() int {
	if c.MgmtPort > 0 {
		return c.MgmtPort
	}
	return version.MgmtPort
}

func (c *DarwinServiceController) netInspector() NetworkInspector {
	if c.NetInspector != nil {
		return c.NetInspector
	}
	return NewSystemNetworkInspector()
}

func (c *DarwinServiceController) pollInterval() time.Duration {
	if c.pollIntervalDur > 0 {
		return c.pollIntervalDur
	}
	return 200 * time.Millisecond
}

func (c *DarwinServiceController) launchGrace(timeout time.Duration) time.Duration {
	if c.launchGraceDur > 0 {
		if timeout > 0 && c.launchGraceDur > timeout {
			return timeout
		}
		return c.launchGraceDur
	}
	grace := 3 * time.Second
	if timeout > 0 && timeout/3 < grace {
		grace = timeout / 3
	}
	return grace
}

func (c *DarwinServiceController) stageServiceExe() error {
	dst := c.serviceExePath()
	if c.stageServiceExeFn != nil {
		return c.stageServiceExeFn(dst)
	}
	return StageDarwinServerServiceExe("", dst, NewSystemACLManager())
}

func (c *DarwinServiceController) probeReady() bool {
	return c.probeReadyForPID(0)
}

func (c *DarwinServiceController) probeReadyForPID(expectedPID int) bool {
	if c.probeReadyFn != nil {
		return c.probeReadyFn(c.Paths, c.mgmtPort(), c.netInspector())
	}
	return probeServerDaemonPortsReadyForPID(c.Paths, c.mgmtPort(), expectedPID, c.netInspector())
}

func (c *DarwinServiceController) IsAdmin() bool {
	if c.isAdminFn != nil {
		return c.isAdminFn()
	}
	return IsCurrentProcessAdmin()
}

func (c *DarwinServiceController) execCmd(name string, args ...string) ([]byte, int, error) {
	if c.runCmd != nil {
		return c.runCmd(name, args...)
	}
	timeout := darwinServiceCmdTimeout
	if name == "/usr/bin/osascript" {
		timeout = darwinInteractiveCmdTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	code := 0
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return out, -1, fmt.Errorf("命令 %s 执行超时（%s）：%w", filepath.Base(name), timeout, ctx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}
	return out, code, err
}

func (c *DarwinServiceController) label() string {
	if strings.TrimSpace(c.LaunchdLabel) != "" {
		return strings.TrimSpace(c.LaunchdLabel)
	}
	return ManagedDarwinLaunchdLabel
}

func (c *DarwinServiceController) plistPath() string {
	if strings.TrimSpace(c.PlistPath) != "" {
		return strings.TrimSpace(c.PlistPath)
	}
	return ManagedDarwinLaunchdPlistPath
}

func (c *DarwinServiceController) serviceExePath() string {
	if strings.TrimSpace(c.ServiceExe) != "" {
		return strings.TrimSpace(c.ServiceExe)
	}
	if strings.TrimSpace(c.Paths.ServiceExe) != "" {
		return strings.TrimSpace(c.Paths.ServiceExe)
	}
	return DefaultDarwinServerServiceExe
}

func (c *DarwinServiceController) hasManagedPlist() bool {
	info, err := os.Lstat(c.plistPath())
	return err == nil && info.Mode().IsRegular()
}

func darwinArgBoundaryBefore(s string, idx int) bool {
	if idx <= 0 {
		return true
	}
	switch s[idx-1] {
	case ' ', '\t', '=', '"', '\'':
		return true
	default:
		return false
	}
}

func darwinArgBoundaryAfter(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	switch s[end] {
	case ' ', '\t', '\r', '\n', '"', '\'':
		return true
	default:
		return false
	}
}

func containsDarwinPathArg(psArgs, target string) bool {
	if target == "" {
		return false
	}
	searchFrom := 0
	for searchFrom < len(psArgs) {
		rel := strings.Index(psArgs[searchFrom:], target)
		if rel < 0 {
			return false
		}
		idx := searchFrom + rel
		end := idx + len(target)
		if darwinArgBoundaryBefore(psArgs, idx) && darwinArgBoundaryAfter(psArgs, end) {
			return true
		}
		searchFrom = idx + 1
	}
	return false
}

func darwinPathVariants(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	clean := filepath.Clean(trimmed)
	add(clean)
	norm := normalizeDarwinPathForCompare(clean)
	add(norm)
	for _, base := range []string{clean, norm} {
		if strings.HasPrefix(base, "/private/var/") || strings.HasPrefix(base, "/private/tmp/") || strings.HasPrefix(base, "/private/etc/") {
			add(strings.TrimPrefix(base, "/private"))
		} else if strings.HasPrefix(base, "/var/") || strings.HasPrefix(base, "/tmp/") || strings.HasPrefix(base, "/etc/") {
			add("/private" + base)
		}
	}
	return out
}

func darwinPSArgsMatchesManagedServer(psArgs, serverOVPN, pidFile string) bool {
	trimmed := strings.TrimSpace(psArgs)
	if trimmed == "" {
		return false
	}
	for _, target := range append(darwinPathVariants(serverOVPN), darwinPathVariants(pidFile)...) {
		if containsDarwinPathArg(trimmed, target) {
			return true
		}
	}
	return false
}

func (c *DarwinServiceController) isPIDOpenVPN(pid int) bool {
	if pid <= 1 {
		return false
	}
	out, code, err := c.execCmd("/bin/ps", "-p", strconv.Itoa(pid), "-o", "uid=,comm=")
	if err != nil || code != 0 {
		return false
	}
	_, exe, ok := parseDarwinPSIdentity(string(out))
	if !ok || !strings.EqualFold(filepath.Base(exe), "openvpn") {
		return false
	}
	argsOut, argsCode, argsErr := c.execCmd("/bin/ps", "-ww", "-p", strconv.Itoa(pid), "-o", "args=")
	if argsErr != nil || argsCode != 0 {
		return false
	}
	return darwinPSArgsMatchesManagedServer(string(argsOut), c.Paths.ServerOVPN(), c.Paths.PIDFile())
}

func (c *DarwinServiceController) readManagedPID() (int, bool) {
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
	if err := unix.Kill(pid, 0); err != nil {
		return 0, false
	}
	if !c.isPIDOpenVPN(pid) {
		return 0, false
	}
	return pid, true
}

func (c *DarwinServiceController) stopManagedPID(timeout time.Duration) (int, bool, error) {
	if c.stopManagedPIDFn != nil {
		return c.stopManagedPIDFn(timeout)
	}
	pid, alive := c.readManagedPID()
	if !alive {
		_ = os.Remove(c.Paths.PIDFile())
		return 0, false, nil
	}
	if err := unix.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
		return pid, false, &ServiceError{Message: fmt.Sprintf("停止 openvpn 进程(%d)失败：%v", pid, err), Cause: err}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !c.isPIDOpenVPN(pid) || unix.Kill(pid, 0) != nil {
			_ = os.Remove(c.Paths.PIDFile())
			return pid, true, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	if c.isPIDOpenVPN(pid) {
		_ = unix.Kill(pid, syscall.SIGKILL)
		killDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(killDeadline) {
			if !c.isPIDOpenVPN(pid) || unix.Kill(pid, 0) != nil {
				_ = os.Remove(c.Paths.PIDFile())
				return pid, true, nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		if c.isPIDOpenVPN(pid) && unix.Kill(pid, 0) == nil {
			return pid, false, &ServiceError{Message: fmt.Sprintf("强制结束 openvpn 进程(%d)后仍未退出，请排查系统进程状态。", pid)}
		}
	}
	_ = os.Remove(c.Paths.PIDFile())
	return pid, true, nil
}

func (c *DarwinServiceController) queryLaunchdLoadedState() (loaded bool, state string, pid int) {
	out, code, _ := c.execCmd("/bin/launchctl", "print", "system/"+c.label())
	return ParseLaunchctlPrintState(string(out), code)
}

func (c *DarwinServiceController) bootoutIdempotent(timeout time.Duration) error {
	target := "system/" + c.label()
	out, code, err := c.execCmd("/bin/launchctl", "bootout", target)
	if err != nil && code != 0 && code != 3 && code != 113 {
		// Retry with plist path as fallback on older macOS variants.
		out2, code2, err2 := c.execCmd("/bin/launchctl", "bootout", "system", c.plistPath())
		if err2 != nil && code2 != 0 && code2 != 3 && code2 != 113 {
			msg := strings.TrimSpace(string(out))
			if m2 := strings.TrimSpace(string(out2)); m2 != "" {
				msg = m2
			}
			return &ServiceError{Message: fmt.Sprintf("launchctl bootout 卸载服务失败（退出码 %d）：%s", code2, msg), Cause: err2}
		}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		loaded, _, _ := c.queryLaunchdLoadedState()
		if !loaded {
			return nil
		}
		time.Sleep(c.pollInterval())
	}
	return &ServiceError{Message: fmt.Sprintf("等待 launchd 服务 %s 停止卸载超时。", c.label())}
}

func (c *DarwinServiceController) writeAndLintPlist(autoStart bool) error {
	explicitOvpn := ""
	if c.Paths.ExplicitOpenVPNDir {
		explicitOvpn = c.Paths.OpenVPNDir
	}
	dataDir := c.Paths.DataDir
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultServerDataDir()
	}
	return c.writeAndLintPlistWithArgs(c.serviceExePath(), dataDir, explicitOvpn, autoStart)
}

func (c *DarwinServiceController) writeAndLintPlistWithArgs(serviceExe, dataDir, explicitOvpn string, autoStart bool) error {
	if strings.TrimSpace(serviceExe) == "" {
		serviceExe = c.serviceExePath()
	}
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultServerDataDir()
	}
	plistText, err := RenderManagedLaunchdPlist(serviceExe, dataDir, explicitOvpn, autoStart)
	if err != nil {
		return err
	}
	pPath := c.plistPath()
	if err := CheckNotReparsePoint(filepath.Dir(pPath)); err != nil {
		return err
	}
	if err := CheckNotReparsePoint(pPath); err != nil {
		return err
	}
	// Lint plistText in a temporary sibling file BEFORE atomically replacing pPath
	// (AtomicWriteText runs its preReplaceHook on the empty temp file before writing data).
	lintFile, lerr := os.CreateTemp(filepath.Dir(pPath), ".evpn-plist-lint-*.plist")
	if lerr != nil {
		return &ServiceError{Message: fmt.Sprintf("创建临时 plist 校验文件失败：%v", lerr), Cause: lerr}
	}
	lintPath := lintFile.Name()
	defer os.Remove(lintPath)
	_, werr := lintFile.WriteString(plistText)
	cerr := lintFile.Close()
	if werr != nil || cerr != nil {
		if werr != nil {
			cerr = werr
		}
		return &ServiceError{Message: fmt.Sprintf("写入临时 plist 校验文件失败：%v", cerr), Cause: cerr}
	}
	if out, code, err := c.execCmd("/usr/bin/plutil", "-lint", lintPath); err != nil || code != 0 {
		return &ServiceError{Message: fmt.Sprintf("校验 launchd plist 语法失败：%s", strings.TrimSpace(string(out))), Cause: err}
	}

	lockPlist := func(tmpPath string) error {
		if os.Geteuid() == 0 {
			_ = os.Chown(tmpPath, 0, 0)
		}
		if err := os.Chmod(tmpPath, 0o644); err != nil {
			return err
		}
		return nil
	}
	if err := AtomicWriteText(pPath, plistText, 0o644, lockPlist); err != nil {
		var svcErr *ServiceError
		if errors.As(err, &svcErr) {
			return svcErr
		}
		return &ServiceError{Message: fmt.Sprintf("写入 launchd plist 失败：%v", err), Cause: err}
	}
	return nil
}

func (c *DarwinServiceController) setLaunchdDisabledOverride(enabled bool) error {
	verb := "disable"
	if enabled {
		verb = "enable"
	}
	out, code, err := c.execCmd("/bin/launchctl", verb, "system/"+c.label())
	if err != nil || code != 0 {
		return &ServiceError{Message: fmt.Sprintf("launchctl %s 设置系统服务自启状态失败（退出码 %d）：%s", verb, code, strings.TrimSpace(string(out))), Cause: err}
	}
	return nil
}

// preserveInstalledPlistPaths keeps a previously installed custom --data-dir / --openvpn-dir
// intact when Install() or Start() is invoked with default CLI paths.
func (c *DarwinServiceController) preserveInstalledPlistPaths() {
	if !c.hasManagedPlist() {
		return
	}
	raw, err := ReadRegularFile(c.plistPath(), 256*1024)
	if err != nil {
		return
	}
	_, existingData, existingOvpn, ok := ParseLaunchdProgramArgs(string(raw))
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

func (c *DarwinServiceController) Install() ([]string, error) {
	if !c.IsAdmin() {
		return nil, &EnvironmentError{Message: "安装 macOS 服务端系统服务需要管理员权限（请使用 sudo）。", Cause: ErrPermissionDenied}
	}
	c.preserveInstalledPlistPaths()
	var logs []string
	if !c.Paths.OpenVPNInstalled {
		overrideDir := ""
		if c.Paths.ExplicitOpenVPNDir {
			overrideDir = c.Paths.OpenVPNDir
		}
		ovpnExe, _, installLogs, err := EnsureDarwinServerOpenVPN(overrideDir)
		if err != nil {
			return nil, err
		}
		c.Paths.OpenVPNExe = ovpnExe
		c.Paths.BinDir = filepath.Dir(ovpnExe)
		c.Paths.OpenVPNInstalled = true
		logs = append(logs, installLogs...)
	}
	for _, dir := range []string{c.Paths.DataDir, c.Paths.ConfigDir, c.Paths.LogDir} {
		if strings.TrimSpace(dir) != "" {
			if _, err := EnsureManagedServerDir(dir); err != nil {
				return nil, err
			}
		}
	}

	dstExe := c.serviceExePath()
	dstInfo, exeBeforeErr := os.Lstat(dstExe)
	createdNewExe := errors.Is(exeBeforeErr, os.ErrNotExist)
	hadPlistBefore := c.hasManagedPlist()
	wasRunning := false
	if hadPlistBefore {
		loaded, st, pid := c.queryLaunchdLoadedState()
		stLower := strings.ToLower(strings.TrimSpace(st))
		if loaded && (stLower == "running" || stLower == "spawning" || (pid > 0 && stLower == "")) {
			wasRunning = true
		}
	}
	var (
		backupExe        string
		origPlistBytes   []byte
		haveOrigPlist    bool
		plistAttempted   bool
		hadStandalone    bool
		startAttempted   bool
		restartAttempted bool
		committed        bool
	)
	if hadPlistBefore {
		if raw, rerr := ReadRegularFile(c.plistPath(), 256*1024); rerr == nil {
			origPlistBytes = raw
			haveOrigPlist = true
		}
	}
	defer func() {
		if committed {
			if backupExe != "" {
				_ = os.Remove(backupExe)
			}
			return
		}
		if restartAttempted || (!hadPlistBefore && startAttempted) {
			_ = c.bootoutIdempotent(10 * time.Second)
			_, _, _ = c.stopManagedPID(10 * time.Second)
		}
		if backupExe != "" {
			restoreExeHook := func(p string) error {
				_ = os.Chown(p, 0, 0)
				return os.Chmod(p, 0o755)
			}
			if err := AtomicCopyFile(backupExe, dstExe, 0o755, restoreExeHook); err == nil {
				_ = os.Remove(backupExe)
			}
		}
		if !hadPlistBefore {
			_ = c.bootoutIdempotent(10 * time.Second)
			_ = os.Remove(c.plistPath())
		} else if plistAttempted && haveOrigPlist {
			restorePlistHook := func(tmpPath string) error {
				_ = os.Chown(tmpPath, 0, 0)
				return os.Chmod(tmpPath, 0o644)
			}
			_ = AtomicWriteBytes(c.plistPath(), origPlistBytes, 0o644, restorePlistHook)
		}
		if backupExe == "" && createdNewExe {
			_ = os.Remove(dstExe)
			binDir := filepath.Dir(dstExe)
			_, _ = RemoveDirIfEmpty(binDir)
			if parent := filepath.Dir(binDir); IsManagedBrandParentDir(parent) {
				_, _ = RemoveDirIfEmpty(parent)
			}
		}
		if hadPlistBefore && wasRunning && restartAttempted {
			// If autostart was disabled prior to upgrade, temporarily clear launchd's disabled
			// override so bootstrap + kickstart can restore the previously running service, then restore it.
			origAutoStart, _ := c.QueryAutoStart()
			if !origAutoStart {
				_ = c.setLaunchdDisabledOverride(true)
			}
			if _, code, err := c.execCmd("/bin/launchctl", "bootstrap", "system", c.plistPath()); err == nil && code == 0 {
				_, _, _ = c.execCmd("/bin/launchctl", "kickstart", "-k", "system/"+c.label())
			}
			if !origAutoStart {
				_ = c.setLaunchdDisabledOverride(false)
			}
		} else if !hadPlistBefore && hadStandalone {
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
	logs = append(logs, "已同步 macOS 系统服务宿主程序："+dstExe)

	autoStart := true
	if hadPlistBefore {
		if existing, err := c.QueryAutoStart(); err == nil {
			autoStart = existing
		}
	}

	if !hadPlistBefore {
		pid, stopped, stopErr := c.stopManagedPID(10 * time.Second)
		if stopErr != nil {
			return logs, stopErr
		}
		if stopped {
			hadStandalone = true
			logs = append(logs, fmt.Sprintf("已停止独立运行的 OpenVPN 守护进程（PID %d），准备由 launchd 接管", pid))
		}
	}

	plistAttempted = true
	if err := c.writeAndLintPlist(autoStart); err != nil {
		return logs, err
	}
	if err := c.setLaunchdDisabledOverride(autoStart); err != nil {
		return logs, err
	}
	logs = append(logs, fmt.Sprintf("已写入并通过 plutil 校验 launchd 服务配置：%s", c.plistPath()))

	if hadPlistBefore && wasRunning {
		restartAttempted = true
		if err := c.Restart(20 * time.Second); err != nil {
			return logs, err
		}
		logs = append(logs, fmt.Sprintf("已重启运行中的 launchd 服务以应用更新：%s", c.label()))
	} else if hadPlistBefore {
		if loaded, _, _ := c.queryLaunchdLoadedState(); loaded {
			_ = c.bootoutIdempotent(10 * time.Second)
		}
	} else if hadStandalone && isRegularNonReparseFile(c.Paths.ServerOVPN()) {
		startAttempted = true
		if err := c.Start(20 * time.Second); err != nil {
			return logs, err
		}
		logs = append(logs, fmt.Sprintf("已由 launchd 接管并恢复运行服务：%s", c.label()))
	}
	committed = true
	return logs, nil
}

func (c *DarwinServiceController) QueryState() (domain.ServiceState, error) {
	hasPlist := c.hasManagedPlist()
	if hasPlist {
		loaded, state, pid := c.queryLaunchdLoadedState()
		if !loaded {
			if _, alive := c.readManagedPID(); alive {
				return domain.ServiceRunning, nil
			}
			return domain.ServiceStopped, nil
		}
		switch strings.ToLower(state) {
		case "running":
			return domain.ServiceRunning, nil
		case "spawning":
			return domain.ServiceStartPending, nil
		case "terminating":
			return domain.ServiceStopPending, nil
		default:
			if pid > 0 {
				return domain.ServiceRunning, nil
			}
			return domain.ServiceStopped, nil
		}
	}
	if _, alive := c.readManagedPID(); alive {
		return domain.ServiceRunning, nil
	}
	return domain.ServiceNotInstalled, nil
}

func (c *DarwinServiceController) QueryAutoStart() (bool, error) {
	if !c.hasManagedPlist() {
		return false, nil
	}
	if out, code, err := c.execCmd("/bin/launchctl", "print-disabled", "system"); err == nil && code == 0 {
		if disabled, found := ParseLaunchctlDisabled(string(out), c.label()); found && disabled {
			return false, nil
		}
	}
	data, err := ReadRegularFile(c.plistPath(), 64*1024)
	if err != nil {
		return false, nil
	}
	return ParseLaunchdRunAtLoad(string(data)), nil
}

func (c *DarwinServiceController) SetAutoStart(enabled bool) error {
	if !c.IsAdmin() {
		return &EnvironmentError{Message: "修改 macOS 系统服务开机自启需要管理员权限（请使用 sudo）。", Cause: ErrPermissionDenied}
	}
	if !c.hasManagedPlist() {
		return &ServiceError{Message: fmt.Sprintf("系统服务 %s 尚未安装，请先执行 service install。", c.label()), Cause: ErrServiceNotInstalled}
	}
	// Preserve existing --data-dir / --openvpn-dir / serviceExe recorded in the installed plist
	// so toggling autostart from default CLI flags never rewrites a custom deployment's paths.
	serviceExe := c.serviceExePath()
	dataDir := c.Paths.DataDir
	explicitOvpn := ""
	if c.Paths.ExplicitOpenVPNDir {
		explicitOvpn = c.Paths.OpenVPNDir
	}
	if raw, rerr := ReadRegularFile(c.plistPath(), 64*1024); rerr == nil {
		if existingExe, existingData, existingOvpn, ok := ParseLaunchdProgramArgs(string(raw)); ok && existingData != "" {
			if existingExe != "" {
				serviceExe = existingExe
			}
			dataDir = existingData
			explicitOvpn = existingOvpn
		}
	}
	if err := c.writeAndLintPlistWithArgs(serviceExe, dataDir, explicitOvpn, enabled); err != nil {
		return err
	}
	return c.setLaunchdDisabledOverride(enabled)
}

func (c *DarwinServiceController) startStandaloneDaemon(timeout time.Duration) error {
	if c.startStandaloneDaemonFn != nil {
		return c.startStandaloneDaemonFn(timeout)
	}
	cfgPath := c.Paths.ServerOVPN()
	if cfgPath == "" || !isRegularNonReparseFile(cfgPath) {
		return &ServiceError{Message: "server.ovpn 配置文件尚未生成，请先应用网络配置。"}
	}
	if pid, alive := c.readManagedPID(); alive {
		// Never treat an alive-but-unready orphan process as started; verify port readiness
		// before returning success, or stop the stale process and spawn cleanly.
		if c.probeReadyForPID(pid) {
			return nil
		}
		if _, _, err := c.stopManagedPID(5 * time.Second); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), darwinServiceCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Paths.OpenVPNExe, "--config", cfgPath, "--writepid", c.Paths.PIDFile(), "--daemon")
	if out, err := cmd.CombinedOutput(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return &ServiceError{Message: fmt.Sprintf("启动 openvpn 后台进程超时（%s）：%s", darwinServiceCmdTimeout, strings.TrimSpace(string(out))), Cause: ctx.Err()}
		}
		return &ServiceError{Message: fmt.Sprintf("启动 openvpn 后台进程失败：%s", strings.TrimSpace(string(out))), Cause: err}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		if pid, alive := c.readManagedPID(); alive && c.probeReadyForPID(pid) {
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(c.pollInterval())
	}
	_, _, _ = c.stopManagedPID(5 * time.Second)
	return &ServiceError{Message: "等待 openvpn 后台进程启动就绪超时。"}
}

func (c *DarwinServiceController) Start(timeout time.Duration) error {
	if !c.IsAdmin() {
		return &EnvironmentError{Message: "启动 macOS 服务端系统服务需要管理员权限（请使用 sudo）。", Cause: ErrPermissionDenied}
	}
	c.preserveInstalledPlistPaths()
	if !c.Paths.OpenVPNInstalled {
		return &ServiceError{Message: "未检测到 openvpn 可执行文件。", Cause: ErrOpenVPNNotReady}
	}
	cfgPath := c.Paths.ServerOVPN()
	if cfgPath == "" || !isRegularNonReparseFile(cfgPath) {
		return &ServiceError{Message: "server.ovpn 配置文件尚未生成，请先应用网络配置。"}
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}

	if c.hasManagedPlist() {
		// Ensure no stray standalone daemon holds the VPN or management port.
		loaded, state, _ := c.queryLaunchdLoadedState()
		if loaded && strings.EqualFold(state, "running") {
			return nil
		}
		if _, _, err := c.stopManagedPID(10 * time.Second); err != nil {
			return err
		}
		if loaded {
			if err := c.bootoutIdempotent(10 * time.Second); err != nil {
				return err
			}
		}

		if !isRegularNonReparseFile(c.serviceExePath()) {
			if err := c.stageServiceExe(); err != nil {
				return err
			}
		}
		// Never rewrite the installed plist on Start() so custom --data-dir / --openvpn-dir
		// arguments installed via `service install` remain intact. When autostart is disabled,
		// temporarily clear launchd's disabled override for bootstrap/kickstart and restore it
		// immediately afterward so reboot stays disabled while the current instance keeps running.
		autoStart, _ := c.QueryAutoStart()
		if !autoStart {
			if err := c.setLaunchdDisabledOverride(true); err != nil {
				return err
			}
			defer func() {
				_ = c.setLaunchdDisabledOverride(false)
			}()
		}

		out, code, err := c.execCmd("/bin/launchctl", "bootstrap", "system", c.plistPath())
		if err != nil || code != 0 {
			return &ServiceError{Message: fmt.Sprintf("launchctl bootstrap 加载服务失败（退出码 %d）：%s", code, strings.TrimSpace(string(out))), Cause: err}
		}
		// Roll back launchctl bootstrap on any startup failure or port readiness timeout so
		// launchd (KeepAlive: {SuccessfulExit: false}) does not spin in an infinite 5s crash loop.
		startedOK := false
		defer func() {
			if !startedOK {
				_ = c.bootoutIdempotent(10 * time.Second)
				_, _, _ = c.stopManagedPID(10 * time.Second)
			}
		}()

		// Explicitly kickstart so service starts immediately even when RunAtLoad is false (autostart off).
		outK, codeK, errK := c.execCmd("/bin/launchctl", "kickstart", "-k", "system/"+c.label())
		if errK != nil || codeK != 0 {
			return &ServiceError{Message: fmt.Sprintf("launchctl kickstart 启动服务失败（退出码 %d）：%s", codeK, strings.TrimSpace(string(outK))), Cause: errK}
		}

		startAt := time.Now()
		deadline := startAt.Add(timeout)
		launchGraceDeadline := startAt.Add(c.launchGrace(timeout))
		seenRunning := false
		for {
			l, st, pid := c.queryLaunchdLoadedState()
			if !l {
				return &ServiceError{Message: fmt.Sprintf("launchd 服务 %s 启动后已退出（未加载），请检查服务端日志：%s", c.label(), c.Paths.ServerLog())}
			}
			stLower := strings.ToLower(strings.TrimSpace(st))
			isRunning := stLower == "running" || (pid > 0 && stLower == "")
			if isRunning {
				seenRunning = true
				// Bind readiness probing to the actual managed openvpn PID (instead of expectedPID=0)
				// so another local process listening on management port can never spoof readiness.
				ready := false
				if c.probeReadyFn != nil {
					ready = c.probeReadyForPID(pid)
				} else if managedPID, alive := c.readManagedPID(); alive && managedPID > 0 {
					ready = c.probeReadyForPID(managedPID)
				}
				if ready {
					startedOK = true
					return nil
				}
			} else if seenRunning {
				switch stLower {
				case "spawning", "spawn scheduled":
					return &ServiceError{Message: fmt.Sprintf("launchd 服务 %s 启动阶段意外退出并触发重启（当前状态：%s），请检查服务端日志：%s", c.label(), st, c.Paths.ServerLog())}
				default:
					return &ServiceError{Message: fmt.Sprintf("launchd 服务 %s 启动阶段异常退出（当前状态：%s），请检查服务端日志：%s", c.label(), st, c.Paths.ServerLog())}
				}
			} else {
				switch stLower {
				case "spawning", "spawn scheduled", "terminating":
					// Expected transient launchd states immediately following bootstrap + kickstart -k.
				case "waiting", "not running", "":
					// Allow a brief initial launch grace window before launchd enters spawning/running.
					if !time.Now().Before(launchGraceDeadline) {
						return &ServiceError{Message: fmt.Sprintf("launchd 服务 %s 启动阶段异常退出（当前状态：%s），请检查服务端日志：%s", c.label(), st, c.Paths.ServerLog())}
					}
				default:
					return &ServiceError{Message: fmt.Sprintf("launchd 服务 %s 启动阶段异常退出（当前状态：%s），请检查服务端日志：%s", c.label(), st, c.Paths.ServerLog())}
				}
			}
			if !time.Now().Before(deadline) {
				break
			}
			time.Sleep(c.pollInterval())
		}
		return &ServiceError{Message: fmt.Sprintf("等待 launchd 服务 %s 端口监听就绪超时，请检查服务端日志：%s", c.label(), c.Paths.ServerLog())}
	}

	// Standalone daemon fallback when launchd plist has not been installed yet.
	if pid, alive := c.readManagedPID(); alive && c.probeReadyForPID(pid) {
		return nil
	}
	if !isRegularNonReparseFile(c.serviceExePath()) {
		if err := c.stageServiceExe(); err != nil {
			return err
		}
	}
	return c.startStandaloneDaemon(timeout)
}

func (c *DarwinServiceController) Stop(timeout time.Duration) error {
	if !c.IsAdmin() {
		return &EnvironmentError{Message: "停止 macOS 服务端系统服务需要管理员权限（请使用 sudo）。", Cause: ErrPermissionDenied}
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if c.hasManagedPlist() {
		if err := c.bootoutIdempotent(timeout); err != nil {
			return err
		}
		_, _, _ = c.stopManagedPID(timeout)
		return nil
	}
	_, _, err := c.stopManagedPID(timeout)
	return err
}

func (c *DarwinServiceController) Restart(timeout time.Duration) error {
	if err := c.Stop(timeout); err != nil {
		return err
	}
	return c.Start(timeout)
}

func (c *DarwinServiceController) Uninstall(timeout time.Duration) error {
	if !c.IsAdmin() {
		return &EnvironmentError{Message: "卸载 macOS 服务端系统服务需要管理员权限（请使用 sudo）。", Cause: ErrPermissionDenied}
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if err := c.bootoutIdempotent(timeout); err != nil {
		return err
	}
	if _, _, err := c.stopManagedPID(timeout); err != nil {
		return err
	}
	pPath := c.plistPath()
	if err := os.Remove(pPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return &ServiceError{Message: fmt.Sprintf("删除 launchd plist 失败：%v", err), Cause: err}
	}
	sweepStaleDarwinPlistLints(filepath.Dir(pPath))
	svcExe := c.serviceExePath()
	if svcExe != "" {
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

func isDarwinDesktopSession() bool {
	if strings.TrimSpace(os.Getenv("SSH_CONNECTION")) != "" || strings.TrimSpace(os.Getenv("SSH_TTY")) != "" {
		return false
	}
	info, err := os.Stat("/dev/console")
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st != nil && st.Uid > 0
}

func (c *DarwinServiceController) isDesktopSession() bool {
	if c.isDesktopFn != nil {
		return c.isDesktopFn()
	}
	return isDarwinDesktopSession()
}

func (c *DarwinServiceController) RequestAdminRelaunch(args []string) error {
	if !c.isDesktopSession() {
		return &EnvironmentError{
			Message: "请使用 sudo 以管理员权限重新运行管理程序。",
			Cause:   ErrPermissionDenied,
		}
	}
	exePath, err := os.Executable()
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("无法解析当前程序路径：%v", err), Cause: ErrPermissionDenied}
	}
	if resolved, rerr := filepath.EvalSymlinks(exePath); rerr == nil && resolved != "" {
		exePath = resolved
	}
	relaunchArgs := buildAdminRelaunchArgs(args, os.Getpid())
	origUID := os.Geteuid()
	if c.getEUIDFn != nil {
		origUID = c.getEUIDFn()
	}
	origGID := os.Getegid()
	if c.getEGIDFn != nil {
		origGID = c.getEGIDFn()
	}
	var envPairs []string
	if origUID > 0 {
		envPairs = append(envPairs, "SUDO_UID="+strconv.Itoa(origUID))
		if origGID > 0 {
			envPairs = append(envPairs, "SUDO_GID="+strconv.Itoa(origGID))
		}
	}
	script, err := BuildDarwinOsascriptElevate(exePath, relaunchArgs, envPairs...)
	if err != nil {
		return err
	}
	if out, code, err := c.execCmd("/usr/bin/osascript", "-e", script); err != nil || code != 0 {
		msg := strings.TrimSpace(string(out))
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "user canceled") || strings.Contains(msg, "-128") {
			if msg == "" {
				return fmt.Errorf("%w: 用户取消了管理员权限授权", ErrElevationCanceled)
			}
			return fmt.Errorf("%w: %s", ErrElevationCanceled, msg)
		}
		if msg == "" {
			msg = "用户取消了管理员授权或提权失败"
		}
		return &EnvironmentError{Message: fmt.Sprintf("macOS 管理员提权失败：%s", msg), Cause: ErrPermissionDenied}
	}
	return nil
}
