//go:build linux

package infra

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/version"
)

func sdNotifyState(sockPath, state string) error {
	sock := strings.TrimSpace(sockPath)
	if sock == "" || strings.TrimSpace(state) == "" {
		return nil
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	addr := &net.UnixAddr{Name: sock, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write([]byte(state))
	return err
}

func notifySystemdReady() error {
	return sdNotifyState(os.Getenv("NOTIFY_SOCKET"), "READY=1\n")
}

func notifySystemdStopping() error {
	return sdNotifyState(os.Getenv("NOTIFY_SOCKET"), "STOPPING=1\n")
}

type linuxCaptureBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *linuxCaptureBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		b.max = 16 * 1024
	}
	if b.buf.Len() < b.max {
		remain := b.max - b.buf.Len()
		if len(p) > remain {
			b.buf.Write(p[:remain])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *linuxCaptureBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

type linuxSupervisedChild interface {
	Wait() error
	Terminate()
	Kill()
	EarlyOutput() string
}

type linuxOpenVPNChild struct {
	cmd    *exec.Cmd
	output *linuxCaptureBuffer
}

func (c *linuxOpenVPNChild) Wait() error {
	if c == nil || c.cmd == nil {
		return nil
	}
	return c.cmd.Wait()
}

func (c *linuxOpenVPNChild) Terminate() {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return
	}
	pid := c.cmd.Process.Pid
	_ = unix.Kill(-pid, syscall.SIGTERM)
	_ = unix.Kill(pid, syscall.SIGTERM)
}

func (c *linuxOpenVPNChild) Kill() {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return
	}
	pid := c.cmd.Process.Pid
	_ = unix.Kill(-pid, syscall.SIGKILL)
	_ = unix.Kill(pid, syscall.SIGKILL)
}

func (c *linuxOpenVPNChild) EarlyOutput() string {
	if c == nil || c.output == nil {
		return ""
	}
	return c.output.String()
}

func (c *linuxOpenVPNChild) PID() int {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return 0
	}
	return c.cmd.Process.Pid
}

type linuxChildExit struct {
	child linuxSupervisedChild
	err   error
}

func watchLinuxChild(c linuxSupervisedChild) chan linuxChildExit {
	ch := make(chan linuxChildExit, 1)
	go func() {
		ch <- linuxChildExit{child: c, err: c.Wait()}
	}()
	return ch
}

func appendLinuxServiceDiagnosticLog(logPath, msg string) {
	if strings.TrimSpace(logPath) == "" || strings.TrimSpace(msg) == "" {
		return
	}
	if err := CheckNotReparsePoint(filepath.Dir(logPath)); err != nil {
		return
	}
	if err := CheckNotReparsePoint(logPath); err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return
	}
	_, _ = RotateLogFileIfNeeded(logPath, DefaultMaxLogFileBytes, true, NewSystemACLManager().LockPrivateFile)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	line := fmt.Sprintf("%s [%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), version.LinuxServiceName, strings.TrimSpace(msg))
	_, _ = f.WriteString(line)
}

type linuxServerSupervisor struct {
	dataDir             string
	openvpnDir          string
	mgmtPort            int
	startupProbeTimeout time.Duration
	startupPollInterval time.Duration
	stopGraceTimeout    time.Duration
	restartBackoffs     []time.Duration
	stableResetWindow   time.Duration
	logRotateInterval   time.Duration
	certCheckInterval   time.Duration
	maxLogBytes         int64
	isAdminFn           func() bool
	resolvePathsFn      func() RuntimePaths
	startChildFn        func(paths RuntimePaths) (linuxSupervisedChild, error)
	probeReadyFn        func(paths RuntimePaths) bool
	notifyReadyFn       func() error
	notifyStoppingFn    func() error
	logDiagFn           func(paths RuntimePaths, msg string)
	autoRenewCert       func(paths RuntimePaths) (bool, string, error)
	autoRenewPolicy     func(paths RuntimePaths) (AutoRenewResult, error)
	rollbackCertFn      func(pkiDir, configDir, backupDir string) error
	rotateLogErrFn      func(paths RuntimePaths, copyTruncate bool) error
	sweepTmpFn          func(tmpDir string, maxAge time.Duration)
	cleanupStalePIDFn   func(paths RuntimePaths) (int, bool, error)
	nowFn               func() time.Time
}

func newDefaultLinuxServerSupervisor(dataDir, openvpnDir string) *linuxServerSupervisor {
	acl := NewSystemACLManager()
	return &linuxServerSupervisor{
		dataDir:             strings.TrimSpace(dataDir),
		openvpnDir:          strings.TrimSpace(openvpnDir),
		mgmtPort:            version.MgmtPort,
		startupProbeTimeout: 8 * time.Second,
		startupPollInterval: 150 * time.Millisecond,
		stopGraceTimeout:    4 * time.Second,
		restartBackoffs:     []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second},
		stableResetWindow:   60 * time.Second,
		logRotateInterval:   10 * time.Minute,
		certCheckInterval:   DefaultCertAutoRenewInterval,
		maxLogBytes:         DefaultMaxLogFileBytes,
		autoRenewPolicy: func(paths RuntimePaths) (AutoRenewResult, error) {
			return AutoRenewServerCertWithPolicy(&PKIStore{ACL: acl}, paths, AutoRenewOptions{
				Threshold:                DefaultCertAutoRenewThreshold,
				EnforceMaintenanceWindow: true,
			})
		},
		rollbackCertFn: RollbackServerCertBackup,
		sweepTmpFn:     SweepServerAuthTmpDir,
	}
}

func (s *linuxServerSupervisor) nowTime() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *linuxServerSupervisor) runRotateLog(paths RuntimePaths, copyTruncate bool, rotWarn *rateLimitedLogger) {
	var err error
	if s.rotateLogErrFn != nil {
		err = s.rotateLogErrFn(paths, copyTruncate)
	} else {
		_, err = RotateLogFileIfNeeded(paths.ServerLog(), s.maxLogBytes, copyTruncate, NewSystemACLManager().LockPrivateFile)
	}
	if err != nil && rotWarn.ShouldLog(s.nowTime()) {
		s.logDiag(paths, "警告：轮转服务端日志失败："+err.Error())
	}
}

func (s *linuxServerSupervisor) runSweepTmp(paths RuntimePaths, maxAge time.Duration) {
	if s.sweepTmpFn != nil {
		s.sweepTmpFn(paths.TmpDir(), maxAge)
		return
	}
	SweepServerAuthTmpDir(paths.TmpDir(), maxAge)
}

func (s *linuxServerSupervisor) cleanupStalePID(paths RuntimePaths) {
	var (
		pid     int
		stopped bool
		err     error
	)
	if s.cleanupStalePIDFn != nil {
		pid, stopped, err = s.cleanupStalePIDFn(paths)
	} else {
		ctl := &LinuxServiceController{Paths: paths}
		pid, stopped, err = ctl.stopManagedPID(5 * time.Second)
	}
	if err != nil {
		s.logDiag(paths, "启动前清理残留 openvpn 进程失败："+err.Error())
	} else if stopped && pid > 0 {
		s.logDiag(paths, fmt.Sprintf("启动前检测到残留受管 openvpn 进程（PID %d），已自动清理以避免端口冲突。", pid))
	}
}

func (s *linuxServerSupervisor) runAutoRenew(paths RuntimePaths, caWarn *rateLimitedLogger) (AutoRenewResult, error) {
	var (
		res AutoRenewResult
		err error
	)
	if s.autoRenewPolicy != nil {
		res, err = s.autoRenewPolicy(paths)
	} else if s.autoRenewCert != nil {
		var renewed bool
		var detail string
		renewed, detail, err = s.autoRenewCert(paths)
		res = AutoRenewResult{Renewed: renewed, Detail: detail}
	}
	if res.CAWarning != "" && caWarn.ShouldLog(s.nowTime()) {
		s.logDiag(paths, res.CAWarning)
	}
	return res, err
}

func (s *linuxServerSupervisor) doRollbackCert(paths RuntimePaths, backupDir string) error {
	if s.rollbackCertFn != nil {
		return s.rollbackCertFn(paths.PKIDir(), paths.ConfigDir, backupDir)
	}
	return RollbackServerCertBackup(paths.PKIDir(), paths.ConfigDir, backupDir)
}

func (s *linuxServerSupervisor) resolvePaths() RuntimePaths {
	if s.resolvePathsFn != nil {
		return s.resolvePathsFn()
	}
	effectiveOvpn := s.openvpnDir
	paths := ResolveRuntimePaths("", s.dataDir, effectiveOvpn)
	if effectiveOvpn == "" {
		if verifyUnixRootPathSafety(paths.DataDir, true) == nil && verifyUnixRootPathSafety(paths.SettingsFile(), false) == nil {
			repo := &SettingsRepository{Path: paths.SettingsFile()}
			if loaded, err := repo.Load(); err == nil && loaded.OpenVPNDir != "" {
				paths = ResolveRuntimePaths("", paths.DataDir, loaded.OpenVPNDir)
				paths.ExplicitOpenVPNDir = false
			}
		}
	}
	return paths
}

func (s *linuxServerSupervisor) isAdmin() bool {
	if s.isAdminFn != nil {
		return s.isAdminFn()
	}
	return IsCurrentProcessAdmin()
}

func (s *linuxServerSupervisor) logDiag(paths RuntimePaths, msg string) {
	if s.logDiagFn != nil {
		s.logDiagFn(paths, msg)
		return
	}
	appendLinuxServiceDiagnosticLog(paths.ServerLog(), msg)
}

func (s *linuxServerSupervisor) notifyReady() error {
	if s.notifyReadyFn != nil {
		return s.notifyReadyFn()
	}
	return notifySystemdReady()
}

func (s *linuxServerSupervisor) notifyStopping() error {
	if s.notifyStoppingFn != nil {
		return s.notifyStoppingFn()
	}
	return notifySystemdStopping()
}

func (s *linuxServerSupervisor) validatePaths(paths RuntimePaths) error {
	if strings.TrimSpace(paths.DataDir) == "" {
		return errors.New("服务端数据目录未配置")
	}
	if err := verifyUnixRootPathSafety(paths.DataDir, true); err != nil {
		return err
	}
	if err := verifyUnixRootPathSafety(paths.ConfigDir, true); err != nil {
		return err
	}
	for _, optionalDir := range []string{paths.LogDir, paths.PKIDir()} {
		if strings.TrimSpace(optionalDir) == "" {
			continue
		}
		if _, err := os.Lstat(optionalDir); err == nil {
			if err := verifyUnixRootPathSafety(optionalDir, true); err != nil {
				return err
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if err := CheckNotReparsePoint(optionalDir); err != nil {
				return err
			}
		} else {
			return err
		}
	}
	if err := verifyUnixRootPathSafety(paths.ServerOVPN(), false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("未找到有效的服务端配置文件 server.ovpn：%s", paths.ServerOVPN())
		}
		return err
	}
	if err := verifyUnixRootPathSafety(paths.OpenVPNExe, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("未找到有效的 OpenVPN 核心引擎可执行文件：%s", paths.OpenVPNExe)
		}
		return err
	}
	if err := verifyUnixRootPathSafety(filepath.Dir(paths.OpenVPNExe), true); err != nil {
		return err
	}
	boundAuthExe, err := validateDaemonServerOVPN(paths)
	if err != nil {
		return err
	}
	if boundAuthExe != "" {
		if err := verifyUnixRootPathSafety(boundAuthExe, false); err != nil {
			return err
		}
	}
	if usersCSV := paths.UsersCSV(); usersCSV != "" {
		if _, stErr := os.Lstat(usersCSV); stErr == nil {
			if err := verifyUnixRootPathSafety(usersCSV, false); err != nil {
				return err
			}
		} else if !errors.Is(stErr, os.ErrNotExist) {
			return stErr
		}
	}
	return nil
}

func (s *linuxServerSupervisor) startChild(paths RuntimePaths) (linuxSupervisedChild, error) {
	if s.startChildFn != nil {
		return s.startChildFn(paths)
	}
	// Defense-in-depth: always re-verify root ownership/no-write-bits/single-link right before exec.
	if err := s.validatePaths(paths); err != nil {
		return nil, err
	}
	capture := &linuxCaptureBuffer{max: 16 * 1024}
	cmd := exec.Command(
		paths.OpenVPNExe,
		"--suppress-timestamps",
		"--config", paths.ServerOVPN(),
		"--writepid", paths.PIDFile(),
	)
	cmd.Dir = paths.DataDir
	cmd.Stdout = capture
	cmd.Stderr = capture
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 openvpn 进程失败：%w", err)
	}
	return &linuxOpenVPNChild{cmd: cmd, output: capture}, nil
}

func (s *linuxServerSupervisor) probeReady(paths RuntimePaths, child linuxSupervisedChild) bool {
	if s.probeReadyFn != nil {
		return s.probeReadyFn(paths)
	}
	pid := 0
	if p, ok := child.(interface{ PID() int }); ok {
		pid = p.PID()
	}
	return probeServerDaemonPortsReadyForPID(paths, s.mgmtPort, pid, nil)
}

func (s *linuxServerSupervisor) stopChild(paths RuntimePaths, child linuxSupervisedChild, exitCh <-chan linuxChildExit) {
	if child == nil {
		return
	}
	if s.startChildFn == nil {
		port := s.mgmtPort
		if port <= 0 {
			port = version.MgmtPort
		}
		client := &MgmtClient{
			Host:            version.MgmtHost,
			Port:            port,
			PasswordFile:    paths.MgmtPWFile(),
			ExpectedExePath: paths.OpenVPNExe,
			NetInspector:    NewSystemNetworkInspector(),
			DialTimeout:     1500 * time.Millisecond,
			IOTimeout:       2 * time.Second,
		}
		_ = client.SignalSIGTERM()
	}
	child.Terminate()

	grace := s.stopGraceTimeout
	if grace <= 0 {
		grace = 4 * time.Second
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-exitCh:
		_ = os.Remove(paths.PIDFile())
		return
	case <-timer.C:
	}

	child.Kill()
	killTimer := time.NewTimer(3 * time.Second)
	defer killTimer.Stop()
	select {
	case <-exitCh:
	case <-killTimer.C:
	}
	_ = os.Remove(paths.PIDFile())
}

func (s *linuxServerSupervisor) nextBackoff(attempt int) time.Duration {
	if len(s.restartBackoffs) == 0 {
		return 2 * time.Second
	}
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= len(s.restartBackoffs) {
		attempt = len(s.restartBackoffs) - 1
	}
	return s.restartBackoffs[attempt]
}

// Run executes the foreground systemd supervisor until SIGTERM/SIGINT or an initial startup failure.
// It provides an 8s startup stability gate, exponential backoff self-healing, and periodic 20 MiB
// in-process log rotation independent of external logrotate.
func (s *linuxServerSupervisor) Run() error {
	if !s.isAdmin() {
		return &EnvironmentError{Message: "运行 Linux 服务端守护进程需要 root 权限。", Cause: ErrPermissionDenied}
	}
	paths := s.resolvePaths()
	if err := s.validatePaths(paths); err != nil {
		s.logDiag(paths, "启动前校验失败："+err.Error())
		return err
	}
	rotWarn := rateLimitedLogger{interval: time.Hour}
	caWarn := rateLimitedLogger{interval: 24 * time.Hour}

	s.cleanupStalePID(paths)
	s.runSweepTmp(paths, 0)
	s.runRotateLog(paths, false, &rotWarn)
	startupRenewRes, rerr := s.runAutoRenew(paths, &caWarn)
	if rerr != nil {
		s.logDiag(paths, "启动前巡检服务端证书自动续签失败："+rerr.Error())
	} else if startupRenewRes.Renewed {
		s.logDiag(paths, startupRenewRes.Detail)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	probeTimeout := s.startupProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = 8 * time.Second
	}
	pollInterval := s.startupPollInterval
	if pollInterval <= 0 {
		pollInterval = 150 * time.Millisecond
	}

	startAndGate := func(timeout time.Duration) (linuxSupervisedChild, chan linuxChildExit, bool, error) {
		c, err := s.startChild(paths)
		if err != nil {
			return nil, nil, false, fmt.Errorf("拉起 openvpn 失败：%w", err)
		}
		exCh := watchLinuxChild(c)
		dl := time.NewTimer(timeout)
		tk := time.NewTicker(pollInterval)
		defer dl.Stop()
		defer tk.Stop()
		for {
			select {
			case ev := <-exCh:
				_ = os.Remove(paths.PIDFile())
				detail := fmt.Sprintf("openvpn 启动阶段异常退出：%v", ev.err)
				if early := c.EarlyOutput(); early != "" {
					detail += " | 输出：" + early
				}
				return nil, nil, false, errors.New(detail)

			case <-sigCh:
				_ = s.notifyStopping()
				s.stopChild(paths, c, exCh)
				return nil, nil, true, nil

			case <-tk.C:
				if s.probeReady(paths, c) {
					return c, exCh, false, nil
				}

			case <-dl.C:
				if s.probeReady(paths, c) {
					return c, exCh, false, nil
				}
				detail := fmt.Sprintf("openvpn 启动超时（%s），未完成管理口或业务端口监听就绪", timeout)
				if early := c.EarlyOutput(); early != "" {
					detail += " | 输出：" + early
				}
				s.stopChild(paths, c, exCh)
				return nil, nil, false, errors.New(detail)
			}
		}
	}

	child, exitCh, stopNow, startErr := startAndGate(probeTimeout)
	if stopNow {
		return nil
	}
	if startErr != nil {
		s.logDiag(paths, startErr.Error())
		if startupRenewRes.Renewed && startupRenewRes.BackupDir != "" {
			if rbErr := s.doRollbackCert(paths, startupRenewRes.BackupDir); rbErr != nil {
				s.logDiag(paths, "启动前续签证书后回滚旧证书失败："+rbErr.Error())
			} else {
				s.logDiag(paths, "启动前证书自动续签后 openvpn 启动失败，已自动回滚至旧证书并重试启动。")
				child, exitCh, stopNow, startErr = startAndGate(probeTimeout)
				if stopNow {
					return nil
				}
				if startErr != nil {
					s.logDiag(paths, startErr.Error())
				}
			}
		}
		if startErr != nil {
			return startErr
		}
	}
	_ = s.notifyReady()

	rotateInterval := s.logRotateInterval
	if rotateInterval <= 0 {
		rotateInterval = 10 * time.Minute
	}
	rotateTicker := time.NewTicker(rotateInterval)
	defer rotateTicker.Stop()

	certInterval := s.certCheckInterval
	if certInterval <= 0 {
		certInterval = DefaultCertAutoRenewInterval
	}
	certTicker := time.NewTicker(certInterval)
	defer certTicker.Stop()

	startedAt := time.Now()
	backoffAttempt := 0

	for {
		select {
		case <-rotateTicker.C:
			s.runRotateLog(paths, true, &rotWarn)
			s.runSweepTmp(paths, 2*time.Minute)

		case <-certTicker.C:
			nextPaths := s.resolvePaths()
			// Always validate freshly resolved paths BEFORE adopting or reloading openvpn so a
			// modified settings.json/OpenVPNDir can never bypass root path safety checks on renew reload.
			if verr := s.validatePaths(nextPaths); verr != nil {
				s.logDiag(paths, "定时巡检路径安全校验未通过，已跳过本次证书巡检与重载："+verr.Error())
				continue
			}
			paths = nextPaths
			renewRes, rerr := s.runAutoRenew(paths, &caWarn)
			if rerr != nil {
				s.logDiag(paths, "定时巡检服务端证书自动续签失败："+rerr.Error())
			} else if renewRes.Renewed {
				s.logDiag(paths, renewRes.Detail+"，正在平滑重载 openvpn 以启用新证书。")
				s.stopChild(paths, child, exitCh)
				child = nil
				s.runRotateLog(paths, false, &rotWarn)

				reloadTimeout := probeTimeout
				if reloadTimeout > 5*time.Second {
					reloadTimeout = 5 * time.Second
				}
				nextChild, nextExitCh, reloadStop, reloadErr := startAndGate(reloadTimeout)
				if reloadStop {
					return nil
				}
				if reloadErr != nil {
					recovered := false
					if renewRes.BackupDir != "" {
						if rbErr := s.doRollbackCert(paths, renewRes.BackupDir); rbErr != nil {
							s.logDiag(paths, "证书自动续签后重载 openvpn 失败且回滚旧证书失败："+rbErr.Error()+"（原错误："+reloadErr.Error()+"）")
						} else {
							s.logDiag(paths, "证书自动续签后重载 openvpn 失败（"+reloadErr.Error()+"），已自动回滚至旧证书并重新拉起 openvpn。")
							rbChild, rbExitCh, rbStop, rbStartErr := startAndGate(reloadTimeout)
							if rbStop {
								return nil
							}
							if rbStartErr == nil {
								child = rbChild
								exitCh = rbExitCh
								startedAt = time.Now()
								backoffAttempt = 0
								recovered = true
								s.logDiag(paths, "已使用回滚后的旧证书恢复 openvpn 守护运行。")
							} else {
								reloadErr = rbStartErr
							}
						}
					}
					if !recovered {
						s.logDiag(paths, "证书自动续签后重载 openvpn 失败，转入自愈重试："+reloadErr.Error())
						failedCh := make(chan linuxChildExit, 1)
						failedCh <- linuxChildExit{child: nil, err: reloadErr}
						exitCh = failedCh
					}
				} else {
					child = nextChild
					startedAt = time.Now()
					backoffAttempt = 0
					exitCh = nextExitCh
					s.logDiag(paths, "openvpn 已完成证书热重载并继续守护运行。")
				}
			}

		case <-sigCh:
			_ = s.notifyStopping()
			s.stopChild(paths, child, exitCh)
			return nil

		case ev := <-exitCh:
			_ = os.Remove(paths.PIDFile())
			var early string
			if ev.child != nil {
				early = ev.child.EarlyOutput()
			}
			child = nil
			if time.Since(startedAt) >= s.stableResetWindow {
				backoffAttempt = 0
			}
			detail := fmt.Sprintf("openvpn 运行期间意外退出（%v）", ev.err)
			if early != "" {
				detail += " | 输出：" + early
			}

			for {
				waitDur := s.nextBackoff(backoffAttempt)
				backoffAttempt++
				s.runRotateLog(paths, false, &rotWarn)
				s.logDiag(paths, fmt.Sprintf("%s，将于 %s 后重检配置并自动拉起。", detail, waitDur))

				backoffTimer := time.NewTimer(waitDur)
				select {
				case <-sigCh:
					backoffTimer.Stop()
					_ = s.notifyStopping()
					return nil
				case <-backoffTimer.C:
				}

				paths = s.resolvePaths()
				if vErr := s.validatePaths(paths); vErr != nil {
					detail = "自愈重检配置失败：" + vErr.Error()
					continue
				}
				s.runRotateLog(paths, false, &rotWarn)
				renewRes, rerr := s.runAutoRenew(paths, &caWarn)
				if rerr != nil {
					s.logDiag(paths, "自愈重检服务端证书自动续签失败："+rerr.Error())
				} else if renewRes.Renewed {
					s.logDiag(paths, renewRes.Detail)
				}
				nextChild, nextExitCh, respawnStop, sErr := startAndGate(probeTimeout)
				if respawnStop {
					_ = s.notifyStopping()
					return nil
				}
				if sErr != nil {
					if renewRes.Renewed && renewRes.BackupDir != "" {
						if rbErr := s.doRollbackCert(paths, renewRes.BackupDir); rbErr != nil {
							s.logDiag(paths, "自愈重启失败后回滚新续签证书失败："+rbErr.Error())
						} else {
							s.logDiag(paths, "自愈重启在证书自动续签后未就绪，已自动回滚至旧证书。")
						}
					}
					detail = "自愈重启 openvpn 失败：" + sErr.Error()
					continue
				}
				child = nextChild
				startedAt = time.Now()
				exitCh = nextExitCh
				s.logDiag(paths, "openvpn 自愈重启并完成就绪校验，继续守护隧道运行。")
				break
			}
		}
	}
}

// RunServerService runs the Linux foreground supervisor for systemd (`enterprise-vpn-server service run`).
func RunServerService(dataDir, openvpnDir string) error {
	return newDefaultLinuxServerSupervisor(dataDir, openvpnDir).Run()
}
