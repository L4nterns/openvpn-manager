//go:build windows

package infra

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"ovpn-manager/internal/version"
)

var (
	modKernel32ServerJob        = windows.NewLazySystemDLL("kernel32.dll")
	procSetInformationServerJob = modKernel32ServerJob.NewProc("SetInformationJobObject")
)

type serverJobObject struct {
	mu     sync.Mutex
	handle windows.Handle
}

// newServerKillOnCloseJob creates a Windows Job Object with KILL_ON_JOB_CLOSE so
// openvpn.exe and any auth-verify child processes terminate immediately if the service exits.
func newServerKillOnCloseJob() (*serverJobObject, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("创建 Windows Job Object 失败：%w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	r1, _, callErr := procSetInformationServerJob.Call(
		uintptr(h),
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("配置 Windows Job Object 终止策略失败：%w", callErr)
	}
	return &serverJobObject{handle: h}, nil
}

func (j *serverJobObject) AssignPID(pid int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return errors.New("Windows Job Object 已关闭")
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("打开 openvpn.exe 进程句柄失败（pid=%d）：%w", pid, err)
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(j.handle, proc); err != nil {
		return fmt.Errorf("绑定 openvpn.exe 至 Windows Job Object 失败（pid=%d）：%w", pid, err)
	}
	return nil
}

func (j *serverJobObject) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return nil
	}
	h := j.handle
	j.handle = 0
	return windows.CloseHandle(h)
}

type boundedCaptureBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedCaptureBuffer) Write(p []byte) (int, error) {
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

func (b *boundedCaptureBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

type supervisedChild interface {
	Wait() error
	Kill() error
	Close() error
	EarlyOutput() string
}

type windowsOpenVPNChild struct {
	cmd    *exec.Cmd
	job    *serverJobObject
	output *boundedCaptureBuffer
}

func (c *windowsOpenVPNChild) Wait() error {
	if c.cmd == nil {
		return nil
	}
	return c.cmd.Wait()
}

func (c *windowsOpenVPNChild) Kill() error {
	var firstErr error
	if c.cmd != nil && c.cmd.Process != nil {
		if err := c.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			firstErr = err
		}
	}
	if c.job != nil {
		if err := c.job.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *windowsOpenVPNChild) Close() error {
	if c.job != nil {
		return c.job.Close()
	}
	return nil
}

func (c *windowsOpenVPNChild) EarlyOutput() string {
	if c.output == nil {
		return ""
	}
	return c.output.String()
}

func (c *windowsOpenVPNChild) PID() int {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return 0
	}
	return c.cmd.Process.Pid
}

type windowsChildExit struct {
	child supervisedChild
	err   error
}

func watchWindowsChild(c supervisedChild) chan windowsChildExit {
	ch := make(chan windowsChildExit, 1)
	go func() {
		ch <- windowsChildExit{child: c, err: c.Wait()}
	}()
	return ch
}

type diagLogObjectKey struct {
	pathLower string
	fileID    string
}

var (
	lockedDiagLogFiles sync.Map // diagLogObjectKey -> struct{}
	lockedDiagLogDirs  sync.Map // diagLogObjectKey -> struct{}
)

func openAppendRegularLogNoFollowWindows(path string) (f *os.File, created bool, err error) {
	f, created, _, err = OpenProtectedAppendLogWindows(path)
	return f, created, err
}

func openAppendRegularLogNoFollowWindowsWithID(path string) (f *os.File, created bool, key diagLogObjectKey, err error) {
	f, created, fileID, err := OpenProtectedAppendLogWindows(path)
	if err != nil {
		return nil, false, key, err
	}
	absPath, absErr := filepath.Abs(path)
	if absErr != nil {
		absPath = path
	}
	key = diagLogObjectKey{
		pathLower: strings.ToLower(filepath.Clean(absPath)),
		fileID:    fileID,
	}
	return f, created, key, nil
}

func isWindowsFileLockError(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

func formatServiceDiagnosticLine(at time.Time, msg string) string {
	return fmt.Sprintf("%s [%s] %s\n", at.Format("2006-01-02 15:04:05"), version.ServiceName, strings.TrimSpace(msg))
}

func appendServiceDiagnosticLog(logPath, msg string) {
	acl := NewSystemACLManager()
	appendServiceDiagnosticLogWithHooks(logPath, msg, acl.EnsureLogDirAccess, acl.LockPrivateFile)
}

func tryAppendServiceDiagnosticLine(logPath, formattedLine string) bool {
	acl := NewSystemACLManager()
	return tryAppendServiceDiagnosticLineWithHooks(logPath, formattedLine, acl.EnsureLogDirAccess, acl.LockPrivateFile)
}

func appendServiceDiagnosticLogWithACL(logPath, msg string, aclHook func(string) error) {
	var dirACLHook func(string) error
	if aclHook != nil && IsCurrentProcessAdmin() {
		dirACLHook = NewSystemACLManager().EnsureLogDirAccess
	}
	appendServiceDiagnosticLogWithHooks(logPath, msg, dirACLHook, aclHook)
}

func appendServiceDiagnosticLogWithHooks(logPath, msg string, dirACLHook, fileACLHook func(string) error) {
	if strings.TrimSpace(logPath) == "" || strings.TrimSpace(msg) == "" {
		return
	}
	_ = tryAppendServiceDiagnosticLineWithHooks(logPath, formatServiceDiagnosticLine(time.Now(), msg), dirACLHook, fileACLHook)
}

// tryAppendServiceDiagnosticLineWithHooks appends a pre-formatted diagnostic line to logPath.
// Returns false if logPath is currently held with an exclusive write lock (e.g. OpenVPN --log-append
// on Windows uses FILE_SHARE_READ only), allowing the caller to buffer and flush once OpenVPN stops.
func tryAppendServiceDiagnosticLineWithHooks(logPath, formattedLine string, dirACLHook, fileACLHook func(string) error) bool {
	if strings.TrimSpace(logPath) == "" || strings.TrimSpace(formattedLine) == "" {
		return true
	}
	logDir, err := EnsureSafeDir(filepath.Dir(logPath))
	if err != nil {
		return true
	}
	if dirACLHook != nil {
		dh, dinfo, derr := openVerifiedNonReparseHandleInfo(logDir, windows.FILE_READ_ATTRIBUTES)
		if derr != nil {
			return true
		}
		_ = windows.CloseHandle(dh)
		dirKey := diagLogObjectKey{
			pathLower: strings.ToLower(filepath.Clean(logDir)),
			fileID:    formatWindowsFileID(dinfo),
		}
		if _, alreadyLocked := lockedDiagLogDirs.Load(dirKey); !alreadyLocked {
			if err := dirACLHook(logDir); err != nil {
				return true
			}
			lockedDiagLogDirs.Store(dirKey, struct{}{})
		}
	}
	if err := CheckNotReparsePoint(logPath); err != nil {
		return true
	}
	rotated, rotErr := RotateLogFileIfNeeded(logPath, DefaultMaxLogFileBytes, false, fileACLHook)
	if rotErr != nil && isWindowsFileLockError(rotErr) {
		return false
	}
	f, created, fileKey, err := openAppendRegularLogNoFollowWindowsWithID(logPath)
	if err != nil {
		if isWindowsFileLockError(err) {
			return false
		}
		return true
	}
	defer f.Close()
	if fileACLHook != nil {
		_, alreadyLocked := lockedDiagLogFiles.Load(fileKey)
		if created || rotated || !alreadyLocked {
			if err := fileACLHook(logPath); err != nil {
				return true
			}
			lockedDiagLogFiles.Store(fileKey, struct{}{})
		}
	}
	_, _ = f.WriteString(formattedLine)
	return true
}

func exitCodeFromChildErr(err error) uint32 {
	if err == nil {
		return uint32(windows.ERROR_PROCESS_ABORTED)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
		return uint32(exitErr.ExitCode())
	}
	return uint32(windows.ERROR_GEN_FAILURE)
}

const (
	// OpenVPN on Windows opens --log-append with FILE_SHARE_READ only, so live copy-truncate fails
	// with ERROR_SHARING_VIOLATION. Rotate via O(1) rename during a brief graceful restart once
	// server.log exceeds maxLogBytes (20 MiB) inside the 03:00–05:00 local maintenance window, or
	// immediately if it reaches 5x maxLogBytes (100 MiB) to prevent disk exhaustion.
	windowsLogRotateEmergencyMultiplier = 5
	maxPendingDiagLines                 = 32
)

type serverSupervisor struct {
	dataDir             string
	openvpnDir          string
	adapterName         string
	mgmtPort            int
	startupProbeTimeout time.Duration
	startupPollInterval time.Duration
	stopGraceTimeout    time.Duration
	restartBackoffs     []time.Duration
	stableResetWindow   time.Duration
	logRotateInterval   time.Duration
	certCheckInterval   time.Duration
	maxLogBytes         int64

	resolvePaths    func() RuntimePaths
	ensureAdapter   func(paths RuntimePaths) error
	startChild      func(paths RuntimePaths) (supervisedChild, error)
	probeReady      func(paths RuntimePaths) bool
	gracefulStop    func(paths RuntimePaths, child supervisedChild)
	rotateLog       func(paths RuntimePaths, copyTruncate bool)
	rotateLogErr    func(paths RuntimePaths, copyTruncate bool) error
	autoRenewCert   func(paths RuntimePaths) (bool, string, error)
	autoRenewPolicy func(paths RuntimePaths) (AutoRenewResult, error)
	rollbackCert    func(pkiDir, configDir, backupDir string) error
	sweepTmp        func(tmpDir string, maxAge time.Duration)
	now             func() time.Time
	logDiag         func(paths RuntimePaths, msg string)
	tryWriteDiag    func(paths RuntimePaths, formattedLine string) bool
}

func shouldRotateWindowsLiveLog(logPath string, maxBytes int64, now time.Time) (shouldRotate bool, emergency bool) {
	if strings.TrimSpace(logPath) == "" {
		return false, false
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxLogFileBytes
	}
	info, err := os.Lstat(logPath)
	if err != nil || !info.Mode().IsRegular() {
		return false, false
	}
	size := info.Size()
	if size <= maxBytes {
		return false, false
	}
	if size >= maxBytes*windowsLogRotateEmergencyMultiplier {
		return true, true
	}
	localHour := now.In(time.Local).Hour()
	if localHour >= DefaultCertMaintenanceWindowStartHour && localHour < DefaultCertMaintenanceWindowEndHour {
		return true, false
	}
	return false, false
}

func defaultWindowsStartupProbeTimeoutForMode(mode WindowsDriverMode) time.Duration {
	if mode.IsTAP() {
		return 25 * time.Second
	}
	return 15 * time.Second
}

func newDefaultServerSupervisor(dataDir, openvpnDir string) *serverSupervisor {
	acl := NewSystemACLManager()
	s := &serverSupervisor{
		dataDir:             strings.TrimSpace(dataDir),
		openvpnDir:          strings.TrimSpace(openvpnDir),
		adapterName:         version.WindowsServerAdapterName,
		mgmtPort:            version.MgmtPort,
		startupProbeTimeout: defaultWindowsStartupProbeTimeoutForMode(DetectWindowsDriverMode()),
		startupPollInterval: 150 * time.Millisecond,
		stopGraceTimeout:    4 * time.Second,
		restartBackoffs:     []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second},
		stableResetWindow:   60 * time.Second,
		logRotateInterval:   10 * time.Minute,
		certCheckInterval:   DefaultCertAutoRenewInterval,
		maxLogBytes:         DefaultMaxLogFileBytes,
	}
	s.resolvePaths = s.defaultResolvePaths
	s.ensureAdapter = s.defaultEnsureAdapter
	s.startChild = s.defaultStartChild
	s.gracefulStop = s.defaultGracefulStop
	s.rotateLogErr = func(paths RuntimePaths, copyTruncate bool) error {
		_, err := RotateLogFileIfNeeded(paths.ServerLog(), s.maxLogBytes, copyTruncate, acl.LockPrivateFile)
		return err
	}
	s.autoRenewPolicy = func(paths RuntimePaths) (AutoRenewResult, error) {
		return AutoRenewServerCertWithPolicy(&PKIStore{ACL: acl}, paths, AutoRenewOptions{
			Threshold:                DefaultCertAutoRenewThreshold,
			EnforceMaintenanceWindow: true,
		})
	}
	s.rollbackCert = RollbackServerCertBackup
	s.sweepTmp = SweepServerAuthTmpDir
	s.tryWriteDiag = func(paths RuntimePaths, formattedLine string) bool {
		return tryAppendServiceDiagnosticLine(paths.ServerLog(), formattedLine)
	}
	return s
}

func (s *serverSupervisor) nowTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *serverSupervisor) runRotateLog(paths RuntimePaths, copyTruncate bool, rotWarn *rateLimitedLogger, logDiag func(string)) error {
	if s.rotateLog != nil {
		s.rotateLog(paths, copyTruncate)
		return nil
	}
	if s.rotateLogErr == nil {
		return nil
	}
	if err := s.rotateLogErr(paths, copyTruncate); err != nil {
		if rotWarn.ShouldLog(s.nowTime()) {
			logDiag("警告：轮转服务端日志失败：" + err.Error())
		}
		return err
	}
	return nil
}

func (s *serverSupervisor) runSweepTmp(paths RuntimePaths, maxAge time.Duration) {
	if s.sweepTmp != nil {
		s.sweepTmp(paths.TmpDir(), maxAge)
		return
	}
	SweepServerAuthTmpDir(paths.TmpDir(), maxAge)
}

func (s *serverSupervisor) runAutoRenew(paths RuntimePaths, caWarn *rateLimitedLogger, logDiag func(string)) (AutoRenewResult, error) {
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
		logDiag(res.CAWarning)
	}
	return res, err
}

func (s *serverSupervisor) doRollbackCert(paths RuntimePaths, backupDir string) error {
	if s.rollbackCert != nil {
		return s.rollbackCert(paths.PKIDir(), paths.ConfigDir, backupDir)
	}
	return RollbackServerCertBackup(paths.PKIDir(), paths.ConfigDir, backupDir)
}

func (s *serverSupervisor) probeReadyForChild(paths RuntimePaths, child supervisedChild) bool {
	if s.probeReady != nil {
		return s.probeReady(paths)
	}
	pid := 0
	if p, ok := child.(interface{ PID() int }); ok {
		pid = p.PID()
	}
	return probeServerDaemonPortsReadyForPID(paths, s.mgmtPort, pid, nil)
}

func (s *serverSupervisor) defaultResolvePaths() RuntimePaths {
	effectiveOvpn := s.openvpnDir
	paths := ResolveRuntimePaths("", s.dataDir, effectiveOvpn)
	if effectiveOvpn == "" {
		settingsPath := paths.SettingsFile()
		if !effectiveWindowsTrustIsAdmin() || verifySettingsSourceAdminOwnedWindows(paths.DataDir, settingsPath) == nil {
			repo := &SettingsRepository{Path: settingsPath}
			if loaded, err := repo.Load(); err == nil && loaded.OpenVPNDir != "" {
				paths = ResolveRuntimePaths("", paths.DataDir, loaded.OpenVPNDir)
				paths.ExplicitOpenVPNDir = false
			}
		}
	}
	return paths
}

func (s *serverSupervisor) defaultEnsureAdapter(paths RuntimePaths) error {
	tapctlExe := filepath.Join(filepath.Dir(paths.OpenVPNExe), "tapctl.exe")
	if !isRegularNonReparseFile(tapctlExe) {
		return &ServiceError{Message: fmt.Sprintf("缺少虚拟网卡管理工具 tapctl.exe：%s", tapctlExe)}
	}
	_, err := ensureServerAdapterWindows(tapctlExe, paths.OpenVPNExe, DetectWindowsDriverMode(), defaultDriverCommandRunner)
	return err
}

func buildWindowsServerOpenVPNArgs(serverOVPN, adapter string, mode WindowsDriverMode) []string {
	args := []string{"--config", serverOVPN, "--dev-node", adapter}
	if mode.IsTAP() {
		args = append(args, "--disable-dco")
	}
	return args
}

func (s *serverSupervisor) defaultStartChild(paths RuntimePaths) (supervisedChild, error) {
	job, err := newServerKillOnCloseJob()
	if err != nil {
		return nil, err
	}

	adapter := s.adapterName
	if adapter == "" {
		adapter = version.WindowsServerAdapterName
	}
	capture := &boundedCaptureBuffer{max: 16 * 1024}
	args := buildWindowsServerOpenVPNArgs(paths.ServerOVPN(), adapter, DetectWindowsDriverMode())
	cmd := exec.Command(paths.OpenVPNExe, args...)
	cmd.Dir = paths.DataDir
	cmd.Stdout = capture
	cmd.Stderr = capture
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}

	if err := cmd.Start(); err != nil {
		_ = job.Close()
		return nil, fmt.Errorf("启动 openvpn.exe 失败：%w", err)
	}
	if err := job.AssignPID(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = job.Close()
		return nil, err
	}
	return &windowsOpenVPNChild{cmd: cmd, job: job, output: capture}, nil
}

func (s *serverSupervisor) defaultGracefulStop(paths RuntimePaths, _ supervisedChild) {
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

func (s *serverSupervisor) validatePaths(paths RuntimePaths) error {
	if strings.TrimSpace(paths.DataDir) == "" {
		return errors.New("服务端数据目录未配置")
	}
	if err := CheckNotReparsePoint(paths.DataDir); err != nil {
		return err
	}
	if err := CheckNotReparsePoint(paths.ConfigDir); err != nil {
		return err
	}
	if err := CheckNotReparsePoint(paths.LogDir); err != nil {
		return err
	}
	ovpnCfg := paths.ServerOVPN()
	if !isRegularNonReparseFile(ovpnCfg) {
		return fmt.Errorf("未找到有效的服务端配置文件 server.ovpn：%s", ovpnCfg)
	}
	if !isRegularNonReparseFile(paths.OpenVPNExe) {
		return fmt.Errorf("未找到有效的 OpenVPN 核心引擎可执行文件：%s", paths.OpenVPNExe)
	}
	// Defense-in-depth: validate server.ovpn directive policy, bind auth-user-pass-verify
	// executable to the trusted server binary, and verify NTFS ownership/DACL on elevated machine-level
	// paths (including DataDir, ConfigDir, server.ovpn, OpenVPNExe, bound authExe, and users.csv)
	// before LocalSystem executes openvpn.exe.
	boundAuthExe, err := validateDaemonServerOVPN(paths)
	if err != nil {
		return err
	}
	if effectiveWindowsTrustIsAdmin() && !paths.UnderUserProfile {
		verifyTargets := []string{paths.DataDir, paths.ConfigDir, ovpnCfg, paths.OpenVPNExe}
		if boundAuthExe != "" {
			verifyTargets = append(verifyTargets, boundAuthExe)
		}
		if usersCSV := paths.UsersCSV(); usersCSV != "" {
			if _, stErr := os.Lstat(usersCSV); stErr == nil {
				verifyTargets = append(verifyTargets, usersCSV)
			} else if !errors.Is(stErr, os.ErrNotExist) {
				return stErr
			}
		}
		for _, p := range verifyTargets {
			if err := effectiveVerifyAdminOwnedWindows(p); err != nil {
				return err
			}
			if err := effectiveVerifyWindowsPathNoNonAdminWriteACE(p); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *serverSupervisor) stopChild(paths RuntimePaths, child supervisedChild, exitCh <-chan windowsChildExit) {
	if child == nil {
		return
	}
	if s.gracefulStop != nil {
		s.gracefulStop(paths, child)
	}
	grace := s.stopGraceTimeout
	if grace <= 0 {
		grace = 4 * time.Second
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-exitCh:
		_ = child.Close()
		return
	case <-timer.C:
	}

	_ = child.Kill()
	_ = child.Close()
	killTimer := time.NewTimer(3 * time.Second)
	defer killTimer.Stop()
	select {
	case <-exitCh:
	case <-killTimer.C:
	}
}

func (s *serverSupervisor) nextBackoff(attempt int) time.Duration {
	backoffs := s.restartBackoffs
	if len(backoffs) == 0 {
		backoffs = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}
	}
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= len(backoffs) {
		attempt = len(backoffs) - 1
	}
	d := backoffs[attempt]
	if d <= 0 {
		d = 2 * time.Second
	}
	return d
}

// Execute implements golang.org/x/sys/windows/svc.Handler.
// It fails closed without reporting svc.Running if initial startup fails (missing config, adapter error, or immediate child exit).
// Once healthy and running, it self-heals unexpected openvpn.exe exits via exponential backoff, adapter re-verification, and log rotation.
func (s *serverSupervisor) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	var startCheckPoint uint32 = 1
	changes <- svc.Status{State: svc.StartPending, CheckPoint: startCheckPoint, WaitHint: 30000}

	type preStartOutcome struct {
		paths            RuntimePaths
		logDiag          func(string)
		flushPendingDiag func()
		rotWarn          rateLimitedLogger
		caWarn           rateLimitedLogger
		startupRenewRes  AutoRenewResult
		errCode          uint32
		failed           bool
	}
	prepCh := make(chan preStartOutcome, 1)
	go func() {
		paths := s.resolvePaths()
		var pendingDiag []string
		writeDiagLine := func(line string) bool {
			if s.tryWriteDiag != nil {
				return s.tryWriteDiag(paths, line)
			}
			return tryAppendServiceDiagnosticLine(paths.ServerLog(), line)
		}
		flushPendingDiag := func() {
			if s.logDiag != nil || len(pendingDiag) == 0 {
				return
			}
			for i, line := range pendingDiag {
				if !writeDiagLine(line) {
					pendingDiag = append([]string(nil), pendingDiag[i:]...)
					return
				}
			}
			pendingDiag = nil
		}
		logDiag := func(msg string) {
			if strings.TrimSpace(msg) == "" {
				return
			}
			if s.logDiag != nil {
				s.logDiag(paths, msg)
				return
			}
			line := formatServiceDiagnosticLine(s.nowTime(), msg)
			if len(pendingDiag) > 0 {
				flushPendingDiag()
			}
			if len(pendingDiag) == 0 && writeDiagLine(line) {
				return
			}
			if len(pendingDiag) >= maxPendingDiagLines {
				copy(pendingDiag, pendingDiag[1:])
				pendingDiag[len(pendingDiag)-1] = line
			} else {
				pendingDiag = append(pendingDiag, line)
			}
		}
		rotWarn := rateLimitedLogger{interval: time.Hour}
		caWarn := rateLimitedLogger{interval: 24 * time.Hour}

		if err := s.validatePaths(paths); err != nil {
			logDiag("启动前校验失败：" + err.Error())
			prepCh <- preStartOutcome{paths: paths, logDiag: logDiag, errCode: uint32(windows.ERROR_FILE_NOT_FOUND), failed: true}
			return
		}
		s.runSweepTmp(paths, 0)
		s.runRotateLog(paths, false, &rotWarn, logDiag)
		startupRenewRes, rerr := s.runAutoRenew(paths, &caWarn, logDiag)
		if rerr != nil {
			logDiag("启动前巡检服务端证书自动续签失败：" + rerr.Error())
		} else if startupRenewRes.Renewed {
			logDiag(startupRenewRes.Detail)
		}
		if s.ensureAdapter != nil {
			if err := s.ensureAdapter(paths); err != nil {
				logDiag("准备服务端虚拟网卡失败：" + err.Error())
				prepCh <- preStartOutcome{paths: paths, logDiag: logDiag, errCode: uint32(windows.ERROR_GEN_FAILURE), failed: true}
				return
			}
		}
		prepCh <- preStartOutcome{
			paths:            paths,
			logDiag:          logDiag,
			flushPendingDiag: flushPendingDiag,
			rotWarn:          rotWarn,
			caWarn:           caWarn,
			startupRenewRes:  startupRenewRes,
		}
	}()

	// Emit SCM StartPending heartbeats while pre-start validation, cert auto-renew, and adapter
	// checks execute so slow host preparations never hit Windows SCM Error 1053.
	var prep preStartOutcome
	prepTicker := time.NewTicker(2 * time.Second)
waitPrep:
	for {
		select {
		case prep = <-prepCh:
			prepTicker.Stop()
			break waitPrep
		case <-prepTicker.C:
			startCheckPoint++
			changes <- svc.Status{State: svc.StartPending, CheckPoint: startCheckPoint, WaitHint: 30000}
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				prepTicker.Stop()
				changes <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				changes <- svc.Status{State: svc.Stopped}
				return false, 0
			}
		}
	}
	if prep.failed {
		changes <- svc.Status{State: svc.Stopped}
		return false, prep.errCode
	}
	paths := prep.paths
	logDiag := prep.logDiag
	flushPendingDiag := prep.flushPendingDiag
	rotWarn := prep.rotWarn
	caWarn := prep.caWarn
	startupRenewRes := prep.startupRenewRes
	var lastRotateFailAt time.Time

	probeTimeout := s.startupProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = defaultWindowsStartupProbeTimeoutForMode(DetectWindowsDriverMode())
	}
	pollInterval := s.startupPollInterval
	if pollInterval <= 0 {
		pollInterval = 150 * time.Millisecond
	}

	startAndGate := func(timeout time.Duration, sendStartPendingHeartbeat bool) (supervisedChild, chan windowsChildExit, bool, uint32, error) {
		c, err := s.startChild(paths)
		if err != nil {
			return nil, nil, false, uint32(windows.ERROR_GEN_FAILURE), fmt.Errorf("拉起 openvpn.exe 失败：%w", err)
		}
		exCh := watchWindowsChild(c)
		dl := time.NewTimer(timeout)
		tk := time.NewTicker(pollInterval)
		defer dl.Stop()
		defer tk.Stop()
		var hbCh <-chan time.Time
		if sendStartPendingHeartbeat {
			hb := time.NewTicker(2 * time.Second)
			defer hb.Stop()
			hbCh = hb.C
		}
		for {
			select {
			case ev := <-exCh:
				_ = c.Close()
				detail := fmt.Sprintf("openvpn.exe 启动阶段异常退出：%v", ev.err)
				if early := c.EarlyOutput(); early != "" {
					detail += " | 输出：" + early
				}
				return nil, nil, false, exitCodeFromChildErr(ev.err), errors.New(detail)

			case req := <-r:
				switch req.Cmd {
				case svc.Interrogate:
					changes <- req.CurrentStatus
				case svc.Stop, svc.Shutdown:
					changes <- svc.Status{State: svc.StopPending, WaitHint: 10000}
					s.stopChild(paths, c, exCh)
					changes <- svc.Status{State: svc.Stopped}
					return nil, nil, true, 0, nil
				}

			case <-hbCh:
				startCheckPoint++
				select {
				case changes <- svc.Status{State: svc.StartPending, CheckPoint: startCheckPoint, WaitHint: 30000}:
				default:
				}

			case <-tk.C:
				if s.probeReadyForChild(paths, c) {
					return c, exCh, false, 0, nil
				}

			case <-dl.C:
				if s.probeReadyForChild(paths, c) {
					return c, exCh, false, 0, nil
				}
				detail := fmt.Sprintf("openvpn.exe 启动超时（%s），未完成管理口或业务端口监听就绪", timeout)
				if early := c.EarlyOutput(); early != "" {
					detail += " | 输出：" + early
				}
				s.stopChild(paths, c, exCh)
				return nil, nil, false, uint32(windows.ERROR_TIMEOUT), errors.New(detail)
			}
		}
	}

	child, exitCh, stopNow, exitCode, startErr := startAndGate(probeTimeout, true)
	if stopNow {
		return false, 0
	}
	if startErr != nil {
		logDiag(startErr.Error())
		if startupRenewRes.Renewed && startupRenewRes.BackupDir != "" {
			if rbErr := s.doRollbackCert(paths, startupRenewRes.BackupDir); rbErr != nil {
				logDiag("启动前续签证书后回滚旧证书失败：" + rbErr.Error())
			} else {
				logDiag("启动前证书自动续签后 openvpn.exe 启动失败，已自动回滚至旧证书并重试启动。")
				child, exitCh, stopNow, exitCode, startErr = startAndGate(probeTimeout, true)
				if stopNow {
					return false, 0
				}
				if startErr != nil {
					logDiag(startErr.Error())
				}
			}
		}
		if startErr != nil {
			changes <- svc.Status{State: svc.Stopped}
			return false, exitCode
		}
	}

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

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

	stableWindow := s.stableResetWindow
	if stableWindow <= 0 {
		stableWindow = 60 * time.Second
	}

	startedAt := time.Now()
	backoffAttempt := 0

	for {
		select {
		case <-rotateTicker.C:
			s.runSweepTmp(paths, 2*time.Minute)
			maxBytes := s.maxLogBytes
			if maxBytes <= 0 {
				maxBytes = DefaultMaxLogFileBytes
			}
			nowTs := s.nowTime()
			cooldownOK := lastRotateFailAt.IsZero() || nowTs.Sub(lastRotateFailAt) >= time.Hour
			if shouldRot, emergency := shouldRotateWindowsLiveLog(paths.ServerLog(), maxBytes, nowTs); shouldRot && cooldownOK {
				reason := "维护窗达到轮转阈值"
				if emergency {
					reason = "达到紧急容量上限"
				}
				s.stopChild(paths, child, exitCh)
				child = nil
				flushPendingDiag()
				if rotErr := s.runRotateLog(paths, false, &rotWarn, logDiag); rotErr != nil {
					lastRotateFailAt = nowTs
				} else {
					lastRotateFailAt = time.Time{}
					logDiag("已完成服务端日志轮转（" + reason + "），正在重新启动 openvpn.exe。")
				}
				var (
					nextChild  supervisedChild
					nextExitCh chan windowsChildExit
					restartErr error
					rotStop    bool
				)
				if s.ensureAdapter != nil {
					restartErr = s.ensureAdapter(paths)
				}
				if restartErr == nil {
					nextChild, nextExitCh, rotStop, _, restartErr = startAndGate(probeTimeout, false)
					if rotStop {
						return false, 0
					}
				}
				if restartErr != nil {
					logDiag("服务端日志轮转后重启 openvpn.exe 失败，转入自愈重试：" + restartErr.Error())
					failedCh := make(chan windowsChildExit, 1)
					failedCh <- windowsChildExit{child: nil, err: restartErr}
					exitCh = failedCh
				} else {
					child = nextChild
					exitCh = nextExitCh
					startedAt = time.Now()
					backoffAttempt = 0
				}
			}

		case <-certTicker.C:
			nextPaths := s.resolvePaths()
			if verr := s.validatePaths(nextPaths); verr != nil {
				logDiag("定时巡检路径安全校验未通过，已跳过本次证书巡检与重载：" + verr.Error())
				continue
			}
			paths = nextPaths
			renewRes, rerr := s.runAutoRenew(paths, &caWarn, logDiag)
			if rerr != nil {
				logDiag("定时巡检服务端证书自动续签失败：" + rerr.Error())
			} else if renewRes.Renewed {
				s.stopChild(paths, child, exitCh)
				child = nil
				flushPendingDiag()
				logDiag(renewRes.Detail + "，正在平滑重载 openvpn.exe 以启用新证书。")
				_ = s.runRotateLog(paths, false, &rotWarn, logDiag)

				reloadTimeout := probeTimeout
				var (
					nextChild  supervisedChild
					nextExitCh chan windowsChildExit
					reloadErr  error
					reloadStop bool
				)
				if s.ensureAdapter != nil {
					reloadErr = s.ensureAdapter(paths)
				}
				if reloadErr == nil {
					nextChild, nextExitCh, reloadStop, _, reloadErr = startAndGate(reloadTimeout, false)
					if reloadStop {
						return false, 0
					}
				}
				if reloadErr != nil {
					recovered := false
					if renewRes.BackupDir != "" {
						if rbErr := s.doRollbackCert(paths, renewRes.BackupDir); rbErr != nil {
							logDiag("证书自动续签后重载 openvpn.exe 失败且回滚旧证书失败：" + rbErr.Error() + "（原错误：" + reloadErr.Error() + "）")
						} else {
							logDiag("证书自动续签后重载 openvpn.exe 失败（" + reloadErr.Error() + "），已自动回滚至旧证书并重新拉起 openvpn.exe。")
							rbChild, rbExitCh, rbStop, _, rbStartErr := startAndGate(reloadTimeout, false)
							if rbStop {
								return false, 0
							}
							if rbStartErr == nil {
								child = rbChild
								exitCh = rbExitCh
								startedAt = time.Now()
								backoffAttempt = 0
								recovered = true
								logDiag("已使用回滚后的旧证书恢复 openvpn.exe 守护运行。")
							} else {
								reloadErr = rbStartErr
							}
						}
					}
					if !recovered {
						logDiag("证书自动续签后重载 openvpn.exe 失败，转入自愈重试：" + reloadErr.Error())
						failedCh := make(chan windowsChildExit, 1)
						failedCh <- windowsChildExit{child: nil, err: reloadErr}
						exitCh = failedCh
					}
				} else {
					child = nextChild
					startedAt = time.Now()
					backoffAttempt = 0
					exitCh = nextExitCh
					logDiag("openvpn.exe 已完成证书热重载并继续守护运行。")
				}
			}

		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				s.stopChild(paths, child, exitCh)
				flushPendingDiag()
				changes <- svc.Status{State: svc.Stopped}
				return false, 0
			}

		case ev := <-exitCh:
			var early string
			if ev.child != nil {
				_ = ev.child.Close()
				early = ev.child.EarlyOutput()
			}
			child = nil
			flushPendingDiag()
			if time.Since(startedAt) >= stableWindow {
				backoffAttempt = 0
			}
			detail := fmt.Sprintf("openvpn.exe 运行期间意外退出（%v）", ev.err)
			if early != "" {
				detail += " | 输出：" + early
			}

			// Self-healing respawn loop: back off, rotate logs, re-verify adapter and paths, and relaunch openvpn.exe
			// while still honoring SCM Stop/Shutdown immediately.
			for {
				waitDur := s.nextBackoff(backoffAttempt)
				backoffAttempt++
				s.runRotateLog(paths, false, &rotWarn, logDiag)
				logDiag(fmt.Sprintf("%s，将于 %s 后重检虚拟网卡并自动拉起。", detail, waitDur))

				backoffTimer := time.NewTimer(waitDur)
				stopRequested := false
				waiting := true
				for waiting {
					select {
					case c := <-r:
						switch c.Cmd {
						case svc.Interrogate:
							changes <- c.CurrentStatus
						case svc.Stop, svc.Shutdown:
							stopRequested = true
							waiting = false
						}
					case <-backoffTimer.C:
						waiting = false
					}
				}
				backoffTimer.Stop()
				if stopRequested {
					changes <- svc.Status{State: svc.StopPending, WaitHint: 10000}
					changes <- svc.Status{State: svc.Stopped}
					return false, 0
				}

				paths = s.resolvePaths()
				s.runRotateLog(paths, false, &rotWarn, logDiag)
				if err := s.validatePaths(paths); err != nil {
					detail = "自愈重检配置路径失败：" + err.Error()
					continue
				}
				renewRes, rerr := s.runAutoRenew(paths, &caWarn, logDiag)
				if rerr != nil {
					logDiag("自愈重检服务端证书自动续签失败：" + rerr.Error())
				} else if renewRes.Renewed {
					logDiag(renewRes.Detail)
				}
				if s.ensureAdapter != nil {
					if err := s.ensureAdapter(paths); err != nil {
						detail = "自愈重检虚拟网卡失败：" + err.Error()
						continue
					}
				}
				// Route self-healing respawn through the same readiness gate as startup so a
				// child that fails to bind management/VPN ports is never reported as recovered.
				nextChild, nextExitCh, respawnStop, _, err := startAndGate(probeTimeout, false)
				if respawnStop {
					return false, 0
				}
				if err != nil {
					if renewRes.Renewed && renewRes.BackupDir != "" {
						if rbErr := s.doRollbackCert(paths, renewRes.BackupDir); rbErr != nil {
							logDiag("自愈重启失败后回滚新续签证书失败：" + rbErr.Error())
						} else {
							logDiag("自愈重启在证书自动续签后未就绪，已自动回滚至旧证书。")
						}
					}
					detail = "自愈重启 openvpn.exe 失败：" + err.Error()
					continue
				}
				child = nextChild
				startedAt = time.Now()
				exitCh = nextExitCh
				logDiag("openvpn.exe 自愈重启并完成就绪校验，继续守护隧道运行。")
				break
			}
		}
	}
}

// RunWindowsServerService enters the Windows SCM service dispatcher for EnterpriseVPN-Server.
func RunWindowsServerService(dataDir, openvpnDir string) error {
	inService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("检测 Windows 服务上下文失败：%w", err)
	}
	if !inService {
		return fmt.Errorf("service run 仅由 Windows 服务控制管理器（SCM）调用；请使用 `%s service start` 启动 %s 服务。", version.ServerBinaryName, version.ServiceName)
	}
	return svc.Run(version.ServiceName, newDefaultServerSupervisor(dataDir, openvpnDir))
}

// RunServerService dispatches the platform-managed server daemon supervisor.
func RunServerService(dataDir, openvpnDir string) error {
	return RunWindowsServerService(dataDir, openvpnDir)
}
