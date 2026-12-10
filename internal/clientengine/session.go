package clientengine

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"ovpn-manager/internal/domain"
)

type TunnelStage string

const (
	StageDisconnected   TunnelStage = "disconnected"
	StagePreparing      TunnelStage = "preparing"
	StageTLSHandshake   TunnelStage = "tls_handshake"
	StageAuthenticating TunnelStage = "authenticating"
	StageAssigningIP    TunnelStage = "assigning_ip"
	StageConnected      TunnelStage = "connected"
	StageReconnecting   TunnelStage = "reconnecting"
	StageDisconnecting  TunnelStage = "disconnecting"
	StageFailed         TunnelStage = "failed"
)

const (
	ErrCodeNone              = ""
	ErrCodeElevationRequired = "ELEVATION_REQUIRED"
	ErrCodeAuthFailed        = "AUTH_FAILED"
	ErrCodeSessionReplaced   = "SESSION_REPLACED"
	ErrCodeAdminKick         = "ADMIN_KICK"
	ErrCodeTunnelBusy        = "TUNNEL_BUSY"
	ErrCodeSessionExpired    = "SESSION_EXPIRED"
	ErrCodeTimeout           = "TIMEOUT"
	ErrCodeDriverError       = "DRIVER_ERROR"
	ErrCodeDNSResolve        = "DNS_RESOLVE"
	ErrCodeCertVerify        = "CERT_VERIFY"
	ErrCodeConnRefused       = "CONN_REFUSED"
	ErrCodeUnbound           = "PROFILE_UNBOUND"
	ErrCodeEngineError       = "ENGINE_ERROR"
)

const (
	maxLogEntries                   = 500
	defaultDialTimeout              = 12 * time.Second
	defaultHandshakeTimeout         = 35 * time.Second
	defaultReconnectWatchdogTimeout = 45 * time.Second
	defaultGracefulStopTimeout      = 4 * time.Second
	defaultMgmtCmdTimeout           = 10 * time.Second
	defaultStableConnDuration       = 30 * time.Second
	defaultRuntimeCacheTTL          = 5 * time.Second
	defaultAutostartInitialRetries  = 4
	maxAuthInterleavedLines         = 64
)

var defaultReconnectBackoffs = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	5 * time.Second,
	10 * time.Second,
	30 * time.Second,
}

var (
	errMgmtPortNotListening = errors.New("本地管理端口尚未就绪")
	errMgmtPeerNotFound     = errors.New("未找到本地管理通道对端连接")
	errMgmtPortHijacked     = errors.New("本地管理端口归属校验失败，已拒绝传输凭据")

	cleanupStaleTunnelDNSFn  = CleanupStaleTunnelDNS
	applyPlatformTunnelDNSFn = applyPlatformTunnelDNS
	clearPlatformTunnelDNSFn = clearPlatformTunnelDNS
	processArgsFn            = func() []string { return os.Args }
)

func StageLabel(stage TunnelStage) string {
	switch stage {
	case StageDisconnected:
		return "未连接"
	case StagePreparing:
		return "正在准备内核网卡"
	case StageTLSHandshake:
		return "正在建立 TLS 1.3 握手"
	case StageAuthenticating:
		return "正在验证身份"
	case StageAssigningIP:
		return "正在下发虚拟地址"
	case StageConnected:
		return "已连接"
	case StageReconnecting:
		return "正在自动重连"
	case StageDisconnecting:
		return "正在断开"
	case StageFailed:
		return "连接失败"
	default:
		return string(stage)
	}
}

type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

type SessionSnapshot struct {
	Stage            TunnelStage `json:"stage"`
	StageText        string      `json:"stage_text"`
	Active           bool        `json:"active"`
	Connected        bool        `json:"connected"`
	ReconnectAttempt int         `json:"reconnect_attempt,omitempty"`
	Username         string      `json:"username,omitempty"`
	GatewayHost      string      `json:"gateway_host,omitempty"`
	GatewayPort      int         `json:"gateway_port,omitempty"`
	Proto            string      `json:"proto,omitempty"`
	VirtualIP        string      `json:"virtual_ip,omitempty"`
	RemoteIP         string      `json:"remote_ip,omitempty"`
	PushedRoutes     []string    `json:"pushed_routes,omitempty"`
	PushedDNS        []string    `json:"pushed_dns,omitempty"`
	PushedDNSDomain  string      `json:"pushed_dns_domain,omitempty"`
	DNSWarning       string      `json:"dns_warning,omitempty"`
	RedirectGateway  bool        `json:"redirect_gateway,omitempty"`
	ConnectedAtUnix  int64       `json:"connected_at_unix,omitempty"`
	DurationSeconds  int64       `json:"duration_seconds"`
	BytesRx          int64       `json:"bytes_rx"`
	BytesTx          int64       `json:"bytes_tx"`
	RateRxBps        int64       `json:"rate_rx_bps"`
	RateTxBps        int64       `json:"rate_tx_bps"`
	LastError        string      `json:"last_error,omitempty"`
	ErrorCode        string      `json:"error_code,omitempty"`
	Logs             []LogEntry  `json:"logs"`
}

// SessionStageSnapshot is a lightweight allocation-free snapshot for daemon loops
// that only inspect tunnel stage and terminal error state without cloning log slices.
type SessionStageSnapshot struct {
	Stage           TunnelStage
	StageText       string
	VirtualIP       string
	LastError       string
	ErrorCode       string
	ConnectedAtUnix int64
}

type ConnectRequest struct {
	Profile     domain.ClientOverlayProfile
	Username    string
	Password    string
	Mode        string
	ServiceName string
	ProfileHash string
	AutoStart   bool
}

type EngineOptions struct {
	Runtime                  RuntimeBackend
	TempBaseDir              string
	DialTimeout              time.Duration
	HandshakeTimeout         time.Duration
	ReconnectWatchdogTimeout time.Duration
	GracefulStopTimeout      time.Duration
	ReconnectBackoffs        []time.Duration
	StableConnDuration       time.Duration
	RuntimeCacheTTL          time.Duration
	AutostartInitialRetries  int
	OnChange                 func(SessionSnapshot)

	// Optional overrides used only in tests; nil uses the platform OS TCP table verifier.
	VerifyListenerPIDFn   func(port int, expectedPID int) error
	VerifyPeerPIDFn       func(mgmtPort int, clientLocalPort int, expectedPID int) error
	VerifyClientPeerPIDFn func(listenPort int, peerPort int, expectedPID int) error
}

type SessionEngine struct {
	runtime                  RuntimeBackend
	tempBaseDir              string
	dialTimeout              time.Duration
	handshakeTimeout         time.Duration
	reconnectWatchdogTimeout time.Duration
	gracefulStopTimeout      time.Duration
	reconnectBackoffs        []time.Duration
	stableConnDuration       time.Duration
	autostartInitialRetries  int
	onChange                 func(SessionSnapshot)
	onWake                   func()
	verifyListenerPIDFn      func(port int, expectedPID int) error
	verifyPeerPIDFn          func(mgmtPort int, clientLocalPort int, expectedPID int) error
	verifyClientPeerPIDFn    func(listenPort int, peerPort int, expectedPID int) error

	runtimeCacheMu    sync.Mutex
	runtimeCacheTTL   time.Duration
	runtimeCacheValue RuntimeStatus
	runtimeCacheAt    time.Time
	runtimeCacheValid bool
	runtimeCacheGen   uint64
	nowFn             func() time.Time

	mu               sync.Mutex
	stage            TunnelStage
	reconnectAttempt int
	username         string
	gatewayHost      string
	gatewayPort      int
	proto            string
	virtualIP        string
	remoteIP         string
	pushedRoutes     []string
	pushedDNS        []string
	pushedDNSDomain  string
	dnsWarning       string
	redirectGateway  bool
	connectedAt      time.Time
	bytesRx          int64
	bytesTx          int64
	rateRxBps        int64
	rateTxBps        int64
	lastSampleAt     time.Time
	lastSampleRx     int64
	lastSampleTx     int64
	lastError        string
	errorCode        string
	logs             []LogEntry
	activeCancel     context.CancelFunc
	activeDone       chan struct{}
	activeMgmt       *mgmtConn
	disconnectReq    bool
	runSeq           uint64
}

func NewSessionEngine(opts EngineOptions) *SessionEngine {
	rt := opts.Runtime
	if rt == nil {
		rt = NewDefaultRuntime()
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	handshakeTimeout := opts.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultHandshakeTimeout
	}
	reconnectWatchdogTimeout := opts.ReconnectWatchdogTimeout
	if reconnectWatchdogTimeout <= 0 {
		reconnectWatchdogTimeout = defaultReconnectWatchdogTimeout
	}
	gracefulTimeout := opts.GracefulStopTimeout
	if gracefulTimeout <= 0 {
		gracefulTimeout = defaultGracefulStopTimeout
	}
	runtimeCacheTTL := opts.RuntimeCacheTTL
	if runtimeCacheTTL <= 0 {
		runtimeCacheTTL = defaultRuntimeCacheTTL
	}
	autostartRetries := opts.AutostartInitialRetries
	if autostartRetries <= 0 {
		autostartRetries = defaultAutostartInitialRetries
	}
	backoffs := make([]time.Duration, 0, len(opts.ReconnectBackoffs))
	for _, d := range opts.ReconnectBackoffs {
		if d > 0 {
			backoffs = append(backoffs, d)
		}
	}
	if len(backoffs) == 0 {
		backoffs = append([]time.Duration(nil), defaultReconnectBackoffs...)
	}
	stableDur := opts.StableConnDuration
	if stableDur <= 0 {
		stableDur = defaultStableConnDuration
	}
	verifyListener := opts.VerifyListenerPIDFn
	if verifyListener == nil {
		verifyListener = verifyMgmtPortListenerPID
	}
	verifyPeer := opts.VerifyPeerPIDFn
	if verifyPeer == nil {
		verifyPeer = verifyMgmtConnectionPeerPID
	}
	verifyClientPeer := opts.VerifyClientPeerPIDFn
	if verifyClientPeer == nil {
		verifyClientPeer = verifyMgmtClientPeerPID
	}
	CleanupStaleSessionDirs(opts.TempBaseDir)
	if busy, _ := ProbeTunnelLock(opts.TempBaseDir); !busy {
		cleanupStaleTunnelDNSFn()
	}

	return &SessionEngine{
		runtime:                  rt,
		tempBaseDir:              opts.TempBaseDir,
		dialTimeout:              dialTimeout,
		handshakeTimeout:         handshakeTimeout,
		reconnectWatchdogTimeout: reconnectWatchdogTimeout,
		gracefulStopTimeout:      gracefulTimeout,
		reconnectBackoffs:        backoffs,
		stableConnDuration:       stableDur,
		autostartInitialRetries:  autostartRetries,
		runtimeCacheTTL:          runtimeCacheTTL,
		nowFn:                    time.Now,
		onChange:                 opts.OnChange,
		verifyListenerPIDFn:      verifyListener,
		verifyPeerPIDFn:          verifyPeer,
		verifyClientPeerPIDFn:    verifyClientPeer,
		stage:                    StageDisconnected,
		logs:                     make([]LogEntry, 0, 64),
	}
}

func (e *SessionEngine) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

func (e *SessionEngine) SetOnChange(fn func(SessionSnapshot)) {
	e.mu.Lock()
	e.onChange = fn
	e.mu.Unlock()
}

// SetOnWake registers a lightweight stage-change wakeup callback that never clones
// the session log buffer, ideal for background service daemons.
func (e *SessionEngine) SetOnWake(fn func()) {
	e.mu.Lock()
	e.onWake = fn
	e.mu.Unlock()
}

// InvalidateRuntimeCache forces the next InspectRuntime call to re-probe the OS runtime.
func (e *SessionEngine) InvalidateRuntimeCache() {
	e.runtimeCacheMu.Lock()
	e.runtimeCacheValid = false
	e.runtimeCacheGen++
	e.runtimeCacheMu.Unlock()
}

func (e *SessionEngine) InspectRuntime() RuntimeStatus {
	if e.runtime == nil {
		return RuntimeStatus{}
	}
	now := e.now()
	e.runtimeCacheMu.Lock()
	if e.runtimeCacheValid && now.Sub(e.runtimeCacheAt) < e.runtimeCacheTTL {
		st := e.runtimeCacheValue
		e.runtimeCacheMu.Unlock()
		return st
	}
	gen := e.runtimeCacheGen
	e.runtimeCacheMu.Unlock()

	st := e.runtime.Inspect()

	if !st.Transient {
		e.runtimeCacheMu.Lock()
		if e.runtimeCacheGen == gen {
			e.runtimeCacheValue = st
			e.runtimeCacheAt = e.now()
			e.runtimeCacheValid = true
		}
		e.runtimeCacheMu.Unlock()
	}
	return st
}

func (e *SessionEngine) prepareRuntime(ctx context.Context, logf func(string)) (PreparedEngine, error) {
	prepared, err := e.runtime.Prepare(ctx, logf)
	e.InvalidateRuntimeCache()
	return prepared, err
}

func (e *SessionEngine) ElevateSelf(extraArgs []string) error {
	return e.runtime.ElevateSelf(extraArgs)
}

func (e *SessionEngine) IsTunnelActive() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return isActiveStage(e.stage)
}

// WaitDone returns a channel that is closed once the current (or most recent) session finishes.
// Callers waiting for terminal state can select on WaitDone() without risk of dropped events.
func (e *SessionEngine) WaitDone() <-chan struct{} {
	e.mu.Lock()
	done := e.activeDone
	e.mu.Unlock()
	if done != nil {
		return done
	}
	closed := make(chan struct{})
	close(closed)
	return closed
}

func isActiveStage(st TunnelStage) bool {
	switch st {
	case StagePreparing, StageTLSHandshake, StageAuthenticating, StageAssigningIP, StageConnected, StageReconnecting, StageDisconnecting:
		return true
	default:
		return false
	}
}

func (e *SessionEngine) reconnectDelay(attempt int) time.Duration {
	if len(e.reconnectBackoffs) == 0 {
		return time.Second
	}
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= len(e.reconnectBackoffs) {
		return e.reconnectBackoffs[len(e.reconnectBackoffs)-1]
	}
	return e.reconnectBackoffs[attempt]
}

func formatRetryDelay(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%d 毫秒", d.Milliseconds())
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%d 秒", int(d/time.Second))
	}
	return fmt.Sprintf("%.1f 秒", d.Seconds())
}

func (e *SessionEngine) Snapshot() SessionSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.snapshotLocked()
}

func (e *SessionEngine) StageSnapshot() SessionStageSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	var connUnix int64
	if !e.connectedAt.IsZero() {
		connUnix = e.connectedAt.Unix()
	}
	return SessionStageSnapshot{
		Stage:           e.stage,
		StageText:       StageLabel(e.stage),
		VirtualIP:       e.virtualIP,
		LastError:       e.lastError,
		ErrorCode:       e.errorCode,
		ConnectedAtUnix: connUnix,
	}
}

func (e *SessionEngine) snapshotLocked() SessionSnapshot {
	var dur int64
	var connUnix int64
	if e.stage == StageConnected && !e.connectedAt.IsZero() {
		connUnix = e.connectedAt.Unix()
		d := int64(time.Since(e.connectedAt).Seconds())
		if d < 0 {
			d = 0
		}
		dur = d
	}
	logsCopy := make([]LogEntry, len(e.logs))
	copy(logsCopy, e.logs)
	routesCopy := append([]string(nil), e.pushedRoutes...)
	dnsCopy := append([]string(nil), e.pushedDNS...)
	return SessionSnapshot{
		Stage:            e.stage,
		StageText:        StageLabel(e.stage),
		Active:           isActiveStage(e.stage),
		Connected:        e.stage == StageConnected,
		ReconnectAttempt: e.reconnectAttempt,
		Username:         e.username,
		GatewayHost:      e.gatewayHost,
		GatewayPort:      e.gatewayPort,
		Proto:            e.proto,
		VirtualIP:        e.virtualIP,
		RemoteIP:         e.remoteIP,
		PushedRoutes:     routesCopy,
		PushedDNS:        dnsCopy,
		PushedDNSDomain:  e.pushedDNSDomain,
		DNSWarning:       e.dnsWarning,
		RedirectGateway:  e.redirectGateway,
		ConnectedAtUnix:  connUnix,
		DurationSeconds:  dur,
		BytesRx:          e.bytesRx,
		BytesTx:          e.bytesTx,
		RateRxBps:        e.rateRxBps,
		RateTxBps:        e.rateTxBps,
		LastError:        e.lastError,
		ErrorCode:        e.errorCode,
		Logs:             logsCopy,
	}
}

func (e *SessionEngine) notify() {
	e.notifyWithStage(true)
}

func (e *SessionEngine) notifyWithStage(stageRelevant bool) {
	e.mu.Lock()
	cb := e.onChange
	wake := e.onWake
	if cb == nil {
		e.mu.Unlock()
		if stageRelevant && wake != nil {
			wake()
		}
		return
	}
	snap := e.snapshotLocked()
	e.mu.Unlock()
	cb(snap)
	if stageRelevant && wake != nil {
		wake()
	}
}

func (e *SessionEngine) appendLog(level, msg string) {
	cleaned := strings.TrimSpace(msg)
	if cleaned == "" {
		return
	}
	e.mu.Lock()
	e.appendLogLocked(level, cleaned)
	e.mu.Unlock()
	e.notifyWithStage(false)
}

func (e *SessionEngine) appendLogLocked(level, msg string) {
	entry := LogEntry{
		Timestamp: time.Now().Format("15:04:05"),
		Level:     level,
		Message:   msg,
	}
	if len(e.logs) >= maxLogEntries {
		copy(e.logs, e.logs[1:])
		e.logs[len(e.logs)-1] = entry
		return
	}
	e.logs = append(e.logs, entry)
}

func (e *SessionEngine) ClearLogs() {
	e.mu.Lock()
	e.logs = e.logs[:0]
	e.mu.Unlock()
	e.notifyWithStage(false)
}

func validateSessionCredentials(username, password string) error {
	if strings.TrimSpace(username) == "" {
		return errors.New("请输入登录账号")
	}
	if password == "" {
		return errors.New("请输入登录密码")
	}
	if strings.ContainsAny(username, "\r\n\x00") || strings.ContainsAny(password, "\r\n\x00") {
		return errors.New("账号或密码包含非法控制字符")
	}
	return nil
}

// EscapeMgmtArg quotes and escapes a string for OpenVPN management commands.
func EscapeMgmtArg(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

func allocateLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("分配本地管理通道端口失败: %w", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	port := addr.Port
	_ = ln.Close()
	return port, nil
}

func randomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func hasAutostartArg(args []string) bool {
	for i := 1; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "--" {
			break
		}
		if arg == "--autostart" || arg == "-autostart" {
			return true
		}
	}
	return false
}

var (
	errPermanentConnectArg = errors.New("connect parameters invalid")
	reLogAuthTokenUser     = regexp.MustCompile(`(?i)(auth-token-user[ \t]+)([^,'"\s]+)`)
	reLogAuthTokenSpaced   = regexp.MustCompile(`(?i)(auth-token[ \t]+)([^,'"\s]+)`)
	reLogAuthTokenConcat   = regexp.MustCompile(`(?i)(auth-token)(SESS_ID_AT_[^,'"\s]+)`)
)

func redactAuthTokensInLog(s string) string {
	if !strings.Contains(strings.ToLower(s), "auth-token") {
		return s
	}
	out := reLogAuthTokenUser.ReplaceAllString(s, "${1}[REDACTED]")
	out = reLogAuthTokenSpaced.ReplaceAllString(out, "${1}[REDACTED]")
	out = reLogAuthTokenConcat.ReplaceAllString(out, "${1}[REDACTED]")
	return out
}

func errorCodeSeverity(code string) int {
	switch code {
	case ErrCodeSessionReplaced, ErrCodeAdminKick, ErrCodeAuthFailed:
		return 4
	case ErrCodeCertVerify, ErrCodeDriverError, ErrCodeElevationRequired, ErrCodeUnbound:
		return 3
	case ErrCodeDNSResolve, ErrCodeConnRefused:
		return 2
	case ErrCodeTimeout, ErrCodeEngineError, ErrCodeSessionExpired:
		return 1
	default:
		return 0
	}
}

func (e *SessionEngine) Connect(req ConnectRequest) error {
	defer e.InvalidateRuntimeCache()

	validatedProf, err := domain.ValidateClientOverlayProfile(req.Profile)
	if err != nil {
		return err
	}
	if validatedProf.ServerHost == "" {
		return fmt.Errorf("%w: 请先填写接入网关地址（IP 或域名）", errPermanentConnectArg)
	}
	req.Username = strings.TrimSpace(req.Username)
	if err := validateSessionCredentials(req.Username, req.Password); err != nil {
		return fmt.Errorf("%w: %v", errPermanentConnectArg, err)
	}
	ovpnConfig, err := domain.BuildClientOVPNFromOverlay(validatedProf)
	if err != nil {
		return err
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = TunnelModeDesktop
	}
	profHash := strings.TrimSpace(req.ProfileHash)
	if profHash == "" {
		profHash = ProfileHash(validatedProf)
	}
	holder := TunnelLockHolder{
		PID:         os.Getpid(),
		Mode:        mode,
		ProfileHash: profHash,
		ProfileName: validatedProf.ProfileName,
		ServiceName: strings.TrimSpace(req.ServiceName),
	}
	return e.startConfiguredSessionWithOptions(validatedProf, ovpnConfig, req.Username, req.Password, holder, req.AutoStart)
}

func acquireTunnelLockWithRetry(
	tempBaseDir string,
	holder TunnelLockHolder,
	acquireFn func(string, TunnelLockHolder) (*TunnelLock, error),
	sleepFn func(time.Duration),
) (*TunnelLock, error) {
	if acquireFn == nil {
		acquireFn = AcquireTunnelLock
	}
	if sleepFn == nil {
		sleepFn = time.Sleep
	}
	const (
		maxProbeConflictRetries = 3
		probeConflictRetryDelay = 40 * time.Millisecond
	)
	var lastErr error
	for attempt := 0; attempt <= maxProbeConflictRetries; attempt++ {
		lock, err := acquireFn(tempBaseDir, holder)
		if err == nil {
			return lock, nil
		}
		lastErr = err
		busyErr, isBusy := isTunnelBusyErr(err)
		if !isBusy || busyErr.Holder.PID != 0 {
			return nil, err
		}
		if attempt < maxProbeConflictRetries {
			sleepFn(probeConflictRetryDelay)
		}
	}
	return nil, lastErr
}

func (e *SessionEngine) startConfiguredSession(
	validatedProf domain.ClientOverlayProfile,
	ovpnConfig string,
	username string,
	password string,
	holder TunnelLockHolder,
) error {
	return e.startConfiguredSessionWithOptions(validatedProf, ovpnConfig, username, password, holder, false)
}

func (e *SessionEngine) startConfiguredSessionWithOptions(
	validatedProf domain.ClientOverlayProfile,
	ovpnConfig string,
	username string,
	password string,
	holder TunnelLockHolder,
	autoStart bool,
) error {
	e.mu.Lock()
	if isActiveStage(e.stage) {
		e.mu.Unlock()
		return errors.New("当前已有连接任务正在运行，请先断开")
	}
	e.mu.Unlock()

	tunnelLock, lockErr := acquireTunnelLockWithRetry(e.tempBaseDir, holder, nil, nil)
	if lockErr != nil {
		return lockErr
	}

	e.mu.Lock()
	if isActiveStage(e.stage) {
		e.mu.Unlock()
		tunnelLock.Release()
		return errors.New("当前已有连接任务正在运行，请先断开")
	}
	isFirstSession := e.runSeq == 0
	if !autoStart && isFirstSession && holder.Mode == TunnelModeDesktop && processArgsFn != nil && hasAutostartArg(processArgsFn()) {
		autoStart = true
	}
	e.runSeq++
	seq := e.runSeq
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	e.stage = StagePreparing
	e.reconnectAttempt = 0
	e.username = username
	e.gatewayHost = validatedProf.ServerHost
	e.gatewayPort = validatedProf.Port
	e.proto = strings.ToUpper(string(validatedProf.Proto))
	e.virtualIP = ""
	e.remoteIP = ""
	e.pushedRoutes = nil
	e.pushedDNS = nil
	e.pushedDNSDomain = ""
	e.dnsWarning = ""
	e.redirectGateway = false
	e.connectedAt = time.Time{}
	e.bytesRx = 0
	e.bytesTx = 0
	e.rateRxBps = 0
	e.rateTxBps = 0
	e.lastSampleAt = time.Time{}
	e.lastSampleRx = 0
	e.lastSampleTx = 0
	e.lastError = ""
	e.errorCode = ErrCodeNone
	e.disconnectReq = false
	e.activeCancel = cancel
	e.activeDone = done
	e.appendLogLocked("info", fmt.Sprintf("开始接入网关 %s:%d (%s)", validatedProf.ServerHost, validatedProf.Port, strings.ToUpper(string(validatedProf.Proto))))
	e.mu.Unlock()

	e.notify()
	go e.runSession(ctx, seq, validatedProf, holder.ProfileHash, holder.Mode, autoStart, ovpnConfig, username, password, done, tunnelLock)
	return nil
}

func (e *SessionEngine) Disconnect() {
	defer e.InvalidateRuntimeCache()

	e.mu.Lock()
	if !isActiveStage(e.stage) {
		e.mu.Unlock()
		return
	}
	e.disconnectReq = true
	e.stage = StageDisconnecting
	mgmt := e.activeMgmt
	cancel := e.activeCancel
	done := e.activeDone
	e.appendLogLocked("info", "正在发送断开指令并回收虚拟网卡资源...")
	e.mu.Unlock()
	e.notify()

	if mgmt != nil {
		_ = mgmt.SendLine("signal SIGTERM")
	}
	if cancel != nil {
		cancel()
	}
	if done != nil {
		stopTimer := time.NewTimer(e.gracefulStopTimeout + 4*time.Second)
		select {
		case <-done:
		case <-stopTimer.C:
		}
		stopTimer.Stop()
	}
}

func (e *SessionEngine) Shutdown() {
	e.Disconnect()
}

func (e *SessionEngine) failSession(seq uint64, code, msg string) {
	e.mu.Lock()
	if e.runSeq != seq {
		e.mu.Unlock()
		return
	}
	if e.disconnectReq {
		e.stage = StageDisconnected
		e.lastError = ""
		e.errorCode = ErrCodeNone
		e.appendLogLocked("info", "安全隧道已断开")
	} else {
		e.stage = StageFailed
		e.errorCode = code
		e.lastError = msg
		e.appendLogLocked("error", msg)
	}
	e.virtualIP = ""
	e.pushedRoutes = nil
	e.pushedDNS = nil
	e.pushedDNSDomain = ""
	e.dnsWarning = ""
	e.redirectGateway = false
	e.connectedAt = time.Time{}
	e.reconnectAttempt = 0
	e.bytesRx = 0
	e.bytesTx = 0
	e.lastSampleAt = time.Time{}
	e.lastSampleRx = 0
	e.lastSampleTx = 0
	e.rateRxBps = 0
	e.rateTxBps = 0
	e.activeCancel = nil
	e.activeMgmt = nil
	e.mu.Unlock()
	e.InvalidateRuntimeCache()
	e.notify()
}

func (e *SessionEngine) finishDisconnected(seq uint64) {
	e.mu.Lock()
	if e.runSeq != seq {
		e.mu.Unlock()
		return
	}
	if e.stage != StageFailed {
		e.stage = StageDisconnected
		e.lastError = ""
		e.errorCode = ErrCodeNone
		e.appendLogLocked("info", "安全隧道已断开")
	}
	e.virtualIP = ""
	e.pushedRoutes = nil
	e.pushedDNS = nil
	e.pushedDNSDomain = ""
	e.dnsWarning = ""
	e.redirectGateway = false
	e.connectedAt = time.Time{}
	e.reconnectAttempt = 0
	e.bytesRx = 0
	e.bytesTx = 0
	e.lastSampleAt = time.Time{}
	e.lastSampleRx = 0
	e.lastSampleTx = 0
	e.rateRxBps = 0
	e.rateTxBps = 0
	e.activeCancel = nil
	e.activeMgmt = nil
	e.mu.Unlock()
	e.InvalidateRuntimeCache()
	e.notify()
}

type procExitState struct {
	exited chan struct{}
	mu     sync.Mutex
	err    error
}

func newProcExitState(proc ManagedProcess) *procExitState {
	st := &procExitState{exited: make(chan struct{})}
	go func() {
		err := proc.Wait()
		st.mu.Lock()
		st.err = err
		st.mu.Unlock()
		close(st.exited)
	}()
	return st
}

func (s *procExitState) waitErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

type mgmtCmdKind int

const (
	cmdExpectSuccess mgmtCmdKind = iota
	cmdExpectEnd
	cmdExpectUsernameAck
	cmdExpectPasswordAck
)

type mgmtCommand struct {
	line     string
	kind     mgmtCmdKind
	desc     string
	failCode string
	failMsg  string
	onOK     func() error
}

func isHistoricalLogLine(s string) bool {
	parts := strings.SplitN(s, ",", 3)
	if len(parts) < 3 || parts[0] == "" {
		return false
	}
	for i := 0; i < len(parts[0]); i++ {
		if parts[0][i] < '0' || parts[0][i] > '9' {
			return false
		}
	}
	return true
}

type attemptOutcome int

const (
	outcomeDisconnected attemptOutcome = iota
	outcomeRetry
	outcomeFatal
)

type attemptResult struct {
	outcome        attemptOutcome
	code           string
	msg            string
	wasConnected   bool
	stableConn     bool
	immediateRetry bool
	needReprepare  bool
}

type lineAction int

const (
	actionContinue lineAction = iota
	actionRetry
	actionFatal
)

func isNonRetryableError(code string) bool {
	switch code {
	case ErrCodeAuthFailed,
		ErrCodeSessionReplaced,
		ErrCodeAdminKick,
		ErrCodeTunnelBusy,
		ErrCodeElevationRequired,
		ErrCodeCertVerify,
		ErrCodeDriverError,
		ErrCodeUnbound:
		return true
	default:
		return false
	}
}

func (e *SessionEngine) isDisconnectRequested(seq uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runSeq != seq || e.disconnectReq
}

func (e *SessionEngine) runSession(
	ctx context.Context,
	seq uint64,
	prof domain.ClientOverlayProfile,
	baseProfileHash string,
	mode string,
	isAutostart bool,
	ovpnConfig string,
	username string,
	password string,
	done chan struct{},
	tunnelLock *TunnelLock,
) {
	// Keep credentials only inside this session goroutine and zero them on Disconnect or terminal failure.
	passwordBuf := []byte(password)
	password = ""
	defer zeroBytes(passwordBuf)
	defer close(done)
	releaseLock := func() {
		if tunnelLock != nil {
			tunnelLock.Release()
		}
	}
	defer releaseLock()
	defer func() {
		e.mu.Lock()
		if e.runSeq == seq {
			e.activeCancel = nil
			e.activeMgmt = nil
		}
		e.mu.Unlock()
	}()

	// Explicitly release the cross-process tunnel lock BEFORE invoking failSession/finishDisconnected
	// so any onChange callback that immediately initiates a reconnect never collides with our own lock.
	failAndRelease := func(code, msg string) {
		releaseLock()
		e.failSession(seq, code, msg)
	}
	disconnectAndRelease := func() {
		releaseLock()
		e.finishDisconnected(seq)
	}

	sessionNonce, nonceErr := randomHexToken(16)
	if nonceErr != nil {
		failAndRelease(ErrCodeEngineError, "生成会话随机标识失败")
		return
	}

	isServiceMode := mode == TunnelModeService
	initialRetriesLeft := 0
	if isAutostart || isServiceMode {
		initialRetriesLeft = e.autostartInitialRetries
	}

	var prepared PreparedEngine
	everConnected := false
	reconnectAttempt := 0
	needReprepare := true
	elevationCaptured := false
	isElevated := false

	for {
		if ctx.Err() != nil || e.isDisconnectRequested(seq) {
			disconnectAndRelease()
			return
		}

		if needReprepare {
			reprepared, perr := e.prepareRuntime(ctx, func(msg string) {
				e.appendLog("info", msg)
			})
			if perr != nil {
				if ctx.Err() != nil || e.isDisconnectRequested(seq) {
					disconnectAndRelease()
					return
				}
				code := ErrCodeEngineError
				nonRetryablePrepare := false
				if errors.Is(perr, ErrElevationRequired) {
					code = ErrCodeElevationRequired
					nonRetryablePrepare = true
				} else if errors.Is(perr, ErrEngineNotFound) {
					code = ErrCodeDriverError
					nonRetryablePrepare = true
				} else if errors.Is(perr, ErrUnsafeRuntimePath) {
					code = ErrCodeEngineError
					nonRetryablePrepare = true
				}
				if nonRetryablePrepare {
					failAndRelease(code, perr.Error())
					return
				}
				if !everConnected {
					if (isAutostart || isServiceMode) && initialRetriesLeft > 0 {
						initialRetriesLeft--
					} else {
						failAndRelease(code, perr.Error())
						return
					}
				}
				delay := e.reconnectDelay(reconnectAttempt)
				reconnectAttempt++
				e.enterReconnectingWait(seq, reconnectAttempt, perr.Error(), delay)
				if !waitRetryTimer(ctx, delay) {
					disconnectAndRelease()
					return
				}
				continue
			}
			prepared = reprepared
			needReprepare = false
			if !elevationCaptured {
				// Capture process elevation ONCE per session (process token never changes mid-process)
				// so >LOG: and >FATAL: lines never re-invoke Runtime.Inspect() in hot loops.
				isElevated = e.InspectRuntime().IsElevated
				elevationCaptured = true
			}
			if ctx.Err() != nil || e.isDisconnectRequested(seq) {
				disconnectAndRelease()
				return
			}
		}

		res := e.runSessionAttempt(
			ctx,
			seq,
			prof,
			baseProfileHash,
			prepared,
			ovpnConfig,
			username,
			passwordBuf,
			sessionNonce,
			everConnected,
			isElevated,
			isServiceMode,
			isAutostart,
			initialRetriesLeft,
		)
		if res.wasConnected {
			everConnected = true
		}

		switch res.outcome {
		case outcomeDisconnected:
			disconnectAndRelease()
			return

		case outcomeFatal:
			failAndRelease(res.code, res.msg)
			return

		case outcomeRetry:
			if ctx.Err() != nil || e.isDisconnectRequested(seq) {
				disconnectAndRelease()
				return
			}
			retryAllowed := false
			if everConnected {
				retryAllowed = res.code == ErrCodeDriverError || !isNonRetryableError(res.code)
			} else if isAutostart && initialRetriesLeft > 0 {
				retryAllowed = res.code == ErrCodeDriverError || !isNonRetryableError(res.code)
				if retryAllowed {
					initialRetriesLeft--
				}
			} else if isServiceMode && res.code == ErrCodeDriverError && initialRetriesLeft > 0 {
				retryAllowed = true
				initialRetriesLeft--
			}
			if !retryAllowed {
				failAndRelease(res.code, res.msg)
				return
			}
			if res.stableConn {
				reconnectAttempt = 0
			}
			if res.needReprepare || res.code == ErrCodeDriverError {
				needReprepare = true
			}
			if res.immediateRetry {
				e.appendLog("info", res.msg)
				continue
			}
			delay := e.reconnectDelay(reconnectAttempt)
			reconnectAttempt++
			e.enterReconnectingWait(seq, reconnectAttempt, res.msg, delay)
			if !waitRetryTimer(ctx, delay) {
				disconnectAndRelease()
				return
			}
			e.appendLog("info", fmt.Sprintf("正在发起第 %d 次自动重连...", reconnectAttempt))
		}
	}
}

func waitRetryTimer(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (e *SessionEngine) enterReconnectingWait(seq uint64, attempt int, reason string, delay time.Duration) {
	e.mu.Lock()
	if e.runSeq != seq || e.disconnectReq {
		e.mu.Unlock()
		return
	}
	e.stage = StageReconnecting
	e.reconnectAttempt = attempt
	e.connectedAt = time.Time{}
	e.rateRxBps = 0
	e.rateTxBps = 0
	e.lastError = ""
	e.errorCode = ErrCodeNone
	reasonText := strings.TrimSpace(reason)
	if reasonText == "" {
		reasonText = "隧道连接已中断"
	}
	e.appendLogLocked("warn", fmt.Sprintf("%s，%s后发起第 %d 次自动重连...", reasonText, formatRetryDelay(delay), attempt))
	e.mu.Unlock()
	e.notify()
}

func mergePushedConfig(base, next PushedConfig) PushedConfig {
	merged := PushedConfig{
		Routes:          append([]string(nil), base.Routes...),
		DNS:             append([]string(nil), base.DNS...),
		DNSDomain:       base.DNSDomain,
		RedirectGateway: base.RedirectGateway || next.RedirectGateway,
		VirtualIP:       base.VirtualIP,
	}
	for _, r := range next.Routes {
		merged.Routes = appendUniqueString(merged.Routes, r)
	}
	for _, d := range next.DNS {
		merged.DNS = appendUniqueString(merged.DNS, d)
	}
	if merged.DNSDomain == "" && next.DNSDomain != "" {
		merged.DNSDomain = next.DNSDomain
	}
	if merged.VirtualIP == "" && next.VirtualIP != "" {
		merged.VirtualIP = next.VirtualIP
	}
	return merged
}

func (e *SessionEngine) runSessionAttempt(
	ctx context.Context,
	seq uint64,
	prof domain.ClientOverlayProfile,
	baseProfileHash string,
	prepared PreparedEngine,
	ovpnConfig string,
	username string,
	passwordBuf []byte,
	sessionNonce string,
	everConnected bool,
	isElevated bool,
	isServiceMode bool,
	isAutostart bool,
	initialRetriesLeft int,
) attemptResult {
	slugHash := strings.TrimSpace(baseProfileHash)
	if slugHash == "" {
		slugHash = ProfileHash(prof)
	}
	dnsSlug := ProfileDNSSlug(prof.ProfileName, slugHash)
	var currentPushed PushedConfig
	var hasPushed bool
	defer func() {
		clearPlatformTunnelDNSFn(dnsSlug)
		e.mu.Lock()
		if e.runSeq == seq {
			e.activeMgmt = nil
		}
		e.mu.Unlock()
	}()

	attemptStartedFresh := !everConnected
	everConnectedNow := everConnected
	wasConnectedThisAttempt := false
	needImmediateRecycle := false
	needReprepare := false
	var attemptConnectedAt time.Time
	lastSpanStable := false

	canRetryError := func(code string) bool {
		if code == ErrCodeDriverError {
			return everConnectedNow || ((isServiceMode || isAutostart) && initialRetriesLeft > 0)
		}
		if isNonRetryableError(code) {
			return false
		}
		return everConnectedNow || (isAutostart && initialRetriesLeft > 0)
	}

	markDisconnectedFromConnected := func() {
		if !attemptConnectedAt.IsZero() {
			lastSpanStable = time.Since(attemptConnectedAt) >= e.stableConnDuration
			attemptConnectedAt = time.Time{}
		}
	}

	failOrRetry := func(code, msg string, forceFatal bool) attemptResult {
		markDisconnectedFromConnected()
		if ctx.Err() != nil || e.isDisconnectRequested(seq) {
			return attemptResult{outcome: outcomeDisconnected}
		}
		if !forceFatal && canRetryError(code) {
			return attemptResult{
				outcome:        outcomeRetry,
				code:           code,
				msg:            msg,
				wasConnected:   wasConnectedThisAttempt,
				stableConn:     lastSpanStable,
				immediateRetry: needImmediateRecycle,
				needReprepare:  needReprepare,
			}
		}
		return attemptResult{
			outcome:      outcomeFatal,
			code:         code,
			msg:          msg,
			wasConnected: wasConnectedThisAttempt,
			stableConn:   lastSpanStable,
		}
	}

	var mgmtLn net.Listener
	var mgmtPort int
	var err error
	if prepared.UseMgmtClient {
		mgmtLn, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return failOrRetry(ErrCodeEngineError, fmt.Sprintf("监听本地反向管理通道端口失败: %v", err), false)
		}
		defer func() {
			if mgmtLn != nil {
				_ = mgmtLn.Close()
			}
		}()
		mgmtPort = mgmtLn.Addr().(*net.TCPAddr).Port
	} else {
		mgmtPort, err = allocateLoopbackPort()
		if err != nil {
			return failOrRetry(ErrCodeEngineError, err.Error(), false)
		}
	}
	mgmtPass, err := randomHexToken(24)
	if err != nil {
		return failOrRetry(ErrCodeEngineError, "生成本地管理通道令牌失败", false)
	}

	sessDir, err := prepareSessionDir(ctx, e.tempBaseDir)
	if err != nil {
		return failOrRetry(ErrCodeEngineError, err.Error(), false)
	}
	defer func() {
		safeRemoveFlatSessionDir(sessDir)
	}()

	reconnectFlag := "0"
	if everConnected {
		reconnectFlag = "1"
	}
	var runtimeOVPN strings.Builder
	runtimeOVPN.WriteString(strings.TrimRight(ovpnConfig, "\r\n"))
	runtimeOVPN.WriteString("\npush-peer-info\n")
	if sessionNonce != "" {
		runtimeOVPN.WriteString("setenv UV_SESSION ")
		runtimeOVPN.WriteString(sessionNonce)
		runtimeOVPN.WriteString("\n")
	}
	runtimeOVPN.WriteString("setenv UV_RECONNECT ")
	runtimeOVPN.WriteString(reconnectFlag)
	runtimeOVPN.WriteString("\n")

	ovpnPath, err := writeSessionSecretFile(sessDir, "runtime.ovpn", []byte(runtimeOVPN.String()))
	if err != nil {
		return failOrRetry(ErrCodeEngineError, fmt.Sprintf("写入运行时隧道配置失败: %v", err), false)
	}
	pwPath, err := writeSessionSecretFile(sessDir, "mgmt.pw", []byte(mgmtPass+"\n"))
	if err != nil {
		return failOrRetry(ErrCodeEngineError, fmt.Sprintf("写入管理通道口令失败: %v", err), false)
	}

	args := []string{
		"--config", ovpnPath,
		"--management", "127.0.0.1", strconv.Itoa(mgmtPort), pwPath,
		"--management-hold",
		"--management-query-passwords",
		"--management-forget-disconnect",
		"--auth-nocache",
	}
	if prepared.UseMgmtClient {
		args = append(args, "--management-client")
	}
	if prepared.AdapterName != "" {
		args = append(args, "--dev-node", prepared.AdapterName)
	}
	if len(prepared.ExtraArgs) > 0 {
		args = append(args, prepared.ExtraArgs...)
	}

	procCtx, procCancel := context.WithCancel(context.Background())
	defer procCancel()

	proc, err := e.runtime.StartProcess(procCtx, prepared.OpenVPNPath, args, sessDir)
	if err != nil {
		needReprepare = true
		return failOrRetry(ErrCodeEngineError, fmt.Sprintf("启动隧道引擎进程失败: %v", err), false)
	}
	defer func() {
		_ = proc.Close()
	}()

	procExit := newProcExitState(proc)

	e.mu.Lock()
	if e.runSeq == seq && !e.disconnectReq {
		e.lastSampleAt = time.Time{}
		e.lastSampleRx = 0
		e.lastSampleTx = 0
		if everConnectedNow {
			e.stage = StageReconnecting
		} else {
			e.stage = StageTLSHandshake
		}
	}
	e.mu.Unlock()
	e.notify()

	var mgmt *mgmtConn
	if prepared.UseMgmtClient {
		mgmt, err = acceptManagementClient(ctx, mgmtLn, proc.PID(), e.dialTimeout, procExit, e.verifyClientPeerPIDFn)
		_ = mgmtLn.Close()
		mgmtLn = nil
		if err != nil {
			stopManagedProcess(proc, nil, procExit, e.gracefulStopTimeout)
			return failOrRetry(ErrCodeEngineError, fmt.Sprintf("接收本地反向管理通道连接失败: %v", err), errors.Is(err, errMgmtPortHijacked))
		}
	} else {
		mgmt, err = dialManagement(ctx, mgmtPort, proc.PID(), e.dialTimeout, procExit, e.verifyListenerPIDFn)
		if err != nil {
			stopManagedProcess(proc, nil, procExit, e.gracefulStopTimeout)
			return failOrRetry(ErrCodeEngineError, fmt.Sprintf("连接本地隧道管理通道失败: %v", err), errors.Is(err, errMgmtPortHijacked))
		}
	}
	defer mgmt.Close()

	verifyActivePeer := func() error {
		check := func() error {
			if prepared.UseMgmtClient {
				return e.verifyClientPeerPIDFn(mgmtPort, mgmt.RemotePort(), proc.PID())
			}
			return e.verifyPeerPIDFn(mgmtPort, mgmt.LocalPort(), proc.PID())
		}
		err := check()
		if err == nil || !errors.Is(err, errMgmtPeerNotFound) {
			return err
		}
		// Briefly retry transient OS TCP table publication lag for established socket ownership
		// without ever accepting a listener-only match.
		peerDeadline := time.Now().Add(800 * time.Millisecond)
		for time.Now().Before(peerDeadline) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(40 * time.Millisecond):
			}
			err = check()
			if err == nil || !errors.Is(err, errMgmtPeerNotFound) {
				return err
			}
		}
		return err
	}

	// Verify the established TCP management socket belongs to our spawned OpenVPN PID before sending mgmtPass.
	// Confirmed peer-PID hijack remains immediately fatal; transient lookup/exit errors are retryable.
	if !prepared.UseMgmtClient {
		if err := verifyActivePeer(); err != nil {
			stopManagedProcess(proc, mgmt, procExit, e.gracefulStopTimeout)
			return failOrRetry(ErrCodeEngineError, err.Error(), errors.Is(err, errMgmtPortHijacked))
		}
	}

	redactOutput := func(s string) string {
		if s == "" {
			return ""
		}
		out := s
		if mgmtPass != "" {
			out = strings.ReplaceAll(out, mgmtPass, "[REDACTED]")
		}
		if len(passwordBuf) > 0 {
			out = strings.ReplaceAll(out, string(passwordBuf), "[REDACTED]")
		}
		return redactAuthTokensInLog(out)
	}

	e.mu.Lock()
	if e.runSeq == seq {
		e.activeMgmt = mgmt
	}
	e.mu.Unlock()

	earlyLines, err := mgmt.Authenticate(mgmtPass)
	if err != nil {
		stopManagedProcess(proc, mgmt, procExit, e.gracefulStopTimeout)
		return failOrRetry(ErrCodeEngineError, fmt.Sprintf("本地管理通道鉴权失败: %v", err), false)
	}
	_ = os.Remove(pwPath)

	stopRead := make(chan struct{})
	readDone := make(chan struct{})
	lineCh := make(chan string, 128)
	readErrCh := make(chan error, 1)
	go func() {
		defer close(readDone)
		for {
			line, rerr := mgmt.ReadLine()
			if rerr != nil {
				select {
				case readErrCh <- rerr:
				case <-stopRead:
				}
				return
			}
			select {
			case lineCh <- line:
			case <-stopRead:
				return
			}
		}
	}()
	defer func() {
		close(stopRead)
		_ = mgmt.Close()
		<-readDone
	}()

	handshakeTimer := time.NewTimer(e.handshakeTimeout)
	handshakeTimeoutCh := handshakeTimer.C
	stopHandshakeTimer := func() {
		if handshakeTimer != nil {
			if !handshakeTimer.Stop() {
				select {
				case <-handshakeTimer.C:
				default:
				}
			}
			handshakeTimer = nil
		}
		handshakeTimeoutCh = nil
	}
	defer stopHandshakeTimer()

	var reconnectWatchdog *time.Timer
	var reconnectWatchdogCh <-chan time.Time
	stopReconnectWatchdog := func() {
		if reconnectWatchdog != nil {
			if !reconnectWatchdog.Stop() {
				select {
				case <-reconnectWatchdog.C:
				default:
				}
			}
			reconnectWatchdog = nil
		}
		reconnectWatchdogCh = nil
	}
	defer stopReconnectWatchdog()
	armReconnectWatchdog := func() {
		if reconnectWatchdog != nil {
			return
		}
		reconnectWatchdog = time.NewTimer(e.reconnectWatchdogTimeout)
		reconnectWatchdogCh = reconnectWatchdog.C
	}
	resetReconnectWatchdog := func() {
		if reconnectWatchdog == nil {
			return
		}
		stopReconnectWatchdog()
		reconnectWatchdog = time.NewTimer(e.reconnectWatchdogTimeout)
		reconnectWatchdogCh = reconnectWatchdog.C
	}

	var cmdTimer *time.Timer
	var cmdTimeoutCh <-chan time.Time
	stopCmdTimer := func() {
		if cmdTimer != nil {
			if !cmdTimer.Stop() {
				select {
				case <-cmdTimer.C:
				default:
				}
			}
			cmdTimer = nil
		}
		cmdTimeoutCh = nil
	}
	defer stopCmdTimer()
	startCmdTimer := func() {
		stopCmdTimer()
		cmdTimer = time.NewTimer(defaultMgmtCmdTimeout)
		cmdTimeoutCh = cmdTimer.C
	}

	var pendingCmd *mgmtCommand
	var cmdQueue []mgmtCommand
	initHoldDone := false
	awaitingRealAuthResult := false
	tokenRejectCount := 0
	var classifiedCode string
	var classifiedMsg string

	hasHoldQueuedOrPending := func() bool {
		if pendingCmd != nil && pendingCmd.line == "hold release" {
			return true
		}
		for _, c := range cmdQueue {
			if c.line == "hold release" {
				return true
			}
		}
		return false
	}

	enqueueBack := func(cmd mgmtCommand) {
		cmdQueue = append(cmdQueue, cmd)
	}
	enqueueFront := func(cmd mgmtCommand) {
		cmdQueue = append([]mgmtCommand{cmd}, cmdQueue...)
	}

	sendNextCmd := func() (lineAction, string, string) {
		if pendingCmd != nil || len(cmdQueue) == 0 {
			return actionContinue, "", ""
		}
		next := cmdQueue[0]
		cmdQueue = cmdQueue[1:]
		if err := mgmt.SendLine(next.line); err != nil {
			code := next.failCode
			if code == "" {
				code = ErrCodeEngineError
			}
			msg := next.failMsg
			if msg == "" {
				msg = fmt.Sprintf("发送管理通道指令 %s 失败: %v", next.desc, err)
			}
			if canRetryError(code) {
				return actionRetry, code, msg
			}
			return actionFatal, code, msg
		}
		pendingCmd = &next
		startCmdTimer()
		return actionContinue, "", ""
	}

	// Strictly sequential one-at-a-time management initialization required by OpenVPN 2.7.x:
	// state on -> SUCCESS:, bytecount 1 -> SUCCESS:, log on all -> END,
	// hold off -> SUCCESS:, hold release -> SUCCESS:.
	enqueueBack(mgmtCommand{
		line:     "state on",
		kind:     cmdExpectSuccess,
		desc:     "state on",
		failCode: ErrCodeEngineError,
		failMsg:  "初始化隧道状态订阅失败",
	})
	enqueueBack(mgmtCommand{
		line:     "bytecount 1",
		kind:     cmdExpectSuccess,
		desc:     "bytecount 1",
		failCode: ErrCodeEngineError,
		failMsg:  "初始化隧道流量统计失败",
	})
	enqueueBack(mgmtCommand{
		line:     "log on all",
		kind:     cmdExpectEnd,
		desc:     "log on all",
		failCode: ErrCodeEngineError,
		failMsg:  "初始化隧道日志订阅失败",
	})
	enqueueBack(mgmtCommand{
		line:     "hold off",
		kind:     cmdExpectSuccess,
		desc:     "hold off",
		failCode: ErrCodeEngineError,
		failMsg:  "关闭隧道自动挂起策略失败",
	})
	enqueueBack(mgmtCommand{
		line:     "hold release",
		kind:     cmdExpectSuccess,
		desc:     "hold release",
		failCode: ErrCodeEngineError,
		failMsg:  "释放隧道启动挂起状态失败",
		onOK: func() error {
			initHoldDone = true
			return nil
		},
	})

	if act, code, msg := sendNextCmd(); act != actionContinue {
		stopManagedProcess(proc, mgmt, procExit, e.gracefulStopTimeout)
		return failOrRetry(code, msg, act == actionFatal)
	}

	markReconnectingForTokenExpiry := func(logMsg string) {
		markDisconnectedFromConnected()
		if everConnectedNow && wasConnectedThisAttempt {
			armReconnectWatchdog()
		}
		classifiedCode = ErrCodeSessionExpired
		classifiedMsg = "会话认证令牌已失效或网关已重启"
		e.mu.Lock()
		if e.runSeq == seq && !e.disconnectReq {
			e.stage = StageReconnecting
			e.connectedAt = time.Time{}
			e.rateRxBps = 0
			e.rateTxBps = 0
			if logMsg != "" {
				e.appendLogLocked("warn", logMsg)
			}
		}
		e.mu.Unlock()
		e.notify()
	}

	processLine := func(line string) (lineAction, string, string) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			return actionContinue, "", ""
		}

		// Async management notifications always start with '>'.
		if strings.HasPrefix(trimmed, ">") {
			switch {
			case strings.HasPrefix(trimmed, ">HOLD:"):
				if initHoldDone && !hasHoldQueuedOrPending() {
					enqueueBack(mgmtCommand{
						line:     "hold release",
						kind:     cmdExpectSuccess,
						desc:     "hold release",
						failCode: ErrCodeEngineError,
						failMsg:  "释放隧道挂起状态失败",
					})
					return sendNextCmd()
				}

			case strings.HasPrefix(trimmed, ">PASSWORD:Need 'Auth'"):
				if awaitingRealAuthResult {
					return actionFatal, ErrCodeAuthFailed, "认证失败：用户名或密码错误，或账号已停用/已过期"
				}
				if len(passwordBuf) == 0 {
					return actionFatal, ErrCodeSessionExpired, "隧道会话凭据已失效，请重新连接"
				}
				// Recycle initial UV_RECONNECT=0 process before any post-connect re-auth so an offline
				// partition or server restart always re-authenticates with UV_RECONNECT=1 and can never
				// counter-kick a newer device session.
				if everConnectedNow && attemptStartedFresh {
					needImmediateRecycle = true
					return actionRetry, ErrCodeSessionExpired, "网关要求重新认证，正在切换至重连身份模式重建安全隧道..."
				}
				awaitingRealAuthResult = true
				classifiedCode = ""
				classifiedMsg = ""
				e.mu.Lock()
				if e.runSeq == seq && !e.disconnectReq {
					if everConnectedNow {
						e.stage = StageReconnecting
						e.appendLogLocked("info", "网关要求重新校验身份，正在通过本地内存管理通道提交凭据")
					} else {
						e.stage = StageAuthenticating
						e.appendLogLocked("info", "正在通过本地内存管理通道提交身份凭据")
					}
				}
				e.mu.Unlock()
				e.notify()

				if err := verifyActivePeer(); err != nil {
					if errors.Is(err, errMgmtPortHijacked) {
						return actionFatal, ErrCodeEngineError, err.Error()
					}
					return actionRetry, ErrCodeEngineError, err.Error()
				}

				userCmd := `username "Auth" ` + EscapeMgmtArg(username)
				enqueueBack(mgmtCommand{
					line:     userCmd,
					kind:     cmdExpectUsernameAck,
					desc:     "username",
					failCode: ErrCodeEngineError,
					failMsg:  "向隧道引擎提交账号失败",
					onOK: func() error {
						if err := verifyActivePeer(); err != nil {
							return err
						}
						enqueueFront(mgmtCommand{
							line:     `password "Auth" ` + EscapeMgmtArg(string(passwordBuf)),
							kind:     cmdExpectPasswordAck,
							desc:     "password",
							failCode: ErrCodeEngineError,
							failMsg:  "向隧道引擎提交密码失败",
						})
						return nil
					},
				})
				return sendNextCmd()

			case strings.HasPrefix(trimmed, ">PASSWORD:Verification Failed"):
				if classifiedCode == ErrCodeSessionReplaced || classifiedCode == ErrCodeAdminKick {
					return actionFatal, classifiedCode, classifiedMsg
				}
				if awaitingRealAuthResult || !everConnectedNow {
					return actionFatal, ErrCodeAuthFailed, "认证失败：用户名或密码错误，或账号已停用/已过期"
				}
				// Stale in-memory auth-token rejected after server restart or token expiry.
				tokenRejectCount++
				markReconnectingForTokenExpiry("会话认证令牌已失效或网关已重启，正在自动重新认证...")
				if tokenRejectCount >= 2 {
					return actionRetry, ErrCodeSessionExpired, "会话认证令牌已失效，准备重启引擎重新认证"
				}
				return actionContinue, "", ""

			case strings.HasPrefix(trimmed, ">FATAL:"):
				fatalText := redactOutput(strings.TrimSpace(strings.TrimPrefix(trimmed, ">FATAL:")))
				code, msg := classifyLogFailureWithElevation(fatalText, isElevated)
				if code == "" {
					code = ErrCodeEngineError
					msg = "隧道引擎异常终止：" + fatalText
				}
				if canRetryError(code) {
					return actionRetry, code, msg
				}
				return actionFatal, code, msg

			case strings.HasPrefix(trimmed, ">STATE:"):
				act, failCode, failMsg, stateName, nonAuthReconnect, ignored := e.handleStateEvent(
					seq,
					strings.TrimPrefix(trimmed, ">STATE:"),
					stopHandshakeTimer,
					resetReconnectWatchdog,
					everConnectedNow,
					awaitingRealAuthResult,
				)
				if act != actionContinue {
					return act, failCode, failMsg
				}
				if ignored {
					return actionContinue, "", ""
				}
				switch stateName {
				case "CONNECTED":
					stopHandshakeTimer()
					stopReconnectWatchdog()
					wasConnectedThisAttempt = true
					everConnectedNow = true
					awaitingRealAuthResult = false
					tokenRejectCount = 0
					classifiedCode = ""
					classifiedMsg = ""
					if attemptConnectedAt.IsZero() {
						attemptConnectedAt = time.Now()
					}
					lastSpanStable = false
					if hasPushed && len(currentPushed.DNS) > 0 {
						e.mu.Lock()
						vip := e.virtualIP
						e.mu.Unlock()
						if vip != "" {
							currentPushed.VirtualIP = vip
						}
						if dnsMsg, dnsErr := applyPlatformTunnelDNSFn(dnsSlug, currentPushed); dnsErr != nil {
							e.setDNSWarning(seq, dnsErr.Error())
							e.appendLog("warn", dnsErr.Error())
						} else {
							e.setDNSWarning(seq, "")
							if dnsMsg != "" {
								e.appendLog("info", dnsMsg)
							}
						}
					} else {
						e.setDNSWarning(seq, "")
					}
				case "RECONNECTING":
					clearPlatformTunnelDNSFn(dnsSlug)
					currentPushed = PushedConfig{}
					hasPushed = false
					e.setPushedConfig(seq, PushedConfig{})
					e.setDNSWarning(seq, "")
					markDisconnectedFromConnected()
					if everConnectedNow && wasConnectedThisAttempt {
						armReconnectWatchdog()
					}
					if nonAuthReconnect && classifiedCode != ErrCodeAuthFailed {
						// Transport disconnect (e.g. ping-restart / tls-error / connection-reset)
						// before auth completed (both initial dial and post-connect reconnect):
						// allow answering the next Need 'Auth' prompt without misreporting AUTH_FAILED.
						awaitingRealAuthResult = false
					}
				case "RESOLVE", "TCP_CONNECT", "WAIT", "CONNECTING", "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES":
					if everConnectedNow && wasConnectedThisAttempt {
						armReconnectWatchdog()
					}
				case "EXITING":
					clearPlatformTunnelDNSFn(dnsSlug)
					e.setDNSWarning(seq, "")
				}

			case strings.HasPrefix(trimmed, ">BYTECOUNT:"):
				e.handleByteCountEvent(seq, strings.TrimPrefix(trimmed, ">BYTECOUNT:"))

			case strings.HasPrefix(trimmed, ">LOG:"):
				rawLogPayload := strings.TrimPrefix(trimmed, ">LOG:")
				// Parse structured PUSH_REPLY routes/DNS BEFORE password/token redaction so
				// a password matching any route/IP/keyword substring can never corrupt pushed config.
				if pushed, ok := ParsePushReplyLog(rawLogPayload); ok {
					if hasPushed {
						currentPushed = mergePushedConfig(currentPushed, pushed)
					} else {
						currentPushed = pushed
						hasPushed = true
					}
					e.setPushedConfig(seq, currentPushed)
				}
				logPayload := redactOutput(rawLogPayload)
				code, msg := e.handleLogEvent(seq, logPayload, isElevated)
				if code != "" {
					if code == ErrCodeSessionReplaced || code == ErrCodeAdminKick {
						classifiedCode = code
						classifiedMsg = msg
						return actionFatal, code, msg
					}
					if code == ErrCodeAuthFailed {
						if awaitingRealAuthResult || !everConnectedNow {
							return actionFatal, ErrCodeAuthFailed, msg
						}
						markReconnectingForTokenExpiry("")
						return actionContinue, "", ""
					}
					if errorCodeSeverity(code) >= errorCodeSeverity(classifiedCode) {
						classifiedCode = code
						classifiedMsg = msg
					}
				}
			}
			return actionContinue, "", ""
		}

		if pendingCmd == nil {
			return actionContinue, "", ""
		}

		if strings.HasPrefix(trimmed, "ERROR:") {
			detail := redactOutput(strings.TrimSpace(strings.TrimPrefix(trimmed, "ERROR:")))
			code := pendingCmd.failCode
			if code == "" {
				code = ErrCodeEngineError
			}
			msg := pendingCmd.failMsg
			if detail != "" {
				msg = fmt.Sprintf("%s（%s）", msg, detail)
			}
			pendingCmd = nil
			stopCmdTimer()
			if canRetryError(code) {
				return actionRetry, code, msg
			}
			return actionFatal, code, msg
		}

		switch pendingCmd.kind {
		case cmdExpectSuccess, cmdExpectUsernameAck, cmdExpectPasswordAck:
			if strings.HasPrefix(trimmed, "SUCCESS:") {
				finished := pendingCmd
				pendingCmd = nil
				stopCmdTimer()
				if finished.onOK != nil {
					if err := finished.onOK(); err != nil {
						if errors.Is(err, errMgmtPortHijacked) {
							return actionFatal, ErrCodeEngineError, err.Error()
						}
						return actionRetry, ErrCodeEngineError, err.Error()
					}
				}
				return sendNextCmd()
			}
		case cmdExpectEnd:
			if trimmed == "END" {
				finished := pendingCmd
				pendingCmd = nil
				stopCmdTimer()
				if finished.onOK != nil {
					if err := finished.onOK(); err != nil {
						if errors.Is(err, errMgmtPortHijacked) {
							return actionFatal, ErrCodeEngineError, err.Error()
						}
						return actionRetry, ErrCodeEngineError, err.Error()
					}
				}
				return sendNextCmd()
			}
			if isHistoricalLogLine(trimmed) {
				if pushed, ok := ParsePushReplyLog(trimmed); ok {
					if hasPushed {
						currentPushed = mergePushedConfig(currentPushed, pushed)
					} else {
						currentPushed = pushed
						hasPushed = true
					}
					e.setPushedConfig(seq, currentPushed)
				}
				code, msg := e.handleLogEvent(seq, trimmed, isElevated)
				if code != "" {
					if code == ErrCodeSessionReplaced || code == ErrCodeAdminKick {
						classifiedCode = code
						classifiedMsg = msg
						return actionFatal, code, msg
					}
					if code == ErrCodeAuthFailed && !awaitingRealAuthResult && everConnectedNow {
						if classifiedCode != ErrCodeSessionReplaced && classifiedCode != ErrCodeAdminKick {
							classifiedCode = ErrCodeSessionExpired
							classifiedMsg = "会话认证令牌已失效或网关已重启"
						}
					} else if classifiedCode != ErrCodeSessionReplaced && classifiedCode != ErrCodeAdminKick {
						classifiedCode = code
						classifiedMsg = msg
					}
				}
			}
		}
		return actionContinue, "", ""
	}

	drainLines := func() (lineAction, string, string) {
		for {
			select {
			case line := <-lineCh:
				if act, code, msg := processLine(line); act != actionContinue {
					return act, code, msg
				}
			default:
				return actionContinue, "", ""
			}
		}
	}

	finishFromExit := func(waitErr error) attemptResult {
		drainTimer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-readDone:
			drainTimer.Stop()
		case <-drainTimer.C:
		}
		if act, code, msg := drainLines(); act != actionContinue {
			return failOrRetry(code, msg, act == actionFatal)
		}
		code := classifiedCode
		msg := classifiedMsg
		if code == "" {
			if waitErr != nil {
				code = ErrCodeEngineError
				msg = fmt.Sprintf("隧道引擎意外退出：%v", waitErr)
			} else {
				code = ErrCodeEngineError
				msg = "隧道连接意外中断"
			}
		}
		return failOrRetry(code, msg, false)
	}

	for _, early := range earlyLines {
		if act, code, msg := processLine(early); act != actionContinue {
			stopManagedProcess(proc, mgmt, procExit, e.gracefulStopTimeout)
			return failOrRetry(code, msg, act == actionFatal)
		}
	}

	for {
		select {
		case <-ctx.Done():
			stopManagedProcess(proc, mgmt, procExit, e.gracefulStopTimeout)
			return attemptResult{outcome: outcomeDisconnected}

		case <-cmdTimeoutCh:
			desc := "unknown"
			if pendingCmd != nil {
				desc = pendingCmd.desc
			}
			stopManagedProcess(proc, mgmt, procExit, e.gracefulStopTimeout)
			return failOrRetry(ErrCodeEngineError, fmt.Sprintf("管理通道指令 %s 响应超时", desc), false)

		case <-handshakeTimeoutCh:
			handshakeTimer = nil
			handshakeTimeoutCh = nil
			e.mu.Lock()
			alreadyConnected := e.stage == StageConnected
			e.mu.Unlock()
			if !alreadyConnected {
				stopManagedProcess(proc, mgmt, procExit, e.gracefulStopTimeout)
				code := ErrCodeTimeout
				msg := "连接网关超时，请检查服务器地址、端口及防火墙放行规则"
				if classifiedCode != "" {
					code = classifiedCode
					msg = classifiedMsg
				}
				return failOrRetry(code, msg, false)
			}

		case <-reconnectWatchdogCh:
			reconnectWatchdog = nil
			reconnectWatchdogCh = nil
			e.mu.Lock()
			alreadyConnected := e.stage == StageConnected
			e.mu.Unlock()
			if !alreadyConnected {
				e.appendLog("warn", "自动重连超时，正在重启隧道引擎以重置路由与 DNS 策略...")
				stopManagedProcess(proc, mgmt, procExit, e.gracefulStopTimeout)
				needImmediateRecycle = true
				needReprepare = true
				code := ErrCodeTimeout
				msg := "隧道重连超时，已重建隧道进程以恢复网络连接"
				if classifiedCode != "" && canRetryError(classifiedCode) {
					code = classifiedCode
					msg = classifiedMsg
				}
				return failOrRetry(code, msg, false)
			}

		case line := <-lineCh:
			if act, code, msg := processLine(line); act != actionContinue {
				stopManagedProcess(proc, mgmt, procExit, e.gracefulStopTimeout)
				return failOrRetry(code, msg, act == actionFatal)
			}

		case <-readErrCh:
			waitErr := waitOrStopProcess(proc, procExit, e.gracefulStopTimeout)
			return finishFromExit(waitErr)

		case <-procExit.exited:
			return finishFromExit(procExit.waitErr())
		}
	}
}

func (e *SessionEngine) handleStateEvent(
	seq uint64,
	payload string,
	stopHandshakeTimer func(),
	resetReconnectWatchdog func(),
	everConnected bool,
	awaitingRealAuth bool,
) (lineAction, string, string, string, bool, bool) {
	parts := strings.Split(payload, ",")
	if len(parts) < 2 {
		return actionContinue, "", "", "", false, true
	}
	stateName := strings.ToUpper(strings.TrimSpace(parts[1]))
	desc := ""
	localIP := ""
	remoteIP := ""
	if len(parts) >= 3 {
		desc = strings.TrimSpace(parts[2])
	}
	if len(parts) >= 4 {
		localIP = strings.TrimSpace(parts[3])
	}
	if len(parts) >= 5 {
		remoteIP = strings.TrimSpace(parts[4])
	}

	e.mu.Lock()
	if e.runSeq != seq || e.disconnectReq {
		e.mu.Unlock()
		return actionContinue, "", "", stateName, false, true
	}

	nonAuthReconnect := false
	switch stateName {
	case "RESOLVE", "TCP_CONNECT", "WAIT", "CONNECTING":
		if everConnected {
			e.stage = StageReconnecting
		} else {
			e.stage = StageTLSHandshake
		}
		if remoteIP != "" {
			e.remoteIP = remoteIP
		}
	case "AUTH":
		if everConnected {
			e.stage = StageReconnecting
		} else {
			e.stage = StageAuthenticating
		}
		if resetReconnectWatchdog != nil {
			resetReconnectWatchdog()
		}
	case "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES":
		if everConnected {
			e.stage = StageReconnecting
		} else {
			e.stage = StageAssigningIP
		}
		if localIP != "" {
			e.virtualIP = localIP
		}
		if resetReconnectWatchdog != nil {
			resetReconnectWatchdog()
		}
	case "CONNECTED":
		e.stage = StageConnected
		e.reconnectAttempt = 0
		if localIP != "" {
			e.virtualIP = localIP
		}
		if remoteIP != "" {
			e.remoteIP = remoteIP
		}
		if e.connectedAt.IsZero() {
			e.connectedAt = time.Now()
		}
		e.lastError = ""
		e.errorCode = ErrCodeNone
		if everConnected {
			e.appendLogLocked("info", fmt.Sprintf("安全隧道已恢复连接，虚拟内网地址：%s", e.virtualIP))
		} else {
			e.appendLogLocked("info", fmt.Sprintf("安全隧道已建立，虚拟内网地址：%s", e.virtualIP))
		}
		if stopHandshakeTimer != nil {
			stopHandshakeTimer()
		}
	case "RECONNECTING":
		lowerDesc := strings.ToLower(desc)
		if strings.Contains(lowerDesc, "session_replaced") {
			e.mu.Unlock()
			return actionFatal, ErrCodeSessionReplaced, "当前账号已在其他设备登录，本机连接已断开", stateName, false, false
		}
		if strings.Contains(lowerDesc, "admin_kick") || strings.Contains(lowerDesc, "remote-halt") {
			e.mu.Unlock()
			return actionFatal, ErrCodeAdminKick, "管理员已强制断开当前会话，请重新登录连接", stateName, false, false
		}
		if strings.Contains(lowerDesc, "auth-failure") || strings.Contains(lowerDesc, "auth_failed") {
			if awaitingRealAuth || !everConnected {
				e.mu.Unlock()
				return actionFatal, ErrCodeAuthFailed, "认证失败：用户名或密码错误，或账号已停用/已过期", stateName, false, false
			}
			e.stage = StageReconnecting
			e.connectedAt = time.Time{}
			e.rateRxBps = 0
			e.rateTxBps = 0
			e.appendLogLocked("warn", "会话认证令牌已失效或网关已重启，正在自动重新认证...")
		} else {
			nonAuthReconnect = true
			if everConnected {
				e.stage = StageReconnecting
				e.appendLogLocked("warn", "网络波动或网关重启，正在自动重连...")
			} else {
				e.stage = StageTLSHandshake
				e.appendLogLocked("warn", "隧道连接波动，正在尝试重新握手...")
			}
			e.connectedAt = time.Time{}
			e.rateRxBps = 0
			e.rateTxBps = 0
		}
	case "EXITING":
		lowerDesc := strings.ToLower(desc)
		if strings.Contains(lowerDesc, "session_replaced") {
			e.mu.Unlock()
			return actionFatal, ErrCodeSessionReplaced, "当前账号已在其他设备登录，本机连接已断开", stateName, false, false
		}
		if strings.Contains(lowerDesc, "admin_kick") || strings.Contains(lowerDesc, "remote-halt") {
			e.mu.Unlock()
			return actionFatal, ErrCodeAdminKick, "管理员已强制断开当前会话，请重新登录连接", stateName, false, false
		}
		if strings.Contains(lowerDesc, "auth-failure") || strings.Contains(lowerDesc, "auth_failed") {
			e.mu.Unlock()
			if awaitingRealAuth || !everConnected {
				return actionFatal, ErrCodeAuthFailed, "认证失败：用户名或密码错误，或账号已停用/已过期", stateName, false, false
			}
			return actionRetry, ErrCodeSessionExpired, "会话认证令牌已失效或网关已重启", stateName, false, false
		}
	}
	e.mu.Unlock()
	e.notify()
	return actionContinue, "", "", stateName, nonAuthReconnect, false
}

func (e *SessionEngine) handleByteCountEvent(seq uint64, payload string) {
	parts := strings.Split(strings.TrimSpace(payload), ",")
	if len(parts) < 2 {
		return
	}
	rx, err1 := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	tx, err2 := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if err1 != nil || err2 != nil || rx < 0 || tx < 0 {
		return
	}

	now := time.Now()
	e.mu.Lock()
	if e.runSeq != seq {
		e.mu.Unlock()
		return
	}
	if !e.lastSampleAt.IsZero() {
		elapsed := now.Sub(e.lastSampleAt).Seconds()
		if elapsed >= 0.2 {
			drx := rx - e.lastSampleRx
			dtx := tx - e.lastSampleTx
			if drx < 0 {
				drx = 0
			}
			if dtx < 0 {
				dtx = 0
			}
			e.rateRxBps = int64(float64(drx) / elapsed)
			e.rateTxBps = int64(float64(dtx) / elapsed)
		}
	}
	e.bytesRx = rx
	e.bytesTx = tx
	e.lastSampleAt = now
	e.lastSampleRx = rx
	e.lastSampleTx = tx
	e.mu.Unlock()
	e.notifyWithStage(false)
}

func (e *SessionEngine) setPushedConfig(seq uint64, cfg PushedConfig) {
	e.mu.Lock()
	if e.runSeq != seq {
		e.mu.Unlock()
		return
	}
	e.pushedRoutes = append([]string(nil), cfg.Routes...)
	e.pushedDNS = append([]string(nil), cfg.DNS...)
	e.pushedDNSDomain = cfg.DNSDomain
	e.redirectGateway = cfg.RedirectGateway
	e.mu.Unlock()
	e.notifyWithStage(false)
}

func (e *SessionEngine) setDNSWarning(seq uint64, msg string) {
	trimmed := strings.TrimSpace(msg)
	e.mu.Lock()
	if e.runSeq != seq || e.dnsWarning == trimmed {
		e.mu.Unlock()
		return
	}
	e.dnsWarning = trimmed
	e.mu.Unlock()
	e.notifyWithStage(false)
}

func (e *SessionEngine) handleLogEvent(seq uint64, payload string, isElevated bool) (string, string) {
	parts := strings.SplitN(payload, ",", 3)
	if len(parts) < 3 {
		return "", ""
	}
	flags := strings.TrimSpace(parts[1])
	msg := strings.TrimSpace(parts[2])
	if msg == "" {
		return "", ""
	}
	// Never record accidental credential echoes.
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "password \"auth\"") {
		return "", ""
	}

	level := "info"
	if strings.ContainsAny(flags, "FE") || strings.Contains(lower, "error") || strings.Contains(lower, "auth_failed") {
		level = "error"
	} else if strings.Contains(flags, "W") || strings.Contains(lower, "warn") {
		level = "warn"
	}

	e.mu.Lock()
	if e.runSeq == seq {
		e.appendLogLocked(level, msg)
	}
	e.mu.Unlock()
	e.notifyWithStage(false)

	return classifyLogFailureWithElevation(msg, isElevated)
}

func classifyLogFailure(msg string) (string, string) {
	return classifyLogFailureWithElevation(msg, false)
}

func classifyLogFailureWithElevation(msg string, isElevated bool) (string, string) {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "session_replaced"):
		return ErrCodeSessionReplaced, "当前账号已在其他设备登录，本机连接已断开"

	case strings.Contains(lower, "admin_kick"):
		return ErrCodeAdminKick, "管理员已强制断开当前会话，请重新登录连接"

	case strings.Contains(lower, "remote-halt"):
		return ErrCodeAdminKick, "服务端已强制断开当前会话，请重新登录连接"

	case strings.Contains(lower, "auth_failed") ||
		strings.Contains(lower, "auth-failure") ||
		strings.Contains(lower, "verification failed"):
		return ErrCodeAuthFailed, "认证失败：用户名或密码错误，或账号已停用/已过期"

	case strings.Contains(lower, "tls key negotiation failed") ||
		strings.Contains(lower, "tls handshake failed") ||
		strings.Contains(lower, "tls error"):
		return ErrCodeTimeout, "TLS 1.3 握手失败或超时，请检查网关地址、端口与防火墙设置"

	case strings.Contains(lower, "cannot resolve host") ||
		strings.Contains(lower, "resolve:"):
		return ErrCodeDNSResolve, "无法解析网关域名，请检查本机 DNS 或网络连接"

	case strings.Contains(lower, "certificate verify failed") ||
		strings.Contains(lower, "verify error"):
		return ErrCodeCertVerify, "网关服务端证书校验未通过，请从管理平台重新导出客户端"

	case strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "econnrefused"):
		return ErrCodeConnRefused, "网关拒绝连接，请确认服务端 VPN 服务处于运行状态"

	case strings.Contains(lower, "there are no tap-windows") ||
		strings.Contains(lower, "no ovpn-dco") ||
		strings.Contains(lower, "createfile failed on tap") ||
		strings.Contains(lower, "cannot open tun/tap dev") ||
		strings.Contains(lower, "failed to open tun/tap") ||
		(strings.Contains(lower, "adapter") && strings.Contains(lower, "not found")) ||
		(strings.Contains(lower, "dco") && strings.Contains(lower, "failed")):
		if isElevated {
			return ErrCodeDriverError, "打开虚拟网卡失败，可能正被其他进程占用或驱动异常"
		}
		return ErrCodeDriverError, "虚拟网卡驱动未就绪或权限不足，请以管理员身份运行客户端"

	default:
		return "", ""
	}
}

func stopManagedProcess(proc ManagedProcess, mgmt *mgmtConn, procExit *procExitState, timeout time.Duration) {
	if mgmt != nil {
		_ = mgmt.SendLine("signal SIGTERM")
	}
	_ = waitOrStopProcess(proc, procExit, timeout)
}

func waitOrStopProcess(proc ManagedProcess, procExit *procExitState, timeout time.Duration) error {
	if procExit == nil {
		return nil
	}
	graceTimer := time.NewTimer(timeout)
	select {
	case <-procExit.exited:
		graceTimer.Stop()
		return procExit.waitErr()
	case <-graceTimer.C:
		if proc != nil {
			_ = proc.Kill()
		}
		killTimer := time.NewTimer(2 * time.Second)
		defer killTimer.Stop()
		select {
		case <-procExit.exited:
			return procExit.waitErr()
		case <-killTimer.C:
			return errors.New("等待隧道进程退出超时")
		}
	}
}

type mgmtConn struct {
	conn   net.Conn
	reader *bufio.Reader
	mu     sync.Mutex
	closed bool
}

func (m *mgmtConn) LocalPort() int {
	if m == nil || m.conn == nil {
		return 0
	}
	if tcpAddr, ok := m.conn.LocalAddr().(*net.TCPAddr); ok {
		return tcpAddr.Port
	}
	return 0
}

func (m *mgmtConn) RemotePort() int {
	if m == nil || m.conn == nil {
		return 0
	}
	if tcpAddr, ok := m.conn.RemoteAddr().(*net.TCPAddr); ok {
		return tcpAddr.Port
	}
	return 0
}

func acceptManagementClient(
	ctx context.Context,
	ln net.Listener,
	expectedPID int,
	timeout time.Duration,
	procExit *procExitState,
	verifyClientPeer func(listenPort int, peerPort int, expectedPID int) error,
) (*mgmtConn, error) {
	if ln == nil {
		return nil, errors.New("本地反向管理通道监听器未初始化")
	}
	tcpLn, ok := ln.(*net.TCPListener)
	if !ok {
		return nil, errors.New("本地反向管理通道监听器类型无效")
	}
	listenPort := tcpLn.Addr().(*net.TCPAddr).Port
	deadline := time.Now().Add(timeout)

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-procExit.exited:
			if err := procExit.waitErr(); err != nil {
				return nil, fmt.Errorf("隧道引擎在反向连接管理通道前已退出: %w", err)
			}
			return nil, errors.New("隧道引擎在反向连接管理通道前已退出")
		default:
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("等待隧道引擎反向连接本地管理端口 %d 超时", listenPort)
		}

		stepDeadline := time.Now().Add(150 * time.Millisecond)
		if stepDeadline.After(deadline) {
			stepDeadline = deadline
		}
		_ = tcpLn.SetDeadline(stepDeadline)
		conn, err := tcpLn.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return nil, fmt.Errorf("接收本地反向管理通道连接失败: %w", err)
		}

		remoteTCP, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || !remoteTCP.IP.IsLoopback() {
			_ = conn.Close()
			continue
		}
		if verifyClientPeer != nil {
			var verifyErr error
			for attempt := 0; attempt < 3; attempt++ {
				verifyErr = verifyClientPeer(listenPort, remoteTCP.Port, expectedPID)
				if verifyErr == nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if verifyErr != nil {
				_ = conn.Close()
				continue
			}
		}
		return &mgmtConn{
			conn:   conn,
			reader: bufio.NewReaderSize(conn, 16*1024),
		}, nil
	}
}

func dialManagement(
	ctx context.Context,
	port int,
	expectedPID int,
	timeout time.Duration,
	procExit *procExitState,
	verifyListener func(port int, expectedPID int) error,
) (*mgmtConn, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-procExit.exited:
			if err := procExit.waitErr(); err != nil {
				return nil, fmt.Errorf("隧道引擎在建立管理通道前已退出: %w", err)
			}
			return nil, errors.New("隧道引擎在建立管理通道前已退出")
		default:
		}

		if verifyListener != nil {
			if err := verifyListener(port, expectedPID); err != nil {
				if errors.Is(err, errMgmtPortHijacked) {
					return nil, err
				}
				lastErr = err
				if time.Now().After(deadline) {
					return nil, fmt.Errorf("等待管理端口 %d 就绪超时: %w", port, lastErr)
				}
				pollTimer := time.NewTimer(60 * time.Millisecond)
				select {
				case <-ctx.Done():
					pollTimer.Stop()
					return nil, ctx.Err()
				case <-procExit.exited:
					pollTimer.Stop()
					if perr := procExit.waitErr(); perr != nil {
						return nil, fmt.Errorf("隧道引擎提前退出: %w", perr)
					}
					return nil, errors.New("隧道引擎提前退出")
				case <-pollTimer.C:
				}
				continue
			}
		}

		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			return &mgmtConn{
				conn:   c,
				reader: bufio.NewReaderSize(c, 16*1024),
			}, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("等待管理端口 %d 就绪超时: %w", port, lastErr)
		}
		dialRetryTimer := time.NewTimer(60 * time.Millisecond)
		select {
		case <-ctx.Done():
			dialRetryTimer.Stop()
			return nil, ctx.Err()
		case <-procExit.exited:
			dialRetryTimer.Stop()
			if perr := procExit.waitErr(); perr != nil {
				return nil, fmt.Errorf("隧道引擎提前退出: %w", perr)
			}
			return nil, errors.New("隧道引擎提前退出")
		case <-dialRetryTimer.C:
		}
	}
}

// ReadLine reads a newline-delimited management line or returns early when OpenVPN
// writes the newline-free "ENTER PASSWORD:" prompt.
func (m *mgmtConn) ReadLine() (string, error) {
	const pwPrompt = "ENTER PASSWORD:"
	var buf []byte
	for {
		b, err := m.reader.ReadByte()
		if err != nil {
			if len(buf) > 0 && errors.Is(err, io.EOF) {
				return strings.TrimRight(string(buf), "\r\n"), nil
			}
			return "", err
		}
		if b == '\n' {
			return strings.TrimRight(string(buf), "\r\n"), nil
		}
		buf = append(buf, b)
		if len(buf) == len(pwPrompt) && string(buf) == pwPrompt {
			return pwPrompt, nil
		}
		if len(buf) > 64*1024 {
			return string(buf), nil
		}
	}
}

func (m *mgmtConn) SendLine(line string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	_ = m.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(m.conn, line+"\n")
	return err
}

// Authenticate performs management channel password authentication.
// When password is non-empty, it strictly requires an "ENTER PASSWORD:" challenge
// and never skips authentication on ">INFO:" banners; up to 64 interleaved ">" notifications are tolerated.
func (m *mgmtConn) Authenticate(password string) ([]string, error) {
	_ = m.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() {
		_ = m.conn.SetReadDeadline(time.Time{})
	}()

	first, err := m.ReadLine()
	if err != nil {
		return nil, err
	}
	trimmedFirst := strings.TrimSpace(first)

	if password != "" {
		if !strings.HasPrefix(trimmedFirst, "ENTER PASSWORD:") {
			return nil, fmt.Errorf("管理通道未发起密码挑战，已拒绝握手: %s", trimmedFirst)
		}
		if err := m.SendLine(password); err != nil {
			return nil, err
		}
		var early []string
		for i := 0; i < maxAuthInterleavedLines; i++ {
			resp, err := m.ReadLine()
			if err != nil {
				return nil, err
			}
			t := strings.TrimSpace(resp)
			if t == "" {
				continue
			}
			if strings.HasPrefix(t, ">") {
				early = append(early, t)
				continue
			}
			if strings.HasPrefix(t, "SUCCESS:") {
				return early, nil
			}
			if strings.HasPrefix(t, "ERROR:") {
				return nil, errors.New(strings.TrimSpace(strings.TrimPrefix(t, "ERROR:")))
			}
			return nil, fmt.Errorf("管理通道认证响应异常: %s", t)
		}
		return nil, errors.New("未收到管理通道认证确认")
	}

	if strings.HasPrefix(trimmedFirst, ">INFO:") || strings.HasPrefix(trimmedFirst, "SUCCESS:") {
		if strings.HasPrefix(trimmedFirst, ">") {
			return []string{trimmedFirst}, nil
		}
		return nil, nil
	}
	return nil, fmt.Errorf("非预期的管理通道握手响应: %s", trimmedFirst)
}

func (m *mgmtConn) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	return m.conn.Close()
}
