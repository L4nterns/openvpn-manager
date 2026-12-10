package clientengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

type ServiceCredentials struct {
	ProfileName  string `json:"profile_name"`
	ProfileHash  string `json:"profile_hash"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	OverrideHost string `json:"override_host,omitempty"`
	OverridePort int    `json:"override_port,omitempty"`
}

type ServiceInstallOptions struct {
	Profile        LoadedProfile
	ExecutablePath string
	Username       string
	Password       string
	OverrideHost   string
	OverridePort   int
}

type ServiceStatusInfo struct {
	Installed   bool                `json:"installed"`
	State       domain.ServiceState `json:"state"`
	ServiceName string              `json:"service_name"`
	ConfigPath  string              `json:"config_path,omitempty"`
	Detail      string              `json:"detail,omitempty"`
}

type ServiceManager interface {
	ServiceName(profile LoadedProfile) string
	Install(ctx context.Context, opts ServiceInstallOptions) error
	Uninstall(ctx context.Context, profile LoadedProfile) error
	Start(ctx context.Context, profile LoadedProfile) error
	Stop(ctx context.Context, profile LoadedProfile) error
	Restart(ctx context.Context, profile LoadedProfile) error
	Status(ctx context.Context, profile LoadedProfile) (ServiceStatusInfo, error)
	Run(ctx context.Context, profile LoadedProfile, engine *SessionEngine, logf func(string)) error
}

// ProfileSlug derives a deterministic, collision-resistant ASCII identifier safe for
// Windows SCM, Windows Task Scheduler, Linux systemd, and macOS launchd.
// Whenever profileHash is present, the sanitized 8-char hash suffix is ALWAYS appended
// so two profiles sharing the same ASCII name (e.g. default "corp-vpn") never collide.
func ProfileSlug(profileName, profileHash string) string {
	var b strings.Builder
	for _, r := range profileName {
		switch {
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-':
			b.WriteRune(r)
		case r == '_' || r == '.':
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	for strings.Contains(slug, "--") {
		slug = strings.ReplaceAll(slug, "--", "-")
	}
	if len(slug) > 32 {
		slug = strings.TrimRight(slug[:32], "-")
	}
	shortHash := sanitizeShortProfileHash(profileHash)
	if slug != "" && shortHash != "" {
		return slug + "-" + shortHash
	}
	if slug != "" {
		return slug
	}
	if shortHash != "" {
		return "vpn-" + shortHash
	}
	return "default"
}

func sanitizeShortProfileHash(profileHash string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(profileHash)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() == 8 {
				break
			}
		}
	}
	return b.String()
}

// ProfileDNSSlug derives a collision-free macOS DynamicStore DNS identifier that always
// incorporates the 8-character profileHash suffix when available, so distinct profiles
// sharing the same ASCII name (e.g. "corp-vpn") never collide on State:/Network/Service/EnterpriseVPN-<slug>/DNS.
func ProfileDNSSlug(profileName, profileHash string) string {
	shortHash := sanitizeShortProfileHash(profileHash)
	base := sanitizeDarwinDNSSlug(ProfileSlug(profileName, shortHash))
	if shortHash == "" {
		return base
	}
	suffix := "-" + shortHash
	if strings.HasSuffix(base, suffix) {
		return base
	}
	return base + suffix
}

func validateServiceInstallOptions(opts ServiceInstallOptions) (ServiceCredentials, error) {
	if !opts.Profile.Bound {
		return ServiceCredentials{}, errors.New("当前客户端未绑定网关配置，无法安装系统服务")
	}
	if err := validateProfileHash(opts.Profile.ProfileHash); err != nil {
		return ServiceCredentials{}, err
	}
	user := strings.TrimSpace(opts.Username)
	if err := validateSessionCredentials(user, opts.Password); err != nil {
		return ServiceCredentials{}, err
	}
	eff, err := EffectiveProfile(opts.Profile.Profile, opts.OverrideHost, opts.OverridePort)
	if err != nil {
		return ServiceCredentials{}, err
	}
	if eff.ServerHost == "" {
		return ServiceCredentials{}, errors.New("当前客户端未预置默认网关地址，请通过 --host 指定服务器 IP 或域名")
	}
	return ServiceCredentials{
		ProfileName:  opts.Profile.Profile.ProfileName,
		ProfileHash:  opts.Profile.ProfileHash,
		Username:     user,
		Password:     opts.Password,
		OverrideHost: strings.TrimSpace(opts.OverrideHost),
		OverridePort: opts.OverridePort,
	}, nil
}

func serviceEntropy(profileHash string) []byte {
	return []byte("EnterpriseVPN-ClientService-v1:" + profileHash)
}

func clientServiceNameForSlug(slug string) string {
	switch runtime.GOOS {
	case "windows":
		return version.WindowsClientServicePrefix + slug
	case "linux":
		return version.LinuxClientServicePrefix + slug + ".service"
	case "darwin":
		return version.DarwinClientDaemonPrefix + slug
	default:
		return version.ClientBinaryName + "-" + slug
	}
}

func readRegularFileVerified(p string) ([]byte, error) {
	linfo, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
	}
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

const maxManagedClientBinaryBytes = 256 << 20

// readBoundClientExecutable safely reads a regular (non-symlink) client binary and ensures
// it carries a valid trailing overlay matching profile.ProfileHash. If the binary was loaded
// from a sidecar client.profile, the validated profile is embedded into the returned bytes so
// the staged system copy is completely self-contained.
func readBoundClientExecutable(srcExe string, profile LoadedProfile) ([]byte, error) {
	if !profile.Bound {
		return nil, errors.New("当前客户端未绑定网关配置，无法复制托管副本")
	}
	if err := validateProfileHash(profile.ProfileHash); err != nil {
		return nil, err
	}
	linfo, err := os.Lstat(srcExe)
	if err != nil {
		return nil, fmt.Errorf("检查客户端程序文件失败: %w", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, srcExe)
	}
	if linfo.Size() <= 0 || linfo.Size() > maxManagedClientBinaryBytes {
		return nil, fmt.Errorf("客户端程序文件大小异常 (%d bytes): %s", linfo.Size(), srcExe)
	}
	f, err := os.Open(srcExe)
	if err != nil {
		return nil, fmt.Errorf("打开客户端程序文件失败: %w", err)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, srcExe)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxManagedClientBinaryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取客户端程序文件失败: %w", err)
	}
	if int64(len(raw)) > maxManagedClientBinaryBytes {
		return nil, fmt.Errorf("客户端程序文件超出允许大小上限: %s", srcExe)
	}

	embedded, err := domain.ReadOverlayFromExecutable(raw)
	if err == nil {
		if ProfileHash(*embedded) != profile.ProfileHash {
			return nil, errors.New("客户端程序内嵌配置校验哈希与当前会话不匹配，拒绝安装系统服务")
		}
		return raw, nil
	}
	if !errors.Is(err, domain.ErrOverlayNotFound) {
		return nil, fmt.Errorf("客户端程序内嵌配置已损坏，拒绝安装系统服务: %w", err)
	}
	// Sidecar-bound binary: embed validated profile into the managed copy so it is self-contained.
	bundledExe, err := domain.AppendOverlayToExecutable(raw, profile.Profile)
	if err != nil {
		return nil, fmt.Errorf("为系统服务副本封装内嵌配置失败: %w", err)
	}
	return bundledExe, nil
}

// verifyStagedClientBinary ensures a staged system-managed binary is a regular file with
// an intact self-contained trailing overlay matching expectedHash.
func verifyStagedClientBinary(path, expectedHash string) error {
	linfo, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("校验托管副本文件属性失败: %w", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, path)
	}
	loaded, err := VerifyProfileFromPath(path)
	if err != nil {
		return fmt.Errorf("校验托管副本内嵌配置完整性失败: %w", err)
	}
	if !loaded.Bound || loaded.Source != domain.ProfileSourceOverlay || loaded.ProfileHash != expectedHash {
		return errors.New("托管副本内嵌配置校验不匹配，拒绝注册")
	}
	if err := verifyStagedMachOSignatureIfNeeded(path); err != nil {
		return err
	}
	return nil
}

func readUnixServiceCreds(dir, profileHash string) (ServiceCredentials, error) {
	if err := validateProfileHash(profileHash); err != nil {
		return ServiceCredentials{}, err
	}
	p := filepath.Join(dir, profileHash+".json")
	if runtime.GOOS != "windows" {
		if info, err := os.Lstat(p); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return ServiceCredentials{}, fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
			}
			if info.Mode().Perm()&0o077 != 0 {
				return ServiceCredentials{}, fmt.Errorf("%w: 服务凭据文件权限过宽 %s (%#o)", ErrVaultUnsafePath, p, info.Mode().Perm())
			}
		}
	}
	raw, err := readRegularFileVerified(p)
	if err != nil {
		if errors.Is(err, ErrVaultUnsafePath) {
			return ServiceCredentials{}, err
		}
		return ServiceCredentials{}, fmt.Errorf("读取服务凭据文件失败: %w", err)
	}
	var creds ServiceCredentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return ServiceCredentials{}, fmt.Errorf("解析服务凭据配置失败: %w", err)
	}
	if strings.TrimSpace(creds.ProfileHash) != profileHash {
		return ServiceCredentials{}, errors.New("服务凭据配置哈希与当前客户端不匹配")
	}
	return creds, nil
}

type daemonTiming struct {
	initialBackoff     time.Duration
	maxBackoff         time.Duration
	authFailBackoff    time.Duration
	sessionExpBackoff  time.Duration
	stableConnDuration time.Duration
}

func defaultDaemonTiming() daemonTiming {
	return daemonTiming{
		initialBackoff:     5 * time.Second,
		maxBackoff:         30 * time.Second,
		authFailBackoff:    60 * time.Second,
		sessionExpBackoff:  1 * time.Second,
		stableConnDuration: 30 * time.Second,
	}
}

func runServiceDaemonWithLoader(
	ctx context.Context,
	engine *SessionEngine,
	baseProfile domain.ClientOverlayProfile,
	loadCreds func() (ServiceCredentials, error),
	timing daemonTiming,
	logf func(string),
) error {
	if logf == nil {
		logf = func(string) {}
	}
	if loadCreds == nil {
		return errors.New("服务凭据加载器未配置")
	}
	initialCreds, err := loadCreds()
	if err != nil {
		return err
	}
	effInit, err := EffectiveProfile(baseProfile, initialCreds.OverrideHost, initialCreds.OverridePort)
	if err != nil {
		return err
	}
	if effInit.ServerHost == "" {
		return errors.New("当前客户端未预置默认网关地址，请通过 --host 指定服务器 IP 或域名")
	}

	backoff := timing.initialBackoff
	defer engine.SetOnWake(nil)

	for {
		select {
		case <-ctx.Done():
			engine.Disconnect()
			return nil
		default:
		}

		creds, loadErr := loadCreds()
		if loadErr != nil {
			logf("服务守护：重新读取凭据库失败，沿用已载入凭据：" + loadErr.Error())
			creds = initialCreds
		} else {
			initialCreds = creds
		}

		effective, effErr := EffectiveProfile(baseProfile, creds.OverrideHost, creds.OverridePort)
		if effErr != nil {
			logf("服务守护：网关配置无效：" + effErr.Error())
			return effErr
		}
		if effective.ServerHost == "" {
			err := errors.New("当前客户端未预置默认网关地址，请通过 --host 指定服务器 IP 或域名")
			logf("服务守护：网关配置无效：" + err.Error())
			return err
		}

		// Use a 1-buffered coalescing stage wakeup signal + WaitDone() so terminal states
		// are never dropped under log floods and bytecount ticks never clone the 500-entry log slice.
		wakeCh := make(chan struct{}, 1)
		engine.SetOnWake(func() {
			select {
			case wakeCh <- struct{}{}:
			default:
			}
		})

		waitDelay := backoff
		nextBackoff := backoff
		if nextBackoff < timing.maxBackoff {
			nextBackoff *= 2
			if nextBackoff > timing.maxBackoff {
				nextBackoff = timing.maxBackoff
			}
		}

		profHash := strings.TrimSpace(creds.ProfileHash)
		if profHash == "" {
			profHash = ProfileHash(baseProfile)
		}
		svcSlug := ProfileSlug(baseProfile.ProfileName, profHash)

		logf(fmt.Sprintf("服务守护：开始连接 %s:%d (%s)", effective.ServerHost, effective.Port, strings.ToUpper(string(effective.Proto))))
		if err := engine.Connect(ConnectRequest{
			Profile:     effective,
			Username:    creds.Username,
			Password:    creds.Password,
			Mode:        TunnelModeService,
			ServiceName: clientServiceNameForSlug(svcSlug),
			ProfileHash: profHash,
		}); err != nil {
			var valErr *domain.ValidationError
			if _, busy := isTunnelBusyErr(err); busy {
				logf("服务守护：当前本机存在其他活跃隧道，稍后重试：" + err.Error())
				waitDelay = timing.maxBackoff
				nextBackoff = timing.maxBackoff
			} else if errors.Is(err, ErrElevationRequired) || errors.Is(err, ErrEngineNotFound) || errors.Is(err, ErrUnsafeRuntimePath) {
				logf("服务守护：环境或权限不可恢复，停止服务：" + err.Error())
				return err
			} else if errors.Is(err, errPermanentConnectArg) || errors.As(err, &valErr) {
				logf("服务守护：凭据或配置参数无效，停止服务：" + err.Error())
				return err
			} else {
				// Retry unknown/transient Connect errors (e.g. previous session still tearing down,
				// temporary lock or IO errors) with backoff instead of permanently stopping the service.
				logf("服务守护：发起连接遇到瞬时异常，稍后退避重试：" + err.Error())
			}
		} else {
			doneCh := engine.WaitDone()
			connectedAt := time.Time{}
			var lastStage TunnelStage
			stopCircuitBreak := false
			handleTerminal := func(snap SessionStageSnapshot) {
				if snap.ErrorCode == ErrCodeSessionReplaced || snap.ErrorCode == ErrCodeAdminKick || snap.ErrorCode == ErrCodeAuthFailed {
					reason := snap.LastError
					if reason == "" {
						reason = snap.ErrorCode
					}
					logf("服务守护：触发业务熔断 (" + snap.ErrorCode + ")，停止自动重连并安全退出（不触发反踢循环）：" + reason)
					stopCircuitBreak = true
					return
				}
				if snap.ErrorCode == ErrCodeSessionExpired {
					logf("服务守护：会话认证令牌已失效或服务端已重启，准备重新读取凭据并自动重连")
					waitDelay = timing.sessionExpBackoff
					nextBackoff = timing.initialBackoff
					return
				}
				if snap.LastError != "" {
					logf("服务守护：隧道中断：" + snap.LastError)
				}
				if snap.ErrorCode == ErrCodeCertVerify {
					waitDelay = timing.authFailBackoff
					nextBackoff = timing.authFailBackoff
					return
				}
				stable := !connectedAt.IsZero() && time.Since(connectedAt) >= timing.stableConnDuration
				if !stable && snap.ConnectedAtUnix > 0 && time.Since(time.Unix(snap.ConnectedAtUnix, 0)) >= timing.stableConnDuration {
					stable = true
				}
				if stable {
					waitDelay = timing.initialBackoff
					nextBackoff = timing.initialBackoff
				}
			}

			recordStage := func(snap SessionStageSnapshot) {
				if snap.Stage == lastStage {
					return
				}
				lastStage = snap.Stage
				switch snap.Stage {
				case StageConnected:
					if connectedAt.IsZero() {
						logf("服务守护：隧道已连接，虚拟 IP=" + snap.VirtualIP)
					} else {
						logf("服务守护：隧道已恢复连接，虚拟 IP=" + snap.VirtualIP)
					}
					connectedAt = time.Now()
				case StageReconnecting:
					logf("服务守护：" + snap.StageText)
				}
			}

			doneAttempt := false
			for !doneAttempt {
				select {
				case <-ctx.Done():
					engine.SetOnWake(nil)
					engine.Disconnect()
					return nil
				case <-wakeCh:
					snap := engine.StageSnapshot()
					recordStage(snap)
					if snap.Stage == StageFailed || snap.Stage == StageDisconnected {
						handleTerminal(snap)
						doneAttempt = true
					}
				case <-doneCh:
					snap := engine.StageSnapshot()
					recordStage(snap)
					handleTerminal(snap)
					doneAttempt = true
				}
			}
			if stopCircuitBreak {
				engine.SetOnWake(nil)
				return nil
			}
		}

		backoff = nextBackoff
		retryTimer := time.NewTimer(waitDelay)
		select {
		case <-ctx.Done():
			retryTimer.Stop()
			engine.Disconnect()
			return nil
		case <-retryTimer.C:
		}
		retryTimer.Stop()
	}
}
