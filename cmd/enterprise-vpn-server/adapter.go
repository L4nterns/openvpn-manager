package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"ovpn-manager/internal/app"
	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/serverui"
	"ovpn-manager/internal/version"
)

var _ serverui.Backend = (*backendAdapter)(nil)

type backendAdapter struct {
	svc        *app.Services
	launchArgs []string
	headless   bool

	opMu   sync.Mutex
	opLogs []serverui.OpLogEntry
}

func newBackendAdapter(svc *app.Services, launchArgs []string, headless bool) *backendAdapter {
	return &backendAdapter{
		svc:        svc,
		launchArgs: append([]string(nil), launchArgs...),
		headless:   headless,
	}
}

func (a *backendAdapter) recordOp(level, action, message string) {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.opLogs = append(a.opLogs, serverui.OpLogEntry{
		Timestamp: time.Now().Format("2006-01-02 15:04:05"),
		Level:     level,
		Action:    action,
		Message:   message,
	})
	if len(a.opLogs) > 200 {
		drop := len(a.opLogs) - 200
		copy(a.opLogs, a.opLogs[drop:])
		clear(a.opLogs[200:])
		a.opLogs = a.opLogs[:200]
	}
}

type mappedServiceError struct {
	sentinel error
	cause    error
	message  string
}

func (e *mappedServiceError) Error() string {
	return e.message
}

func (e *mappedServiceError) Unwrap() []error {
	return []error{e.sentinel, e.cause}
}

func mapServiceError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, infra.ErrElevationCanceled) {
		return &mappedServiceError{
			sentinel: serverui.ErrConflict,
			cause:    err,
			message:  "已取消管理员权限授权。",
		}
	}
	if errors.Is(err, infra.ErrPermissionDenied) {
		return fmt.Errorf("%w：%v", serverui.ErrPrivilegeNeeded, err)
	}
	if errors.Is(err, bundled.ErrRuntimeNotBundled) {
		return fmt.Errorf("%w：%v", serverui.ErrUnsupported, err)
	}
	if errors.Is(err, infra.ErrOpenVPNNotReady) {
		return fmt.Errorf("%w：%v", serverui.ErrPrecondition, err)
	}
	if strings.Contains(err.Error(), "未包含") && strings.Contains(err.Error(), "客户端模板二进制") {
		return fmt.Errorf("%w：%v", serverui.ErrArtifactMissing, err)
	}
	var valErr *domain.ValidationError
	if errors.As(err, &valErr) {
		if strings.Contains(valErr.Message, "已存在") {
			return fmt.Errorf("%w：%v", serverui.ErrConflict, err)
		}
		if strings.Contains(valErr.Message, "不存在") {
			return fmt.Errorf("%w：%v", serverui.ErrNotFound, err)
		}
	}
	var pkiErr *infra.PKIStoreError
	if errors.As(err, &pkiErr) {
		if strings.Contains(pkiErr.Message, "已存在") {
			return fmt.Errorf("%w：%v", serverui.ErrConflict, err)
		}
		return fmt.Errorf("%w：%v", serverui.ErrPrecondition, err)
	}
	return err
}

func formatCertSerialHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02X", v)
	}
	return strings.Join(parts, ":")
}

func readCertMeta(certPath string) (serial, notBefore, notAfter string) {
	raw, err := infra.ReadRegularFile(certPath, 128*1024)
	if err != nil {
		return "", "", ""
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return "", "", ""
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", "", ""
	}
	if cert.SerialNumber != nil {
		serial = formatCertSerialHex(cert.SerialNumber.Bytes())
	}
	notBefore = cert.NotBefore.In(time.Local).Format("2006-01-02")
	notAfter = cert.NotAfter.In(time.Local).Format("2006-01-02")
	return serial, notBefore, notAfter
}

func buildCertDetail(pkiDir string, summary domain.CertSummary) serverui.CertDetail {
	detail := serverui.CertDetail{
		CertSummary:  summary,
		KeyAlgorithm: "ECDSA P-256",
	}
	if pkiDir == "" {
		return detail
	}
	caSerial, caNotBefore, caNotAfter := readCertMeta(filepath.Join(pkiDir, "ca.crt"))
	srvSerial, _, _ := readCertMeta(filepath.Join(pkiDir, "server.crt"))
	detail.CASerial = caSerial
	detail.ServerSerial = srvSerial
	if caNotBefore != "" && caNotAfter != "" {
		remainText := fmt.Sprintf("余 %d 天", summary.CADaysLeft)
		if summary.CADaysLeft < 0 {
			remainText = "已过期"
		} else if summary.CADaysLeft == 0 {
			remainText = "不足 24 小时"
		}
		detail.CARange = fmt.Sprintf("%s 至 %s (%s)", caNotBefore, caNotAfter, remainText)
	}
	if _, err := os.Stat(filepath.Join(pkiDir, "ta.key")); err == nil {
		detail.TAKeyPresent = true
	}
	return detail
}

type openVPNVersionCacheEntry struct {
	size    int64
	modNano int64
	version string
}

var (
	openVPNVersionMu     sync.Mutex
	openVPNVersionCache  = map[string]openVPNVersionCacheEntry{}
	openVPNVersionRunner = runHiddenOutput
)

func detectOpenVPNVersionStringContext(ctx context.Context, exePath string) string {
	if exePath == "" {
		return ""
	}
	cleanPath := filepath.Clean(exePath)
	info, err := os.Stat(cleanPath)
	if err != nil || info.IsDir() {
		return ""
	}
	size := info.Size()
	modNano := info.ModTime().UnixNano()

	openVPNVersionMu.Lock()
	if entry, ok := openVPNVersionCache[cleanPath]; ok && entry.size == size && entry.modNano == modNano {
		openVPNVersionMu.Unlock()
		return entry.version
	}
	runner := openVPNVersionRunner
	openVPNVersionMu.Unlock()

	out, err := runner(ctx, cleanPath, "--version")
	if err != nil && len(out) == 0 {
		return ""
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	ver := ""
	if fields := strings.Fields(line); len(fields) >= 2 && strings.EqualFold(fields[0], "OpenVPN") {
		ver = "OpenVPN " + fields[1]
	}
	if ver != "" {
		openVPNVersionMu.Lock()
		openVPNVersionCache[cleanPath] = openVPNVersionCacheEntry{
			size:    size,
			modNano: modNano,
			version: ver,
		}
		openVPNVersionMu.Unlock()
	}
	return ver
}

func describeDriftFlags(flags []domain.DriftFlag, conflictingOVPN []string) []string {
	out := make([]string, 0, len(flags))
	for _, f := range flags {
		switch f {
		case domain.DriftUnconfigured:
			out = append(out, "尚未部署 server.ovpn，请在「网络与服务」应用服务端配置。")
		case domain.DriftPKIMissing:
			out = append(out, "PKI 证书未初始化或已失效，请初始化或续签证书。")
		case domain.DriftPKIMismatch:
			out = append(out, "已部署证书与最新 PKI 不一致，请重新应用配置使其生效。")
		case domain.DriftPathMismatch:
			out = append(out, "server.ovpn 中的运行路径与当前数据目录不一致，请重新应用配置。")
		case domain.DriftConflictingOVPN:
			if len(conflictingOVPN) > 0 {
				out = append(out, fmt.Sprintf("配置目录存在多余的 .ovpn 文件（%s），请手动清理以避免 OpenVPN 服务冲突。", strings.Join(conflictingOVPN, "、")))
			} else {
				out = append(out, "配置目录存在多余的 .ovpn 文件，请手动清理以避免 OpenVPN 服务冲突。")
			}
		case domain.DriftUserProfileDir:
			out = append(out, fmt.Sprintf("当前数据目录位于用户个人或临时目录，请改用机器级目录（如 %s）。", infra.DefaultServerDataDir()))
		case domain.DriftIRouteUnapplied:
			out = append(out, "账号节点子网 iroutes 已变更，尚未写入 server.ovpn，请重新应用网络配置。")
		}
	}
	return out
}

func calendarDaysBetween(from, to time.Time) int {
	fromLocal := from.In(time.Local)
	toLocal := to.In(time.Local)
	fromUTC := time.Date(fromLocal.Year(), fromLocal.Month(), fromLocal.Day(), 0, 0, 0, 0, time.UTC)
	toUTC := time.Date(toLocal.Year(), toLocal.Month(), toLocal.Day(), 0, 0, 0, 0, time.UTC)
	return int(toUTC.Sub(fromUTC) / (24 * time.Hour))
}

func accountToView(acct domain.Account, now time.Time, onlineSet map[string]bool) serverui.AccountView {
	v := serverui.AccountView{
		Username:  acct.Username,
		Enabled:   acct.Enabled,
		Expired:   acct.IsExpired(now),
		FixedIP:   acct.FixedIP,
		ExpiresAt: acct.ExpiresAt,
		IRoutes:   append([]string(nil), acct.IRoutes...),
		Online:    onlineSet[strings.ToLower(acct.Username)],
	}
	if acct.ExpiresAt != "" {
		if exp, err := time.ParseInLocation("2006-01-02", acct.ExpiresAt, time.Local); err == nil {
			days := calendarDaysBetween(now, exp)
			v.ExpiresInDays = &days
		}
	}
	return v
}

func (a *backendAdapter) GetDashboard(ctx context.Context) (*serverui.DashboardSnapshot, error) {
	health := a.svc.InspectHealth()
	accounts := health.Accounts
	sessions := health.OnlineSessions

	netCfg := domain.DefaultServerNetworkConfig()
	if health.AppliedConfig != nil {
		netCfg = *health.AppliedConfig
	}
	layout, _ := domain.ComputePoolLayout(netCfg.VPNNetwork)

	now := time.Now()
	enabledCount := 0
	hasActiveIRoutes := len(domain.CollectActiveClientIRoutes(accounts, now)) > 0
	for _, acct := range accounts {
		if acct.Enabled && !acct.IsExpired(now) {
			enabledCount++
		}
	}

	svcInstalled := health.Paths.OpenVPNInstalled && health.ServiceState != domain.ServiceNotInstalled
	dataPlaneMode := ""
	dcoAvail := false
	adapterName := ""
	driverName := ""
	if svcInstalled {
		dataPlaneMode = "userspace"
		switch runtime.GOOS {
		case "windows":
			adapterName = version.WindowsServerAdapterName
			if infra.IsWindowsTAPMode() {
				dataPlaneMode = "tap-windows6"
				driverName = "tap-windows6"
			} else {
				dcoAvail = true
				dataPlaneMode = "ovpn-dco"
				driverName = "ovpn-dco"
			}
		case "linux":
			adapterName = "tun"
			driverName = "系统原生 TUN"
		case "darwin":
			adapterName = "utun"
			driverName = "系统原生 utun"
		}
	}

	fwdNeeded := len(netCfg.PushRoutes) > 0 || netCfg.RedirectGateway || len(health.AppliedIRoutes) > 0 || hasActiveIRoutes || netCfg.ClientToClient
	osLabel := runtime.GOOS
	switch runtime.GOOS {
	case "windows":
		osLabel = "Windows"
	case "linux":
		osLabel = "Linux"
	case "darwin":
		osLabel = "macOS"
	}

	ovpnVersion := detectOpenVPNVersionStringContext(ctx, health.Paths.OpenVPNExe)
	if ovpnVersion == "" && health.Paths.BundledRuntimeAvailable {
		ovpnVersion = infra.BundledOpenVPNVersion()
	}

	recent := sessions
	if len(recent) > 8 {
		recent = recent[:8]
	}

	hasServerData := health.Cert.Present || len(accounts) > 0
	if !hasServerData && strings.TrimSpace(health.Paths.DataDir) != "" {
		if _, statErr := os.Lstat(health.Paths.DataDir); statErr == nil {
			hasServerData = true
		}
	}
	hasResidualEnv := infra.HasResidualServerManagedEnv(health.Paths)

	return &serverui.DashboardSnapshot{
		AppVersion:            version.Version,
		ProductName:           version.ServerProductName,
		OSName:                osLabel,
		Arch:                  runtime.GOARCH,
		DataDir:               health.Paths.DataDir,
		IsAdmin:               health.IsAdmin,
		CanElevate:            !a.headless && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && !health.IsAdmin,
		RuntimeInstalled:      health.Paths.OpenVPNInstalled,
		OpenVPNPath:           health.Paths.OpenVPNExe,
		OpenVPNVersion:        ovpnVersion,
		ServiceName:           health.ServiceName,
		ServiceState:          health.ServiceState,
		ServiceAutoStart:      health.ServiceAutoStart,
		AdapterName:           adapterName,
		DriverName:            driverName,
		PortListening:         health.PortListening,
		MgmtConnected:         health.MgmtListening,
		DCOAvailable:          dcoAvail,
		DataPlaneMode:         dataPlaneMode,
		IPv4ForwardingEnabled: health.IPv4ForwardingEnabled,
		IPv4ForwardingNeeded:  fwdNeeded,
		HasBackupableData:     a.svc.HasBackupableData(),
		HasServerData:         hasServerData,
		HasResidualEnv:        hasResidualEnv,
		DriftFlags:            health.DriftFlags,
		DriftDetails:          describeDriftFlags(health.DriftFlags, health.ConflictingOVPNFiles),
		Network:               netCfg,
		PoolLayout:            serverui.NewPoolLayoutView(layout),
		AppliedIRoutes:        health.AppliedIRoutes,
		Cert:                  buildCertDetail(health.Paths.PKIDir(), health.Cert),
		Settings: domain.AppSettings{
			PublicHost:  health.Settings.PublicHost,
			ProfileName: health.Settings.ProfileName,
		},
		AccountsTotal:   len(accounts),
		AccountsEnabled: enabledCount,
		OnlineCount:     health.OnlineCount,
		TotalRxBytes:    health.TotalBytesRx,
		TotalTxBytes:    health.TotalBytesTx,
		RecentSessions:  recent,
		AvailableArtifacts: serverui.ArtifactAvailability{
			WindowsExe: health.HasClientStubWindows,
			LinuxBin:   health.HasClientStubLinux,
			DarwinBin:  health.HasClientStubDarwin,
		},
		TLSVersionMin: version.TLSVersionMin,
		DataCiphers:   version.DataCiphers,
		TLSGroups:     version.TLSGroups,
		UpdatedAt:     time.Now(),
	}, nil
}

func (a *backendAdapter) StartService(_ context.Context) (*serverui.ServiceActionResult, error) {
	res, err := a.svc.StartService()
	if err != nil {
		a.recordOp("error", "service_start", err.Error())
		return nil, mapServiceError(err)
	}
	if res.Warning != "" {
		a.recordOp("warn", "service_start", res.Warning)
	} else {
		a.recordOp("info", "service_start", "已启动 OpenVPN 服务")
	}
	h := a.svc.InspectHealth()
	return &serverui.ServiceActionResult{
		ServiceState: h.ServiceState,
		Message:      "服务已启动。",
		Warning:      res.Warning,
		Logs:         res.Logs,
	}, nil
}

func (a *backendAdapter) RestartService(_ context.Context) (*serverui.ServiceActionResult, error) {
	res, err := a.svc.RestartService()
	if err != nil {
		a.recordOp("error", "service_restart", err.Error())
		return nil, mapServiceError(err)
	}
	if res.Warning != "" {
		a.recordOp("warn", "service_restart", res.Warning)
	} else {
		a.recordOp("info", "service_restart", "已重启 OpenVPN 服务")
	}
	h := a.svc.InspectHealth()
	return &serverui.ServiceActionResult{
		ServiceState: h.ServiceState,
		Message:      "服务已重启。",
		Warning:      res.Warning,
		Logs:         res.Logs,
	}, nil
}

func (a *backendAdapter) StopService(_ context.Context) (*serverui.ServiceActionResult, error) {
	res, err := a.svc.StopService()
	if err != nil {
		a.recordOp("error", "service_stop", err.Error())
		return nil, mapServiceError(err)
	}
	a.recordOp("info", "service_stop", "已停止 OpenVPN 服务")
	h := a.svc.InspectHealth()
	return &serverui.ServiceActionResult{
		ServiceState:     h.ServiceState,
		ServiceAutoStart: h.ServiceAutoStart,
		Message:          "服务已停止。",
		Logs:             res.Logs,
	}, nil
}

func (a *backendAdapter) SetServiceAutoStart(_ context.Context, enabled bool) (*serverui.ServiceActionResult, error) {
	res, err := a.svc.SetServiceAutoStart(enabled)
	if err != nil {
		a.recordOp("error", "service_autostart", err.Error())
		return nil, mapServiceError(err)
	}
	msg := "已关闭系统服务开机自动启动。"
	if enabled {
		msg = "已开启系统服务开机自动启动。"
	}
	a.recordOp("info", "service_autostart", msg)
	h := a.svc.InspectHealth()
	return &serverui.ServiceActionResult{
		ServiceState:     h.ServiceState,
		ServiceAutoStart: h.ServiceAutoStart,
		Message:          msg,
		Logs:             res.Logs,
	}, nil
}

func (a *backendAdapter) UninstallServer(_ context.Context, expectedPurgeFingerprint string) (*serverui.ServiceActionResult, error) {
	res, err := a.svc.UninstallServerWithPurgeFingerprint(expectedPurgeFingerprint, true)
	if err != nil {
		if res.Warning != "" {
			a.recordOp("error", "service_uninstall", err.Error()+"（注意："+res.Warning+"）")
			return nil, fmt.Errorf("%w（注意：%s）", mapServiceError(err), res.Warning)
		}
		a.recordOp("error", "service_uninstall", err.Error())
		return nil, mapServiceError(err)
	}
	msg := "已彻底卸载服务并清空全部数据。"
	if res.Warning != "" {
		msg = "已卸载服务并清空数据，但部分清理项未完全完成。"
		a.recordOp("warn", "service_uninstall", msg+" "+res.Warning)
	} else {
		a.recordOp("warn", "service_uninstall", msg)
	}
	h := a.svc.InspectHealth()
	return &serverui.ServiceActionResult{
		ServiceState:     h.ServiceState,
		ServiceAutoStart: h.ServiceAutoStart,
		Message:          msg,
		Warning:          res.Warning,
		Logs:             res.Logs,
	}, nil
}

func (a *backendAdapter) ElevateSelf(_ context.Context) error {
	if a.headless {
		return fmt.Errorf("%w：无头 Web 控制台不支持窗口内提权重启，请使用管理员终端重新运行", serverui.ErrUnsupported)
	}
	if err := a.svc.RequestAdminRelaunch(a.launchArgs); err != nil {
		return mapServiceError(err)
	}
	a.recordOp("info", "elevate", "已发起管理员权限重启请求")
	return nil
}

func (a *backendAdapter) ListAccounts(_ context.Context) ([]serverui.AccountView, error) {
	accounts, err := a.svc.ListAccounts()
	if err != nil {
		return nil, mapServiceError(err)
	}
	sessions, _ := a.svc.ListOnlineSessions()
	onlineSet := make(map[string]bool, len(sessions))
	for _, sess := range sessions {
		onlineSet[strings.ToLower(sess.CN)] = true
	}
	now := time.Now()
	views := make([]serverui.AccountView, len(accounts))
	for i, acct := range accounts {
		views[i] = accountToView(acct, now, onlineSet)
	}
	return views, nil
}

func (a *backendAdapter) CreateAccount(_ context.Context, req serverui.CreateAccountRequest) (*serverui.AccountMutationResult, error) {
	created, err := a.svc.CreateAccount(app.CreateAccountInput{
		Username:  req.Username,
		Password:  req.Password,
		Enabled:   req.Enabled,
		FixedIP:   req.FixedIP,
		ExpiresAt: req.ExpiresAt,
		IRoutes:   req.IRoutes,
	})
	if err != nil {
		return nil, mapServiceError(err)
	}
	a.recordOp("info", "account_create", "已创建账号："+created.Username)
	return &serverui.AccountMutationResult{
		Account:     accountToView(created, time.Now(), nil),
		IRouteDrift: a.svc.HasIRouteDrift(),
		Message:     fmt.Sprintf("已创建账号 %s。", created.Username),
	}, nil
}

func (a *backendAdapter) UpdateAccount(_ context.Context, req serverui.UpdateAccountRequest) (*serverui.AccountMutationResult, error) {
	updated, res, err := a.svc.UpdateAccount(app.UpdateAccountInput{
		Username:  req.Username,
		Password:  req.Password,
		Enabled:   req.Enabled,
		FixedIP:   req.FixedIP,
		ExpiresAt: req.ExpiresAt,
		IRoutes:   req.IRoutes,
	})
	if err != nil {
		return nil, mapServiceError(err)
	}
	a.recordOp("info", "account_update", "已更新账号："+updated.Username)
	msg := fmt.Sprintf("已更新账号 %s。", updated.Username)
	if res.Warning != "" {
		msg = res.Warning
	}
	return &serverui.AccountMutationResult{
		Account:     accountToView(updated, time.Now(), nil),
		IRouteDrift: a.svc.HasIRouteDrift(),
		Message:     msg,
	}, nil
}

func (a *backendAdapter) SetAccountEnabled(_ context.Context, username string, enabled bool) (*serverui.AccountMutationResult, error) {
	res, err := a.svc.SetAccountEnabled(username, enabled)
	if err != nil {
		return nil, mapServiceError(err)
	}
	stateText := "禁用"
	if enabled {
		stateText = "启用"
	}
	a.recordOp("info", "account_toggle", fmt.Sprintf("已%s账号：%s", stateText, username))
	accounts, _ := a.svc.ListAccounts()
	var view serverui.AccountView
	for _, acct := range accounts {
		if strings.EqualFold(acct.Username, username) {
			view = accountToView(acct, time.Now(), nil)
			break
		}
	}
	msg := fmt.Sprintf("已%s账号 %s。", stateText, username)
	if res.Warning != "" {
		msg = res.Warning
	}
	return &serverui.AccountMutationResult{
		Account:     view,
		IRouteDrift: a.svc.HasIRouteDrift(),
		Message:     msg,
	}, nil
}

func (a *backendAdapter) DeleteAccount(_ context.Context, username string) (*serverui.AccountMutationResult, error) {
	res, err := a.svc.DeleteAccount(username)
	if err != nil {
		return nil, mapServiceError(err)
	}
	a.recordOp("info", "account_delete", "已删除账号："+username)
	msg := fmt.Sprintf("已删除账号 %s。", username)
	if res.Warning != "" {
		msg = res.Warning
	}
	return &serverui.AccountMutationResult{
		Account:     serverui.AccountView{Username: username},
		IRouteDrift: a.svc.HasIRouteDrift(),
		Message:     msg,
	}, nil
}

func (a *backendAdapter) InitPKI(_ context.Context, overwrite bool) (*serverui.PKIOperationResult, error) {
	res, err := a.svc.InitPKI(overwrite)
	if err != nil {
		a.recordOp("error", "pki_init", err.Error())
		return nil, mapServiceError(err)
	}
	if res.Warning != "" {
		a.recordOp("warn", "pki_init", res.Warning)
	} else {
		a.recordOp("info", "pki_init", "已完成 PKI 根证书与服务端密钥初始化")
	}
	h := a.svc.InspectHealth()
	return &serverui.PKIOperationResult{
		Cert:       buildCertDetail(h.Paths.PKIDir(), h.Cert),
		BackupPath: res.BackupPath,
		Warning:    res.Warning,
		Logs:       res.Logs,
	}, nil
}

func (a *backendAdapter) RenewServerCert(_ context.Context) (*serverui.PKIOperationResult, error) {
	res, err := a.svc.RenewServerCert()
	if err != nil {
		a.recordOp("error", "pki_renew", err.Error())
		return nil, mapServiceError(err)
	}
	if res.Warning != "" {
		a.recordOp("warn", "pki_renew", res.Warning)
	} else {
		a.recordOp("info", "pki_renew", "已完成服务端证书私钥轮换与续签")
	}
	h := a.svc.InspectHealth()
	return &serverui.PKIOperationResult{
		Cert:       buildCertDetail(h.Paths.PKIDir(), h.Cert),
		BackupPath: res.BackupPath,
		Warning:    res.Warning,
		Logs:       res.Logs,
	}, nil
}

func (a *backendAdapter) CheckSubnetConflicts(_ context.Context, targetSubnet string) ([]domain.SubnetConflict, error) {
	conflicts, err := a.svc.PreviewSubnetChange(targetSubnet)
	if err != nil {
		return nil, mapServiceError(err)
	}
	return conflicts, nil
}

func (a *backendAdapter) ApplyNetworkConfig(_ context.Context, req serverui.ApplyNetworkRequest) (*serverui.ApplyNetworkResult, error) {
	conflicts, _ := a.svc.PreviewSubnetChange(req.Config.VPNNetwork)
	res, err := a.svc.ApplyNetworkConfig(req.Config, req.MigrationStrategy)
	if err != nil {
		a.recordOp("error", "network_apply", err.Error())
		return nil, mapServiceError(err)
	}
	h := a.svc.InspectHealth()
	serviceRunning := h.ServiceState == domain.ServiceRunning
	if serviceRunning {
		a.recordOp("info", "network_apply", fmt.Sprintf("已应用网络配置（%s/%d，网段 %s）并重启服务", strings.ToUpper(string(req.Config.Proto)), req.Config.Port, req.Config.VPNNetwork))
	} else {
		a.recordOp("info", "network_apply", fmt.Sprintf("已保存网络配置（%s/%d，网段 %s），服务当前处于停止状态", strings.ToUpper(string(req.Config.Proto)), req.Config.Port, req.Config.VPNNetwork))
	}

	validated, _ := domain.ValidateServerNetworkConfig(req.Config)
	layout, _ := domain.ComputePoolLayout(validated.VPNNetwork)
	logs := append([]string(nil), res.Logs...)
	if res.Warning != "" {
		logs = append(logs, "注意："+res.Warning)
	}
	migratedCount := 0
	if req.MigrationStrategy != "" && req.MigrationStrategy != domain.SubnetStrategyAbort {
		migratedCount = len(conflicts)
	}
	return &serverui.ApplyNetworkResult{
		Applied:          validated,
		PoolLayout:       serverui.NewPoolLayoutView(layout),
		MigratedAccounts: migratedCount,
		ServiceRestarted: serviceRunning,
		Warning:          res.Warning,
		Logs:             logs,
	}, nil
}

func (a *backendAdapter) GetFirewallCommands(_ context.Context, cfg domain.ServerNetworkConfig) (*serverui.FirewallCommands, error) {
	validated, err := domain.ValidateServerNetworkConfig(cfg)
	if err != nil {
		return nil, err
	}
	h := a.svc.InspectHealth()
	hasIRoutes := false
	if h.AppliedConfig != nil {
		hasIRoutes = len(h.AppliedIRoutes) > 0
	} else {
		hasIRoutes = len(domain.CollectActiveClientIRoutes(h.Accounts, time.Now())) > 0
	}
	linuxIptables := domain.BuildLinuxIptablesCommands(validated, hasIRoutes)
	return &serverui.FirewallCommands{
		WindowsPowerShell: domain.BuildFirewallCommands(validated, hasIRoutes),
		LinuxUFW:          domain.BuildLinuxUFWCommands(validated, hasIRoutes),
		LinuxFirewalld:    domain.BuildLinuxFirewalldCommands(validated, hasIRoutes),
		LinuxIptables:     linuxIptables,
		LinuxShell:        linuxIptables,
		DarwinShell:       domain.BuildDarwinFirewallCommands(validated, hasIRoutes),
		DarwinNote:        domain.BuildDarwinFirewallNote(validated, hasIRoutes),
	}, nil
}

func (a *backendAdapter) SaveAppSettings(_ context.Context, settings domain.AppSettings) (domain.AppSettings, error) {
	cur := a.svc.GetSettings()
	saved, err := a.svc.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  cur.OpenVPNDir,
		PublicHost:  settings.PublicHost,
		ProfileName: settings.ProfileName,
	})
	if err != nil {
		return domain.AppSettings{}, mapServiceError(err)
	}
	hostText := saved.PublicHost
	if hostText == "" {
		hostText = "未预置"
	}
	a.recordOp("info", "settings_save", fmt.Sprintf("已保存分发配置（默认地址 %s，标识名 %s）", hostText, saved.ProfileName))
	return domain.AppSettings{
		PublicHost:  saved.PublicHost,
		ProfileName: saved.ProfileName,
	}, nil
}

func (a *backendAdapter) ExportArtifact(_ context.Context, req serverui.ExportArtifactRequest) (*serverui.ExportedArtifact, error) {
	var (
		art app.ExportArtifact
		err error
	)
	switch req.Kind {
	case serverui.ArtifactWindowsExe:
		art, err = a.svc.ExportClientBinaryWithExplicitHost("windows-amd64", req.PublicHost, req.HasPublicHost, req.ProfileName)
	case serverui.ArtifactLinuxBin:
		art, err = a.svc.ExportClientBinaryWithExplicitHost("linux-amd64", req.PublicHost, req.HasPublicHost, req.ProfileName)
	case serverui.ArtifactDarwinBin:
		art, err = a.svc.ExportClientBinaryWithExplicitHost("darwin-arm64", req.PublicHost, req.HasPublicHost, req.ProfileName)
	case serverui.ArtifactClientOVPN:
		art, err = a.svc.ExportStandardOVPNWithExplicitHost(req.PublicHost, req.HasPublicHost, req.ProfileName)
	default:
		return nil, &domain.ValidationError{Field: "kind", Message: fmt.Sprintf("不支持的导出产物类型：%s", req.Kind)}
	}
	if err != nil {
		return nil, mapServiceError(err)
	}
	a.recordOp("info", "export", fmt.Sprintf("已导出客户端产物：%s（%s）", art.Filename, domain.FormatBytes(int64(len(art.Data)))))
	return &serverui.ExportedArtifact{
		Filename:        art.Filename,
		ContentType:     art.MIMEType,
		Data:            art.Data,
		DataFingerprint: art.DataFingerprint,
	}, nil
}

func (a *backendAdapter) ExportBackup(_ context.Context) (*serverui.ExportedArtifact, error) {
	art, err := a.svc.ExportBackup()
	if err != nil {
		a.recordOp("error", "backup_export", err.Error())
		return nil, mapServiceError(err)
	}
	a.recordOp("info", "backup_export", fmt.Sprintf("已导出服务端数据备份：%s（%s）", art.Filename, domain.FormatBytes(int64(len(art.Data)))))
	return &serverui.ExportedArtifact{
		Filename:        art.Filename,
		ContentType:     art.MIMEType,
		Data:            art.Data,
		DataFingerprint: art.DataFingerprint,
	}, nil
}

func (a *backendAdapter) ImportBackup(_ context.Context, zipData []byte) (*serverui.OperationResult, error) {
	res, err := a.svc.ImportBackup(zipData)
	if err != nil {
		a.recordOp("error", "backup_import", err.Error())
		return nil, mapServiceError(err)
	}
	if res.Warning != "" {
		a.recordOp("warn", "backup_import", res.Warning)
	} else {
		a.recordOp("info", "backup_import", "已从备份归档恢复服务端证书、账号与配置")
	}
	return &serverui.OperationResult{
		OK:      true,
		Message: "服务端备份已导入并恢复。",
		Warning: res.Warning,
		Logs:    res.Logs,
	}, nil
}

func (a *backendAdapter) ListOnlineSessions(_ context.Context) ([]domain.OnlineSession, error) {
	sessions, err := a.svc.ListOnlineSessions()
	if err != nil {
		return nil, mapServiceError(err)
	}
	return sessions, nil
}

func (a *backendAdapter) DisconnectSession(_ context.Context, req serverui.DisconnectSessionRequest) error {
	cn := strings.TrimSpace(req.CN)
	realAddr := strings.TrimSpace(req.RealAddr)
	if realAddr != "" {
		if err := a.svc.KickSession("", realAddr); err != nil {
			return mapServiceError(err)
		}
		label := realAddr
		if cn != "" {
			label = cn + " (" + realAddr + ")"
		}
		a.recordOp("info", "session_kick", "已强制断开在线会话："+label)
		return nil
	}
	if err := a.svc.KickSession(cn, ""); err != nil {
		return mapServiceError(err)
	}
	a.recordOp("info", "session_kick", "已强制断开在线会话："+cn)
	return nil
}

func (a *backendAdapter) GetServerLogs(_ context.Context, maxLines int) (*serverui.ServerLogSnapshot, error) {
	lines, err := a.svc.ReadServerLogTail(maxLines)
	if err != nil {
		return nil, mapServiceError(err)
	}
	h := a.svc.InspectHealth()
	return &serverui.ServerLogSnapshot{
		Lines:      lines,
		LogPath:    h.Paths.ServerLog(),
		TotalLines: len(lines),
	}, nil
}

func (a *backendAdapter) GetOperationLogs(_ context.Context) ([]serverui.OpLogEntry, error) {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	cp := make([]serverui.OpLogEntry, len(a.opLogs))
	copy(cp, a.opLogs)
	return cp, nil
}
