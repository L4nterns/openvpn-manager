package infra

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

type ServiceController interface {
	QueryState() (domain.ServiceState, error)
	QueryAutoStart() (bool, error)
	SetAutoStart(enabled bool) error
	Start(timeout time.Duration) error
	Stop(timeout time.Duration) error
	Restart(timeout time.Duration) error
	Uninstall(timeout time.Duration) error
	IsAdmin() bool
	RequestAdminRelaunch(args []string) error
}

// ServiceInstaller is implemented by platform controllers that register the managed
// server service (Windows EnterpriseVPN-Server / Linux enterprise-vpn-server.service / macOS com.enterprisevpn.server).
type ServiceInstaller interface {
	Install() ([]string, error)
}

type tcpListenerPIDFinder interface {
	LocalTCPListenerPIDs(port int) ([]int, error)
}

type rateLimitedLogger struct {
	interval time.Duration
	lastAt   time.Time
}

func (r *rateLimitedLogger) ShouldLog(now time.Time) bool {
	if r == nil {
		return true
	}
	if r.interval <= 0 || r.lastAt.IsZero() || now.Sub(r.lastAt) >= r.interval {
		r.lastAt = now
		return true
	}
	return false
}

// probeServerDaemonPortsReadyForPID checks whether the supervised OpenVPN daemon has bound both
// its local management TCP port and (when a valid server.ovpn is readable) its configured business
// tunnel port, verifying that expectedPID (when > 0) actually owns the management TCP listener.
func probeServerDaemonPortsReadyForPID(paths RuntimePaths, mgmtPort int, expectedPID int, insp NetworkInspector) bool {
	if insp == nil {
		insp = NewSystemNetworkInspector()
	}
	if mgmtPort <= 0 {
		mgmtPort = version.MgmtPort
	}
	mgmtUp, err := insp.IsPortListening(domain.ProtoTCP, mgmtPort, version.MgmtHost)
	if err != nil || !mgmtUp {
		return false
	}
	if expectedPID > 0 {
		finder, ok := insp.(tcpListenerPIDFinder)
		if !ok {
			return false
		}
		pids, pidErr := finder.LocalTCPListenerPIDs(mgmtPort)
		if pidErr != nil {
			return false
		}
		owned := false
		for _, pid := range pids {
			if pid == expectedPID {
				owned = true
				break
			}
		}
		if !owned {
			return false
		}
	}
	if ovpnPath := paths.ServerOVPN(); ovpnPath != "" {
		if raw, rerr := ReadRegularFile(ovpnPath, 256*1024); rerr == nil {
			if parsed, perr := domain.ParseServerConfig(string(raw)); perr == nil && parsed != nil &&
				parsed.Network.Port >= 1 && parsed.Network.Port <= 65535 {
				bizUp, berr := insp.IsPortListening(parsed.Network.Proto, parsed.Network.Port, parsed.Network.BindIP)
				return berr == nil && bizUp
			}
		}
	}
	return true
}

func isServerAuthTmpFileName(name string) bool {
	return strings.HasPrefix(name, "openvpn_up_") ||
		strings.HasPrefix(name, "openvpn_acf_") ||
		strings.HasPrefix(name, "openvpn_afr_") ||
		strings.HasPrefix(name, "openvpn_apf_")
}

// SweepServerAuthTmpDir safely deletes stale OpenVPN auth temporary files (openvpn_up_*,
// openvpn_acf_*, openvpn_afr_*, openvpn_apf_*) in tmpDir that are regular single-link non-reparse files
// older than maxAge (maxAge == 0 sweeps all matching files on cold daemon startup).
func SweepServerAuthTmpDir(tmpDir string, maxAge time.Duration) {
	dir := strings.TrimSpace(tmpDir)
	if dir == "" {
		return
	}
	if err := CheckNotReparsePoint(dir); err != nil {
		return
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	now := time.Now()
	for _, entry := range entries {
		name := entry.Name()
		if !isServerAuthTmpFileName(name) {
			continue
		}
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		full := filepath.Join(dir, name)
		if err := CheckNotReparsePoint(full); err != nil {
			continue
		}
		info, ok := isSingleLinkRegularFile(full)
		if !ok {
			continue
		}
		if maxAge > 0 && now.Sub(info.ModTime()) < maxAge {
			continue
		}
		_ = os.Remove(full)
	}
}

func canonicalDaemonPath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	native := filepath.FromSlash(trimmed)
	if abs, err := filepath.Abs(native); err == nil && abs != "" {
		native = abs
	}
	if real, err := filepath.EvalSymlinks(native); err == nil && real != "" {
		native = real
	}
	return filepath.Clean(native)
}

func sameDaemonPath(a, b string) bool {
	ca := canonicalDaemonPath(a)
	cb := canonicalDaemonPath(b)
	if ca == "" || cb == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// validateDaemonServerOVPN enforces server.ovpn directive safety AND binds any
// auth-user-pass-verify executable & --data-dir strictly to the daemon's own trusted
// server binary and DataDir before OpenVPN is launched.
func validateDaemonServerOVPN(paths RuntimePaths) (string, error) {
	ovpnCfg := paths.ServerOVPN()
	rawOVPN, readErr := ReadRegularFile(ovpnCfg, domain.MaxServerConfigBytes)
	if readErr != nil {
		return "", fmt.Errorf("读取服务端配置文件 server.ovpn 失败：%w", readErr)
	}
	text := string(rawOVPN)
	if err := domain.ValidateServerOVPNDirectives(text); err != nil {
		return "", fmt.Errorf("服务端配置文件 server.ovpn 未通过安全策略校验：%w", err)
	}
	authExe, authDataDir, hasAuth, err := domain.ExtractServerOVPNAuthVerify(text)
	if err != nil {
		return "", fmt.Errorf("服务端配置文件 server.ovpn auth-user-pass-verify 校验失败：%w", err)
	}
	if !hasAuth {
		return "", nil
	}
	expectedAuthExe := strings.TrimSpace(paths.AuthExe())
	if expectedAuthExe == "" || !sameDaemonPath(authExe, expectedAuthExe) {
		return "", &EnvironmentError{
			Message: fmt.Sprintf("server.ovpn 的 auth-user-pass-verify 程序路径（%s）与受信任服务端程序（%s）不一致，已拒绝启动。", authExe, expectedAuthExe),
			Cause:   ErrPermissionDenied,
		}
	}
	if strings.TrimSpace(paths.DataDir) == "" || !sameDaemonPath(authDataDir, paths.DataDir) {
		return "", &EnvironmentError{
			Message: fmt.Sprintf("server.ovpn 的 auth-user-pass-verify --data-dir（%s）与服务端数据目录（%s）不一致，已拒绝启动。", authDataDir, paths.DataDir),
			Cause:   ErrPermissionDenied,
		}
	}
	return canonicalDaemonPath(authExe), nil
}
