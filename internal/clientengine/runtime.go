package clientengine

import (
	"context"
	"errors"
	"strings"

	"ovpn-manager/internal/version"
)

var (
	ErrElevationRequired = errors.New("需要管理员权限才能建立连接")
	ErrElevationCanceled = errors.New("已取消管理员权限授权")
	ErrEngineNotFound    = errors.New("未找到可用的 OpenVPN 隧道引擎")
	ErrUnsafeRuntimePath = errors.New("运行时目录路径包含不安全的符号链接或重解析点")
)

type RuntimeStatus struct {
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	IsElevated    bool   `json:"is_elevated"`
	CanElevate    bool   `json:"can_elevate"`
	EngineReady   bool   `json:"engine_ready"`
	EnginePath    string `json:"engine_path,omitempty"`
	DriverReady   bool   `json:"driver_ready"`
	AdapterReady  bool   `json:"adapter_ready"`
	DriverName    string `json:"driver_name,omitempty"`
	DriverVersion string `json:"driver_version,omitempty"`
	RuntimeDir    string `json:"runtime_dir,omitempty"`
	Summary       string `json:"summary"`
	PrivilegeHint string `json:"privilege_hint,omitempty"`
	Transient     bool   `json:"-"`
}

type PreparedEngine struct {
	OpenVPNPath   string
	RuntimeDir    string
	AdapterName   string
	ExtraArgs     []string
	UseMgmtClient bool
}

type ManagedProcess interface {
	PID() int
	Wait() error
	Kill() error
	Close() error
}

type RuntimeBackend interface {
	Inspect() RuntimeStatus
	Prepare(ctx context.Context, logf func(string)) (PreparedEngine, error)
	StartProcess(ctx context.Context, exePath string, args []string, workDir string) (ManagedProcess, error)
	ElevateSelf(extraArgs []string) error
}

type AdapterInfo struct {
	Name   string
	GUID   string
	Driver string
}

// ParseShowAdapters parses output of `openvpn.exe --show-adapters`.
// Example line: `'OpenVPN Data Channel Offload' {GUID} ovpn-dco`
func ParseShowAdapters(output string) []AdapterInfo {
	var adapters []AdapterInfo
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	for _, raw := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || !strings.HasPrefix(line, "'") {
			continue
		}
		endQuote := strings.Index(line[1:], "'")
		if endQuote < 0 {
			continue
		}
		name := line[1 : 1+endQuote]
		rest := strings.Fields(strings.TrimSpace(line[2+endQuote:]))
		info := AdapterInfo{Name: name}
		if len(rest) >= 1 {
			info.GUID = rest[0]
		}
		if len(rest) >= 2 {
			info.Driver = strings.ToLower(rest[1])
		}
		adapters = append(adapters, info)
	}
	return adapters
}

// ParseTapctlList parses `tapctl.exe list` tab-separated output into adapter entries.
func ParseTapctlList(output string) []AdapterInfo {
	var adapters []AdapterInfo
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	for _, raw := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		info := AdapterInfo{
			GUID: strings.TrimSpace(parts[0]),
			Name: strings.TrimSpace(parts[1]),
		}
		if len(parts) >= 3 {
			info.Driver = strings.ToLower(strings.TrimSpace(parts[2]))
		}
		adapters = append(adapters, info)
	}
	return adapters
}

// SelectClientAdapterForDriver returns the dedicated client virtual adapter (EnterpriseVPN-Client)
// matching the active driver mode (ovpn-dco on Build >= 19041, tap-windows6 on Server 2016/2019),
// ignoring EnterpriseVPN-Server and external OpenVPN adapters so client, server, and external adapters stay isolated.
func SelectClientAdapterForDriver(adapters []AdapterInfo, isTAP bool) (adapterName string, found bool) {
	for _, a := range adapters {
		nameTrim := strings.TrimSpace(a.Name)
		if strings.EqualFold(nameTrim, version.WindowsServerAdapterName) {
			continue
		}
		if !strings.EqualFold(nameTrim, version.WindowsClientAdapterName) {
			continue
		}
		drv := strings.ToLower(strings.TrimSpace(a.Driver))
		if drv == "" {
			return nameTrim, true
		}
		if isTAP {
			if strings.Contains(drv, "visctap") || strings.Contains(drv, "viscosity") {
				continue
			}
			if strings.Contains(drv, "tap0901") || strings.Contains(drv, "tap-windows") || strings.Contains(drv, "tap-win") {
				return nameTrim, true
			}
		} else {
			if strings.Contains(drv, "ovpn-dco") || strings.Contains(drv, "ovpn_dco") {
				return nameTrim, true
			}
		}
	}
	return "", false
}

// HasClientAdapterForDriver reports whether the dedicated EnterpriseVPN-Client adapter exists for the active driver mode.
func HasClientAdapterForDriver(adapters []AdapterInfo, isTAP bool) bool {
	_, ok := SelectClientAdapterForDriver(adapters, isTAP)
	return ok
}
