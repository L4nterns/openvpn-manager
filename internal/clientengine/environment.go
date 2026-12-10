package clientengine

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const (
	// FinalCleanupNotice is displayed after environment cleanup completes so users know
	// they can remove the standalone executable directly.
	FinalCleanupNotice = "系统虚拟网卡、运行环境与本机记录已清理完毕，关闭窗口后直接删除本程序文件即可。"

	// FinalCleanupNoticeKeepVault is displayed when system components are removed while saved local records are preserved.
	FinalCleanupNoticeKeepVault = "开机自启项、系统虚拟网卡与运行环境已清理完毕，关闭窗口后直接删除本程序文件即可（本机保存的登录记录已保留）。"
)

type EnvironmentItemStatus string

const (
	EnvStatusClean     EnvironmentItemStatus = "clean"
	EnvStatusInstalled EnvironmentItemStatus = "installed"
	EnvStatusSystem    EnvironmentItemStatus = "system"
	EnvStatusUnknown   EnvironmentItemStatus = "unknown"
)

// EnvironmentFootprint describes the transparent local footprint of the VPN client across
// background services, virtual adapters, kernel drivers, and saved local records.
type EnvironmentFootprint struct {
	OS         string `json:"os"`
	IsElevated bool   `json:"is_elevated"`
	CanElevate bool   `json:"can_elevate"`

	AutostartEnabled        bool                  `json:"autostart_enabled"`
	AutostartName           string                `json:"autostart_name,omitempty"`
	AutostartStatus         EnvironmentItemStatus `json:"autostart_status"`
	AutostartSummary        string                `json:"autostart_summary"`
	AutostartNeedsElevation bool                  `json:"autostart_needs_elevation"`

	ServiceInstalled bool                  `json:"service_installed"`
	ServiceName      string                `json:"service_name,omitempty"`
	ServiceState     string                `json:"service_state,omitempty"`
	ServiceStatus    EnvironmentItemStatus `json:"service_status"`
	ServiceSummary   string                `json:"service_summary"`

	AdapterInstalled bool                  `json:"adapter_installed"`
	AdapterName      string                `json:"adapter_name,omitempty"`
	AdapterStatus    EnvironmentItemStatus `json:"adapter_status"`
	AdapterSummary   string                `json:"adapter_summary"`

	DriverInstalled bool                  `json:"driver_installed"`
	DriverName      string                `json:"driver_name,omitempty"`
	DriverStatus    EnvironmentItemStatus `json:"driver_status"`
	DriverSummary   string                `json:"driver_summary"`

	VaultHasData            bool                  `json:"vault_has_data"`
	VaultHasCredentials     bool                  `json:"vault_has_credentials"`
	VaultHasGatewayOverride bool                  `json:"vault_has_gateway_override"`
	VaultStatus             EnvironmentItemStatus `json:"vault_status"`
	VaultSummary            string                `json:"vault_summary"`

	RuntimeFilesPresent            bool `json:"runtime_files_present"`
	HasSystemFootprint             bool `json:"has_system_footprint"`
	HasRemovableSystemComponents   bool `json:"has_removable_system_components"`
	NeedsElevationForSystemCleanup bool `json:"needs_elevation_for_system_cleanup"`
}

type CleanupOptions struct {
	Profile             LoadedProfile
	Vault               *VaultStore
	Engine              *SessionEngine
	PurgeUserData       bool
	DeferWebViewCleanup bool
}

type CleanupResult struct {
	OK               bool                 `json:"ok"`
	Steps            []string             `json:"steps"`
	DriverKeptReason string               `json:"driver_kept_reason,omitempty"`
	FinalNotice      string               `json:"final_notice"`
	Environment      EnvironmentFootprint `json:"environment"`
}

// ClearSavedVault removes locally saved credentials (and optionally gateway overrides)
// for the given profile without requiring administrator/root elevation.
func ClearSavedVault(vault *VaultStore, profile LoadedProfile, credentialsOnly bool) error {
	if !profile.Bound || strings.TrimSpace(profile.ProfileHash) == "" {
		return nil
	}
	if vault == nil {
		vault = NewVaultStore("")
	}
	if !credentialsOnly {
		return vault.Delete(profile.ProfileHash)
	}
	cur, err := vault.Load(profile.ProfileHash)
	if err != nil {
		if errors.Is(err, ErrVaultUnsafePath) {
			return err
		}
		return vault.Delete(profile.ProfileHash)
	}
	cur.RememberPassword = false
	cur.AutoLogin = false
	cur.Username = ""
	cur.Password = ""
	cur.DraftUsername = ""
	if cur.IsEmpty() {
		return vault.Delete(profile.ProfileHash)
	}
	return vault.Save(profile.ProfileHash, cur)
}

func populateAutostartFootprint(fp *EnvironmentFootprint, info AutostartStatusInfo, profile LoadedProfile, needsElevation bool, autoLogin bool) {
	fp.AutostartNeedsElevation = needsElevation
	if !profile.Bound || !info.Enabled {
		fp.AutostartEnabled = false
		fp.AutostartName = info.Name
		fp.AutostartStatus = EnvStatusClean
		fp.AutostartSummary = "关闭后不随系统启动"
		return
	}
	fp.AutostartEnabled = true
	fp.AutostartName = info.Name
	fp.AutostartStatus = EnvStatusInstalled
	if autoLogin {
		fp.AutostartSummary = "开机进入桌面后自动连接"
	} else {
		fp.AutostartSummary = "开机后启动客户端；勾选「自动登录」可自动连接"
	}
}

func populateServiceFootprint(fp *EnvironmentFootprint, svcInfo ServiceStatusInfo, profile LoadedProfile) {
	if !profile.Bound || !svcInfo.Installed {
		fp.ServiceInstalled = false
		fp.ServiceName = svcInfo.ServiceName
		fp.ServiceState = string(svcInfo.State)
		fp.ServiceStatus = EnvStatusClean
		fp.ServiceSummary = "未安装（关闭客户端后不保留后台进程）"
		return
	}
	fp.ServiceInstalled = true
	fp.ServiceName = svcInfo.ServiceName
	fp.ServiceState = string(svcInfo.State)
	fp.ServiceStatus = EnvStatusInstalled
	fp.ServiceSummary = fmt.Sprintf("已注册系统自启服务 (%s)", svcInfo.ServiceName)
}

func populateVaultFootprint(fp *EnvironmentFootprint, vault *VaultStore, profile LoadedProfile) bool {
	if !profile.Bound || strings.TrimSpace(profile.ProfileHash) == "" {
		fp.VaultHasData = false
		fp.VaultStatus = EnvStatusClean
		fp.VaultSummary = "未保存账号或自定义网关"
		return false
	}
	if vault == nil {
		vault = NewVaultStore("")
	}
	v, err := vault.Load(profile.ProfileHash)
	if err != nil {
		fp.VaultStatus = EnvStatusUnknown
		fp.VaultSummary = "无法读取本机保存记录"
		return false
	}
	hasCreds := v.HasSavedCredentials()
	hasPass := v.HasSavedPassword()
	hasAuto := hasPass && v.AutoLogin
	hasGW := v.HasGatewayOverride()
	fp.VaultHasCredentials = hasCreds
	fp.VaultHasGatewayOverride = hasGW
	fp.VaultHasData = hasCreds || hasGW || strings.TrimSpace(v.DraftUsername) != ""

	switch {
	case hasPass && hasGW:
		fp.VaultStatus = EnvStatusInstalled
		fp.VaultSummary = "已保存账号、密码与自定义网关"
	case hasPass:
		fp.VaultStatus = EnvStatusInstalled
		fp.VaultSummary = "已保存账号与密码"
	case hasCreds && hasGW:
		fp.VaultStatus = EnvStatusInstalled
		fp.VaultSummary = "已保存账号与自定义网关"
	case hasCreds:
		fp.VaultStatus = EnvStatusInstalled
		fp.VaultSummary = "已保存账号（未保存密码）"
	case hasGW:
		fp.VaultStatus = EnvStatusInstalled
		fp.VaultSummary = "已保存自定义网关"
	case fp.VaultHasData:
		fp.VaultStatus = EnvStatusInstalled
		fp.VaultSummary = "已暂存登录账号"
	default:
		fp.VaultStatus = EnvStatusClean
		fp.VaultSummary = "未保存账号或自定义网关"
	}
	return hasAuto
}

// InspectEnvironment inspects the local host footprint using the platform default manager.
func InspectEnvironment(ctx context.Context, profile LoadedProfile, vault *VaultStore) EnvironmentFootprint {
	return inspectPlatformEnvironment(ctx, profile, vault)
}

// CleanupEnvironment performs safe uninstallation and cleanup using the platform default manager.
func CleanupEnvironment(ctx context.Context, opts CleanupOptions) (CleanupResult, error) {
	return cleanupPlatformEnvironment(ctx, opts)
}
