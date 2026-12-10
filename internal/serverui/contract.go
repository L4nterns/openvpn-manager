package serverui

import (
	"context"
	"errors"
	"time"

	"ovpn-manager/internal/domain"
)

// Sentinel errors mapped by HTTP handlers to structured status codes.
var (
	ErrNotFound        = errors.New("目标资源不存在")
	ErrConflict        = errors.New("资源已存在或状态冲突")
	ErrPrecondition    = errors.New("前置条件未满足")
	ErrUnsupported     = errors.New("当前运行环境不支持该操作")
	ErrPrivilegeNeeded = errors.New("当前进程缺少管理员或 root 权限")
	ErrArtifactMissing = errors.New("未内置对应平台的客户端模板程序")
)

type ArtifactKind string

const (
	ArtifactWindowsExe ArtifactKind = "windows_exe"
	ArtifactLinuxBin   ArtifactKind = "linux_bin"
	ArtifactDarwinBin  ArtifactKind = "darwin_bin"
	ArtifactClientOVPN ArtifactKind = "client_ovpn"
)

// RunOptions controls how the management console server and desktop host start.
// WebViewDataDir specifies the browser profile cache directory (never pass the server's sensitive data/ directory).
type RunOptions struct {
	ListenAddr     string
	Headless       bool
	Debug          bool
	Title          string
	WebViewDataDir string
}

type PoolLayoutView struct {
	Network       string `json:"network"`
	Netmask       string `json:"netmask"`
	Gateway       string `json:"gateway"`
	StaticMin     string `json:"static_min"`
	StaticMax     string `json:"static_max"`
	DynamicMin    string `json:"dynamic_min"`
	DynamicMax    string `json:"dynamic_max"`
	TotalCapacity int    `json:"total_capacity"`
	MaxClientsCap int    `json:"max_clients_cap"`
}

func NewPoolLayoutView(layout domain.PoolLayout) PoolLayoutView {
	return PoolLayoutView{
		Network:       layout.Network.String(),
		Netmask:       layout.Netmask.String(),
		Gateway:       layout.Gateway.String(),
		StaticMin:     layout.StaticMin.String(),
		StaticMax:     layout.StaticMax.String(),
		DynamicMin:    layout.DynamicMin.String(),
		DynamicMax:    layout.DynamicMax.String(),
		TotalCapacity: layout.TotalCapacity,
		MaxClientsCap: layout.MaxClientsCap,
	}
}

type CertDetail struct {
	domain.CertSummary
	CARange      string `json:"ca_range"`
	CASerial     string `json:"ca_serial"`
	ServerSerial string `json:"server_serial"`
	TAKeyPresent bool   `json:"ta_key_present"`
	KeyAlgorithm string `json:"key_algorithm"`
}

type ArtifactAvailability struct {
	WindowsExe bool `json:"windows_exe"`
	LinuxBin   bool `json:"linux_bin"`
	DarwinBin  bool `json:"darwin_bin"`
}

type DashboardSnapshot struct {
	AppVersion            string                     `json:"app_version"`
	ProductName           string                     `json:"product_name"`
	OSName                string                     `json:"os_name"`
	Arch                  string                     `json:"arch"`
	DataDir               string                     `json:"data_dir"`
	IsAdmin               bool                       `json:"is_admin"`
	CanElevate            bool                       `json:"can_elevate"`
	RuntimeInstalled      bool                       `json:"runtime_installed"`
	OpenVPNPath           string                     `json:"openvpn_path"`
	OpenVPNVersion        string                     `json:"openvpn_version"`
	ServiceName           string                     `json:"service_name"`
	ServiceState          domain.ServiceState        `json:"service_state"`
	ServiceAutoStart      bool                       `json:"service_autostart"`
	AdapterName           string                     `json:"adapter_name"`
	DriverName            string                     `json:"driver_name"`
	PortListening         bool                       `json:"port_listening"`
	MgmtConnected         bool                       `json:"mgmt_connected"`
	DCOAvailable          bool                       `json:"dco_available"`
	DataPlaneMode         string                     `json:"data_plane_mode"` // "ovpn-dco" | "tap-windows6" | "userspace"
	IPv4ForwardingEnabled bool                       `json:"ipv4_forwarding_enabled"`
	IPv4ForwardingNeeded  bool                       `json:"ipv4_forwarding_needed"`
	HasBackupableData     bool                       `json:"has_backupable_data"`
	HasServerData         bool                       `json:"has_server_data"`
	HasResidualEnv        bool                       `json:"has_residual_env,omitempty"`
	DriftFlags            []domain.DriftFlag         `json:"drift_flags"`
	DriftDetails          []string                   `json:"drift_details"`
	Network               domain.ServerNetworkConfig `json:"network"`
	PoolLayout            PoolLayoutView             `json:"pool_layout"`
	AppliedIRoutes        []string                   `json:"applied_iroutes"`
	Cert                  CertDetail                 `json:"cert"`
	Settings              domain.AppSettings         `json:"settings"`
	AccountsTotal         int                        `json:"accounts_total"`
	AccountsEnabled       int                        `json:"accounts_enabled"`
	OnlineCount           int                        `json:"online_count"`
	TotalRxBytes          int64                      `json:"total_rx_bytes"`
	TotalTxBytes          int64                      `json:"total_tx_bytes"`
	RecentSessions        []domain.OnlineSession     `json:"recent_sessions"`
	AvailableArtifacts    ArtifactAvailability       `json:"available_artifacts"`
	TLSVersionMin         string                     `json:"tls_version_min"`
	DataCiphers           string                     `json:"data_ciphers"`
	TLSGroups             string                     `json:"tls_groups"`
	UpdatedAt             time.Time                  `json:"updated_at"`
}

type ServiceActionResult struct {
	ServiceState     domain.ServiceState `json:"service_state"`
	ServiceAutoStart bool                `json:"service_autostart,omitempty"`
	Message          string              `json:"message"`
	Warning          string              `json:"warning,omitempty"`
	Logs             []string            `json:"logs,omitempty"`
}

type AccountView struct {
	Username      string   `json:"username"`
	Enabled       bool     `json:"enabled"`
	Expired       bool     `json:"expired"`
	ExpiresInDays *int     `json:"expires_in_days,omitempty"`
	FixedIP       string   `json:"fixed_ip"`
	ExpiresAt     string   `json:"expires_at"`
	IRoutes       []string `json:"iroutes"`
	Online        bool     `json:"online"`
}

type CreateAccountRequest struct {
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	Enabled   bool     `json:"enabled"`
	FixedIP   string   `json:"fixed_ip"`
	ExpiresAt string   `json:"expires_at"`
	IRoutes   []string `json:"iroutes"`
}

type UpdateAccountRequest struct {
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	Enabled   bool     `json:"enabled"`
	FixedIP   string   `json:"fixed_ip"`
	ExpiresAt string   `json:"expires_at"`
	IRoutes   []string `json:"iroutes"`
}

type AccountMutationResult struct {
	Account              AccountView `json:"account"`
	IRouteDrift          bool        `json:"iroute_drift"`
	DisconnectedSessions int         `json:"disconnected_sessions"`
	Message              string      `json:"message"`
}

type ApplyNetworkRequest struct {
	Config            domain.ServerNetworkConfig  `json:"config"`
	MigrationStrategy domain.SubnetChangeStrategy `json:"migration_strategy"`
}

type ApplyNetworkResult struct {
	Applied          domain.ServerNetworkConfig `json:"applied"`
	PoolLayout       PoolLayoutView             `json:"pool_layout"`
	MigratedAccounts int                        `json:"migrated_accounts"`
	ServiceRestarted bool                       `json:"service_restarted"`
	Warning          string                     `json:"warning,omitempty"`
	Logs             []string                   `json:"logs"`
}

type PKIOperationResult struct {
	Cert       CertDetail `json:"cert"`
	BackupPath string     `json:"backup_path,omitempty"`
	Warning    string     `json:"warning,omitempty"`
	Logs       []string   `json:"logs"`
}

type FirewallCommands struct {
	WindowsPowerShell string `json:"windows_powershell"`
	LinuxUFW          string `json:"linux_ufw"`
	LinuxFirewalld    string `json:"linux_firewalld"`
	LinuxIptables     string `json:"linux_iptables"`
	LinuxShell        string `json:"linux_shell"`
	DarwinShell       string `json:"darwin_shell"`
	DarwinNote        string `json:"darwin_note,omitempty"`
}

type ExportArtifactRequest struct {
	Kind          ArtifactKind `json:"kind"`
	PublicHost    string       `json:"public_host,omitempty"`
	HasPublicHost bool         `json:"has_public_host,omitempty"`
	ProfileName   string       `json:"profile_name,omitempty"`
}

type ExportedArtifact struct {
	Filename        string
	ContentType     string
	Data            []byte
	DataFingerprint string
}

type OperationResult struct {
	OK      bool     `json:"ok"`
	Message string   `json:"message"`
	Warning string   `json:"warning,omitempty"`
	Logs    []string `json:"logs,omitempty"`
}

type OpLogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Action    string `json:"action"`
	Message   string `json:"message"`
}

type ServerLogSnapshot struct {
	Lines      []string `json:"lines"`
	LogPath    string   `json:"log_path"`
	TotalLines int      `json:"total_lines"`
}

// Backend defines the application-layer contract required by the server management console.
type DisconnectSessionRequest struct {
	CN       string `json:"cn"`
	RealAddr string `json:"real_addr,omitempty"`
}

type Backend interface {
	GetDashboard(ctx context.Context) (*DashboardSnapshot, error)

	StartService(ctx context.Context) (*ServiceActionResult, error)
	RestartService(ctx context.Context) (*ServiceActionResult, error)
	StopService(ctx context.Context) (*ServiceActionResult, error)
	SetServiceAutoStart(ctx context.Context, enabled bool) (*ServiceActionResult, error)
	UninstallServer(ctx context.Context, expectedPurgeFingerprint string) (*ServiceActionResult, error)
	ElevateSelf(ctx context.Context) error

	ListAccounts(ctx context.Context) ([]AccountView, error)
	CreateAccount(ctx context.Context, req CreateAccountRequest) (*AccountMutationResult, error)
	UpdateAccount(ctx context.Context, req UpdateAccountRequest) (*AccountMutationResult, error)
	SetAccountEnabled(ctx context.Context, username string, enabled bool) (*AccountMutationResult, error)
	DeleteAccount(ctx context.Context, username string) (*AccountMutationResult, error)

	InitPKI(ctx context.Context, overwrite bool) (*PKIOperationResult, error)
	RenewServerCert(ctx context.Context) (*PKIOperationResult, error)

	CheckSubnetConflicts(ctx context.Context, targetSubnet string) ([]domain.SubnetConflict, error)
	ApplyNetworkConfig(ctx context.Context, req ApplyNetworkRequest) (*ApplyNetworkResult, error)
	GetFirewallCommands(ctx context.Context, cfg domain.ServerNetworkConfig) (*FirewallCommands, error)

	SaveAppSettings(ctx context.Context, settings domain.AppSettings) (domain.AppSettings, error)
	ExportArtifact(ctx context.Context, req ExportArtifactRequest) (*ExportedArtifact, error)
	ExportBackup(ctx context.Context) (*ExportedArtifact, error)
	ImportBackup(ctx context.Context, zipData []byte) (*OperationResult, error)

	ListOnlineSessions(ctx context.Context) ([]domain.OnlineSession, error)
	DisconnectSession(ctx context.Context, req DisconnectSessionRequest) error
	GetServerLogs(ctx context.Context, maxLines int) (*ServerLogSnapshot, error)
	GetOperationLogs(ctx context.Context) ([]OpLogEntry, error)
}
