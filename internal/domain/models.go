package domain

import (
	"fmt"
	"net/netip"
	"time"

	"ovpn-manager/internal/version"
)

type Proto string

const (
	ProtoUDP Proto = "udp"
	ProtoTCP Proto = "tcp"
)

type ServiceState string

const (
	ServiceRunning      ServiceState = "RUNNING"
	ServiceStopped      ServiceState = "STOPPED"
	ServiceStartPending ServiceState = "START_PENDING"
	ServiceStopPending  ServiceState = "STOP_PENDING"
	ServicePaused       ServiceState = "PAUSED"
	ServiceNotInstalled ServiceState = "NOT_INSTALLED"
	ServiceUnknown      ServiceState = "UNKNOWN"
)

type DriftFlag string

const (
	DriftUnconfigured    DriftFlag = "UNCONFIGURED"
	DriftPKIMissing      DriftFlag = "PKI_MISSING"
	DriftPKIMismatch     DriftFlag = "PKI_MISMATCH"
	DriftPathMismatch    DriftFlag = "PATH_MISMATCH"
	DriftConflictingOVPN DriftFlag = "CONFLICTING_OVPN"
	DriftUserProfileDir  DriftFlag = "USER_PROFILE_DIR"
	DriftIRouteUnapplied DriftFlag = "IROUTE_UNAPPLIED"
)

type SubnetChangeStrategy string

const (
	SubnetStrategyAbort       SubnetChangeStrategy = "abort"
	SubnetStrategyRemapOffset SubnetChangeStrategy = "remap_offset"
	SubnetStrategyClear       SubnetChangeStrategy = "clear"
)

type Account struct {
	Username     string   `json:"username"`
	PasswordHash string   `json:"password_hash,omitempty"`
	Enabled      bool     `json:"enabled"`
	FixedIP      string   `json:"fixed_ip"`
	ExpiresAt    string   `json:"expires_at"`
	IRoutes      []string `json:"iroutes"`
}

// IsExpired evaluates expiration against the local calendar date (inclusive through ExpiresAt).
func (a Account) IsExpired(now time.Time) bool {
	if a.ExpiresAt == "" {
		return false
	}
	today := now.In(time.Local).Format(dateLayout)
	return today > a.ExpiresAt
}

// PoolLayout describes gateway, static, and dynamic IPv4 partitions for a VPN subnet.
type PoolLayout struct {
	Network         netip.Prefix
	Netmask         netip.Addr
	Gateway         netip.Addr
	StaticMin       netip.Addr
	StaticMax       netip.Addr
	DynamicMin      netip.Addr
	DynamicMax      netip.Addr
	StaticEndOffset uint32
	TotalCapacity   int
	MaxClientsCap   int
}

func (p PoolLayout) StaticRangeText() string {
	return fmt.Sprintf("%s - %s", p.StaticMin, p.StaticMax)
}

func (p PoolLayout) DynamicRangeText() string {
	return fmt.Sprintf("%s - %s", p.DynamicMin, p.DynamicMax)
}

type ServerNetworkConfig struct {
	Port            int      `json:"port"`
	Proto           Proto    `json:"proto"`
	BindIP          string   `json:"bind_ip"`
	VPNNetwork      string   `json:"vpn_network"`
	PushRoutes      []string `json:"push_routes"`
	RedirectGateway bool     `json:"redirect_gateway"`
	DNSServers      []string `json:"dns_servers"`
	DNSDomain       string   `json:"dns_domain"`
	ClientToClient  bool     `json:"client_to_client"`
	DuplicateCN     bool     `json:"duplicate_cn"`
	MSSFix          int      `json:"mssfix"`
	MaxClients      int      `json:"max_clients"`
	AuthTokenHours  int      `json:"auth_token_hours"`
	Verb            int      `json:"verb"`
}

func DefaultServerNetworkConfig() ServerNetworkConfig {
	return ServerNetworkConfig{
		Port:           version.DefaultPort,
		Proto:          ProtoUDP,
		VPNNetwork:     version.DefaultVPNNetwork,
		MSSFix:         version.DefaultMSSFix,
		MaxClients:     version.DefaultMaxClients,
		AuthTokenHours: version.DefaultAuthTokenHours,
		Verb:           version.DefaultVerb,
	}
}

func (c ServerNetworkConfig) AuthTokenSeconds() int {
	return c.AuthTokenHours * 3600
}

func (c ServerNetworkConfig) PoolLayout() (PoolLayout, error) {
	return ComputePoolLayout(c.VPNNetwork)
}

// ServerPaths supplies file paths rendered into server.ovpn without performing OS lookups.
type ServerPaths struct {
	CACert           string `json:"ca_cert"`
	ServerCert       string `json:"server_cert"`
	ServerKey        string `json:"server_key"`
	TAKey            string `json:"ta_key"`
	TmpDir           string `json:"tmp_dir"`
	AuthExe          string `json:"auth_exe"`
	AuthDataDir      string `json:"auth_data_dir"`
	AuthOpenVPNDir   string `json:"auth_openvpn_dir,omitempty"`
	CCDDir           string `json:"ccd_dir"`
	StatusLog        string `json:"status_log"`
	ServerLog        string `json:"server_log"`
	MgmtPasswordFile string `json:"mgmt_password_file"`
}

type ParsedServerConfig struct {
	Network       ServerNetworkConfig `json:"network"`
	Paths         ServerPaths         `json:"paths"`
	MgmtHost      string              `json:"mgmt_host"`
	MgmtPort      int                 `json:"mgmt_port"`
	ClientIRoutes []string            `json:"client_iroutes"`
}

type SubnetConflict struct {
	Username   string `json:"username"`
	OldIP      string `json:"old_ip"`
	RemappedIP string `json:"remapped_ip"`
}

type CertSummary struct {
	Present         bool   `json:"present"`
	Valid           bool   `json:"valid"`
	CASubject       string `json:"ca_subject"`
	CANotAfter      string `json:"ca_not_after"`
	CADaysLeft      int    `json:"ca_days_left"`
	ServerSubject   string `json:"server_subject"`
	ServerNotBefore string `json:"server_not_before"`
	ServerNotAfter  string `json:"server_not_after"`
	ServerDaysLeft  int    `json:"server_days_left"`
	Detail          string `json:"detail"`
}

type OnlineSession struct {
	CN             string `json:"cn"`
	RealAddr       string `json:"real_addr"`
	VirtualIP      string `json:"virtual_ip"`
	BytesRx        int64  `json:"bytes_rx"`
	BytesTx        int64  `json:"bytes_tx"`
	ConnectedSince string `json:"connected_since"`
	ClientID       string `json:"client_id,omitempty"`
}

type AppSettings struct {
	PublicHost  string `json:"public_host"`
	ProfileName string `json:"profile_name"`
}
