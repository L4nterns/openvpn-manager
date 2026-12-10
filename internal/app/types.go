package app

import (
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
)

// EmbeddedPayloads supplies build-time embedded client stubs injected by cmd/enterprise-vpn-server.
type EmbeddedPayloads struct {
	ClientStubWindows []byte
	ClientStubLinux   []byte
	ClientStubDarwin  []byte
}

type HealthSnapshot struct {
	Version                 string                      `json:"version"`
	OS                      string                      `json:"os"`
	Arch                    string                      `json:"arch"`
	IsAdmin                 bool                        `json:"is_admin"`
	Paths                   infra.RuntimePaths          `json:"paths"`
	Settings                infra.ServerSettings        `json:"settings"`
	ServiceName             string                      `json:"service_name"`
	ServiceState            domain.ServiceState         `json:"service_state"`
	ServiceAutoStart        bool                        `json:"service_autostart"`
	AppliedConfig           *domain.ServerNetworkConfig `json:"applied_config,omitempty"`
	AppliedIRoutes          []string                    `json:"applied_iroutes"`
	PortListening           bool                        `json:"port_listening"`
	MgmtListening           bool                        `json:"mgmt_listening"`
	Cert                    domain.CertSummary          `json:"cert"`
	DriftFlags              []domain.DriftFlag          `json:"drift_flags"`
	ConflictingOVPNFiles    []string                    `json:"conflicting_ovpn_files"`
	IPv4ForwardingEnabled   bool                        `json:"ipv4_forwarding_enabled"`
	OnlineCount             int                         `json:"online_count"`
	OnlineSessions          []domain.OnlineSession      `json:"-"`
	Accounts                []domain.Account            `json:"-"`
	TotalBytesRx            int64                       `json:"total_bytes_rx"`
	TotalBytesTx            int64                       `json:"total_bytes_tx"`
	CanDeployBundledRuntime bool                        `json:"can_deploy_bundled_runtime"`
	HasClientStubWindows    bool                        `json:"has_client_stub_windows"`
	HasClientStubLinux      bool                        `json:"has_client_stub_linux"`
	HasClientStubDarwin     bool                        `json:"has_client_stub_darwin"`
}

type CreateAccountInput struct {
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	Enabled   bool     `json:"enabled"`
	FixedIP   string   `json:"fixed_ip"`
	ExpiresAt string   `json:"expires_at"`
	IRoutes   []string `json:"iroutes"`
}

type UpdateAccountInput struct {
	Username  string   `json:"username"`
	Password  string   `json:"password,omitempty"`
	Enabled   bool     `json:"enabled"`
	FixedIP   string   `json:"fixed_ip"`
	ExpiresAt string   `json:"expires_at"`
	IRoutes   []string `json:"iroutes"`
}

type ExportArtifact struct {
	Filename        string `json:"filename"`
	Data            []byte `json:"-"`
	SHA256          string `json:"sha256"`
	MIMEType        string `json:"mime_type"`
	DataFingerprint string `json:"-"`
}

type MutationResult struct {
	Warning    string   `json:"warning,omitempty"`
	BackupPath string   `json:"backup_path,omitempty"`
	Logs       []string `json:"logs,omitempty"`
}
