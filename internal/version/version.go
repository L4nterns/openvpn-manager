package version

const (
	// 1. Version & Product Names
	Version           = "1.0.0"
	ServerProductName = "安全接入管理平台"
	ClientProductName = "安全接入客户端"

	// 2. Binary Names
	ServerBinaryName = "enterprise-vpn-server"
	ClientBinaryName = "enterprise-vpn-client"

	// 3. Platform Service / Adapter / Task Names (Windows -> Linux -> macOS)
	ServiceName                = "EnterpriseVPN-Server"
	WindowsServerDisplayName   = "EnterpriseVPN Server"
	WindowsServerAdapterName   = "EnterpriseVPN-Server"
	WindowsClientAdapterName   = "EnterpriseVPN-Client"
	WindowsClientServicePrefix = "EnterpriseVPN-Client-"
	WindowsAutostartTaskPrefix = `\EnterpriseVPN\Client-`

	LinuxServiceName         = "enterprise-vpn-server.service"
	LinuxClientServicePrefix = "enterprise-vpn-client-"

	DarwinServiceName        = "com.enterprisevpn.server"
	DarwinClientAgentPrefix  = "com.enterprisevpn.client."
	DarwinClientDaemonPrefix = "com.enterprisevpn.client-service."

	// 4. Default Network & Management Parameters
	DefaultPort             = 1194
	DefaultVPNNetwork       = "10.8.0.0/24"
	DefaultProfileName      = "corp-vpn"
	DefaultMSSFix           = 1400
	DefaultMaxClients       = 150
	DefaultAuthTokenHours   = 24
	DefaultAuthTokenSeconds = DefaultAuthTokenHours * 3600
	DefaultVerb             = 3
	MgmtHost                = "127.0.0.1"
	MgmtPort                = 7505

	// 5. Static Address Pool Bounds
	StaticHostMin        = 2
	StaticHostMaxSlash24 = 99
	StaticHostMaxCap     = 4095

	// 6. Cryptographic Defaults
	DataCiphers   = "AES-256-GCM:AES-128-GCM"
	TLSGroups     = "X25519:secp256r1"
	TLSVersionMin = "1.3"
)
