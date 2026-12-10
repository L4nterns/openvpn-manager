package serverui

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

const (
	demoNodePassword = "CorpVpn!2026#Node"
	demoCACertPEM    = "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAN6uDemoRootCA01MAoGCCqGSM49BAMCMBIxEDAOBgNVBAMMB0Nv\ncnBDQTAeFw0yNjAxMDEwMDAwMDBaFw0zNTEyMzEyMzU5NTlaMBIxEDAOBgNVBAMM\nB0NvcnBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDemoPublicKeyData00\n0000000000000000000000000000000000000000000000000000000000000000\n0000000000000000000000000000000000000000MAoGCCqGSM49BAMCA0gAMEUC\nIQDemoSig0102030405060708090a0b0c0d0e0f10AiEA1112131415161718191\n-----END CERTIFICATE-----"
	demoTAKeyPEM     = "-----BEGIN OpenVPN Static key V1-----\n4e71a93c2f8b146d05e3a7c2184f9b60\n91c82d4a70e5f3168b2d0c94a63e751f\n2d904b8e631a5f72c409e8d13b67a245\n7a15c9e0384b62fd10e794c38a5b216d\n-----END OpenVPN Static key V1-----"
)

var (
	demoHashOnce sync.Once
	demoHashVal  string
)

func getDemoPasswordHash() string {
	demoHashOnce.Do(func() {
		h, err := domain.HashPassword(demoNodePassword, domain.MinIterations)
		if err != nil {
			panic(err)
		}
		demoHashVal = h
	})
	return demoHashVal
}

// MockBackend provides a stateful in-memory Backend backed by real domain validation rules
// for standalone UI testing and preview screenshot generation.
type MockBackend struct {
	mu                    sync.Mutex
	osName                string
	dataDir               string
	dataDirExists         bool
	hasResidualEnv        bool
	isAdmin               bool
	canElevate            bool
	runtimeInstalled      bool
	openVPNPath           string
	openVPNVersion        string
	serviceName           string
	serviceState          domain.ServiceState
	serviceAutoStart      bool
	portListening         bool
	mgmtConnected         bool
	dcoAvailable          bool
	ipv4ForwardingEnabled bool
	driftFlags            []domain.DriftFlag
	driftDetails          []string
	network               domain.ServerNetworkConfig
	appliedIRoutes        []string
	cert                  CertDetail
	settings              domain.AppSettings
	accounts              []domain.Account
	sessions              []domain.OnlineSession
	serverLogs            []string
	opLogs                []OpLogEntry
	artifacts             ArtifactAvailability
	nowFunc               func() time.Time
}

func NewMockBackend() *MockBackend {
	now := time.Now()
	hash := getDemoPasswordHash()

	var (
		osLabel    string
		dataDir    string
		ovpnPath   string
		svcName    string
		canElevate bool
	)
	switch runtime.GOOS {
	case "windows":
		osLabel = "Windows Server 2022"
		dataDir = `C:\ProgramData\EnterpriseVPN\server`
		ovpnPath = `C:\ProgramData\EnterpriseVPN\runtime\52170bef0e9149b1\bin\openvpn.exe`
		svcName = version.ServiceName
		canElevate = true
	case "linux":
		osLabel = fmt.Sprintf("Linux (%s)", runtime.GOARCH)
		dataDir = "/var/lib/enterprise-vpn/server"
		ovpnPath = "/var/lib/enterprise-vpn/runtime/52170bef0e9149b1/bin/openvpn"
		svcName = version.LinuxServiceName
		canElevate = false
	case "darwin":
		osLabel = fmt.Sprintf("macOS (%s)", runtime.GOARCH)
		dataDir = "/Library/Application Support/EnterpriseVPN/server"
		ovpnPath = "/Library/Application Support/EnterpriseVPN/runtime/52170bef0e9149b1/bin/openvpn"
		svcName = version.DarwinServiceName
		canElevate = true
	default:
		osLabel = fmt.Sprintf("%s (%s)", runtime.GOOS, runtime.GOARCH)
		dataDir = "/var/lib/enterprise-vpn/server"
		ovpnPath = "/var/lib/enterprise-vpn/runtime/52170bef0e9149b1/bin/openvpn"
		svcName = version.LinuxServiceName
		canElevate = false
	}

	soonDate := now.AddDate(0, 0, 14).Format("2006-01-02")
	laterDate := now.AddDate(0, 6, 11).Format("2006-01-02")
	expiredDate := now.AddDate(0, 0, -19).Format("2006-01-02")

	cfg := domain.ServerNetworkConfig{
		Port:            1194,
		Proto:           domain.ProtoUDP,
		BindIP:          "",
		VPNNetwork:      "10.8.0.0/24",
		PushRoutes:      []string{"192.168.20.0/24", "172.16.40.0/22"},
		RedirectGateway: false,
		DNSServers:      []string{"192.168.20.53", "172.16.40.10"},
		DNSDomain:       "corp.internal",
		ClientToClient:  false,
		DuplicateCN:     false,
		MSSFix:          1400,
		MaxClients:      150,
		AuthTokenHours:  24,
		Verb:            3,
	}

	accounts := []domain.Account{
		{
			Username:     "branch.shanghai-gw",
			PasswordHash: hash,
			Enabled:      true,
			FixedIP:      "10.8.0.11",
			ExpiresAt:    "",
			IRoutes:      []string{"192.168.108.0/24"},
		},
		{
			Username:     "idc.beijing-db01",
			PasswordHash: hash,
			Enabled:      true,
			FixedIP:      "10.8.0.18",
			ExpiresAt:    "",
			IRoutes:      []string{"172.24.12.0/24", "172.24.13.0/24"},
		},
		{
			Username:     "ops.zhangwei",
			PasswordHash: hash,
			Enabled:      true,
			FixedIP:      "10.8.0.24",
			ExpiresAt:    "",
		},
		{
			Username:     "sec.chenhao",
			PasswordHash: hash,
			Enabled:      true,
			FixedIP:      "10.8.0.31",
			ExpiresAt:    soonDate,
		},
		{
			Username:     "dev.linmin",
			PasswordHash: hash,
			Enabled:      true,
			FixedIP:      "",
			ExpiresAt:    laterDate,
		},
		{
			Username:     "audit.wanglin",
			PasswordHash: hash,
			Enabled:      false,
			FixedIP:      "10.8.0.47",
			ExpiresAt:    "",
		},
		{
			Username:     "temp.vendor-04",
			PasswordHash: hash,
			Enabled:      true,
			FixedIP:      "",
			ExpiresAt:    expiredDate,
		},
	}

	sessions := []domain.OnlineSession{
		{
			CN:             "branch.shanghai-gw",
			RealAddr:       "203.0.113.42:51842",
			VirtualIP:      "10.8.0.11",
			BytesRx:        1284739214,
			BytesTx:        619384722,
			ConnectedSince: now.Add(-18*time.Hour - 23*time.Minute).Format("2006-01-02 15:04:05"),
		},
		{
			CN:             "idc.beijing-db01",
			RealAddr:       "198.51.100.87:62319",
			VirtualIP:      "10.8.0.18",
			BytesRx:        894210483,
			BytesTx:        1427619380,
			ConnectedSince: now.Add(-6*time.Hour - 41*time.Minute).Format("2006-01-02 15:04:05"),
		},
		{
			CN:             "ops.zhangwei",
			RealAddr:       "192.0.2.134:49107",
			VirtualIP:      "10.8.0.24",
			BytesRx:        147892310,
			BytesTx:        38412904,
			ConnectedSince: now.Add(-2*time.Hour - 14*time.Minute).Format("2006-01-02 15:04:05"),
		},
		{
			CN:             "sec.chenhao",
			RealAddr:       "203.0.113.195:55412",
			VirtualIP:      "10.8.0.31",
			BytesRx:        62918405,
			BytesTx:        19284711,
			ConnectedSince: now.Add(-47 * time.Minute).Format("2006-01-02 15:04:05"),
		},
		{
			CN:             "dev.linmin",
			RealAddr:       "198.51.100.214:58903",
			VirtualIP:      "10.8.0.104",
			BytesRx:        31482917,
			BytesTx:        11920488,
			ConnectedSince: now.Add(-19 * time.Minute).Format("2006-01-02 15:04:05"),
		},
	}

	caStart := now.AddDate(0, -1, -18)
	caExpiry := now.AddDate(9, 10, 12)
	srvStart := now.AddDate(0, -1, -2)
	srvExpiry := srvStart.AddDate(0, 0, 825)
	srvDays := int(time.Until(srvExpiry).Hours() / 24)
	caDays := int(time.Until(caExpiry).Hours() / 24)

	appliedIRoutes := domain.CollectActiveClientIRoutes(accounts, now)

	return &MockBackend{
		osName:                osLabel,
		dataDir:               dataDir,
		isAdmin:               true,
		canElevate:            canElevate,
		runtimeInstalled:      true,
		openVPNPath:           ovpnPath,
		openVPNVersion:        "OpenVPN 2.7.10",
		serviceName:           svcName,
		serviceState:          domain.ServiceRunning,
		serviceAutoStart:      true,
		portListening:         true,
		mgmtConnected:         true,
		dcoAvailable:          true,
		ipv4ForwardingEnabled: true,
		network:               cfg,
		appliedIRoutes:        appliedIRoutes,
		cert: CertDetail{
			CertSummary: domain.CertSummary{
				Present:         true,
				Valid:           true,
				CASubject:       "CN=OpenVPN-CA",
				CANotAfter:      caExpiry.Format("2006-01-02"),
				CADaysLeft:      caDays,
				ServerSubject:   "CN=server",
				ServerNotBefore: srvStart.Format("2006-01-02"),
				ServerNotAfter:  srvExpiry.Format("2006-01-02"),
				ServerDaysLeft:  srvDays,
				Detail:          "证书链与 tls-crypt 控制通道密钥校验正常",
			},
			CARange:      fmt.Sprintf("%s 至 %s (余 %d 天)", caStart.Format("2006-01-02"), caExpiry.Format("2006-01-02"), caDays),
			CASerial:     "04:A9:31:7C:8E:20:5D:1B",
			ServerSerial: "18:F2:6B:40:91:C3:0E:7A",
			TAKeyPresent: true,
			KeyAlgorithm: "ECDSA P-256",
		},
		settings: domain.AppSettings{
			PublicHost:  "vpn.corp.example.com",
			ProfileName: version.DefaultProfileName,
		},
		accounts: accounts,
		sessions: sessions,
		serverLogs: []string{
			fmt.Sprintf("%s OpenVPN 2.7.10 Windows [SSL (OpenSSL)] [DCO]", now.Add(-19*time.Hour).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s MANAGEMENT: TCP Socket listening on [AF_INET]127.0.0.1:7505", now.Add(-19*time.Hour).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s Outgoing Control Channel Encryption: Cipher 'AES-256-CTR' initialized with 256 bit key", now.Add(-19*time.Hour).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s open_tun: ovpn-dco device opened (10.8.0.1/24)", now.Add(-19*time.Hour).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s Initialization Sequence Completed", now.Add(-19*time.Hour).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s 203.0.113.42:51842 [branch.shanghai-gw] Peer Connection Initiated with TLSv1.3, cipher TLS_AES_256_GCM_SHA384", now.Add(-18*time.Hour-23*time.Minute).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s branch.shanghai-gw/203.0.113.42:51842 MULTI: primary virtual IP: 10.8.0.11, iroute 192.168.108.0/24", now.Add(-18*time.Hour-23*time.Minute).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s 198.51.100.87:62319 [idc.beijing-db01] Peer Connection Initiated with TLSv1.3, cipher TLS_AES_256_GCM_SHA384", now.Add(-6*time.Hour-41*time.Minute).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s 192.0.2.134:49107 [ops.zhangwei] auth-user-pass-verify succeeded, assigned 10.8.0.24", now.Add(-2*time.Hour-14*time.Minute).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s 198.51.100.77:60124 TLS Auth Error: Auth Username/Password verification failed for peer", now.Add(-52*time.Minute).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s 203.0.113.195:55412 [sec.chenhao] Peer Connection Initiated with TLSv1.3, assigned 10.8.0.31", now.Add(-47*time.Minute).Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s 198.51.100.214:58903 [dev.linmin] Peer Connection Initiated with TLSv1.3, assigned 10.8.0.104 (dynamic pool)", now.Add(-19*time.Minute).Format("2006-01-02 15:04:05")),
		},
		opLogs: []OpLogEntry{
			{
				Timestamp: now.Add(-19 * time.Hour).Format("2006-01-02 15:04:05"),
				Level:     "success",
				Action:    "部署配置",
				Message:   fmt.Sprintf("已写入 server.ovpn（UDP 1194，网段 10.8.0.0/24，推送 2 条内网路由）并重启 %s", svcName),
			},
			{
				Timestamp: now.Add(-4 * time.Hour).Format("2006-01-02 15:04:05"),
				Level:     "info",
				Action:    "账号同步",
				Message:   "已同步 4 份 CCD 节点策略文件，回程 iroute 与服务端配置一致",
			},
		},
		artifacts: ArtifactAvailability{
			WindowsExe: true,
			LinuxBin:   true,
			DarwinBin:  true,
		},
		dataDirExists: true,
		nowFunc:       time.Now,
	}
}

// ConfigureScenario lets tests toggle non-admin, uninitialized PKI, missing runtime, or drift states.
func (m *MockBackend) ConfigureScenario(fn func(b *MockBackend)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(m)
}

func (m *MockBackend) SetAdmin(isAdmin bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.isAdmin = isAdmin
}

func (m *MockBackend) now() time.Time {
	if m.nowFunc != nil {
		return m.nowFunc()
	}
	return time.Now()
}

func (m *MockBackend) appendOpLogLocked(level, action, msg string) {
	m.opLogs = append(m.opLogs, OpLogEntry{
		Timestamp: m.now().Format("2006-01-02 15:04:05"),
		Level:     level,
		Action:    action,
		Message:   msg,
	})
	if len(m.opLogs) > 200 {
		drop := len(m.opLogs) - 200
		copy(m.opLogs, m.opLogs[drop:])
		clear(m.opLogs[200:])
		m.opLogs = m.opLogs[:200]
	}
}

func (m *MockBackend) appendServerLogLocked(msg string) {
	m.serverLogs = append(m.serverLogs, fmt.Sprintf("%s %s", m.now().Format("2006-01-02 15:04:05"), msg))
	if len(m.serverLogs) > 500 {
		drop := len(m.serverLogs) - 500
		copy(m.serverLogs, m.serverLogs[drop:])
		clear(m.serverLogs[500:])
		m.serverLogs = m.serverLogs[:500]
	}
}

func (m *MockBackend) computeDriftLocked() ([]domain.DriftFlag, []string) {
	flags := append([]domain.DriftFlag(nil), m.driftFlags...)
	details := append([]string(nil), m.driftDetails...)

	hasFlag := func(f domain.DriftFlag) bool {
		for _, cur := range flags {
			if cur == f {
				return true
			}
		}
		return false
	}

	if !m.cert.Present && !hasFlag(domain.DriftPKIMissing) {
		flags = append(flags, domain.DriftPKIMissing)
		details = append(details, "尚未初始化 CA 根证书与服务端密钥，服务无法建立 TLS 隧道")
	}

	desiredIRoutes := domain.CollectActiveClientIRoutes(m.accounts, m.now())
	if !equalStringSlices(desiredIRoutes, m.appliedIRoutes) && !hasFlag(domain.DriftIRouteUnapplied) {
		flags = append(flags, domain.DriftIRouteUnapplied)
		details = append(details, "账号节点子网已变更，需在「网络与服务」重新应用配置以刷新服务端路由表")
	}
	return flags, details
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (m *MockBackend) toAccountViewLocked(a domain.Account, now time.Time) AccountView {
	online := false
	for _, s := range m.sessions {
		if strings.EqualFold(s.CN, a.Username) {
			online = true
			break
		}
	}
	expired := a.IsExpired(now)
	var expiresIn *int
	if a.ExpiresAt != "" {
		if expDate, err := time.ParseInLocation("2006-01-02", a.ExpiresAt, time.Local); err == nil {
			localNow := now.In(time.Local)
			fromUTC := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 0, 0, 0, 0, time.UTC)
			toUTC := time.Date(expDate.Year(), expDate.Month(), expDate.Day(), 0, 0, 0, 0, time.UTC)
			days := int(toUTC.Sub(fromUTC) / (24 * time.Hour))
			expiresIn = &days
		}
	}
	iroutes := append([]string(nil), a.IRoutes...)
	if iroutes == nil {
		iroutes = []string{}
	}
	return AccountView{
		Username:      a.Username,
		Enabled:       a.Enabled,
		Expired:       expired,
		ExpiresInDays: expiresIn,
		FixedIP:       a.FixedIP,
		ExpiresAt:     a.ExpiresAt,
		IRoutes:       iroutes,
		Online:        online,
	}
}

func (m *MockBackend) GetDashboard(_ context.Context) (*DashboardSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	layout, _ := domain.ComputePoolLayout(m.network.VPNNetwork)
	driftFlags, driftDetails := m.computeDriftLocked()

	enabledCount := 0
	for _, a := range m.accounts {
		if a.Enabled && !a.IsExpired(now) {
			enabledCount++
		}
	}

	var totalRx, totalTx int64
	var activeSessions []domain.OnlineSession
	if m.serviceState == domain.ServiceRunning {
		activeSessions = append([]domain.OnlineSession(nil), m.sessions...)
		for _, s := range activeSessions {
			totalRx += s.BytesRx
			totalTx += s.BytesTx
		}
	}
	if activeSessions == nil {
		activeSessions = []domain.OnlineSession{}
	}

	svcInstalled := m.runtimeInstalled && m.serviceState != domain.ServiceNotInstalled
	dataPlane := ""
	dcoAvail := false
	adapterName := ""
	driverName := ""
	if svcInstalled {
		dataPlane = "userspace"
		if m.dcoAvailable {
			dcoAvail = true
			dataPlane = "ovpn-dco"
		}
		switch runtime.GOOS {
		case "windows":
			adapterName = version.WindowsServerAdapterName
			driverName = "ovpn-dco"
		case "linux":
			adapterName = "tun"
			driverName = "系统原生 TUN"
		case "darwin":
			adapterName = "utun"
			driverName = "系统原生 utun"
		}
	}

	forwardingNeeded := len(m.network.PushRoutes) > 0 || m.network.RedirectGateway || len(m.appliedIRoutes) > 0 || m.network.ClientToClient

	netCopy := m.network
	netCopy.PushRoutes = cloneStrings(m.network.PushRoutes)
	netCopy.DNSServers = cloneStrings(m.network.DNSServers)

	return &DashboardSnapshot{
		AppVersion:            version.Version,
		ProductName:           version.ServerProductName,
		OSName:                m.osName,
		Arch:                  runtime.GOARCH,
		DataDir:               m.dataDir,
		IsAdmin:               m.isAdmin,
		CanElevate:            m.canElevate,
		RuntimeInstalled:      m.runtimeInstalled,
		OpenVPNPath:           m.openVPNPath,
		OpenVPNVersion:        m.openVPNVersion,
		ServiceName:           m.serviceName,
		ServiceState:          m.serviceState,
		ServiceAutoStart:      m.serviceAutoStart,
		AdapterName:           adapterName,
		DriverName:            driverName,
		PortListening:         m.portListening && m.serviceState == domain.ServiceRunning,
		MgmtConnected:         m.mgmtConnected && m.serviceState == domain.ServiceRunning,
		DCOAvailable:          dcoAvail,
		DataPlaneMode:         dataPlane,
		IPv4ForwardingEnabled: m.ipv4ForwardingEnabled,
		IPv4ForwardingNeeded:  forwardingNeeded,
		HasBackupableData:     m.cert.Present || len(m.accounts) > 0,
		HasServerData:         m.cert.Present || len(m.accounts) > 0 || m.dataDirExists,
		HasResidualEnv:        m.hasResidualEnv,
		DriftFlags:            driftFlags,
		DriftDetails:          driftDetails,
		Network:               netCopy,
		PoolLayout:            NewPoolLayoutView(layout),
		AppliedIRoutes:        cloneStrings(m.appliedIRoutes),
		Cert:                  m.cert,
		Settings:              m.settings,
		AccountsTotal:         len(m.accounts),
		AccountsEnabled:       enabledCount,
		OnlineCount:           len(activeSessions),
		TotalRxBytes:          totalRx,
		TotalTxBytes:          totalTx,
		RecentSessions:        activeSessions,
		AvailableArtifacts:    m.artifacts,
		TLSVersionMin:         version.TLSVersionMin,
		DataCiphers:           version.DataCiphers,
		TLSGroups:             version.TLSGroups,
		UpdatedAt:             now,
	}, nil
}

func cloneStrings(src []string) []string {
	if len(src) == 0 {
		return []string{}
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func (m *MockBackend) StartService(_ context.Context) (*ServiceActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isAdmin {
		return nil, ErrPrivilegeNeeded
	}
	if !m.runtimeInstalled || m.serviceState == domain.ServiceNotInstalled {
		return nil, fmt.Errorf("%w：尚未部署 OpenVPN 核心引擎与系统服务", ErrPrecondition)
	}
	if !m.cert.Present {
		return nil, fmt.Errorf("%w：PKI 证书尚未初始化", ErrPrecondition)
	}
	m.serviceState = domain.ServiceRunning
	m.portListening = true
	m.mgmtConnected = true
	m.appendOpLogLocked("success", "启动服务", fmt.Sprintf("服务 %s 已启动，管理通道 127.0.0.1:%d 就绪", m.serviceName, version.MgmtPort))
	m.appendServerLogLocked("Service started via management console.")
	return &ServiceActionResult{
		ServiceState: m.serviceState,
		Message:      "服务已启动",
	}, nil
}

func (m *MockBackend) RestartService(_ context.Context) (*ServiceActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isAdmin {
		return nil, ErrPrivilegeNeeded
	}
	if !m.runtimeInstalled || m.serviceState == domain.ServiceNotInstalled {
		return nil, fmt.Errorf("%w：尚未部署 OpenVPN 核心引擎与系统服务", ErrPrecondition)
	}
	if !m.cert.Present {
		return nil, fmt.Errorf("%w：PKI 证书尚未初始化", ErrPrecondition)
	}
	m.serviceState = domain.ServiceRunning
	m.portListening = true
	m.mgmtConnected = true
	m.appendOpLogLocked("success", "重启服务", fmt.Sprintf("服务 %s 已完成重启", m.serviceName))
	m.appendServerLogLocked("Service restarted via management console.")
	return &ServiceActionResult{
		ServiceState: m.serviceState,
		Message:      "服务已重启",
	}, nil
}

func (m *MockBackend) StopService(_ context.Context) (*ServiceActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isAdmin {
		return nil, ErrPrivilegeNeeded
	}
	m.serviceState = domain.ServiceStopped
	m.portListening = false
	m.mgmtConnected = false
	m.appendOpLogLocked("warn", "停止服务", fmt.Sprintf("服务 %s 已停止，全部在线隧道已断开", m.serviceName))
	m.appendServerLogLocked("Service stopped via management console.")
	return &ServiceActionResult{
		ServiceState:     m.serviceState,
		ServiceAutoStart: m.serviceAutoStart,
		Message:          "服务已停止",
	}, nil
}

func (m *MockBackend) SetServiceAutoStart(_ context.Context, enabled bool) (*ServiceActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isAdmin {
		return nil, ErrPrivilegeNeeded
	}
	if !m.runtimeInstalled || m.serviceState == domain.ServiceNotInstalled {
		return nil, fmt.Errorf("%w：尚未部署系统服务", ErrPrecondition)
	}
	m.serviceAutoStart = enabled
	msg := fmt.Sprintf("已关闭系统服务 %s 开机自动启动", m.serviceName)
	if enabled {
		msg = fmt.Sprintf("已开启系统服务 %s 开机自动启动", m.serviceName)
	}
	m.appendOpLogLocked("info", "开机自启", msg)
	return &ServiceActionResult{
		ServiceState:     m.serviceState,
		ServiceAutoStart: m.serviceAutoStart,
		Message:          msg,
		Logs:             []string{msg},
	}, nil
}

func (m *MockBackend) UninstallServer(_ context.Context, _ string) (*ServiceActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isAdmin {
		return nil, ErrPrivilegeNeeded
	}
	m.serviceState = domain.ServiceNotInstalled
	m.serviceAutoStart = false
	m.runtimeInstalled = false
	m.portListening = false
	m.mgmtConnected = false
	m.sessions = nil
	m.cert = CertDetail{}
	m.accounts = nil
	m.appliedIRoutes = nil
	m.dataDirExists = false
	m.hasResidualEnv = false
	m.settings = domain.AppSettings{ProfileName: version.DefaultProfileName}
	logs := []string{
		fmt.Sprintf("已停止并注销系统服务 %s", m.serviceName),
		"已清理已部署配置文件与受管运行环境",
		"已彻底删除服务端数据目录：" + m.dataDir,
	}
	msg := "已彻底卸载系统服务并销毁全部服务端数据"
	m.appendOpLogLocked("warn", "服务卸载", msg)
	return &ServiceActionResult{
		ServiceState:     m.serviceState,
		ServiceAutoStart: false,
		Message:          msg,
		Logs:             logs,
	}, nil
}

func (m *MockBackend) ElevateSelf(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.canElevate {
		return ErrUnsupported
	}
	m.isAdmin = true
	m.appendOpLogLocked("info", "权限提升", "已请求以管理员身份重新启动管理平台")
	return nil
}

func (m *MockBackend) ListAccounts(_ context.Context) ([]AccountView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	out := make([]AccountView, 0, len(m.accounts))
	for _, a := range m.accounts {
		out = append(out, m.toAccountViewLocked(a, now))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Username < out[j].Username
	})
	return out, nil
}

func (m *MockBackend) CreateAccount(_ context.Context, req CreateAccountRequest) (*AccountMutationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	uname := strings.TrimSpace(req.Username)
	if err := domain.ValidateUsername(uname); err != nil {
		return nil, err
	}
	for _, a := range m.accounts {
		if strings.EqualFold(a.Username, uname) {
			return nil, fmt.Errorf("%w：账号 %s 已存在", ErrConflict, uname)
		}
	}
	if err := domain.ValidatePasswordStrength(req.Password); err != nil {
		return nil, err
	}
	fixedIP, err := domain.ValidateFixedIP(req.FixedIP, uname, m.network.VPNNetwork, m.accounts)
	if err != nil {
		return nil, err
	}
	expiresAt, err := domain.ValidateExpiresAt(req.ExpiresAt)
	if err != nil {
		return nil, err
	}
	iroutes, err := domain.ValidateIRoutes(req.IRoutes, uname, m.network.VPNNetwork, m.network.PushRoutes, m.accounts)
	if err != nil {
		return nil, err
	}
	hash, err := domain.HashPassword(req.Password, domain.MinIterations)
	if err != nil {
		return nil, err
	}

	acct := domain.Account{
		Username:     uname,
		PasswordHash: hash,
		Enabled:      req.Enabled,
		FixedIP:      fixedIP,
		ExpiresAt:    expiresAt,
		IRoutes:      iroutes,
	}
	m.accounts = append(m.accounts, acct)

	desired := domain.CollectActiveClientIRoutes(m.accounts, m.now())
	drift := !equalStringSlices(desired, m.appliedIRoutes)

	m.appendOpLogLocked("success", "新建账号", fmt.Sprintf("已创建接入账号 %s", uname))
	return &AccountMutationResult{
		Account:     m.toAccountViewLocked(acct, m.now()),
		IRouteDrift: drift,
		Message:     fmt.Sprintf("已创建账号 %s", uname),
	}, nil
}

func (m *MockBackend) UpdateAccount(_ context.Context, req UpdateAccountRequest) (*AccountMutationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := -1
	for i, a := range m.accounts {
		if strings.EqualFold(a.Username, req.Username) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("%w：账号 %s 不存在", ErrNotFound, req.Username)
	}

	cur := m.accounts[idx]
	fixedIP, err := domain.ValidateFixedIP(req.FixedIP, cur.Username, m.network.VPNNetwork, m.accounts)
	if err != nil {
		return nil, err
	}
	expiresAt, err := domain.ValidateExpiresAt(req.ExpiresAt)
	if err != nil {
		return nil, err
	}
	iroutes, err := domain.ValidateIRoutes(req.IRoutes, cur.Username, m.network.VPNNetwork, m.network.PushRoutes, m.accounts)
	if err != nil {
		return nil, err
	}

	newHash := cur.PasswordHash
	if req.Password != "" {
		if err := domain.ValidatePasswordStrength(req.Password); err != nil {
			return nil, err
		}
		h, err := domain.HashPassword(req.Password, domain.MinIterations)
		if err != nil {
			return nil, err
		}
		newHash = h
	}

	cur.PasswordHash = newHash
	cur.Enabled = req.Enabled
	cur.FixedIP = fixedIP
	cur.ExpiresAt = expiresAt
	cur.IRoutes = iroutes
	m.accounts[idx] = cur

	disconnected := 0
	if !cur.Enabled || req.Password != "" || cur.IsExpired(m.now()) {
		disconnected = m.kickSessionsLocked(cur.Username)
	}

	desired := domain.CollectActiveClientIRoutes(m.accounts, m.now())
	drift := !equalStringSlices(desired, m.appliedIRoutes)

	m.appendOpLogLocked("info", "编辑账号", fmt.Sprintf("已更新账号 %s 策略", cur.Username))
	return &AccountMutationResult{
		Account:              m.toAccountViewLocked(cur, m.now()),
		IRouteDrift:          drift,
		DisconnectedSessions: disconnected,
		Message:              fmt.Sprintf("已更新账号 %s", cur.Username),
	}, nil
}

func (m *MockBackend) kickSessionsLocked(username string) int {
	kept := m.sessions[:0]
	kicked := 0
	for _, s := range m.sessions {
		if strings.EqualFold(s.CN, username) {
			kicked++
			continue
		}
		kept = append(kept, s)
	}
	m.sessions = kept
	if kicked > 0 {
		m.appendServerLogLocked(fmt.Sprintf("MANAGEMENT: Client %s killed (%d session)", username, kicked))
	}
	return kicked
}

func (m *MockBackend) SetAccountEnabled(_ context.Context, username string, enabled bool) (*AccountMutationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := -1
	for i, a := range m.accounts {
		if strings.EqualFold(a.Username, username) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("%w：账号 %s 不存在", ErrNotFound, username)
	}
	m.accounts[idx].Enabled = enabled
	kicked := 0
	action := "启用账号"
	msg := fmt.Sprintf("已启用账号 %s", m.accounts[idx].Username)
	if !enabled {
		kicked = m.kickSessionsLocked(m.accounts[idx].Username)
		action = "禁用账号"
		msg = fmt.Sprintf("已禁用账号 %s", m.accounts[idx].Username)
		if kicked > 0 {
			msg = fmt.Sprintf("已禁用账号 %s 并强制下线 %d 个会话", m.accounts[idx].Username, kicked)
		}
	}
	m.appendOpLogLocked("info", action, msg)
	desired := domain.CollectActiveClientIRoutes(m.accounts, m.now())
	drift := !equalStringSlices(desired, m.appliedIRoutes)
	return &AccountMutationResult{
		Account:              m.toAccountViewLocked(m.accounts[idx], m.now()),
		IRouteDrift:          drift,
		DisconnectedSessions: kicked,
		Message:              msg,
	}, nil
}

func (m *MockBackend) DeleteAccount(_ context.Context, username string) (*AccountMutationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := -1
	for i, a := range m.accounts {
		if strings.EqualFold(a.Username, username) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("%w：账号 %s 不存在", ErrNotFound, username)
	}
	removed := m.accounts[idx]
	m.accounts = append(m.accounts[:idx], m.accounts[idx+1:]...)
	kicked := m.kickSessionsLocked(removed.Username)

	desired := domain.CollectActiveClientIRoutes(m.accounts, m.now())
	drift := !equalStringSlices(desired, m.appliedIRoutes)

	msg := fmt.Sprintf("已删除账号 %s", removed.Username)
	m.appendOpLogLocked("warn", "删除账号", msg)
	return &AccountMutationResult{
		Account:              AccountView{Username: removed.Username},
		IRouteDrift:          drift,
		DisconnectedSessions: kicked,
		Message:              msg,
	}, nil
}

func randomHexSerial() string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	parts := make([]string, len(buf))
	for i, b := range buf {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	return strings.Join(parts, ":")
}

func (m *MockBackend) InitPKI(_ context.Context, overwrite bool) (*PKIOperationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cert.Present && !overwrite {
		return nil, fmt.Errorf("%w：已存在 PKI 证书，需确认备份覆盖后执行", ErrConflict)
	}
	now := m.now()
	backup := ""
	var logs []string
	if m.cert.Present {
		backup = fmt.Sprintf(`%s\backup\pki-%s`, m.dataDir, now.Format("20060102-150405"))
		logs = append(logs, fmt.Sprintf("已备份原有 PKI 目录至 %s", backup))
	}
	caExpiry := now.AddDate(10, 0, 0)
	srvExpiry := now.AddDate(0, 0, 825)
	m.cert = CertDetail{
		CertSummary: domain.CertSummary{
			Present:         true,
			Valid:           true,
			CASubject:       "CN=OpenVPN-CA",
			CANotAfter:      caExpiry.Format("2006-01-02"),
			CADaysLeft:      3650,
			ServerSubject:   "CN=server",
			ServerNotBefore: now.Format("2006-01-02"),
			ServerNotAfter:  srvExpiry.Format("2006-01-02"),
			ServerDaysLeft:  825,
			Detail:          "ECDSA P-256 根证书、服务端证书与 tls-crypt 静态密钥已就绪",
		},
		CARange:      fmt.Sprintf("%s 至 %s (余 %d 天)", now.Format("2006-01-02"), caExpiry.Format("2006-01-02"), 3650),
		CASerial:     randomHexSerial(),
		ServerSerial: randomHexSerial(),
		TAKeyPresent: true,
		KeyAlgorithm: "ECDSA P-256",
	}
	logs = append(logs,
		fmt.Sprintf("已签发 CA 根证书（ECDSA P-256，序列号 %s，有效期至 %s）", m.cert.CASerial, m.cert.CANotAfter),
		fmt.Sprintf("已签发服务端证书（序列号 %s，有效期至 %s）", m.cert.ServerSerial, m.cert.ServerNotAfter),
		"已生成 2048 位 tls-crypt 控制通道静态密钥",
	)
	m.appendOpLogLocked("success", "初始化 PKI", "已完成 PKI 根证书、服务端证书与 tls-crypt 密钥签发")
	return &PKIOperationResult{
		Cert:       m.cert,
		BackupPath: backup,
		Logs:       logs,
	}, nil
}

func (m *MockBackend) RenewServerCert(_ context.Context) (*PKIOperationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.cert.Present {
		return nil, fmt.Errorf("%w：CA 根证书不存在，请先初始化 PKI", ErrPrecondition)
	}
	now := m.now()
	srvExpiry := now.AddDate(0, 0, 825)
	m.cert.ServerSerial = randomHexSerial()
	m.cert.ServerNotBefore = now.Format("2006-01-02")
	m.cert.ServerNotAfter = srvExpiry.Format("2006-01-02")
	m.cert.ServerDaysLeft = 825
	m.cert.Valid = true
	m.cert.Detail = "服务端证书已续签，原有 CA 根证书与 tls-crypt 密钥保持不变"
	logs := []string{
		"保留现有 CA 根证书与 tls-crypt 控制通道密钥，已分发客户端无需重新下发",
		fmt.Sprintf("已轮换服务端私钥并签发新证书（序列号 %s，有效期至 %s）", m.cert.ServerSerial, m.cert.ServerNotAfter),
	}
	if m.serviceState == domain.ServiceRunning {
		logs = append(logs, fmt.Sprintf("已重启系统服务 %s 加载新证书", version.ServiceName))
	}
	m.appendOpLogLocked("success", "续签服务端证书", fmt.Sprintf("服务端证书已续签至 %s", m.cert.ServerNotAfter))
	return &PKIOperationResult{
		Cert: m.cert,
		Logs: logs,
	}, nil
}

func (m *MockBackend) CheckSubnetConflicts(_ context.Context, targetSubnet string) ([]domain.SubnetConflict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	conflicts, err := domain.ComputeSubnetConflicts(m.accounts, targetSubnet, m.network.VPNNetwork)
	if err != nil {
		return nil, err
	}
	if conflicts == nil {
		conflicts = []domain.SubnetConflict{}
	}
	return conflicts, nil
}

func (m *MockBackend) ApplyNetworkConfig(_ context.Context, req ApplyNetworkRequest) (*ApplyNetworkResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	validated, err := domain.ValidateServerNetworkConfig(req.Config)
	if err != nil {
		return nil, err
	}
	strategy := req.MigrationStrategy
	if strategy == "" {
		strategy = domain.SubnetStrategyAbort
	}
	conflicts, err := domain.ComputeSubnetConflicts(m.accounts, validated.VPNNetwork, m.network.VPNNetwork)
	if err != nil {
		return nil, err
	}
	migratedAccounts, err := domain.ApplySubnetMigration(m.accounts, validated.VPNNetwork, strategy, m.network.VPNNetwork)
	if err != nil {
		return nil, err
	}

	desiredIRoutes := domain.CollectActiveClientIRoutes(migratedAccounts, m.now())
	if _, err := domain.ValidatePushRoutes(validated.PushRoutes, validated.VPNNetwork); err != nil {
		return nil, err
	}
	// Verify no existing account iroute conflicts with updated push routes or subnet.
	for _, acct := range migratedAccounts {
		if len(acct.IRoutes) == 0 {
			continue
		}
		if _, err := domain.ValidateIRoutes(acct.IRoutes, acct.Username, validated.VPNNetwork, validated.PushRoutes, migratedAccounts); err != nil {
			return nil, err
		}
	}

	m.accounts = migratedAccounts
	m.network = validated
	m.dataDirExists = true
	m.appliedIRoutes = desiredIRoutes
	m.driftFlags = nil
	m.driftDetails = nil

	layout, _ := domain.ComputePoolLayout(validated.VPNNetwork)
	logs := []string{
		fmt.Sprintf("网络参数校验通过：%s %d，虚拟网段 %s", strings.ToUpper(string(validated.Proto)), validated.Port, validated.VPNNetwork),
		fmt.Sprintf("地址池划分：网关 %s，静态池 %s，动态池 %s", layout.Gateway, layout.StaticRangeText(), layout.DynamicRangeText()),
	}
	if len(conflicts) > 0 {
		logs = append(logs, fmt.Sprintf("已按策略 %s 处理 %d 个冲突固定虚拟 IP", strategy, len(conflicts)))
	}
	restarted := false
	if m.runtimeInstalled && m.cert.Present {
		if m.serviceState == domain.ServiceStopped {
			logs = append(logs, "网络配置已保存；服务当前处于停止状态，可在顶栏点击「启动」生效。")
		} else {
			m.serviceState = domain.ServiceRunning
			m.portListening = true
			m.mgmtConnected = true
			restarted = true
			logs = append(logs, fmt.Sprintf("已生成 server.ovpn 与 CCD 配置并重启 %s", m.serviceName))
		}
	} else {
		logs = append(logs, "配置已落盘，待核心引擎与 PKI 就绪后可启动服务")
	}

	m.appendOpLogLocked("success", "应用网络配置", fmt.Sprintf("已应用 %s %d / %s", strings.ToUpper(string(validated.Proto)), validated.Port, validated.VPNNetwork))
	m.appendServerLogLocked(fmt.Sprintf("Configuration applied: %s %d, subnet %s", strings.ToUpper(string(validated.Proto)), validated.Port, validated.VPNNetwork))

	return &ApplyNetworkResult{
		Applied:          validated,
		PoolLayout:       NewPoolLayoutView(layout),
		MigratedAccounts: len(conflicts),
		ServiceRestarted: restarted,
		Logs:             logs,
	}, nil
}

func (m *MockBackend) GetFirewallCommands(_ context.Context, cfg domain.ServerNetworkConfig) (*FirewallCommands, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	validated, err := domain.ValidateServerNetworkConfig(cfg)
	if err != nil {
		return nil, err
	}
	hasIRoutes := len(domain.CollectActiveClientIRoutes(m.accounts, m.now())) > 0
	linuxIptables := domain.BuildLinuxIptablesCommands(validated, hasIRoutes)
	return &FirewallCommands{
		WindowsPowerShell: domain.BuildFirewallCommands(validated, hasIRoutes),
		LinuxUFW:          domain.BuildLinuxUFWCommands(validated, hasIRoutes),
		LinuxFirewalld:    domain.BuildLinuxFirewalldCommands(validated, hasIRoutes),
		LinuxIptables:     linuxIptables,
		LinuxShell:        linuxIptables,
		DarwinShell:       domain.BuildDarwinFirewallCommands(validated, hasIRoutes),
		DarwinNote:        domain.BuildDarwinFirewallNote(validated, hasIRoutes),
	}, nil
}

func (m *MockBackend) SaveAppSettings(_ context.Context, settings domain.AppSettings) (domain.AppSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	host := strings.TrimSpace(settings.PublicHost)
	if host != "" {
		var err error
		host, err = domain.ValidatePublicHost(host)
		if err != nil {
			return domain.AppSettings{}, err
		}
	}
	name, err := domain.ValidateProfileName(settings.ProfileName)
	if err != nil {
		return domain.AppSettings{}, err
	}
	m.settings = domain.AppSettings{
		PublicHost:  host,
		ProfileName: name,
	}
	m.dataDirExists = true
	hostDisplay := host
	if hostDisplay == "" {
		hostDisplay = "未预置"
	}
	m.appendOpLogLocked("info", "保存网关参数", fmt.Sprintf("默认连接地址：%s，配置标识名：%s", hostDisplay, name))
	return m.settings, nil
}

func (m *MockBackend) ExportArtifact(_ context.Context, req ExportArtifactRequest) (*ExportedArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.cert.Present || !m.cert.Valid {
		return nil, fmt.Errorf("%w：PKI 证书尚未就绪，无法导出客户端产物", ErrPrecondition)
	}
	rawHost := strings.TrimSpace(req.PublicHost)
	if !req.HasPublicHost && rawHost == "" {
		rawHost = strings.TrimSpace(m.settings.PublicHost)
	}
	host := ""
	if rawHost != "" {
		var err error
		host, err = domain.ValidatePublicHost(rawHost)
		if err != nil {
			return nil, err
		}
	}
	rawProfileName := strings.TrimSpace(req.ProfileName)
	if rawProfileName == "" {
		rawProfileName = m.settings.ProfileName
	}
	profileName, err := domain.ValidateProfileName(rawProfileName)
	if err != nil {
		return nil, fmt.Errorf("%w：请先配置有效的客户端配置标识名", ErrPrecondition)
	}

	profile := domain.ClientOverlayProfile{
		ProfileName: profileName,
		ServerHost:  host,
		Port:        m.network.Port,
		Proto:       m.network.Proto,
		CACertPEM:   demoCACertPEM,
		TLSKeyPEM:   demoTAKeyPEM,
	}

	switch req.Kind {
	case ArtifactWindowsExe:
		if !m.artifacts.WindowsExe {
			return nil, ErrArtifactMissing
		}
		data, err := domain.AppendOverlayToExecutable([]byte("MZ-MOCK-WIN64-CLIENT-STUB"), profile)
		if err != nil {
			return nil, err
		}
		filename := version.ClientBinaryName + "-" + profileName + "-windows-amd64.exe"
		m.appendOpLogLocked("success", "导出客户端", fmt.Sprintf("已生成 Windows 客户端 %s", filename))
		return &ExportedArtifact{
			Filename:    filename,
			ContentType: "application/octet-stream",
			Data:        data,
		}, nil

	case ArtifactLinuxBin:
		if !m.artifacts.LinuxBin {
			return nil, ErrArtifactMissing
		}
		data, err := domain.AppendOverlayToExecutable([]byte("\x7fELF-MOCK-LINUX-CLIENT-STUB"), profile)
		if err != nil {
			return nil, err
		}
		filename := version.ClientBinaryName + "-" + profileName + "-linux-amd64"
		m.appendOpLogLocked("success", "导出客户端", fmt.Sprintf("已生成 Linux 客户端 %s", filename))
		return &ExportedArtifact{
			Filename:    filename,
			ContentType: "application/octet-stream",
			Data:        data,
		}, nil

	case ArtifactDarwinBin:
		if !m.artifacts.DarwinBin {
			return nil, ErrArtifactMissing
		}
		data, err := domain.AppendOverlayToExecutable(buildMockMachO64Stub(), profile)
		if err != nil {
			return nil, err
		}
		filename := version.ClientBinaryName + "-" + profileName + "-darwin-arm64"
		m.appendOpLogLocked("success", "导出客户端", fmt.Sprintf("已生成 macOS 客户端 %s", filename))
		return &ExportedArtifact{
			Filename:    filename,
			ContentType: "application/octet-stream",
			Data:        data,
		}, nil

	case ArtifactClientOVPN:
		if host == "" {
			return nil, &domain.ValidationError{
				Field:   "public_host",
				Message: "导出通用 .ovpn 配置文件需填写连接地址（Windows / Linux / macOS 单文件客户端可留空导出，由终端自行填写）",
			}
		}
		ovpn, err := domain.BuildClientOVPN(host, m.network.Port, m.network.Proto, demoCACertPEM, demoTAKeyPEM)
		if err != nil {
			return nil, err
		}
		filename := profileName + ".ovpn"
		m.appendOpLogLocked("success", "导出配置", fmt.Sprintf("已生成标准 .ovpn 配置文件 %s", filename))
		return &ExportedArtifact{
			Filename:    filename,
			ContentType: "application/x-openvpn-profile",
			Data:        []byte(ovpn),
		}, nil

	default:
		return nil, fmt.Errorf("%w：不支持的交付产物类型 %q", ErrUnsupported, req.Kind)
	}
}

type mockBackupManifestEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type mockBackupManifest struct {
	Version    int                       `json:"version"`
	Product    string                    `json:"product"`
	AppVersion string                    `json:"app_version"`
	CreatedAt  string                    `json:"created_at"`
	Files      []mockBackupManifestEntry `json:"files"`
}

func (m *MockBackend) ExportBackup(_ context.Context) (*ExportedArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.isAdmin {
		return nil, ErrPrivilegeNeeded
	}
	if !m.cert.Present && len(m.accounts) == 0 {
		return nil, &domain.ValidationError{Field: "backup", Message: "当前无可导出的证书、账号或配置数据。"}
	}

	now := m.now()
	type fileItem struct {
		path string
		data []byte
	}
	var items []fileItem
	if m.cert.Present {
		items = append(items,
			fileItem{"pki/ca.crt", []byte(demoCACertPEM + "\n")},
			fileItem{"pki/ca.key", []byte("-----BEGIN PRIVATE KEY-----\nDEMO-CA-KEY\n-----END PRIVATE KEY-----\n")},
			fileItem{"pki/server.crt", []byte(demoCACertPEM + "\n")},
			fileItem{"pki/server.key", []byte("-----BEGIN PRIVATE KEY-----\nDEMO-SERVER-KEY\n-----END PRIVATE KEY-----\n")},
			fileItem{"pki/ta.key", []byte(demoTAKeyPEM + "\n")},
		)
	}
	if len(m.accounts) > 0 {
		csvBytes, err := domain.EncodeUsersCSV(m.accounts)
		if err != nil {
			return nil, err
		}
		items = append(items, fileItem{"users.csv", csvBytes})
	}
	settingsBytes, err := json.MarshalIndent(m.settings, "", "  ")
	if err != nil {
		return nil, err
	}
	settingsBytes = append(settingsBytes, '\n')
	items = append(items, fileItem{"settings.json", settingsBytes})

	manifest := mockBackupManifest{
		Version:    1,
		Product:    version.ServerProductName,
		AppVersion: version.Version,
		CreatedAt:  now.UTC().Format(time.RFC3339),
		Files:      make([]mockBackupManifestEntry, 0, len(items)),
	}
	for _, it := range items {
		sum := sha256.Sum256(it.data)
		manifest.Files = append(manifest.Files, mockBackupManifestEntry{
			Path:   it.path,
			Size:   int64(len(it.data)),
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestBytes = append(manifestBytes, '\n')

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writeFile := func(name string, data []byte) error {
		fh := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now.UTC()}
		fh.SetMode(0o600)
		w, err := zw.CreateHeader(fh)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if err := writeFile("manifest.json", manifestBytes); err != nil {
		_ = zw.Close()
		return nil, err
	}
	for _, it := range items {
		if err := writeFile(it.path, it.data); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}

	filename := fmt.Sprintf("enterprise-vpn-backup-%s.zip", now.In(time.Local).Format("20060102-150405"))
	m.appendOpLogLocked("success", "导出备份", fmt.Sprintf("已导出服务端数据备份 %s", filename))
	return &ExportedArtifact{
		Filename:    filename,
		ContentType: "application/zip",
		Data:        buf.Bytes(),
	}, nil
}

func (m *MockBackend) ImportBackup(_ context.Context, zipData []byte) (*OperationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.isAdmin {
		return nil, ErrPrivilegeNeeded
	}
	if len(zipData) == 0 {
		return nil, &domain.ValidationError{Field: "backup", Message: "备份文件为空。"}
	}
	if len(zipData) > maxBackupUploadBytes {
		return nil, &domain.ValidationError{Field: "backup", Message: "备份文件大小超过 16 MiB 上限。"}
	}
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("无效的 ZIP 备份归档：%v", err)}
	}
	files := make(map[string][]byte, len(zr.File))
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("读取备份条目失败：%v", err)}
		}
		raw, rerr := io.ReadAll(io.LimitReader(rc, 4<<20+1))
		_ = rc.Close()
		if rerr != nil {
			return nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("解压备份条目失败：%v", rerr)}
		}
		files[f.Name] = raw
	}
	manifestRaw, ok := files["manifest.json"]
	if !ok {
		return nil, &domain.ValidationError{Field: "backup", Message: "备份归档缺少 manifest.json 清单文件。"}
	}
	var manifest mockBackupManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil || manifest.Version != 1 || len(manifest.Files) == 0 {
		return nil, &domain.ValidationError{Field: "backup", Message: "manifest.json 清单格式无效。"}
	}
	for _, entry := range manifest.Files {
		raw, exists := files[entry.Path]
		if !exists || int64(len(raw)) != entry.Size {
			return nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份条目 %s 校验失败。", entry.Path)}
		}
		sum := sha256.Sum256(raw)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(entry.SHA256)) {
			return nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份条目 %s SHA-256 校验失败。", entry.Path)}
		}
	}

	var logs []string
	if _, hasCA := files["pki/ca.crt"]; hasCA {
		now := m.now()
		caExpiry := now.AddDate(10, 0, 0)
		srvExpiry := now.AddDate(0, 0, 825)
		m.cert = CertDetail{
			CertSummary: domain.CertSummary{
				Present:         true,
				Valid:           true,
				CASubject:       "CN=OpenVPN-CA",
				CANotAfter:      caExpiry.Format("2006-01-02"),
				CADaysLeft:      3650,
				ServerSubject:   "CN=server",
				ServerNotBefore: now.Format("2006-01-02"),
				ServerNotAfter:  srvExpiry.Format("2006-01-02"),
				ServerDaysLeft:  825,
				Detail:          "已从备份归档恢复 PKI 证书与密钥",
			},
			CARange:      fmt.Sprintf("%s 至 %s (余 %d 天)", now.Format("2006-01-02"), caExpiry.Format("2006-01-02"), 3650),
			CASerial:     randomHexSerial(),
			ServerSerial: randomHexSerial(),
			TAKeyPresent: true,
			KeyAlgorithm: "ECDSA P-256",
		}
		logs = append(logs, "已恢复 PKI 证书与密钥")
	}
	if rawCSV, ok := files["users.csv"]; ok {
		accts, err := domain.ParseUsersCSV(bytes.NewReader(rawCSV))
		if err != nil {
			return nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份中的 users.csv 无效：%v", err)}
		}
		if err := domain.ValidateAccountsForStore(accts); err != nil {
			return nil, err
		}
		m.accounts = accts
		m.appliedIRoutes = domain.CollectActiveClientIRoutes(accts, m.now())
		logs = append(logs, fmt.Sprintf("已恢复 %d 个接入账号", len(accts)))
	}
	if rawSettings, ok := files["settings.json"]; ok {
		var st domain.AppSettings
		if err := json.Unmarshal(rawSettings, &st); err != nil {
			return nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份中的 settings.json 无效：%v", err)}
		}
		if strings.TrimSpace(st.ProfileName) == "" {
			st.ProfileName = version.DefaultProfileName
		}
		m.settings = st
		logs = append(logs, "已恢复分发设置")
	}
	m.dataDirExists = true
	m.appendOpLogLocked("success", "导入备份", "已从备份归档恢复服务端数据")
	return &OperationResult{
		OK:      true,
		Message: "服务端备份已导入并恢复。",
		Logs:    logs,
	}, nil
}

func (m *MockBackend) ListOnlineSessions(_ context.Context) ([]domain.OnlineSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.serviceState != domain.ServiceRunning {
		return []domain.OnlineSession{}, nil
	}
	out := make([]domain.OnlineSession, len(m.sessions))
	copy(out, m.sessions)
	return out, nil
}

func (m *MockBackend) DisconnectSession(_ context.Context, req DisconnectSessionRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cn := strings.TrimSpace(req.CN)
	realAddr := strings.TrimSpace(req.RealAddr)
	if realAddr != "" {
		kept := m.sessions[:0]
		kicked := 0
		for _, s := range m.sessions {
			if strings.EqualFold(strings.TrimSpace(s.RealAddr), realAddr) && (cn == "" || strings.EqualFold(s.CN, cn)) {
				kicked++
				continue
			}
			kept = append(kept, s)
		}
		m.sessions = kept
		if kicked == 0 {
			return fmt.Errorf("%w：未找到来源 %s 的活跃会话", ErrNotFound, realAddr)
		}
		label := realAddr
		if cn != "" {
			label = fmt.Sprintf("%s (%s)", cn, realAddr)
		}
		m.appendServerLogLocked(fmt.Sprintf("MANAGEMENT: Client %s killed (%d session)", label, kicked))
		m.appendOpLogLocked("warn", "强制下线", fmt.Sprintf("已断开 %s 的在线连接", label))
		return nil
	}
	kicked := m.kickSessionsLocked(cn)
	if kicked == 0 {
		return fmt.Errorf("%w：未找到账号 %s 的活跃会话", ErrNotFound, cn)
	}
	m.appendOpLogLocked("warn", "强制下线", fmt.Sprintf("已断开账号 %s 的在线连接", cn))
	return nil
}

func (m *MockBackend) GetServerLogs(_ context.Context, maxLines int) (*ServerLogSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if maxLines <= 0 || maxLines > len(m.serverLogs) {
		maxLines = len(m.serverLogs)
	}
	start := len(m.serverLogs) - maxLines
	lines := make([]string, maxLines)
	copy(lines, m.serverLogs[start:])
	logPath := m.dataDir + `\log\server.log`
	if runtime.GOOS != "windows" {
		logPath = m.dataDir + "/log/server.log"
	}
	return &ServerLogSnapshot{
		Lines:      lines,
		LogPath:    logPath,
		TotalLines: len(m.serverLogs),
	}, nil
}

func (m *MockBackend) GetOperationLogs(_ context.Context) ([]OpLogEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]OpLogEntry, len(m.opLogs))
	copy(out, m.opLogs)
	return out, nil
}

func buildMockMachO64Stub() []byte {
	const (
		textSize     = 0x4000
		linkeditOff  = textSize
		linkeditData = 0x120
	)
	baseLen := uint64(linkeditOff + linkeditData)
	sigSize := domain.MachOCodeSignatureSize(baseLen, version.ClientBinaryName+"-mock")
	totalLen := baseLen + sigSize
	buf := make([]byte, totalLen)
	le := binary.LittleEndian

	le.PutUint32(buf[0:4], macho.Magic64)
	le.PutUint32(buf[4:8], uint32(macho.CpuArm64))
	le.PutUint32(buf[12:16], uint32(macho.TypeExec))
	le.PutUint32(buf[16:20], 3)
	le.PutUint32(buf[20:24], 72+80+72+16)
	le.PutUint32(buf[24:28], 0x200085)

	off := uint64(32)
	le.PutUint32(buf[off:off+4], 0x19)
	le.PutUint32(buf[off+4:off+8], 72+80)
	copy(buf[off+8:off+24], "__TEXT")
	le.PutUint64(buf[off+24:off+32], 0x100000000)
	le.PutUint64(buf[off+32:off+40], textSize)
	le.PutUint64(buf[off+48:off+56], textSize)
	le.PutUint32(buf[off+56:off+60], 5)
	le.PutUint32(buf[off+60:off+64], 5)
	le.PutUint32(buf[off+64:off+68], 1)

	secOff := off + 72
	copy(buf[secOff:secOff+16], "__text")
	copy(buf[secOff+16:secOff+32], "__TEXT")
	le.PutUint64(buf[secOff+32:secOff+40], 0x100001000)
	le.PutUint64(buf[secOff+40:secOff+48], 0x100)
	le.PutUint32(buf[secOff+48:secOff+52], 0x1000)
	off += 72 + 80

	linkFilesz := totalLen - linkeditOff
	linkVmsz := (linkFilesz + 0x3fff) &^ 0x3fff
	le.PutUint32(buf[off:off+4], 0x19)
	le.PutUint32(buf[off+4:off+8], 72)
	copy(buf[off+8:off+24], "__LINKEDIT")
	le.PutUint64(buf[off+24:off+32], 0x100004000)
	le.PutUint64(buf[off+32:off+40], linkVmsz)
	le.PutUint64(buf[off+40:off+48], linkeditOff)
	le.PutUint64(buf[off+48:off+56], linkFilesz)
	le.PutUint32(buf[off+56:off+60], 1)
	le.PutUint32(buf[off+60:off+64], 1)
	off += 72

	le.PutUint32(buf[off:off+4], 0x1d)
	le.PutUint32(buf[off+4:off+8], 16)
	le.PutUint32(buf[off+8:off+12], uint32(baseLen))
	le.PutUint32(buf[off+12:off+16], uint32(sigSize))
	return buf
}
