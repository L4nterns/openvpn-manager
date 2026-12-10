package domain

import (
	"strings"
	"testing"
)

func TestBuildFirewallCommandsWindows(t *testing.T) {
	t.Parallel()

	simpleCfg := DefaultServerNetworkConfig()
	simple := BuildFirewallCommands(simpleCfg, false)
	if !strings.HasPrefix(simple, "# 放行 OpenVPN 服务端入站端口（管理员 PowerShell 执行）\n") {
		t.Fatalf("simple Windows firewall commands must include PowerShell comment header:\n%s", simple)
	}
	if !strings.Contains(simple, `netsh advfirewall firewall add rule name="EnterpriseVPN-Service-UDP-1194" dir=in action=allow protocol=UDP localport=1194`) {
		t.Fatalf("simple Windows firewall commands missing inbound rule:\n%s", simple)
	}
	if strings.Contains(simple, "IPEnableRouter") || strings.Contains(simple, "New-NetNat") || strings.Contains(simple, "安全组") {
		t.Fatalf("simple Windows firewall commands contain unexpected rules or cloud text:\n%s", simple)
	}

	fullCfg := DefaultServerNetworkConfig()
	fullCfg.Proto = ProtoTCP
	fullCfg.Port = 443
	fullCfg.VPNNetwork = "10.20.0.0/24"
	fullCfg.PushRoutes = []string{"192.168.50.0/24"}
	fullCfg.ClientToClient = true
	full := BuildFirewallCommands(fullCfg, false)
	for _, want := range []string{
		"# 放行 OpenVPN 服务端入站端口（管理员 PowerShell 执行）",
		`protocol=TCP localport=443`,
		"Set-NetIPInterface -AddressFamily IPv4 -Forwarding Enabled",
		"IPEnableRouter",
		`EnterpriseVPN-ClientToClient`,
		`remoteip=10.20.0.0/24 localip=10.20.0.0/24`,
		`New-NetNat -Name "EnterpriseVPN-NAT" -InternalIPInterfaceAddressPrefix "10.20.0.0/24"`,
	} {
		if !strings.Contains(full, want) {
			t.Fatalf("full Windows firewall commands missing %q:\n%s", want, full)
		}
	}
	if strings.Contains(full, "安全组") {
		t.Fatalf("Windows firewall commands should not repeat cloud security group text:\n%s", full)
	}
}

func TestBuildLinuxFirewallCommandsSplitAndClean(t *testing.T) {
	t.Parallel()

	simpleCfg := DefaultServerNetworkConfig()

	ufwSimple := BuildLinuxUFWCommands(simpleCfg, false)
	if !strings.Contains(ufwSimple, "# 放行 OpenVPN 服务端入站端口（Ubuntu / Debian，root 执行）") ||
		!strings.Contains(ufwSimple, "ufw allow 1194/udp") {
		t.Fatalf("unexpected UFW simple output:\n%s", ufwSimple)
	}
	for _, forbid := range []string{"firewall-cmd", "iptables", "sysctl", "安全组"} {
		if strings.Contains(ufwSimple, forbid) {
			t.Fatalf("UFW simple output must not contain %q:\n%s", forbid, ufwSimple)
		}
	}

	fwdSimple := BuildLinuxFirewalldCommands(simpleCfg, false)
	if !strings.Contains(fwdSimple, "# 放行 OpenVPN 服务端入站端口（CentOS / RHEL / Rocky，root 执行）") ||
		!strings.Contains(fwdSimple, "firewall-cmd --permanent --add-port=1194/udp") ||
		strings.Count(fwdSimple, "firewall-cmd --reload") != 1 {
		t.Fatalf("unexpected firewalld simple output:\n%s", fwdSimple)
	}
	for _, forbid := range []string{"ufw", "iptables", "sysctl", "安全组"} {
		if strings.Contains(fwdSimple, forbid) {
			t.Fatalf("firewalld simple output must not contain %q:\n%s", forbid, fwdSimple)
		}
	}

	iptSimple := BuildLinuxIptablesCommands(simpleCfg, false)
	if !strings.Contains(iptSimple, "# 放行 OpenVPN 服务端入站端口（通用 iptables，root 执行）") ||
		!strings.Contains(iptSimple, "iptables -I INPUT -p udp --dport 1194 -j ACCEPT") ||
		!strings.Contains(iptSimple, "netfilter-persistent save") ||
		!strings.Contains(iptSimple, "iptables-save > /etc/sysconfig/iptables") {
		t.Fatalf("unexpected iptables simple output:\n%s", iptSimple)
	}
	for _, forbid := range []string{"ufw", "firewall-cmd", "sysctl", "安全组"} {
		if strings.Contains(iptSimple, forbid) {
			t.Fatalf("iptables simple output must not contain %q:\n%s", forbid, iptSimple)
		}
	}
	if BuildLinuxFirewallCommands(simpleCfg, false) != iptSimple {
		t.Fatalf("BuildLinuxFirewallCommands must delegate to BuildLinuxIptablesCommands")
	}

	// IPv6 BindIP uses ip6tables for INPUT rule.
	v6Cfg := DefaultServerNetworkConfig()
	v6Cfg.BindIP = "2001:db8::1"
	v6Cfg.Proto = ProtoTCP
	v6Cfg.Port = 443
	iptV6 := BuildLinuxIptablesCommands(v6Cfg, false)
	if !strings.Contains(iptV6, "ip6tables -I INPUT -p tcp --dport 443 -j ACCEPT") ||
		!strings.Contains(iptV6, "ip6tables-save > /etc/sysconfig/ip6tables") {
		t.Fatalf("expected ip6tables inbound rule and persistence hint for IPv6 BindIP:\n%s", iptV6)
	}

	// Full NAT + C2C mode across all 3 Linux renderers.
	fullCfg := DefaultServerNetworkConfig()
	fullCfg.VPNNetwork = "10.30.0.0/24"
	fullCfg.PushRoutes = []string{"192.168.80.0/24"}
	fullCfg.ClientToClient = true

	ufwFull := BuildLinuxUFWCommands(fullCfg, false)
	for _, want := range []string{
		"ufw allow 1194/udp",
		"sysctl -w net.ipv4.ip_forward=1",
		`echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-openvpn-forward.conf`,
		"sysctl --system",
		"iptables -I FORWARD -s 10.30.0.0/24 -d 10.30.0.0/24 -j ACCEPT",
		"ufw route allow from 10.30.0.0/24",
		"iptables -t nat -A POSTROUTING -s 10.30.0.0/24 -o <出口网卡> -j MASQUERADE",
		"/etc/ufw/before.rules",
		"netfilter-persistent save",
	} {
		if !strings.Contains(ufwFull, want) {
			t.Fatalf("UFW full output missing %q:\n%s", want, ufwFull)
		}
	}
	if strings.Contains(ufwFull, "firewall-cmd") {
		t.Fatalf("UFW full output must not contain firewall-cmd:\n%s", ufwFull)
	}

	fwdFull := BuildLinuxFirewalldCommands(fullCfg, false)
	richRule := `firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="10.30.0.0/24" destination address="10.30.0.0/24" accept'`
	masqRule := "firewall-cmd --permanent --add-masquerade"
	reloadCmd := "firewall-cmd --reload"
	for _, want := range []string{
		"firewall-cmd --permanent --add-port=1194/udp",
		richRule,
		masqRule,
		reloadCmd,
		"sysctl -w net.ipv4.ip_forward=1",
		`echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-openvpn-forward.conf`,
		"sysctl --system",
	} {
		if !strings.Contains(fwdFull, want) {
			t.Fatalf("firewalld full output missing %q:\n%s", want, fwdFull)
		}
	}
	if strings.Count(fwdFull, reloadCmd) != 1 {
		t.Fatalf("firewalld full output must run --reload exactly once:\n%s", fwdFull)
	}
	reloadPos := strings.Index(fwdFull, reloadCmd)
	if strings.Index(fwdFull, richRule) > reloadPos || strings.Index(fwdFull, masqRule) > reloadPos {
		t.Fatalf("firewalld --reload must appear after rich-rule and masquerade:\n%s", fwdFull)
	}
	if strings.Contains(fwdFull, "ufw") || strings.Contains(fwdFull, "iptables") {
		t.Fatalf("firewalld full output must not contain ufw/iptables:\n%s", fwdFull)
	}

	iptFull := BuildLinuxIptablesCommands(fullCfg, false)
	for _, want := range []string{
		"iptables -I INPUT -p udp --dport 1194 -j ACCEPT",
		"sysctl -w net.ipv4.ip_forward=1",
		"iptables -I FORWARD -s 10.30.0.0/24 -d 10.30.0.0/24 -j ACCEPT",
		"iptables -I FORWARD -s 10.30.0.0/24 -j ACCEPT",
		"iptables -I FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"iptables -t nat -A POSTROUTING -s 10.30.0.0/24 -o <出口网卡> -j MASQUERADE",
		"netfilter-persistent save",
		"iptables-save > /etc/sysconfig/iptables",
	} {
		if !strings.Contains(iptFull, want) {
			t.Fatalf("iptables full output missing %q:\n%s", want, iptFull)
		}
	}
	if strings.Contains(iptFull, "ufw") || strings.Contains(iptFull, "firewall-cmd") {
		t.Fatalf("iptables full output must not contain ufw/firewall-cmd:\n%s", iptFull)
	}
}

func TestBuildDarwinFirewallCommandsAndNote(t *testing.T) {
	t.Parallel()

	simpleCfg := DefaultServerNetworkConfig()
	if got := BuildDarwinFirewallCommands(simpleCfg, false); got != "" {
		t.Fatalf("simple macOS firewall commands must be empty, got:\n%s", got)
	}
	note := BuildDarwinFirewallNote(simpleCfg, false)
	wantNote := "macOS 默认未启用按端口拦截的防火墙，无需在系统内执行端口放行命令。只需在路由器或云安全组放行 UDP 1194 端口；如手动开启了系统「防火墙」，允许服务端程序入站即可。"
	if note != wantNote {
		t.Fatalf("unexpected macOS note:\ngot:  %q\nwant: %q", note, wantNote)
	}

	tcpCfg := DefaultServerNetworkConfig()
	tcpCfg.Proto = ProtoTCP
	tcpCfg.Port = 443
	if tcpNote := BuildDarwinFirewallNote(tcpCfg, false); !strings.Contains(tcpNote, "TCP 443") {
		t.Fatalf("expected TCP 443 in macOS note, got %q", tcpNote)
	}

	// Client-to-client only: sysctl forwarding command, empty note, no bogus pfctl comments.
	c2cCfg := DefaultServerNetworkConfig()
	c2cCfg.ClientToClient = true
	if c2cNote := BuildDarwinFirewallNote(c2cCfg, false); c2cNote != "" {
		t.Fatalf("expected empty macOS note when client-to-client enabled, got %q", c2cNote)
	}
	c2cCmds := BuildDarwinFirewallCommands(c2cCfg, false)
	if !strings.Contains(c2cCmds, "sudo /usr/sbin/sysctl -w net.inet.ip.forwarding=1") ||
		!strings.Contains(c2cCmds, "/etc/sysctl.conf") {
		t.Fatalf("expected sysctl forwarding and /etc/sysctl.conf persistence note in macOS C2C commands:\n%s", c2cCmds)
	}
	if strings.Contains(c2cCmds, "pfctl -s info") || strings.Contains(c2cCmds, "规则示例") {
		t.Fatalf("macOS C2C commands must not include bogus commented simple-mode lines:\n%s", c2cCmds)
	}

	// NAT enabled via push routes: empty note, real sysctl + pf anchor commands.
	natCfg := DefaultServerNetworkConfig()
	natCfg.VPNNetwork = "10.40.0.0/24"
	natCfg.PushRoutes = []string{"192.168.90.0/24"}
	if natNote := BuildDarwinFirewallNote(natCfg, false); natNote != "" {
		t.Fatalf("expected empty macOS note when NAT needed, got %q", natNote)
	}
	natCmds := BuildDarwinFirewallCommands(natCfg, false)
	for _, want := range []string{
		"sudo /usr/sbin/sysctl -w net.inet.ip.forwarding=1",
		"nat on en0 from 10.40.0.0/24 to any -> (en0)",
		"sudo tee /etc/pf.anchors/enterprisevpn",
		"sudo /sbin/pfctl -f /etc/pf.conf && sudo /sbin/pfctl -e",
		"/etc/sysctl.conf",
		"LaunchDaemon",
		"/sbin/pfctl -e -f /etc/pf.conf",
	} {
		if !strings.Contains(natCmds, want) {
			t.Fatalf("macOS NAT commands missing %q:\n%s", want, natCmds)
		}
	}
	if strings.Contains(natCmds, "pfctl -s info") || strings.Contains(natCmds, "规则示例") {
		t.Fatalf("macOS NAT commands must not contain bogus simple-mode comments:\n%s", natCmds)
	}
}
