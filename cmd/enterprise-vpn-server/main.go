package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ovpn-manager/internal/app"
	"ovpn-manager/internal/authverify"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/serverui"
	"ovpn-manager/internal/version"
)

type cliDeps struct {
	stdin               io.Reader
	stdout              io.Writer
	stderr              io.Writer
	payloads            app.EmbeddedPayloads
	checkServerRT       func() error
	newServices         func(dataDir, openvpnDir string) *app.Services
	runUI               func(ctx context.Context, backend serverui.Backend, opts serverui.RunOptions) error
	waitExitPID         func(pid int, timeout time.Duration)
	runServerService    func(dataDir, openvpnDir string) error
	shouldAutoElevate   func() bool
	activateExistingGUI func() bool
	showGUIError        func(title, message string)
	cleanupWebView      func(extraDir string) []string
}

type offlineServiceCtl struct{}

func (offlineServiceCtl) QueryState() (domain.ServiceState, error) { return domain.ServiceStopped, nil }
func (offlineServiceCtl) QueryAutoStart() (bool, error)            { return false, nil }
func (offlineServiceCtl) SetAutoStart(bool) error                  { return nil }
func (offlineServiceCtl) Start(time.Duration) error                { return nil }
func (offlineServiceCtl) Stop(time.Duration) error                 { return nil }
func (offlineServiceCtl) Restart(time.Duration) error              { return nil }
func (offlineServiceCtl) Uninstall(time.Duration) error            { return nil }
func (offlineServiceCtl) IsAdmin() bool                            { return true }
func (offlineServiceCtl) RequestAdminRelaunch([]string) error      { return nil }

type offlineNetInspector struct{}

func (offlineNetInspector) IsPortListening(domain.Proto, int, string) (bool, error) {
	return false, nil
}
func (offlineNetInspector) VerifyLocalTCPPortOwner(int, string) error { return nil }
func (offlineNetInspector) IsIPv4ForwardingEnabled() (bool, error)    { return true, nil }

func newOfflineServices(payloads app.EmbeddedPayloads, dataDir, openvpnDir string) (*app.Services, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("--offline 模式必须显式指定隔离的 --data-dir 目录")
	}
	trimmedOvpn := strings.TrimSpace(openvpnDir)
	explicitOvpn := trimmedOvpn != ""
	appDir := defaultAppDir()
	paths := infra.ResolveRuntimePaths(appDir, dataDir, trimmedOvpn)
	paths.ExplicitOpenVPNDir = explicitOvpn
	paths.ServiceExe = ""
	if !explicitOvpn {
		trimmedOvpn = filepath.Join(paths.DataDir, "openvpn")
	}
	if absOvpn, err := filepath.Abs(trimmedOvpn); err == nil {
		paths.OpenVPNDir = absOvpn
		if !explicitOvpn || strings.TrimSpace(paths.OpenVPNExe) == "" {
			paths.BinDir = filepath.Join(absOvpn, "bin")
			exeName := "openvpn"
			if runtime.GOOS == "windows" {
				exeName = "openvpn.exe"
			}
			paths.OpenVPNExe = filepath.Join(paths.BinDir, exeName)
		}
		paths.OpenVPNInstalled = true
	}
	return app.NewServices(app.Options{
		Paths:             paths,
		Payloads:          payloads,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        offlineServiceCtl{},
		NetInspector:      offlineNetInspector{},
		AllowUserProfile:  true,
		Offline:           true,
		SkipPostStartWait: true,
	}), nil
}

func defaultAppDir() string {
	exe, err := os.Executable()
	if err != nil {
		wd, _ := os.Getwd()
		return wd
	}
	if realExe, err := filepath.EvalSymlinks(exe); err == nil {
		exe = realExe
	}
	return filepath.Dir(exe)
}

func defaultServiceFactory(payloads app.EmbeddedPayloads) func(dataDir, openvpnDir string) *app.Services {
	return func(dataDir, openvpnDir string) *app.Services {
		appDir := defaultAppDir()
		paths := infra.ResolveRuntimePaths(appDir, dataDir, openvpnDir)
		return app.NewServices(app.Options{
			Paths:    paths,
			Payloads: payloads,
		})
	}
}

func printUsage(w io.Writer) {
	bin := version.ServerBinaryName
	fmt.Fprintf(w, `%s v%s

用法:
  %[3]s                              启动图形管理平台（默认）
  %[3]s gui [选项]                   启动图形管理平台
  %[3]s web [--listen 127.0.0.1:9443] 启动无头 Web 控制台（打印一次性认证链接）
  %[3]s status [--json]              查看服务状态、证书与网络态势
  %[3]s pki init [--overwrite]       初始化 ECDSA P-256 PKI 与 ta.key
  %[3]s pki renew                    轮换服务端私钥并续签服务端证书
  %[3]s apply [网络参数选项]          事务化应用服务端配置（首次或运行中自动启动/重启）
  %[3]s firewall [--os windows|linux|darwin] 输出防火墙与 IPv4 路由转发配置命令
  %[3]s service install|start|stop|restart|status|autostart <on|off|status>
  %[3]s backup export [-o <路径.zip>] | import <路径.zip> [--data-dir D]
  %[3]s uninstall --yes              彻底卸载服务、运行环境并清空全部服务端数据
  %[3]s account list|add|edit|enable|disable|del ...
  %[3]s settings [show | set [--public-host H | --clear-public-host] [--profile-name NAME]] [--json]
  %[3]s export --platform windows-amd64|linux-amd64|darwin-arm64|ovpn [--os windows|linux|darwin --arch amd64|arm64] [-o <输出路径>]
  %[3]s sessions [list [--json] | kick (--user CN | --addr IP:PORT)]
  %[3]s logs [--lines N]             查看服务端运行日志尾部
  %[3]s auth-verify <凭据文件>       OpenVPN via-file 登录校验入口
  %[3]s verify-bundle                校验内置服务端运行时与三端客户端模板完整性
  %[3]s verify-client <客户端路径>   校验导出客户端二进制内嵌配置与签名完整性
  %[3]s version                      显示版本号
`, version.ServerProductName, version.Version, bin)
}

func newSubFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}

// parseSubFlagSet parses args with fs, returning exit code 0 on -h/--help and exit code 2
// on parse errors or unexpected trailing positional arguments beyond maxPositional.
func parseSubFlagSet(fs *flag.FlagSet, args []string, maxPositional int, stderr io.Writer) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, false
		}
		return 2, false
	}
	if fs.NArg() > maxPositional {
		fmt.Fprintf(stderr, "未识别的多余参数: %s（提示：请将选项参数放在子命令之后）\n", strings.Join(fs.Args()[maxPositional:], " "))
		return 2, false
	}
	return 0, true
}

func runCLI(args []string, deps cliDeps) int {
	if deps.stdin == nil {
		deps.stdin = os.Stdin
	}
	if deps.stdout == nil {
		deps.stdout = os.Stdout
	}
	if deps.stderr == nil {
		deps.stderr = os.Stderr
	}
	if deps.newServices == nil {
		deps.newServices = defaultServiceFactory(deps.payloads)
	}
	if deps.runUI == nil {
		deps.runUI = serverui.Run
	}
	if deps.waitExitPID == nil {
		deps.waitExitPID = waitForProcessExit
	}
	if deps.runServerService == nil {
		deps.runServerService = infra.RunServerService
	}
	if deps.shouldAutoElevate == nil {
		deps.shouldAutoElevate = func() bool { return runtime.GOOS == "windows" }
	}
	if deps.activateExistingGUI == nil {
		deps.activateExistingGUI = serverui.ActivateExistingInstance
	}
	if deps.showGUIError == nil {
		deps.showGUIError = serverui.ShowStartupError
	}
	if deps.cleanupWebView == nil {
		deps.cleanupWebView = infra.CleanupWindowsServerWebViewDirs
	}

	leadingWaitPID, effectiveArgs, err := parseLeadingWaitExitPID(args)
	if err != nil {
		fmt.Fprintln(deps.stderr, err.Error())
		return 2
	}

	if len(effectiveArgs) == 0 {
		return runGUIOrWeb(nil, false, leadingWaitPID, effectiveArgs, deps)
	}

	cmd := effectiveArgs[0]
	rest := effectiveArgs[1:]

	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintln(deps.stdout, version.Version)
		return 0

	case "help", "--help", "-h":
		printUsage(deps.stdout)
		return 0

	case "verify-bundle", "--verify-bundle":
		if err := verifyBundle(deps.payloads, deps.checkServerRT); err != nil {
			fmt.Fprintf(deps.stderr, "BUNDLE ERROR: %v\n", err)
			return 1
		}
		fmt.Fprintln(deps.stdout, "BUNDLE OK")
		return 0

	case "verify-client":
		return runVerifyClientCmd(rest, deps)

	case "gui":
		return runGUIOrWeb(rest, false, leadingWaitPID, effectiveArgs, deps)

	case "web":
		return runGUIOrWeb(rest, true, leadingWaitPID, effectiveArgs, deps)

	case "status":
		return runStatusCmd(rest, deps)

	case "pki":
		return runPKICmd(rest, deps)

	case "apply":
		return runApplyCmd(rest, deps)

	case "account":
		return runAccountCmd(rest, deps)

	case "settings":
		return runSettingsCmd(rest, deps)

	case "sessions":
		return runSessionsCmd(rest, deps)

	case "logs":
		return runLogsCmd(rest, deps)

	case "firewall":
		return runFirewallCmd(rest, deps)

	case "export":
		return runExportCmd(rest, deps)

	case "backup":
		return runBackupCmd(rest, deps)

	case "service":
		return runServiceCmd(rest, deps)

	case "uninstall":
		return runUninstallCmd(rest, deps)

	default:
		// Support top-level flags like `--data-dir ...` launching GUI directly.
		if strings.HasPrefix(cmd, "-") {
			return runGUIOrWeb(effectiveArgs, false, leadingWaitPID, effectiveArgs, deps)
		}
		fmt.Fprintf(deps.stderr, "未知子命令: %s\n", cmd)
		printUsage(deps.stderr)
		return 2
	}
}

func runGUIOrWeb(args []string, headless bool, leadingWaitPID int, launchArgs []string, deps cliDeps) int {
	name := "gui"
	if headless {
		name = "web"
	}
	fs := newSubFlagSet(name, deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	listenAddr := fs.String("listen", "127.0.0.1:0", "监听地址（如 127.0.0.1:9443）")
	debug := fs.Bool("debug", false, "启用调试开发者工具")
	headlessFlag := fs.Bool("headless", headless, "以无头 Web 控制台模式启动")
	waitExitPID := fs.Int("wait-exit-pid", leadingWaitPID, "")
	if code, ok := parseSubFlagSet(fs, args, 0, deps.stderr); !ok {
		return code
	}
	if *waitExitPID < 0 {
		fmt.Fprintf(deps.stderr, "无效的 --wait-exit-pid 参数值: %d\n", *waitExitPID)
		return 2
	}
	if *waitExitPID > 0 {
		deps.waitExitPID(*waitExitPID, 5*time.Second)
	}

	effectiveHeadless := headless || *headlessFlag
	effectiveListen := *listenAddr
	if effectiveHeadless && effectiveListen == "127.0.0.1:0" {
		effectiveListen = "127.0.0.1:9443"
	}

	svc := deps.newServices(*dataDir, *openvpnDir)
	if effectiveHeadless && !svc.IsAdmin() {
		if runtime.GOOS == "windows" {
			fmt.Fprint(deps.stderr, "启动 Web 管理控制台需要管理员权限，请以管理员身份打开终端后运行。\n")
		} else {
			fmt.Fprint(deps.stderr, "启动 Web 管理控制台需要 root 权限，请使用 sudo 运行。\n")
		}
		return 1
	}
	if !effectiveHeadless && deps.shouldAutoElevate() && !svc.IsAdmin() {
		// Wake an already running console window before triggering UAC.
		if deps.activateExistingGUI() {
			return 0
		}
		// Elevate immediately before creating the WebView2 window.
		if err := svc.RequestAdminRelaunch(launchArgs); err != nil {
			if errors.Is(err, infra.ErrElevationCanceled) {
				return 0
			}
			deps.showGUIError(version.ServerProductName, err.Error())
			fmt.Fprintf(deps.stderr, "请求管理员权限失败: %v\n", err)
			return 1
		}
		return 0
	}
	adapter := newBackendAdapter(svc, launchArgs, effectiveHeadless)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := deps.runUI(ctx, adapter, serverui.RunOptions{
		ListenAddr: effectiveListen,
		Headless:   effectiveHeadless,
		Debug:      *debug,
		Title:      version.ServerProductName,
	}); err != nil {
		fmt.Fprintf(deps.stderr, "运行失败: %v\n", err)
		return 1
	}
	return 0
}

func runStatusCmd(args []string, deps cliDeps) int {
	fs := newSubFlagSet("status", deps.stderr)
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	if code, ok := parseSubFlagSet(fs, args, 0, deps.stderr); !ok {
		return code
	}

	svc := deps.newServices(*dataDir, *openvpnDir)
	h := svc.InspectHealth()
	if *asJSON {
		enc := json.NewEncoder(deps.stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(h)
		return 0
	}

	fmt.Fprintf(deps.stdout, "产品版本: %s v%s (%s/%s)\n", version.ServerProductName, h.Version, h.OS, h.Arch)
	fmt.Fprintf(deps.stdout, "服务状态: %s (管理员权限: %v)\n", h.ServiceState, h.IsAdmin)
	fmt.Fprintf(deps.stdout, "数据目录: %s\n", h.Paths.DataDir)
	fmt.Fprintf(deps.stdout, "OpenVPN : 就绪=%v 路径=%s\n", h.Paths.OpenVPNInstalled, h.Paths.OpenVPNExe)
	fmt.Fprintf(deps.stdout, "PKI 证书: %s\n", formatServerCLIStatusPKI(h.Cert))
	if h.AppliedConfig != nil {
		fmt.Fprintf(deps.stdout, "隧道配置: %s/%d 网段=%s 监听=%v 管理端口=%v\n",
			strings.ToUpper(string(h.AppliedConfig.Proto)), h.AppliedConfig.Port, h.AppliedConfig.VPNNetwork, h.PortListening, h.MgmtListening)
	} else {
		fmt.Fprintln(deps.stdout, "隧道配置: 尚未部署 server.ovpn")
	}
	fmt.Fprintf(deps.stdout, "在线终端: %d (接收 %s / 发送 %s)\n",
		h.OnlineCount, domain.FormatBytes(h.TotalBytesRx), domain.FormatBytes(h.TotalBytesTx))
	if len(h.DriftFlags) > 0 {
		strs := make([]string, len(h.DriftFlags))
		for i, f := range h.DriftFlags {
			strs[i] = string(f)
		}
		fmt.Fprintf(deps.stdout, "漂移告警: %s\n", strings.Join(strs, ", "))
	}
	return 0
}

func formatServerCLIStatusPKI(cert domain.CertSummary) string {
	if !cert.Present {
		return "未初始化"
	}
	var srvLabel string
	switch {
	case cert.ServerDaysLeft < 0:
		srvLabel = "已过期"
	case !cert.Valid:
		srvLabel = "校验异常"
	case cert.ServerDaysLeft == 0:
		srvLabel = "不足 24 小时"
	default:
		srvLabel = fmt.Sprintf("剩余 %d 天", cert.ServerDaysLeft)
	}
	var caLabel string
	switch {
	case cert.CADaysLeft < 0:
		caLabel = "已过期"
	case cert.CADaysLeft == 0:
		caLabel = "不足 24 小时"
	default:
		caLabel = fmt.Sprintf("剩余 %d 天", cert.CADaysLeft)
	}
	return fmt.Sprintf("服务端 %s · CA %s", srvLabel, caLabel)
}

func runPKICmd(args []string, deps cliDeps) int {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintf(deps.stderr, "用法: %s pki init [--overwrite] | renew\n", version.ServerBinaryName)
		if len(args) > 0 && isHelpArg(args[0]) {
			return 0
		}
		return 2
	}
	action := args[0]
	fs := newSubFlagSet("pki "+action, deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	overwrite := fs.Bool("overwrite", false, "允许覆盖已有 PKI（覆盖前自动备份）")
	offline := fs.Bool("offline", false, "离线目录模式（不修改系统 ACL 与系统服务，须配合 --data-dir）")
	if code, ok := parseSubFlagSet(fs, args[1:], 0, deps.stderr); !ok {
		return code
	}

	var svc *app.Services
	if *offline {
		var err error
		svc, err = newOfflineServices(deps.payloads, *dataDir, *openvpnDir)
		if err != nil {
			fmt.Fprintf(deps.stderr, "PKI 操作失败: %v\n", err)
			return 2
		}
	} else {
		svc = deps.newServices(*dataDir, *openvpnDir)
	}
	var (
		res app.MutationResult
		err error
	)
	switch action {
	case "init":
		res, err = svc.InitPKI(*overwrite)
	case "renew":
		res, err = svc.RenewServerCert()
	default:
		fmt.Fprintf(deps.stderr, "未知 pki 子命令: %s\n", action)
		return 2
	}
	if err != nil {
		fmt.Fprintf(deps.stderr, "PKI 操作失败: %v\n", err)
		return 1
	}
	for _, line := range res.Logs {
		fmt.Fprintln(deps.stdout, line)
	}
	if res.Warning != "" {
		fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
	}
	return 0
}

func runApplyCmd(args []string, deps cliDeps) int {
	fs := newSubFlagSet("apply", deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	port := fs.Int("port", 0, "监听端口")
	proto := fs.String("proto", "", "传输协议 (udp|tcp)")
	vpnNet := fs.String("vpn-network", "", "VPN 虚拟网段 (RFC 1918 /16~/24)")
	bindIP := fs.String("bind-ip", "", "绑定监听 IP")
	pushRoutes := fs.String("push-routes", "", "推送内网路由（逗号或分号分隔）")
	redirectGW := fs.Bool("redirect-gateway", false, "启用全局流量转发")
	dns := fs.String("dns", "", "推送 DNS 服务器（逗号或分号分隔）")
	dnsDomain := fs.String("dns-domain", "", "内网 DNS 搜索域")
	c2c := fs.Bool("client-to-client", false, "允许已接入终端与组网节点之间直接互访")
	dupCN := fs.Bool("duplicate-cn", false, "允许同账号多端在线")
	mssfix := fs.Int("mssfix", -1, "UDP 分片钳制 (0 或 1200..1472)")
	maxClients := fs.Int("max-clients", 0, "最大并发连接数")
	authHours := fs.Int("auth-token-hours", 0, "免重登令牌时长（小时 1..168）")
	verb := fs.Int("verb", 0, "日志级别 (1..4)")
	migration := fs.String("migration", string(domain.SubnetStrategyAbort), "网段冲突迁移策略 (abort|remap_offset|clear)")
	offline := fs.Bool("offline", false, "离线目录模式（仅渲染配置与证书，不启停系统服务，须配合 --data-dir）")
	if code, ok := parseSubFlagSet(fs, args, 0, deps.stderr); !ok {
		return code
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	var svc *app.Services
	if *offline {
		var err error
		svc, err = newOfflineServices(deps.payloads, *dataDir, *openvpnDir)
		if err != nil {
			fmt.Fprintf(deps.stderr, "应用服务端配置失败: %v\n", err)
			return 2
		}
	} else {
		svc = deps.newServices(*dataDir, *openvpnDir)
	}
	h := svc.InspectHealth()
	cfg := domain.DefaultServerNetworkConfig()
	if h.AppliedConfig != nil {
		cfg = *h.AppliedConfig
	}
	prevProto := cfg.Proto
	if visited["port"] {
		cfg.Port = *port
	}
	if visited["proto"] {
		cfg.Proto = domain.Proto(strings.ToLower(strings.TrimSpace(*proto)))
	}
	if visited["vpn-network"] {
		cfg.VPNNetwork = *vpnNet
	}
	if visited["bind-ip"] {
		cfg.BindIP = *bindIP
	}
	if visited["push-routes"] {
		cfg.PushRoutes = domain.ParseTokenList(*pushRoutes)
	}
	if visited["redirect-gateway"] {
		cfg.RedirectGateway = *redirectGW
	}
	if visited["dns"] {
		cfg.DNSServers = domain.ParseTokenList(*dns)
	}
	if visited["dns-domain"] {
		cfg.DNSDomain = *dnsDomain
	}
	if visited["client-to-client"] {
		cfg.ClientToClient = *c2c
	}
	if visited["duplicate-cn"] {
		cfg.DuplicateCN = *dupCN
	}
	if visited["mssfix"] {
		cfg.MSSFix = *mssfix
	} else if cfg.Proto == domain.ProtoTCP {
		cfg.MSSFix = 0
	} else if prevProto == domain.ProtoTCP && cfg.Proto == domain.ProtoUDP && cfg.MSSFix == 0 {
		cfg.MSSFix = version.DefaultMSSFix
	}
	if visited["max-clients"] {
		cfg.MaxClients = *maxClients
	}
	if visited["auth-token-hours"] {
		cfg.AuthTokenHours = *authHours
	}
	if visited["verb"] {
		cfg.Verb = *verb
	}

	res, err := svc.ApplyNetworkConfig(cfg, domain.SubnetChangeStrategy(*migration))
	if err != nil {
		fmt.Fprintf(deps.stderr, "应用服务端配置失败: %v\n", err)
		return 1
	}
	for _, line := range res.Logs {
		fmt.Fprintln(deps.stdout, line)
	}
	if res.Warning != "" {
		fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
	}
	return 0
}

func readSingleLineFromStdin(r io.Reader) (string, error) {
	const maxStdinLineBytes = 64 * 1024
	br := bufio.NewReader(io.LimitReader(r, maxStdinLineBytes+1))
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	trimmed := strings.TrimRight(line, "\r\n")
	if len(trimmed) > maxStdinLineBytes {
		return "", fmt.Errorf("标准输入单行内容超过 %d 字节上限", maxStdinLineBytes)
	}
	return trimmed, nil
}

func runAccountCmd(args []string, deps cliDeps) int {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintf(deps.stderr, "用法: %s account list|add|edit|enable|disable|del [选项]\n", version.ServerBinaryName)
		if len(args) > 0 && isHelpArg(args[0]) {
			return 0
		}
		return 2
	}
	action := args[0]
	restArgs := args[1:]
	positionalUser := ""
	if action != "list" && len(restArgs) > 0 && !strings.HasPrefix(restArgs[0], "-") {
		positionalUser = strings.TrimSpace(restArgs[0])
		restArgs = restArgs[1:]
	}

	fs := newSubFlagSet("account "+action, deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	user := fs.String("user", "", "账号名")
	pass := fs.String("pass", "", "账号密码")
	password := fs.String("password", "", "账号密码")
	passStdin := fs.Bool("password-stdin", false, "从标准输入读取新密码")
	passStdinAlias := fs.Bool("pass-stdin", false, "从标准输入读取新密码（别名）")
	fixedIP := fs.String("fixed-ip", "", "固定虚拟 IP")
	clearFixedIP := fs.Bool("clear-fixed-ip", false, "清除固定虚拟 IP（改回动态池分配）")
	expires := fs.String("expires", "", "到期日 YYYY-MM-DD")
	clearExpires := fs.Bool("clear-expires", false, "清除账号到期日（改回长期有效）")
	iroutes := fs.String("iroutes", "", "节点内网子网（分号或逗号分隔）")
	clearIRoutes := fs.Bool("clear-iroutes", false, "清除全部节点内网子网 iroutes")
	disabled := fs.Bool("disabled", false, "创建时置为禁用状态")
	enableFlag := fs.Bool("enable", false, "编辑时启用该账号")
	disableFlag := fs.Bool("disable", false, "编辑时禁用该账号")
	offline := fs.Bool("offline", false, "离线目录模式（不修改系统 ACL 与系统服务，须配合 --data-dir）")
	maxPos := 1
	if action == "list" || positionalUser != "" {
		maxPos = 0
	}
	if code, ok := parseSubFlagSet(fs, restArgs, maxPos, deps.stderr); !ok {
		return code
	}
	if strings.TrimSpace(*user) != "" && (positionalUser != "" || fs.NArg() > 0) {
		fmt.Fprintln(deps.stderr, "账号操作失败: 不可同时通过 --user 与位置参数重复指定账号名")
		return 2
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	targetUser := strings.TrimSpace(*user)
	if targetUser == "" {
		targetUser = positionalUser
	}
	if targetUser == "" && fs.NArg() > 0 {
		targetUser = strings.TrimSpace(fs.Arg(0))
	}

	var svc *app.Services
	if *offline {
		var err error
		svc, err = newOfflineServices(deps.payloads, *dataDir, *openvpnDir)
		if err != nil {
			fmt.Fprintf(deps.stderr, "账号操作失败: %v\n", err)
			return 2
		}
	} else {
		svc = deps.newServices(*dataDir, *openvpnDir)
	}
	switch action {
	case "list":
		accts, err := svc.ListAccounts()
		if err != nil {
			fmt.Fprintf(deps.stderr, "读取账号列表失败: %v\n", err)
			return 1
		}
		if *asJSON {
			sanitized := make([]domain.Account, len(accts))
			for i, a := range accts {
				a.PasswordHash = ""
				sanitized[i] = a
			}
			enc := json.NewEncoder(deps.stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(sanitized)
			return 0
		}
		if len(accts) == 0 {
			fmt.Fprintln(deps.stdout, "暂无账号记录")
			return 0
		}
		for _, a := range accts {
			status := "启用"
			if !a.Enabled {
				status = "禁用"
			}
			ip := a.FixedIP
			if ip == "" {
				ip = "动态分配"
			}
			exp := a.ExpiresAt
			if exp == "" {
				exp = "长期有效"
			}
			fmt.Fprintf(deps.stdout, "%-20s %-6s %-15s %-12s %s\n", a.Username, status, ip, exp, strings.Join(a.IRoutes, ";"))
		}
		return 0

	case "add":
		readStdin := *passStdin || *passStdinAlias
		if visited["pass"] && visited["password"] {
			fmt.Fprintln(deps.stderr, "创建账号失败: --pass 与 --password 不可同时指定")
			return 2
		}
		if (visited["pass"] || visited["password"]) && readStdin {
			fmt.Fprintln(deps.stderr, "创建账号失败: --password 与 --password-stdin 不可同时指定")
			return 2
		}
		effectivePass := *pass
		if visited["password"] {
			effectivePass = *password
		}
		if readStdin {
			line, rerr := readSecretLineFromStdin(deps.stdin, deps.stderr)
			if rerr != nil {
				fmt.Fprintf(deps.stderr, "从标准输入读取密码失败: %v\n", rerr)
				return 1
			}
			effectivePass = line
		}
		wantDisabled := *disabled || *disableFlag
		if *enableFlag && wantDisabled {
			fmt.Fprintln(deps.stderr, "创建账号失败: --enable 与 --disable/--disabled 不可同时指定")
			return 2
		}
		created, err := svc.CreateAccount(app.CreateAccountInput{
			Username:  targetUser,
			Password:  effectivePass,
			Enabled:   !wantDisabled,
			FixedIP:   *fixedIP,
			ExpiresAt: *expires,
			IRoutes:   domain.ParseTokenList(*iroutes),
		})
		if err != nil {
			fmt.Fprintf(deps.stderr, "创建账号失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "已创建账号: %s\n", created.Username)
		return 0

	case "edit":
		if targetUser == "" {
			fmt.Fprintf(deps.stderr, "用法: %s account edit <用户名> [--password P | --password-stdin] [--fixed-ip IP | --clear-fixed-ip] [--iroutes CIDR... | --clear-iroutes] [--expires YYYY-MM-DD | --clear-expires] [--enable | --disable]\n", version.ServerBinaryName)
			return 2
		}
		readStdin := *passStdin || *passStdinAlias
		if visited["pass"] && visited["password"] {
			fmt.Fprintln(deps.stderr, "编辑账号失败: --pass 与 --password 不可同时指定")
			return 2
		}
		if (visited["pass"] || visited["password"]) && readStdin {
			fmt.Fprintln(deps.stderr, "编辑账号失败: --password 与 --password-stdin 不可同时指定")
			return 2
		}
		if visited["fixed-ip"] && *clearFixedIP {
			fmt.Fprintln(deps.stderr, "编辑账号失败: --fixed-ip 与 --clear-fixed-ip 不可同时指定")
			return 2
		}
		if visited["iroutes"] && *clearIRoutes {
			fmt.Fprintln(deps.stderr, "编辑账号失败: --iroutes 与 --clear-iroutes 不可同时指定")
			return 2
		}
		if visited["expires"] && *clearExpires {
			fmt.Fprintln(deps.stderr, "编辑账号失败: --expires 与 --clear-expires 不可同时指定")
			return 2
		}
		wantDisabled := *disableFlag || *disabled
		if *enableFlag && wantDisabled {
			fmt.Fprintln(deps.stderr, "编辑账号失败: --enable 与 --disable/--disabled 不可同时指定")
			return 2
		}

		accts, err := svc.ListAccounts()
		if err != nil {
			fmt.Fprintf(deps.stderr, "读取账号列表失败: %v\n", err)
			return 1
		}
		var existing *domain.Account
		for i := range accts {
			if strings.EqualFold(accts[i].Username, targetUser) {
				existing = &accts[i]
				break
			}
		}
		if existing == nil {
			fmt.Fprintf(deps.stderr, "编辑账号失败: 账号 %s 不存在。\n", targetUser)
			return 1
		}

		in := app.UpdateAccountInput{
			Username:  existing.Username,
			Enabled:   existing.Enabled,
			FixedIP:   existing.FixedIP,
			ExpiresAt: existing.ExpiresAt,
			IRoutes:   append([]string(nil), existing.IRoutes...),
		}
		passwordSpecified := readStdin || visited["password"] || visited["pass"]
		if readStdin {
			line, rerr := readSecretLineFromStdin(deps.stdin, deps.stderr)
			if rerr != nil {
				fmt.Fprintf(deps.stderr, "从标准输入读取密码失败: %v\n", rerr)
				return 1
			}
			in.Password = line
		} else if visited["password"] {
			in.Password = *password
		} else if visited["pass"] {
			in.Password = *pass
		}
		if passwordSpecified && in.Password == "" {
			fmt.Fprintln(deps.stderr, "编辑账号失败: 登录密码不能为空（至少 12 位字符）。")
			return 1
		}
		if *clearFixedIP {
			in.FixedIP = ""
		} else if visited["fixed-ip"] {
			in.FixedIP = *fixedIP
		}
		if *clearIRoutes {
			in.IRoutes = nil
		} else if visited["iroutes"] {
			in.IRoutes = domain.ParseTokenList(*iroutes)
		}
		if *clearExpires {
			in.ExpiresAt = ""
		} else if visited["expires"] {
			in.ExpiresAt = *expires
		}
		if *enableFlag {
			in.Enabled = true
		} else if wantDisabled {
			in.Enabled = false
		}

		updated, res, err := svc.UpdateAccount(in)
		if err != nil {
			fmt.Fprintf(deps.stderr, "编辑账号失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "已更新账号: %s\n", updated.Username)
		if res.Warning != "" {
			fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
		}
		return 0

	case "del":
		res, err := svc.DeleteAccount(targetUser)
		if err != nil {
			fmt.Fprintf(deps.stderr, "删除账号失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "已删除账号: %s\n", targetUser)
		if res.Warning != "" {
			fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
		}
		return 0

	case "enable":
		res, err := svc.SetAccountEnabled(targetUser, true)
		if err != nil {
			fmt.Fprintf(deps.stderr, "启用账号失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "已启用账号: %s\n", targetUser)
		if res.Warning != "" {
			fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
		}
		return 0

	case "disable":
		res, err := svc.SetAccountEnabled(targetUser, false)
		if err != nil {
			fmt.Fprintf(deps.stderr, "禁用账号失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "已禁用账号: %s\n", targetUser)
		if res.Warning != "" {
			fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
		}
		return 0

	default:
		fmt.Fprintf(deps.stderr, "未知 account 子命令: %s\n", action)
		return 2
	}
}

func runSettingsCmd(args []string, deps cliDeps) int {
	action := "show"
	restArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		restArgs = args[1:]
	}

	fs := newSubFlagSet("settings "+action, deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	publicHost := fs.String("public-host", "", "客户端默认连接地址（公网 IP 或域名）")
	clearPublicHost := fs.Bool("clear-public-host", false, "清空客户端默认连接地址")
	profileName := fs.String("profile-name", "", "客户端配置标识名")
	offline := fs.Bool("offline", false, "离线目录模式（不修改系统 ACL 与系统服务，须配合 --data-dir）")
	if code, ok := parseSubFlagSet(fs, restArgs, 0, deps.stderr); !ok {
		return code
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	var svc *app.Services
	if *offline {
		var err error
		svc, err = newOfflineServices(deps.payloads, *dataDir, *openvpnDir)
		if err != nil {
			fmt.Fprintf(deps.stderr, "分发配置操作失败: %v\n", err)
			return 2
		}
	} else {
		svc = deps.newServices(*dataDir, *openvpnDir)
	}

	switch action {
	case "show":
		cur := svc.GetSettings()
		view := domain.AppSettings{PublicHost: cur.PublicHost, ProfileName: cur.ProfileName}
		if *asJSON {
			enc := json.NewEncoder(deps.stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(view)
			return 0
		}
		hostDisplay := view.PublicHost
		if hostDisplay == "" {
			hostDisplay = "<未预置>"
		}
		fmt.Fprintf(deps.stdout, "默认连接地址: %s\n配置标识名  : %s\n", hostDisplay, view.ProfileName)
		return 0

	case "set":
		if visited["public-host"] && *clearPublicHost {
			fmt.Fprintln(deps.stderr, "保存分发配置失败: --public-host 与 --clear-public-host 不可同时指定")
			return 2
		}
		if !visited["public-host"] && !*clearPublicHost && !visited["profile-name"] {
			fmt.Fprintf(deps.stderr, "用法: %s settings set [--public-host H | --clear-public-host] [--profile-name NAME] [--json]\n", version.ServerBinaryName)
			return 2
		}
		cur := svc.GetSettings()
		next := cur
		if *clearPublicHost {
			next.PublicHost = ""
		} else if visited["public-host"] {
			next.PublicHost = *publicHost
		}
		if visited["profile-name"] {
			next.ProfileName = *profileName
		}
		saved, err := svc.SaveSettings(next)
		if err != nil {
			fmt.Fprintf(deps.stderr, "保存分发配置失败: %v\n", err)
			return 1
		}
		view := domain.AppSettings{PublicHost: saved.PublicHost, ProfileName: saved.ProfileName}
		if *asJSON {
			enc := json.NewEncoder(deps.stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(view)
			return 0
		}
		hostDisplay := view.PublicHost
		if hostDisplay == "" {
			hostDisplay = "<未预置>"
		}
		fmt.Fprintf(deps.stdout, "已保存分发配置（默认连接地址=%s，配置标识名=%s）\n", hostDisplay, view.ProfileName)
		return 0

	default:
		fmt.Fprintf(deps.stderr, "未知 settings 子命令: %s（支持 show|set）\n", action)
		return 2
	}
}

func runSessionsCmd(args []string, deps cliDeps) int {
	action := "list"
	restArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		restArgs = args[1:]
	}

	fs := newSubFlagSet("sessions "+action, deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	user := fs.String("user", "", "强制下线指定账号 CN")
	addr := fs.String("addr", "", "强制下线指定来源地址 IP:PORT")
	if code, ok := parseSubFlagSet(fs, restArgs, 0, deps.stderr); !ok {
		return code
	}

	svc := deps.newServices(*dataDir, *openvpnDir)
	switch action {
	case "list":
		sessions, err := svc.ListOnlineSessions()
		if err != nil {
			fmt.Fprintf(deps.stderr, "查询在线会话失败: %v\n", err)
			return 1
		}
		if *asJSON {
			if sessions == nil {
				sessions = []domain.OnlineSession{}
			}
			enc := json.NewEncoder(deps.stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(sessions)
			return 0
		}
		if len(sessions) == 0 {
			fmt.Fprintln(deps.stdout, "当前无在线隧道会话")
			return 0
		}
		for _, s := range sessions {
			fmt.Fprintf(deps.stdout, "%-20s %-15s %-22s 接收=%-10s 发送=%-10s 上线=%s\n",
				s.CN, s.VirtualIP, s.RealAddr, domain.FormatBytes(s.BytesRx), domain.FormatBytes(s.BytesTx), s.ConnectedSince)
		}
		return 0

	case "kick":
		u := strings.TrimSpace(*user)
		a := strings.TrimSpace(*addr)
		if (u == "" && a == "") || (u != "" && a != "") {
			fmt.Fprintf(deps.stderr, "用法: %s sessions kick (--user CN | --addr IP:PORT)\n", version.ServerBinaryName)
			return 2
		}
		if err := svc.KickSession(u, a); err != nil {
			fmt.Fprintf(deps.stderr, "强制下线会话失败: %v\n", err)
			return 1
		}
		target := u
		if target == "" {
			target = a
		}
		fmt.Fprintf(deps.stdout, "已强制断开在线会话: %s\n", target)
		return 0

	default:
		fmt.Fprintf(deps.stderr, "未知 sessions 子命令: %s（支持 list|kick）\n", action)
		return 2
	}
}

func runLogsCmd(args []string, deps cliDeps) int {
	fs := newSubFlagSet("logs", deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	linesFlag := fs.Int("lines", 200, "显示日志尾部行数 (1..5000)")
	offline := fs.Bool("offline", false, "离线目录模式（配合 --data-dir）")
	if code, ok := parseSubFlagSet(fs, args, 0, deps.stderr); !ok {
		return code
	}
	if *linesFlag < 1 || *linesFlag > 5000 {
		fmt.Fprintln(deps.stderr, "--lines 必须在 1–5000 之间")
		return 2
	}

	var svc *app.Services
	if *offline {
		var err error
		svc, err = newOfflineServices(deps.payloads, *dataDir, *openvpnDir)
		if err != nil {
			fmt.Fprintf(deps.stderr, "读取运行日志失败: %v\n", err)
			return 2
		}
	} else {
		svc = deps.newServices(*dataDir, *openvpnDir)
	}
	lines, err := svc.ReadServerLogTail(*linesFlag)
	if err != nil {
		fmt.Fprintf(deps.stderr, "读取运行日志失败: %v\n", err)
		return 1
	}
	if len(lines) == 0 {
		fmt.Fprintln(deps.stdout, "暂无服务端运行日志")
		return 0
	}
	for _, line := range lines {
		fmt.Fprintln(deps.stdout, line)
	}
	return 0
}

func runFirewallCmd(args []string, deps cliDeps) int {
	fs := newSubFlagSet("firewall", deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	targetOS := fs.String("os", runtime.GOOS, "目标操作系统 (windows|linux|darwin)")
	offline := fs.Bool("offline", false, "离线目录模式（配合 --data-dir）")
	if code, ok := parseSubFlagSet(fs, args, 0, deps.stderr); !ok {
		return code
	}
	osNorm := strings.ToLower(strings.TrimSpace(*targetOS))
	if osNorm == "macos" {
		osNorm = "darwin"
	}
	if osNorm != "windows" && osNorm != "linux" && osNorm != "darwin" {
		fmt.Fprintf(deps.stderr, "不支持的 --os 参数: %s（仅支持 windows|linux|darwin）\n", *targetOS)
		return 2
	}

	var svc *app.Services
	if *offline {
		var err error
		svc, err = newOfflineServices(deps.payloads, *dataDir, *openvpnDir)
		if err != nil {
			fmt.Fprintf(deps.stderr, "生成防火墙命令失败: %v\n", err)
			return 2
		}
	} else {
		svc = deps.newServices(*dataDir, *openvpnDir)
	}
	h := svc.InspectHealth()
	cfg := domain.DefaultServerNetworkConfig()
	hasIRoutes := false
	if h.AppliedConfig != nil {
		cfg = *h.AppliedConfig
		hasIRoutes = len(h.AppliedIRoutes) > 0
	} else if accts, acctErr := svc.ListAccounts(); acctErr == nil {
		hasIRoutes = len(domain.CollectActiveClientIRoutes(accts, time.Now())) > 0
	}
	switch osNorm {
	case "windows":
		fmt.Fprintln(deps.stdout, domain.BuildFirewallCommands(cfg, hasIRoutes))
	case "linux":
		fmt.Fprintf(deps.stdout, "# === UFW (Ubuntu / Debian) ===\n%s\n\n# === firewalld (CentOS / RHEL / Rocky) ===\n%s\n\n# === iptables (通用) ===\n%s\n",
			domain.BuildLinuxUFWCommands(cfg, hasIRoutes),
			domain.BuildLinuxFirewalldCommands(cfg, hasIRoutes),
			domain.BuildLinuxIptablesCommands(cfg, hasIRoutes),
		)
	case "darwin":
		if cmds := domain.BuildDarwinFirewallCommands(cfg, hasIRoutes); cmds != "" {
			fmt.Fprintln(deps.stdout, cmds)
		} else if note := domain.BuildDarwinFirewallNote(cfg, hasIRoutes); note != "" {
			fmt.Fprintln(deps.stdout, note)
		}
	}
	return 0
}

func runExportCmd(args []string, deps cliDeps) int {
	fs := newSubFlagSet("export", deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	platform := fs.String("platform", "windows-amd64", "目标平台: windows-amd64 | linux-amd64 | darwin-arm64 | ovpn")
	targetOS := fs.String("os", "", "目标操作系统: windows | linux | darwin | ovpn（可与 --arch 组合）")
	targetArch := fs.String("arch", "", "目标架构: amd64 | arm64（配合 --os 使用）")
	outPath := fs.String("o", "", "输出文件路径（留空则写入当前目录默认文件名）")
	host := fs.String("host", "", "覆盖公网网关地址")
	profile := fs.String("profile", "", "覆盖配置标识名")
	offline := fs.Bool("offline", false, "离线目录模式（配合 --data-dir）")
	if code, ok := parseSubFlagSet(fs, args, 0, deps.stderr); !ok {
		return code
	}
	hostVisited := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "host" {
			hostVisited = true
		}
	})

	resolvedPlatform := strings.ToLower(strings.TrimSpace(*platform))
	if osVal := strings.ToLower(strings.TrimSpace(*targetOS)); osVal != "" || strings.TrimSpace(*targetArch) != "" {
		if osVal == "macos" {
			osVal = "darwin"
		}
		if osVal == "ovpn" {
			resolvedPlatform = "ovpn"
		} else {
			archVal := strings.ToLower(strings.TrimSpace(*targetArch))
			if archVal == "" {
				if osVal == "darwin" {
					archVal = "arm64"
				} else {
					archVal = "amd64"
				}
			}
			resolvedPlatform = osVal + "-" + archVal
		}
	}

	var svc *app.Services
	if *offline {
		var err error
		svc, err = newOfflineServices(deps.payloads, *dataDir, *openvpnDir)
		if err != nil {
			fmt.Fprintf(deps.stderr, "导出失败: %v\n", err)
			return 2
		}
	} else {
		svc = deps.newServices(*dataDir, *openvpnDir)
	}
	var (
		art app.ExportArtifact
		err error
	)
	switch resolvedPlatform {
	case "ovpn":
		art, err = svc.ExportStandardOVPNWithExplicitHost(*host, hostVisited, *profile)
	default:
		art, err = svc.ExportClientBinaryWithExplicitHost(resolvedPlatform, *host, hostVisited, *profile)
	}
	if err != nil {
		fmt.Fprintf(deps.stderr, "导出失败: %v\n", err)
		return 1
	}

	dest := strings.TrimSpace(*outPath)
	if dest == "" {
		dest = art.Filename
	}
	if err := svc.SaveArtifactToDisk(dest, art, true); err != nil {
		fmt.Fprintf(deps.stderr, "写入导出文件失败: %v\n", err)
		return 1
	}
	fmt.Fprintf(deps.stdout, "已导出: %s (%s, SHA-256=%s)\n", dest, domain.FormatBytes(int64(len(art.Data))), art.SHA256)
	return 0
}

func runBackupCmd(args []string, deps cliDeps) int {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintf(deps.stderr, "用法: %s backup export [-o <路径.zip>] [--data-dir D] | import <路径.zip> [--data-dir D]\n", version.ServerBinaryName)
		if len(args) > 0 && isHelpArg(args[0]) {
			return 0
		}
		return 2
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	restArgs := args[1:]
	positionalPath := ""
	if action == "import" && len(restArgs) > 0 && !strings.HasPrefix(restArgs[0], "-") {
		positionalPath = strings.TrimSpace(restArgs[0])
		restArgs = restArgs[1:]
	}

	fs := newSubFlagSet("backup "+action, deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	outPath := fs.String("o", "", "备份归档输出路径（.zip，留空则写入当前目录默认文件名）")
	offline := fs.Bool("offline", false, "离线目录模式（不修改系统 ACL 与系统服务，须配合 --data-dir）")
	maxBackupPos := 1
	if positionalPath != "" {
		maxBackupPos = 0
	}
	if code, ok := parseSubFlagSet(fs, restArgs, maxBackupPos, deps.stderr); !ok {
		return code
	}
	if action == "export" && strings.TrimSpace(*outPath) != "" && fs.NArg() > 0 {
		fmt.Fprintf(deps.stderr, "未识别的多余参数: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	var svc *app.Services
	if *offline {
		var err error
		svc, err = newOfflineServices(deps.payloads, *dataDir, *openvpnDir)
		if err != nil {
			fmt.Fprintf(deps.stderr, "备份操作失败: %v\n", err)
			return 2
		}
	} else {
		svc = deps.newServices(*dataDir, *openvpnDir)
	}

	switch action {
	case "export":
		art, err := svc.ExportBackup()
		if err != nil {
			fmt.Fprintf(deps.stderr, "导出备份失败: %v\n", err)
			return 1
		}
		dest := strings.TrimSpace(*outPath)
		if dest == "" && fs.NArg() > 0 {
			dest = strings.TrimSpace(fs.Arg(0))
		}
		if dest == "" {
			dest = art.Filename
		}
		if err := svc.SaveArtifactToDisk(dest, art, true); err != nil {
			fmt.Fprintf(deps.stderr, "写入备份归档失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "已导出备份: %s (%s, SHA-256=%s)\n", dest, domain.FormatBytes(int64(len(art.Data))), art.SHA256)
		return 0

	case "import":
		srcPath := positionalPath
		if srcPath == "" && fs.NArg() > 0 {
			srcPath = strings.TrimSpace(fs.Arg(0))
		}
		if srcPath == "" {
			fmt.Fprintf(deps.stderr, "用法: %s backup import <路径.zip> [--data-dir D]\n", version.ServerBinaryName)
			return 2
		}
		raw, err := infra.ReadRegularFile(srcPath, app.MaxBackupZipBytes+1)
		if err != nil {
			fmt.Fprintf(deps.stderr, "读取备份归档失败: %v\n", err)
			return 1
		}
		res, err := svc.ImportBackup(raw)
		if err != nil {
			for _, l := range res.Logs {
				fmt.Fprintln(deps.stdout, l)
			}
			fmt.Fprintf(deps.stderr, "导入备份失败: %v\n", err)
			return 1
		}
		for _, l := range res.Logs {
			fmt.Fprintln(deps.stdout, l)
		}
		if res.Warning != "" {
			fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
		}
		fmt.Fprintln(deps.stdout, "服务端备份已导入并恢复。")
		return 0

	default:
		fmt.Fprintf(deps.stderr, "未知 backup 子命令: %s（支持 export|import）\n", action)
		return 2
	}
}

func runVerifyClientCmd(args []string, deps cliDeps) int {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		fmt.Fprintf(deps.stderr, "用法: %s verify-client <客户端二进制路径>\n", version.ServerBinaryName)
		return 2
	}
	const maxVerifyClientBinaryBytes = 256 << 20 // 256 MiB
	raw, err := infra.ReadRegularFile(args[0], maxVerifyClientBinaryBytes)
	if err != nil {
		fmt.Fprintf(deps.stderr, "CLIENT INVALID: 读取文件失败: %v\n", err)
		return 1
	}
	if !isRealPE(raw) && !isRealELF(raw) && !isRealMachO64(raw) {
		fmt.Fprintln(deps.stderr, "CLIENT INVALID: 非法的 PE/ELF/Mach-O 可执行文件格式")
		return 1
	}
	prof, src, err := domain.VerifyClientBinary(raw)
	if err != nil {
		fmt.Fprintf(deps.stderr, "CLIENT INVALID: %v\n", err)
		return 1
	}
	endpointDisplay := fmt.Sprintf("<未预置>:%d", prof.Port)
	if prof.ServerHost != "" {
		endpointDisplay = net.JoinHostPort(prof.ServerHost, strconv.Itoa(prof.Port))
	}
	extra := ""
	if isRealMachO64(raw) {
		extra = " codesign=ok"
	}
	fmt.Fprintf(deps.stdout, "CLIENT OK (%s %s %s source=%s%s)\n", prof.ProfileName, endpointDisplay, prof.Proto, src, extra)
	return 0
}

func runServiceCmd(args []string, deps cliDeps) int {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintf(deps.stderr, "用法: %s service install|start|stop|restart|status|autostart <on|off|status>\n", version.ServerBinaryName)
		if len(args) > 0 && isHelpArg(args[0]) {
			return 0
		}
		return 2
	}
	action := args[0]
	if action == "autostart" {
		if len(args) < 2 || isHelpArg(args[1]) {
			fmt.Fprintf(deps.stderr, "用法: %s service autostart on|off|status [--data-dir ...] [--openvpn-dir ...]\n", version.ServerBinaryName)
			if len(args) >= 2 && isHelpArg(args[1]) {
				return 0
			}
			return 2
		}
		mode := strings.ToLower(strings.TrimSpace(args[1]))
		fs := newSubFlagSet("service autostart", deps.stderr)
		dataDir := fs.String("data-dir", "", "自定义数据目录")
		openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
		if code, ok := parseSubFlagSet(fs, args[2:], 0, deps.stderr); !ok {
			return code
		}
		svc := deps.newServices(*dataDir, *openvpnDir)
		switch mode {
		case "status":
			h := svc.InspectHealth()
			stateText := "已关闭"
			if h.ServiceAutoStart {
				stateText = "已开启"
			}
			fmt.Fprintf(deps.stdout, "服务名称: %s\n服务状态: %s\n开机自启: %s\n", h.ServiceName, h.ServiceState, stateText)
			return 0
		case "on":
			res, err := svc.SetServiceAutoStart(true)
			if err != nil {
				fmt.Fprintf(deps.stderr, "开启开机自启失败: %v\n", err)
				return 1
			}
			for _, l := range res.Logs {
				fmt.Fprintln(deps.stdout, l)
			}
			return 0
		case "off":
			res, err := svc.SetServiceAutoStart(false)
			if err != nil {
				fmt.Fprintf(deps.stderr, "关闭开机自启失败: %v\n", err)
				return 1
			}
			for _, l := range res.Logs {
				fmt.Fprintln(deps.stdout, l)
			}
			return 0
		default:
			fmt.Fprintf(deps.stderr, "未知 autostart 参数: %s（仅支持 on|off|status）\n", args[1])
			return 2
		}
	}

	if action == "run" {
		fs := newSubFlagSet("service run", deps.stderr)
		dataDir := fs.String("data-dir", "", "自定义数据目录")
		openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
		if code, ok := parseSubFlagSet(fs, args[1:], 0, deps.stderr); !ok {
			return code
		}
		if err := deps.runServerService(*dataDir, *openvpnDir); err != nil {
			fmt.Fprintf(deps.stderr, "运行系统服务失败: %v\n", err)
			return 1
		}
		return 0
	}

	fs := newSubFlagSet("service "+action, deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	if code, ok := parseSubFlagSet(fs, args[1:], 0, deps.stderr); !ok {
		return code
	}

	svc := deps.newServices(*dataDir, *openvpnDir)
	switch action {
	case "status":
		h := svc.InspectHealth()
		autoText := "已关闭"
		if h.ServiceAutoStart {
			autoText = "已开启"
		}
		fmt.Fprintf(deps.stdout, "服务名称: %s\n服务状态: %s\n开机自启: %s\n", h.ServiceName, h.ServiceState, autoText)
		return 0
	case "install":
		res, err := svc.InstallServerService()
		if err != nil {
			fmt.Fprintf(deps.stderr, "安装服务与运行时失败: %v\n", err)
			return 1
		}
		for _, l := range res.Logs {
			fmt.Fprintln(deps.stdout, l)
		}
		return 0
	case "start":
		res, err := svc.StartService()
		if err != nil {
			fmt.Fprintf(deps.stderr, "启动服务失败: %v\n", err)
			return 1
		}
		for _, l := range res.Logs {
			fmt.Fprintln(deps.stdout, l)
		}
		if res.Warning != "" {
			fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
		}
		return 0
	case "stop":
		res, err := svc.StopService()
		if err != nil {
			fmt.Fprintf(deps.stderr, "停止服务失败: %v\n", err)
			return 1
		}
		for _, l := range res.Logs {
			fmt.Fprintln(deps.stdout, l)
		}
		return 0
	case "restart":
		res, err := svc.RestartService()
		if err != nil {
			fmt.Fprintf(deps.stderr, "重启服务失败: %v\n", err)
			return 1
		}
		for _, l := range res.Logs {
			fmt.Fprintln(deps.stdout, l)
		}
		if res.Warning != "" {
			fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
		}
		return 0
	default:
		fmt.Fprintf(deps.stderr, "未知 service 子命令: %s\n", action)
		return 2
	}
}

func shouldCleanDefaultServerWebView(dataDirFlag string) bool {
	trimmed := strings.TrimSpace(dataDirFlag)
	if trimmed == "" {
		return true
	}
	absFlag, err1 := filepath.Abs(trimmed)
	absDef, err2 := filepath.Abs(infra.DefaultServerDataDir())
	if err1 != nil || err2 != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(absFlag), filepath.Clean(absDef))
	}
	return filepath.Clean(absFlag) == filepath.Clean(absDef)
}

func runUninstallCmd(args []string, deps cliDeps) int {
	fs := newSubFlagSet("uninstall", deps.stderr)
	dataDir := fs.String("data-dir", "", "自定义数据目录")
	openvpnDir := fs.String("openvpn-dir", "", "自定义 OpenVPN 安装目录")
	yes := fs.Bool("yes", false, "确认彻底卸载服务、运行环境并清空全部服务端数据")
	if code, ok := parseSubFlagSet(fs, args, 0, deps.stderr); !ok {
		return code
	}
	if !*yes {
		fmt.Fprintln(deps.stderr, "彻底卸载将停止服务并清理运行环境、虚拟网卡与全部服务端数据（含 CA 根证书、账号表与配置），不可恢复；建议先执行 backup export 备份，确认请追加 --yes 参数。")
		return 2
	}

	svc := deps.newServices(*dataDir, *openvpnDir)
	res, err := svc.UninstallServer()
	if err != nil {
		for _, l := range res.Logs {
			fmt.Fprintln(deps.stdout, l)
		}
		if res.Warning != "" {
			fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
		}
		fmt.Fprintf(deps.stderr, "卸载服务端失败: %v\n", err)
		return 1
	}
	for _, l := range res.Logs {
		fmt.Fprintln(deps.stdout, l)
	}
	if res.Warning != "" {
		fmt.Fprintf(deps.stderr, "警告: %s\n", res.Warning)
	}
	if shouldCleanDefaultServerWebView(*dataDir) {
		for _, step := range deps.cleanupWebView("") {
			fmt.Fprintln(deps.stdout, step)
		}
	}
	return 0
}

func parseLeadingWaitExitPID(args []string) (int, []string, error) {
	pid := 0
	rest := args
	for len(rest) > 0 {
		arg := rest[0]
		var rawVal string
		var consumed int
		switch {
		case arg == "--wait-exit-pid" || arg == "-wait-exit-pid":
			if len(rest) < 2 {
				return 0, nil, fmt.Errorf("参数 %s 缺少进程 PID", arg)
			}
			rawVal = rest[1]
			consumed = 2
		case strings.HasPrefix(arg, "--wait-exit-pid="):
			rawVal = strings.TrimPrefix(arg, "--wait-exit-pid=")
			consumed = 1
		case strings.HasPrefix(arg, "-wait-exit-pid="):
			rawVal = strings.TrimPrefix(arg, "-wait-exit-pid=")
			consumed = 1
		default:
			return pid, rest, nil
		}
		v, err := strconv.Atoi(strings.TrimSpace(rawVal))
		if err != nil || v < 0 {
			return 0, nil, fmt.Errorf("无效的 --wait-exit-pid 参数值: %q", rawVal)
		}
		pid = v
		rest = rest[consumed:]
	}
	return pid, rest, nil
}

func stripLeadingWaitExitPID(args []string) []string {
	rest := args
	for len(rest) > 0 {
		arg := rest[0]
		switch {
		case arg == "--wait-exit-pid" || arg == "-wait-exit-pid":
			if len(rest) < 2 {
				return nil
			}
			rest = rest[2:]
		case strings.HasPrefix(arg, "--wait-exit-pid=") || strings.HasPrefix(arg, "-wait-exit-pid="):
			rest = rest[1:]
		default:
			return rest
		}
	}
	return rest
}

func shouldAttachParentConsole(args []string) bool {
	args = stripLeadingWaitExitPID(args)
	if len(args) == 0 {
		return false
	}
	cmd := args[0]
	if cmd == "service" && len(args) >= 2 && args[1] == "run" {
		return false
	}
	switch cmd {
	case authverify.Subcommand, authverify.EvictSubcommand:
		return false
	case "gui":
		// Attach parent console when `gui --headless` (or `gui --help`) is invoked
		// so the one-time auth URL or usage message is printed instead of discarded on Windows GUI builds.
		for _, arg := range args[1:] {
			if arg == "--headless" || arg == "-headless" ||
				arg == "--headless=true" || arg == "-headless=true" ||
				arg == "--headless=1" || arg == "-headless=1" ||
				arg == "--help" || arg == "-help" || arg == "-h" {
				return true
			}
		}
		return false
	case "version", "--version", "-v",
		"help", "--help", "-h",
		"verify-bundle", "--verify-bundle",
		"verify-client",
		"web", "status", "pki", "apply", "account", "settings", "sessions", "logs", "firewall", "export", "backup", "service", "uninstall":
		return true
	}
	if strings.HasPrefix(cmd, "-") {
		for _, arg := range args {
			if arg == "--headless" || arg == "-headless" ||
				arg == "--headless=true" || arg == "-headless=true" ||
				arg == "--headless=1" || arg == "-headless=1" {
				return true
			}
		}
		return false
	}
	return true
}

func main() {
	// Fast paths for OpenVPN via-file credential verification and session eviction.
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case authverify.Subcommand:
			os.Exit(authverify.Run(os.Args[2:], nil))
		case authverify.EvictSubcommand:
			os.Exit(authverify.RunEvict(os.Args[2:]))
		}
	}

	if shouldAttachParentConsole(os.Args[1:]) {
		attachParentConsoleIfNeeded()
	}

	deps := cliDeps{
		stdout:        os.Stdout,
		stderr:        os.Stderr,
		payloads:      loadEmbeddedPayloads(),
		checkServerRT: verifySystemServerRuntime,
	}
	os.Exit(runCLI(os.Args[1:], deps))
}
