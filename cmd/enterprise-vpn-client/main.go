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
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"ovpn-manager/internal/clientengine"
	"ovpn-manager/internal/clientui"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

type cliDeps struct {
	exePathFn           func() (string, error)
	loadProfileFn       func(exePath string) (*clientengine.LoadedProfile, error)
	verifyProfileFn     func(exePath string) (*clientengine.LoadedProfile, error)
	newVaultFn          func() *clientengine.VaultStore
	newEngineFn         func() *clientengine.SessionEngine
	inspectRuntimeFn    func() clientengine.RuntimeStatus
	newServiceMgrFn     func() clientengine.ServiceManager
	newAutostartMgrFn   func() clientengine.AutostartManager
	inspectEnvFn        func(ctx context.Context, profile clientengine.LoadedProfile, vault *clientengine.VaultStore) clientengine.EnvironmentFootprint
	cleanupEnvFn        func(ctx context.Context, opts clientengine.CleanupOptions) (clientengine.CleanupResult, error)
	runDesktopFn        func(opts clientui.DesktopOptions) error
	shouldAutoElevateFn func() bool
	isElevatedFn        func() bool
	activateExistingFn  func(profile clientengine.LoadedProfile) bool
	elevateSelfFn       func(extraArgs []string) error
	showGUIErrorFn      func(title, message string)
	waitExitPIDFn       func(pid int, timeoutMs uint32)
}

func defaultDeps() cliDeps {
	return cliDeps{
		exePathFn:       clientengine.ResolveSelfExecutable,
		loadProfileFn:   clientengine.LoadProfileFromPath,
		verifyProfileFn: clientengine.VerifyProfileFromPath,
		newVaultFn: func() *clientengine.VaultStore {
			return clientengine.NewVaultStore("")
		},
		newEngineFn: func() *clientengine.SessionEngine {
			return clientengine.NewSessionEngine(clientengine.EngineOptions{})
		},
		inspectRuntimeFn: func() clientengine.RuntimeStatus {
			return clientengine.NewDefaultRuntime().Inspect()
		},
		newServiceMgrFn:     clientengine.NewServiceManager,
		newAutostartMgrFn:   clientengine.NewAutostartManager,
		inspectEnvFn:        clientengine.InspectEnvironment,
		cleanupEnvFn:        clientengine.CleanupEnvironment,
		runDesktopFn:        clientui.RunDesktop,
		shouldAutoElevateFn: func() bool { return runtime.GOOS == "windows" },
		isElevatedFn:        clientengine.IsCurrentProcessElevated,
		activateExistingFn:  clientui.ActivateExistingInstance,
		elevateSelfFn: func(extraArgs []string) error {
			return clientengine.NewDefaultRuntime().ElevateSelf(extraArgs)
		},
		showGUIErrorFn: clientui.ShowStartupError,
		waitExitPIDFn:  clientui.WaitForProcessExit,
	}
}

func main() {
	attachParentConsoleIfNeeded(os.Args[1:])
	code := runCLI(os.Args[1:], os.Stdout, os.Stderr, os.Stdin, defaultDeps())
	os.Exit(code)
}

func printUsage(w io.Writer) {
	bin := version.ClientBinaryName
	fmt.Fprintf(w, `%s (%s) v%s

用法:
  %[2]s                                          启动桌面安全接入客户端（默认）
  %[2]s connect [--host H] [--port P] [--user U] [--pass P] [--pass-stdin] [--remember-pass] [--auto-login]
                                                 终端前台连接安全隧道（Ctrl+C 断开，默认记住账号）
  %[2]s autostart [status [--json] | enable | disable]
                                                 查询、开启或关闭桌面端开机自启
  %[2]s status [--json]                          查看内嵌配置、开机自启与运行环境状态
  %[2]s env [--json]                             巡检开机自启、网卡驱动、虚拟网卡与本机记录（4 项环境状态）
  %[2]s gateway [show [--json] | set --host H [--port P] | reset]
                                                 查看、修改或恢复默认接入网关
  %[2]s vault [show [--json] | clear [--all]]    查看或清除本机已保存登录凭据（--all 同时清除自定义网关）
  %[2]s uninstall                                彻底卸载开机自启项、后台服务、虚拟网卡、运行环境及全部本机数据
  %[2]s service install --user U [--pass P] [--pass-stdin] [--host H] [--port P]
  %[2]s service start | stop | restart | status | uninstall
  %[2]s verify-profile                           校验内嵌客户端配置完整性
  %[2]s version                                  输出版本号
`, version.ClientProductName, bin, version.Version)
}

func runCLI(args []string, stdout, stderr io.Writer, stdin io.Reader, deps cliDeps) int {
	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help", "help":
			printUsage(stdout)
			return 0
		case "version", "--version", "-version":
			fmt.Fprintln(stdout, version.Version)
			return 0
		case "verify-profile", "--verify-profile":
			return cmdVerifyProfile(stdout, stderr, deps)
		case "status":
			return cmdStatus(args[1:], stdout, stderr, deps)
		case "env":
			return cmdEnv(args[1:], stdout, stderr, deps)
		case "autostart":
			return cmdAutostart(args[1:], stdout, stderr, deps)
		case "gateway":
			return cmdGateway(args[1:], stdout, stderr, deps)
		case "vault":
			return cmdVault(args[1:], stdout, stderr, deps)
		case "uninstall":
			return cmdUninstall(args[1:], stdout, stderr, deps)
		case "connect":
			return cmdConnect(args[1:], stdout, stderr, stdin, deps)
		case "--cli":
			return cmdConnect(args[1:], stdout, stderr, stdin, deps)
		case "service":
			return cmdService(args[1:], stdout, stderr, stdin, deps)
		}
	}

	fs := flag.NewFlagSet(version.ClientBinaryName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "输出版本号")
	verifyProfile := fs.Bool("verify-profile", false, "校验内嵌客户端配置完整性")
	cliMode := fs.Bool("cli", false, "以终端前台模式发起连接")
	waitExitPID := fs.Int("wait-exit-pid", 0, "")
	openEnv := fs.Bool("open-env", false, "")
	autostartMode := fs.Bool("autostart", false, "")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, version.Version)
		return 0
	}
	if *verifyProfile {
		return cmdVerifyProfile(stdout, stderr, deps)
	}
	if *cliMode {
		return cmdConnect(fs.Args(), stdout, stderr, stdin, deps)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "未知子命令: %q\n\n", fs.Arg(0))
		printUsage(stderr)
		return 2
	}

	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "定位客户端路径失败: %v\n", err)
		return 1
	}
	loaded, _ := deps.loadProfileFn(exePath)
	if loaded == nil {
		loaded = &clientengine.LoadedProfile{Bound: false}
	}

	if deps.shouldAutoElevateFn != nil && deps.shouldAutoElevateFn() {
		elevated := false
		if deps.isElevatedFn != nil {
			elevated = deps.isElevatedFn()
		}
		if !elevated {
			if *waitExitPID > 0 && deps.waitExitPIDFn != nil {
				deps.waitExitPIDFn(*waitExitPID, 6000)
			}
			// Wake an already running tray/desktop instance without prompting UAC again.
			if deps.activateExistingFn != nil && deps.activateExistingFn(*loaded) {
				return 0
			}
			// Elevate immediately before creating the WebView2 window.
			var extraArgs []string
			if *openEnv {
				extraArgs = append(extraArgs, "--open-env")
			}
			if *autostartMode {
				extraArgs = append(extraArgs, "--autostart")
			}
			if deps.elevateSelfFn != nil {
				if err := deps.elevateSelfFn(extraArgs); err != nil {
					if errors.Is(err, clientengine.ErrElevationCanceled) {
						return 0
					}
					if deps.showGUIErrorFn != nil {
						deps.showGUIErrorFn(clientui.WindowTitle(*loaded), err.Error())
					}
					fmt.Fprintf(stderr, "请求管理员权限失败: %v\n", err)
					return 1
				}
				return 0
			}
		}
	} else if *autostartMode && loaded.Bound {
		elevated := deps.isElevatedFn != nil && deps.isElevatedFn()
		if !elevated {
			if *waitExitPID > 0 && deps.waitExitPIDFn != nil {
				deps.waitExitPIDFn(*waitExitPID, 6000)
			}
			// Wake an already running desktop instance without prompting elevation again.
			if deps.activateExistingFn != nil && deps.activateExistingFn(*loaded) {
				return 0
			}
			if deps.elevateSelfFn != nil {
				v, verr := deps.newVaultFn().Load(loaded.ProfileHash)
				if verr == nil && v.AutoLogin && v.HasSavedPassword() {
					var extraArgs []string
					if *openEnv {
						extraArgs = append(extraArgs, "--open-env")
					}
					extraArgs = append(extraArgs, "--autostart")
					if err := deps.elevateSelfFn(extraArgs); err != nil {
						if errors.Is(err, clientengine.ErrElevationCanceled) {
							return 0
						}
					} else {
						return 0
					}
				}
			}
		}
	}

	if err := deps.runDesktopFn(clientui.DesktopOptions{
		Profile:       *loaded,
		Vault:         deps.newVaultFn(),
		Engine:        deps.newEngineFn(),
		WaitExitPID:   *waitExitPID,
		OpenEnvDrawer: *openEnv,
		AutostartMode: *autostartMode,
	}); err != nil {
		fmt.Fprintf(stderr, "启动客户端失败: %v\n", err)
		return 1
	}
	return 0
}

func cmdVerifyProfile(stdout, stderr io.Writer, deps cliDeps) int {
	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "PROFILE INVALID: %v\n", err)
		return 1
	}
	if _, err := deps.verifyProfileFn(exePath); err != nil {
		fmt.Fprintf(stderr, "PROFILE INVALID: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "PROFILE OK")
	return 0
}

func cmdStatus(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet(version.ClientBinaryName+" status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "status 不接受额外参数: %q\n", fs.Arg(0))
		return 2
	}

	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "定位客户端路径失败: %v\n", err)
		return 1
	}
	loaded, loadErr := deps.loadProfileFn(exePath)
	if loaded == nil {
		loaded = &clientengine.LoadedProfile{Bound: false}
	}
	var rt clientengine.RuntimeStatus
	if deps.inspectRuntimeFn != nil {
		rt = deps.inspectRuntimeFn()
	} else {
		rt = clientengine.NewDefaultRuntime().Inspect()
	}
	var svcInfo clientengine.ServiceStatusInfo
	var autoInfo clientengine.AutostartStatusInfo
	if loaded.Bound {
		svcInfo, _ = deps.newServiceMgrFn().Status(context.Background(), *loaded)
		if deps.newAutostartMgrFn != nil {
			autoInfo, _ = deps.newAutostartMgrFn().Status(context.Background(), *loaded)
		} else {
			autoInfo, _ = clientengine.NewAutostartManager().Status(context.Background(), *loaded)
		}
	}

	if *asJSON {
		// Redact embedded CA cert and tls-crypt static key from JSON status output.
		sanitizedProfile := *loaded
		sanitizedProfile.Profile.CACertPEM = ""
		sanitizedProfile.Profile.TLSKeyPEM = ""
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"version":   version.Version,
			"profile":   &sanitizedProfile,
			"runtime":   rt,
			"autostart": autoInfo,
			"service":   svcInfo,
		})
		return 0
	}

	fmt.Fprintf(stdout, "程序版本: %s\n", version.Version)
	if !loaded.Bound {
		fmt.Fprintf(stdout, "配置状态: 未绑定 (%s)\n", clientengine.UnboundClientNotice)
		if loadErr != nil {
			fmt.Fprintf(stdout, "校验错误: %v\n", loadErr)
		}
	} else {
		fmt.Fprintf(stdout, "配置名称: %s (来源: %s)\n", loaded.Profile.ProfileName, loaded.Source)
		saved, _ := deps.newVaultFn().Load(loaded.ProfileHash)
		baseHost := strings.TrimSpace(loaded.Profile.ServerHost)
		effHost := baseHost
		effPort := loaded.Profile.Port
		overridden := false
		if ovHost := strings.TrimSpace(saved.OverrideHost); ovHost != "" {
			effHost = ovHost
			if ovHost != baseHost {
				overridden = true
			}
		}
		if saved.OverridePort > 0 {
			effPort = saved.OverridePort
			if saved.OverridePort != loaded.Profile.Port {
				overridden = true
			}
		}
		protoUpper := strings.ToUpper(string(loaded.Profile.Proto))
		if effHost == "" {
			fmt.Fprintf(stdout, "接入网关: 未预置（连接时指定） (端口 %d/%s)\n", effPort, protoUpper)
		} else if overridden {
			if baseHost == "" {
				fmt.Fprintf(stdout, "接入网关: %s (%s)\n", formatHostPort(effHost, effPort), protoUpper)
			} else {
				fmt.Fprintf(stdout, "接入网关: %s (%s)（内嵌默认: %s）\n",
					formatHostPort(effHost, effPort), protoUpper, formatHostPort(baseHost, loaded.Profile.Port))
			}
		} else {
			fmt.Fprintf(stdout, "接入网关: %s (%s)\n", formatHostPort(baseHost, loaded.Profile.Port), protoUpper)
		}
		autoLabel := "未开启"
		if autoInfo.Enabled {
			autoLabel = "已开启 (" + autoInfo.Name + ")"
		}
		fmt.Fprintf(stdout, "开机自启: %s\n", autoLabel)
		fmt.Fprintf(stdout, "系统服务: %s [%s]\n", svcInfo.ServiceName, svcInfo.State)
	}
	fmt.Fprintf(stdout, "运行环境: %s\n", rt.Summary)
	return 0
}

func formatHostPort(host string, port int) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSpace(h[1 : len(h)-1])
	}
	return net.JoinHostPort(h, strconv.Itoa(port))
}

func readLineTrimmed(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func cmdConnect(args []string, stdout, stderr io.Writer, stdin io.Reader, deps cliDeps) int {
	fs := flag.NewFlagSet(version.ClientBinaryName+" connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "", "覆盖接入网关地址（IP 或域名）")
	port := fs.Int("port", 0, "覆盖接入网关端口 (1-65535)")
	user := fs.String("user", "", "登录账号")
	usernameAlias := fs.String("username", "", "登录账号（--user 别名）")
	pass := fs.String("pass", "", "登录密码")
	passStdin := fs.Bool("pass-stdin", false, "从标准输入读取密码")
	rememberPass := fs.Bool("remember-pass", false, "将密码保存至本机凭据库")
	autoLogin := fs.Bool("auto-login", false, "启用自动登录（自动启用 --remember-pass）")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "connect 不接受额外参数: %q\n", fs.Arg(0))
		return 2
	}
	portVisited := false
	passVisited := false
	rememberPassVisited := false
	autoLoginVisited := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "port":
			portVisited = true
		case "pass":
			passVisited = true
		case "remember-pass":
			rememberPassVisited = true
		case "auto-login":
			autoLoginVisited = true
		}
	})
	if passVisited && *passStdin {
		fmt.Fprintln(stderr, "connect 失败: --pass 与 --pass-stdin 不可同时指定")
		return 2
	}
	if passVisited && *pass == "" {
		fmt.Fprintln(stderr, "connect 失败: --pass 密码不能为空")
		return 2
	}
	if portVisited && (*port < 1 || *port > 65535) {
		fmt.Fprintf(stderr, "网关参数无效: 端口必须在 1–65535 之间（当前值: %d）\n", *port)
		return 1
	}

	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "定位客户端路径失败: %v\n", err)
		return 1
	}
	loaded, err := deps.verifyProfileFn(exePath)
	if err != nil {
		fmt.Fprintf(stderr, "客户端配置不可用: %v\n", err)
		return 1
	}

	vault := deps.newVaultFn()
	saved, _ := vault.Load(loaded.ProfileHash)

	effHost := strings.TrimSpace(*host)
	if effHost == "" {
		effHost = saved.OverrideHost
	}
	effPort := *port
	if effPort <= 0 {
		effPort = saved.OverridePort
	}
	effProfile, err := clientengine.EffectiveProfile(loaded.Profile, effHost, effPort)
	if err != nil {
		fmt.Fprintf(stderr, "网关参数无效: %v\n", err)
		return 1
	}
	if effProfile.ServerHost == "" {
		fmt.Fprintln(stderr, "当前客户端未预置默认网关地址，请通过 --host 指定服务器 IP 或域名")
		return 1
	}

	u := strings.TrimSpace(*user)
	if u == "" {
		u = strings.TrimSpace(*usernameAlias)
	}
	p := *pass
	reader := bufio.NewReader(stdin)

	if *passStdin {
		line, rerr := readPasswordLine(stdin, stderr, reader)
		if rerr != nil {
			fmt.Fprintf(stderr, "从标准输入读取密码失败: %v\n", rerr)
			return 1
		}
		p = line
	}
	if u == "" {
		if saved.Username != "" {
			u = saved.Username
		} else {
			fmt.Fprint(stdout, "认证账号: ")
			line, rerr := readLineTrimmed(reader)
			if rerr != nil {
				fmt.Fprintf(stderr, "读取账号失败: %v\n", rerr)
				return 1
			}
			u = strings.TrimSpace(line)
		}
	}
	if p == "" {
		savedEff, savedEffErr := clientengine.EffectiveProfile(loaded.Profile, saved.OverrideHost, saved.OverridePort)
		gatewayMatchesSaved := savedEffErr == nil &&
			strings.EqualFold(effProfile.ServerHost, savedEff.ServerHost) &&
			effProfile.Port == savedEff.Port
		if gatewayMatchesSaved && saved.RememberPassword && saved.Password != "" && u == saved.Username {
			p = saved.Password
		} else {
			fmt.Fprint(stdout, "认证密码: ")
			line, rerr := readPasswordLine(stdin, stdout, reader)
			if rerr != nil {
				fmt.Fprintf(stderr, "读取密码失败: %v\n", rerr)
				return 1
			}
			p = line
		}
	}

	eng := deps.newEngineFn()
	wakeCh := make(chan struct{}, 1)
	eng.SetOnChange(func(_ clientengine.SessionSnapshot) {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	})

	fmt.Fprintf(stdout, "正在连接 %s (%s %s)...\n", effProfile.ProfileName, formatHostPort(effProfile.ServerHost, effProfile.Port), strings.ToUpper(string(effProfile.Proto)))
	if err := eng.Connect(clientengine.ConnectRequest{
		Profile:     effProfile,
		Username:    u,
		Password:    p,
		Mode:        clientengine.TunnelModeCLI,
		ProfileHash: loaded.ProfileHash,
	}); err != nil {
		fmt.Fprintf(stderr, "发起连接失败: %v\n", err)
		return 1
	}

	if u != "" {
		nextVault := saved
		nextVault.Username = u
		nextVault.DraftUsername = ""
		if *autoLogin || *rememberPass {
			if effProfile.ServerHost == loaded.Profile.ServerHost && effProfile.Port == loaded.Profile.Port {
				nextVault.OverrideHost = ""
				nextVault.OverridePort = 0
			} else {
				nextVault.OverrideHost = effProfile.ServerHost
				nextVault.OverridePort = effProfile.Port
			}
		}
		if *autoLogin {
			nextVault.RememberPassword = true
			nextVault.AutoLogin = true
			nextVault.Password = p
		} else if *rememberPass {
			nextVault.RememberPassword = true
			nextVault.Password = p
			if autoLoginVisited || u != saved.Username {
				nextVault.AutoLogin = false
			}
		} else if rememberPassVisited || u != saved.Username {
			nextVault.RememberPassword = false
			nextVault.AutoLogin = false
			nextVault.Password = ""
		} else if autoLoginVisited {
			nextVault.AutoLogin = false
		}
		_ = vault.Save(loaded.ProfileHash, nextVault.Sanitized())
	}
	doneCh := eng.WaitDone()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	var lastStage clientengine.TunnelStage
	var lastDNSWarning string
	handleSnapshot := func(snap clientengine.SessionSnapshot, forceTerminal bool) (done bool, code int) {
		if snap.Stage != clientengine.StageConnected || snap.DNSWarning == "" {
			lastDNSWarning = ""
		}
		if snap.Stage != lastStage || forceTerminal {
			lastStage = snap.Stage
			switch snap.Stage {
			case clientengine.StageConnected:
				fmt.Fprintf(stdout, "[已连接] 虚拟内网地址: %s（按 Ctrl+C 断开）\n", snap.VirtualIP)
				if len(snap.PushedDNS) > 0 {
					domSuffix := ""
					if snap.PushedDNSDomain != "" {
						domSuffix = "（搜索域: " + snap.PushedDNSDomain + "）"
					}
					fmt.Fprintf(stdout, "[推送 DNS] %s%s\n", strings.Join(snap.PushedDNS, ", "), domSuffix)
				}
				if len(snap.PushedRoutes) > 0 {
					fmt.Fprintf(stdout, "[推送路由] %s\n", strings.Join(snap.PushedRoutes, ", "))
				}
			case clientengine.StageReconnecting:
				fmt.Fprintf(stdout, "[自动重连] %s（按 Ctrl+C 取消并断开）\n", snap.StageText)
			case clientengine.StageFailed:
				fmt.Fprintf(stderr, "[连接失败] %s\n", snap.LastError)
				return true, 1
			case clientengine.StageDisconnected:
				fmt.Fprintln(stdout, "[已断开]")
				return true, 0
			default:
				if forceTerminal {
					fmt.Fprintln(stdout, "[已断开]")
					return true, 0
				}
				fmt.Fprintf(stdout, "[%s]\n", snap.StageText)
			}
		}
		if snap.Stage == clientengine.StageConnected && snap.DNSWarning != "" && snap.DNSWarning != lastDNSWarning {
			lastDNSWarning = snap.DNSWarning
			fmt.Fprintf(stderr, "[DNS 警告] %s\n", snap.DNSWarning)
		}
		return false, 0
	}

	for {
		select {
		case <-sigCh:
			fmt.Fprintln(stdout, "\n收到中断信号，正在断开安全隧道...")
			eng.Disconnect()
			fmt.Fprintln(stdout, "安全隧道已断开。")
			return 0
		case <-wakeCh:
			if done, code := handleSnapshot(eng.Snapshot(), false); done {
				return code
			}
		case <-doneCh:
			_, code := handleSnapshot(eng.Snapshot(), true)
			return code
		}
	}
}

func parseNoArgServiceSubcommand(sub string, subArgs []string, stderr io.Writer) (helpShown bool, exitCode int) {
	fs := flag.NewFlagSet(version.ClientBinaryName+" service "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, 0
		}
		return false, 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "service %s 不接受额外参数: %q\n", sub, fs.Arg(0))
		return false, 2
	}
	return false, 0
}

func cmdService(args []string, stdout, stderr io.Writer, stdin io.Reader, deps cliDeps) int {
	if len(args) == 0 {
		fmt.Fprintf(stderr, "用法: %s service <install|start|stop|restart|status|uninstall>\n", version.ClientBinaryName)
		return 2
	}
	sub := args[0]
	subArgs := args[1:]
	if sub == "-h" || sub == "--help" || sub == "help" {
		fmt.Fprintf(stdout, "用法: %s service <install|start|stop|restart|status|uninstall>\n", version.ClientBinaryName)
		return 0
	}

	// Parse & validate subcommand flags BEFORE loading profile or running any
	// destructive action so `--help`, typos, and stray args never execute uninstall/stop/run.
	var (
		installUser      string
		installPass      string
		installPassSet   bool
		installPassStdin bool
		installHost      string
		installPort      int
		installPortSet   bool
		statusJSON       bool
	)
	switch sub {
	case "install":
		fs := flag.NewFlagSet(version.ClientBinaryName+" service install", flag.ContinueOnError)
		fs.SetOutput(stderr)
		user := fs.String("user", "", "服务登录账号")
		pass := fs.String("pass", "", "服务登录密码")
		passStdin := fs.Bool("pass-stdin", false, "从标准输入读取密码")
		host := fs.String("host", "", "覆盖接入网关地址（IP 或域名）")
		port := fs.Int("port", 0, "覆盖接入网关端口 (1-65535)")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "service install 不接受额外参数: %q\n", fs.Arg(0))
			return 2
		}
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "port":
				installPortSet = true
			case "pass":
				installPassSet = true
			}
		})
		if installPassSet && *passStdin {
			fmt.Fprintln(stderr, "service install 失败: --pass 与 --pass-stdin 不可同时指定")
			return 2
		}
		if installPassSet && *pass == "" {
			fmt.Fprintln(stderr, "service install 失败: --pass 密码不能为空")
			return 2
		}
		installUser = *user
		installPass = *pass
		installPassStdin = *passStdin
		installHost = *host
		installPort = *port
	case "status":
		fs := flag.NewFlagSet(version.ClientBinaryName+" service status", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "service status 不接受额外参数: %q\n", fs.Arg(0))
			return 2
		}
		statusJSON = *asJSON
	case "uninstall", "start", "stop", "restart", "run":
		if helpShown, code := parseNoArgServiceSubcommand(sub, subArgs, stderr); helpShown || code != 0 {
			return code
		}
	default:
		fmt.Fprintf(stderr, "未知服务子命令 %q（支持 install|start|stop|restart|status|uninstall）\n", sub)
		return 2
	}

	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "定位客户端路径失败: %v\n", err)
		return 1
	}
	loaded, err := deps.verifyProfileFn(exePath)
	if err != nil {
		fmt.Fprintf(stderr, "客户端未绑定有效网关配置，无法执行服务命令: %v\n", err)
		return 1
	}

	mgr := deps.newServiceMgrFn()
	ctx := context.Background()

	switch sub {
	case "install":
		if installPortSet && (installPort < 1 || installPort > 65535) {
			fmt.Fprintf(stderr, "安装客户端系统服务失败: 端口必须在 1–65535 之间（当前值: %d）\n", installPort)
			return 1
		}

		u := strings.TrimSpace(installUser)
		p := installPass
		reader := bufio.NewReader(stdin)
		if installPassStdin {
			line, rerr := readPasswordLine(stdin, stderr, reader)
			if rerr != nil {
				fmt.Fprintf(stderr, "读取密码失败: %v\n", rerr)
				return 1
			}
			p = line
		}
		if u == "" {
			fmt.Fprintln(stderr, "service install 必须提供 --user <账号>")
			return 2
		}

		// System services run under LocalSystem/root and MUST NEVER implicitly inherit
		// gateway overrides from a desktop user's personal Vault. Only apply explicit
		// CLI --host/--port flags or fall back to the signed embedded profile.
		overrideHost := strings.TrimSpace(installHost)
		overridePort := 0
		if installPortSet {
			overridePort = installPort
		}
		effProfile, err := clientengine.EffectiveProfile(loaded.Profile, overrideHost, overridePort)
		if err != nil {
			fmt.Fprintf(stderr, "安装客户端系统服务失败: %v\n", err)
			return 1
		}
		if effProfile.ServerHost == "" {
			fmt.Fprintln(stderr, "当前客户端未预置默认网关地址，请通过 --host 指定服务器 IP 或域名")
			return 1
		}
		if p == "" {
			fmt.Fprint(stdout, "服务认证密码: ")
			line, rerr := readPasswordLine(stdin, stdout, reader)
			if rerr != nil {
				fmt.Fprintf(stderr, "读取密码失败: %v\n", rerr)
				return 1
			}
			p = line
		}
		if err := mgr.Install(ctx, clientengine.ServiceInstallOptions{
			Profile:        *loaded,
			ExecutablePath: exePath,
			Username:       u,
			Password:       p,
			OverrideHost:   overrideHost,
			OverridePort:   overridePort,
		}); err != nil {
			fmt.Fprintf(stderr, "安装客户端系统服务失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "系统服务已安装并启动: %s\n", mgr.ServiceName(*loaded))
		return 0

	case "uninstall":
		if err := mgr.Uninstall(ctx, *loaded); err != nil {
			fmt.Fprintf(stderr, "卸载客户端系统服务失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "系统服务已卸载: %s\n", mgr.ServiceName(*loaded))
		return 0

	case "start":
		if err := mgr.Start(ctx, *loaded); err != nil {
			fmt.Fprintf(stderr, "启动客户端系统服务失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "系统服务已启动: %s\n", mgr.ServiceName(*loaded))
		return 0

	case "stop":
		if err := mgr.Stop(ctx, *loaded); err != nil {
			fmt.Fprintf(stderr, "停止客户端系统服务失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "系统服务已停止: %s\n", mgr.ServiceName(*loaded))
		return 0

	case "restart":
		if err := mgr.Restart(ctx, *loaded); err != nil {
			fmt.Fprintf(stderr, "重启客户端系统服务失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "系统服务已重启: %s\n", mgr.ServiceName(*loaded))
		return 0

	case "status":
		info, err := mgr.Status(ctx, *loaded)
		if err != nil {
			fmt.Fprintf(stderr, "查询服务状态失败: %v\n", err)
			return 1
		}
		if statusJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(info)
			return 0
		}
		fmt.Fprintf(stdout, "服务名称: %s\n服务状态: %s\n配置路径: %s\n", info.ServiceName, info.State, info.ConfigPath)
		if info.Detail != "" {
			fmt.Fprintf(stdout, "说明: %s\n", info.Detail)
		}
		return 0

	case "run":
		runCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		eng := deps.newEngineFn()
		if err := mgr.Run(runCtx, *loaded, eng, func(msg string) {
			fmt.Fprintln(stdout, msg)
		}); err != nil {
			fmt.Fprintf(stderr, "服务运行异常: %v\n", err)
			return 1
		}
		return 0

	default:
		return 2
	}
}

func isClientHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}

func cmdAutostart(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) > 0 && isClientHelpArg(args[0]) {
		fmt.Fprintf(stdout, "用法: %s autostart <status [--json]|enable|disable>\n", version.ClientBinaryName)
		return 0
	}
	action := "status"
	subArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		subArgs = args[1:]
	}
	if len(subArgs) > 0 && isClientHelpArg(subArgs[0]) {
		fmt.Fprintf(stdout, "用法: %s autostart <status [--json]|enable|disable>\n", version.ClientBinaryName)
		return 0
	}

	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "定位客户端路径失败: %v\n", err)
		return 1
	}
	loaded, err := deps.verifyProfileFn(exePath)
	if err != nil {
		fmt.Fprintf(stderr, "客户端未绑定有效网关配置，无法管理开机自启: %v\n", err)
		return 1
	}

	var mgr clientengine.AutostartManager
	if deps.newAutostartMgrFn != nil {
		mgr = deps.newAutostartMgrFn()
	} else {
		mgr = clientengine.NewAutostartManager()
	}
	ctx := context.Background()

	switch action {
	case "status":
		fs := flag.NewFlagSet(version.ClientBinaryName+" autostart status", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "autostart status 不接受额外参数: %q\n", fs.Arg(0))
			return 2
		}
		info, err := mgr.Status(ctx, *loaded)
		if err != nil {
			fmt.Fprintf(stderr, "查询开机自启状态失败: %v\n", err)
			return 1
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(info)
			return 0
		}
		if info.Enabled {
			fmt.Fprintf(stdout, "开机自启: 已开启 (%s)\n", info.Name)
		} else {
			fmt.Fprintln(stdout, "开机自启: 未开启")
		}
		if info.TargetPath != "" {
			fmt.Fprintf(stdout, "托管路径: %s\n", info.TargetPath)
		}
		return 0

	case "enable":
		fs := flag.NewFlagSet(version.ClientBinaryName+" autostart enable", flag.ContinueOnError)
		fs.SetOutput(stderr)
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "autostart enable 不接受额外参数: %q\n", fs.Arg(0))
			return 2
		}
		if err := mgr.Enable(ctx, clientengine.AutostartEnableOptions{
			Profile:        *loaded,
			ExecutablePath: exePath,
		}); err != nil {
			if errors.Is(err, clientengine.ErrElevationRequired) {
				fmt.Fprintln(stderr, "开启开机自启需要管理员权限，请提权后重试。")
				return 1
			}
			fmt.Fprintf(stderr, "开启开机自启失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "已开启桌面客户端开机自启: %s\n", mgr.EntryName(*loaded))
		return 0

	case "disable":
		fs := flag.NewFlagSet(version.ClientBinaryName+" autostart disable", flag.ContinueOnError)
		fs.SetOutput(stderr)
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "autostart disable 不接受额外参数: %q\n", fs.Arg(0))
			return 2
		}
		if err := mgr.Disable(ctx, *loaded); err != nil {
			if errors.Is(err, clientengine.ErrElevationRequired) {
				fmt.Fprintln(stderr, "关闭开机自启需要管理员权限，请提权后重试。")
				return 1
			}
			fmt.Fprintf(stderr, "关闭开机自启失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "已关闭桌面客户端开机自启: %s\n", mgr.EntryName(*loaded))
		return 0

	default:
		fmt.Fprintf(stderr, "未知 autostart 子命令 %q（支持 status|enable|disable）\n", action)
		return 2
	}
}

func cmdUninstall(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet(version.ClientBinaryName+" uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "uninstall 不接受额外参数: %q\n", fs.Arg(0))
		return 2
	}

	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "定位客户端路径失败: %v\n", err)
		return 1
	}
	loaded, _ := deps.loadProfileFn(exePath)
	if loaded == nil {
		loaded = &clientengine.LoadedProfile{Bound: false}
	}

	cleanupFn := deps.cleanupEnvFn
	if cleanupFn == nil {
		cleanupFn = clientengine.CleanupEnvironment
	}
	res, err := cleanupFn(context.Background(), clientengine.CleanupOptions{
		Profile:       *loaded,
		Vault:         deps.newVaultFn(),
		Engine:        deps.newEngineFn(),
		PurgeUserData: true,
	})
	if err != nil {
		if errors.Is(err, clientengine.ErrElevationRequired) {
			fmt.Fprintln(stderr, "卸载虚拟网卡、运行环境、开机自启项或系统后台服务需要管理员/root 权限，请提权后重试。")
			return 1
		}
		fmt.Fprintf(stderr, "环境卸载失败: %v\n", err)
		return 1
	}

	if !res.OK {
		for _, step := range res.Steps {
			fmt.Fprintln(stderr, step)
		}
		if notice := strings.TrimSpace(res.FinalNotice); notice != "" {
			fmt.Fprintln(stderr, notice)
		} else {
			fmt.Fprintln(stderr, "环境卸载未能完全完成，请检查上述提示。")
		}
		return 1
	}

	if !loaded.Bound {
		fmt.Fprintln(stdout, "已执行未绑定客户端的有限清理（其他已绑定配置的隧道与共享组件已受保护保留）。")
	} else {
		fmt.Fprintln(stdout, "已卸载并清理全部本机数据。")
	}
	if reason := strings.TrimSpace(res.DriverKeptReason); reason != "" {
		fmt.Fprintf(stdout, "提示：%s\n", reason)
	}
	return 0
}

func cmdEnv(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet(version.ClientBinaryName+" env", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "以 JSON 格式输出环境巡检结果")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "env 不接受额外参数: %q\n", fs.Arg(0))
		return 2
	}

	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "定位客户端路径失败: %v\n", err)
		return 1
	}
	loaded, _ := deps.loadProfileFn(exePath)
	if loaded == nil {
		loaded = &clientengine.LoadedProfile{Bound: false}
	}

	inspectFn := deps.inspectEnvFn
	if inspectFn == nil {
		inspectFn = clientengine.InspectEnvironment
	}
	fp := inspectFn(context.Background(), *loaded, deps.newVaultFn())
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(fp)
		return 0
	}

	fmt.Fprintf(stdout, "操作系统: %s (管理员/root 权限: %v)\n", fp.OS, fp.IsElevated)
	fmt.Fprintf(stdout, "1. 开机自启 [%s]: %s\n", fp.AutostartStatus, fp.AutostartSummary)
	fmt.Fprintf(stdout, "2. 网卡驱动 [%s]: %s\n", fp.DriverStatus, fp.DriverSummary)
	fmt.Fprintf(stdout, "3. 虚拟网卡 [%s]: %s\n", fp.AdapterStatus, fp.AdapterSummary)
	fmt.Fprintf(stdout, "4. 本机记录 [%s]: %s\n", fp.VaultStatus, fp.VaultSummary)
	if fp.ServiceInstalled {
		fmt.Fprintf(stdout, "   命令行系统服务 [%s]: %s\n", fp.ServiceStatus, fp.ServiceSummary)
	}
	return 0
}

func cmdGateway(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) > 0 && isClientHelpArg(args[0]) {
		fmt.Fprintf(stdout, "用法: %s gateway <show [--json]|set --host H [--port P]|reset>\n", version.ClientBinaryName)
		return 0
	}
	action := "show"
	subArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		subArgs = args[1:]
	}
	if len(subArgs) > 0 && isClientHelpArg(subArgs[0]) {
		fmt.Fprintf(stdout, "用法: %s gateway <show [--json]|set --host H [--port P]|reset>\n", version.ClientBinaryName)
		return 0
	}

	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "定位客户端路径失败: %v\n", err)
		return 1
	}
	loaded, err := deps.verifyProfileFn(exePath)
	if err != nil {
		fmt.Fprintf(stderr, "客户端未绑定有效网关配置: %v\n", err)
		return 1
	}

	vault := deps.newVaultFn()
	saved, _ := vault.Load(loaded.ProfileHash)

	switch action {
	case "show":
		fs := flag.NewFlagSet(version.ClientBinaryName+" gateway show", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "gateway show 不接受额外参数: %q\n", fs.Arg(0))
			return 2
		}
		effHost := strings.TrimSpace(loaded.Profile.ServerHost)
		effPort := loaded.Profile.Port
		overridden := false
		if strings.TrimSpace(saved.OverrideHost) != "" {
			effHost = strings.TrimSpace(saved.OverrideHost)
			if effHost != strings.TrimSpace(loaded.Profile.ServerHost) {
				overridden = true
			}
		}
		if saved.OverridePort > 0 {
			effPort = saved.OverridePort
			if effPort != loaded.Profile.Port {
				overridden = true
			}
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"profile_name":   loaded.Profile.ProfileName,
				"proto":          loaded.Profile.Proto,
				"default_host":   loaded.Profile.ServerHost,
				"default_port":   loaded.Profile.Port,
				"effective_host": effHost,
				"effective_port": effPort,
				"overridden":     overridden,
			})
			return 0
		}
		protoUpper := strings.ToUpper(string(loaded.Profile.Proto))
		defaultDisplay := fmt.Sprintf("<未预置>:%d", loaded.Profile.Port)
		if loaded.Profile.ServerHost != "" {
			defaultDisplay = formatHostPort(loaded.Profile.ServerHost, loaded.Profile.Port)
		}
		effDisplay := fmt.Sprintf("<未指定>:%d", effPort)
		if effHost != "" {
			effDisplay = formatHostPort(effHost, effPort)
		}
		fmt.Fprintf(stdout, "默认网关: %s (%s)\n", defaultDisplay, protoUpper)
		fmt.Fprintf(stdout, "当前网关: %s (%s)\n", effDisplay, protoUpper)
		if overridden {
			fmt.Fprintln(stdout, "当前生效: 本机已保存网关")
		} else {
			fmt.Fprintln(stdout, "当前生效: 内嵌默认网关")
		}
		return 0

	case "set":
		fs := flag.NewFlagSet(version.ClientBinaryName+" gateway set", flag.ContinueOnError)
		fs.SetOutput(stderr)
		hostFlag := fs.String("host", "", "接入网关地址（IP 或域名）")
		portFlag := fs.Int("port", 0, "接入网关端口 (1-65535)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "gateway set 不接受额外位置参数: %q\n", fs.Arg(0))
			return 2
		}
		visited := make(map[string]bool)
		fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
		if !visited["host"] || strings.TrimSpace(*hostFlag) == "" {
			fmt.Fprintln(stderr, "gateway set 必须提供 --host <IP 或域名>")
			return 2
		}
		validHost, err := domain.ValidatePublicHost(strings.TrimSpace(*hostFlag))
		if err != nil {
			fmt.Fprintf(stderr, "网关地址无效: %v\n", err)
			return 1
		}
		effPort := loaded.Profile.Port
		if saved.OverridePort > 0 {
			effPort = saved.OverridePort
		}
		if visited["port"] {
			if *portFlag < 1 || *portFlag > 65535 {
				fmt.Fprintln(stderr, "网关端口必须在 1–65535 之间")
				return 1
			}
			effPort = *portFlag
		}
		prevEff, prevEffErr := clientengine.EffectiveProfile(loaded.Profile, saved.OverrideHost, saved.OverridePort)
		if validHost == loaded.Profile.ServerHost && effPort == loaded.Profile.Port {
			saved.OverrideHost = ""
			saved.OverridePort = 0
		} else {
			saved.OverrideHost = validHost
			saved.OverridePort = effPort
		}
		if prevEffErr != nil || !strings.EqualFold(prevEff.ServerHost, validHost) || prevEff.Port != effPort {
			saved.Password = ""
			saved.RememberPassword = false
			saved.AutoLogin = false
		}
		if saved.IsEmpty() {
			if err := vault.Delete(loaded.ProfileHash); err != nil {
				fmt.Fprintf(stderr, "保存网关配置失败: %v\n", err)
				return 1
			}
		} else if err := vault.Save(loaded.ProfileHash, saved); err != nil {
			fmt.Fprintf(stderr, "保存网关配置失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "已更新本机接入网关: %s (%s)\n", formatHostPort(validHost, effPort), strings.ToUpper(string(loaded.Profile.Proto)))
		return 0

	case "reset":
		fs := flag.NewFlagSet(version.ClientBinaryName+" gateway reset", flag.ContinueOnError)
		fs.SetOutput(stderr)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "gateway reset 不接受额外参数: %q\n", fs.Arg(0))
			return 2
		}
		if strings.TrimSpace(loaded.Profile.ServerHost) == "" {
			fmt.Fprintln(stderr, "当前客户端未预置默认网关地址，请使用 gateway set --host 指定服务器地址")
			return 1
		}
		prevEff, prevEffErr := clientengine.EffectiveProfile(loaded.Profile, saved.OverrideHost, saved.OverridePort)
		saved.OverrideHost = ""
		saved.OverridePort = 0
		if prevEffErr != nil || !strings.EqualFold(prevEff.ServerHost, loaded.Profile.ServerHost) || prevEff.Port != loaded.Profile.Port {
			saved.Password = ""
			saved.RememberPassword = false
			saved.AutoLogin = false
		}
		if saved.IsEmpty() {
			if err := vault.Delete(loaded.ProfileHash); err != nil {
				fmt.Fprintf(stderr, "恢复默认网关失败: %v\n", err)
				return 1
			}
		} else if err := vault.Save(loaded.ProfileHash, saved); err != nil {
			fmt.Fprintf(stderr, "恢复默认网关失败: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "已恢复默认接入网关: %s (%s)\n", formatHostPort(loaded.Profile.ServerHost, loaded.Profile.Port), strings.ToUpper(string(loaded.Profile.Proto)))
		return 0

	default:
		fmt.Fprintf(stderr, "未知 gateway 子命令 %q（支持 show|set|reset）\n", action)
		return 2
	}
}

func cmdVault(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) > 0 && isClientHelpArg(args[0]) {
		fmt.Fprintf(stdout, "用法: %s vault <show [--json]|clear [--all]>\n", version.ClientBinaryName)
		return 0
	}
	action := "show"
	subArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		subArgs = args[1:]
	}
	if len(subArgs) > 0 && isClientHelpArg(subArgs[0]) {
		fmt.Fprintf(stdout, "用法: %s vault <show [--json]|clear [--all]>\n", version.ClientBinaryName)
		return 0
	}

	exePath, err := deps.exePathFn()
	if err != nil {
		fmt.Fprintf(stderr, "定位客户端路径失败: %v\n", err)
		return 1
	}
	loaded, err := deps.verifyProfileFn(exePath)
	if err != nil {
		fmt.Fprintf(stderr, "客户端未绑定有效网关配置: %v\n", err)
		return 1
	}

	switch action {
	case "show":
		fs := flag.NewFlagSet(version.ClientBinaryName+" vault show", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "vault show 不接受额外参数: %q\n", fs.Arg(0))
			return 2
		}
		v, _ := deps.newVaultFn().Load(loaded.ProfileHash)
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"username":              v.Username,
				"remember_password":     v.RememberPassword,
				"auto_login":            v.AutoLogin,
				"has_saved_password":    v.HasSavedPassword(),
				"has_saved_credentials": v.HasSavedCredentials(),
				"override_host":         v.OverrideHost,
				"override_port":         v.OverridePort,
				"protection_mode":       clientengine.VaultProtectionMode(),
			})
			return 0
		}
		if v.Username != "" {
			fmt.Fprintf(stdout, "已保存账号: %s\n", v.Username)
		} else {
			fmt.Fprintln(stdout, "已保存账号: 无")
		}
		fmt.Fprintf(stdout, "记住密码: %v\n", v.HasSavedPassword())
		fmt.Fprintf(stdout, "自动登录: %v\n", v.AutoLogin)
		if v.HasGatewayOverride() {
			fmt.Fprintf(stdout, "自定义网关: %s\n", formatHostPort(v.OverrideHost, v.OverridePort))
		} else {
			fmt.Fprintln(stdout, "自定义网关: 未设置")
		}
		return 0

	case "clear":
		fs := flag.NewFlagSet(version.ClientBinaryName+" vault clear", flag.ContinueOnError)
		fs.SetOutput(stderr)
		clearAll := fs.Bool("all", false, "同时清除自定义网关覆盖记录")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "vault clear 不接受额外参数: %q\n", fs.Arg(0))
			return 2
		}
		if err := clientengine.ClearSavedVault(deps.newVaultFn(), *loaded, !*clearAll); err != nil {
			fmt.Fprintf(stderr, "清除本机保存凭据失败: %v\n", err)
			return 1
		}
		if *clearAll {
			fmt.Fprintln(stdout, "已清除本机保存的全部登录凭据与自定义网关记录。")
		} else {
			fmt.Fprintln(stdout, "已清除本机已保存的登录账号与密码。")
		}
		return 0

	default:
		fmt.Fprintf(stderr, "未知 vault 子命令 %q（支持 show|clear）\n", action)
		return 2
	}
}
