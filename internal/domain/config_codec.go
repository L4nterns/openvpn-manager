package domain

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"ovpn-manager/internal/version"
)

const (
	AuthVerifySubcommand = "auth-verify"
	AuthDataDirEnvKey    = "OVPN_AUTH_DATA_DIR"
	AuthOpenVPNDirEnvKey = "OVPN_AUTH_OPENVPN_DIR"
	maxOVPNOptionLineLen = 250
	// OpenVPN OPTION_LINE_SIZE is 256 bytes (fgets reads at most 255 bytes + NUL);
	// capping rendered lines at 252 bytes guarantees < 255 even with CRLF ("\r\n") + NUL.
	maxOVPNLineBytes = 252
	// MaxServerConfigBytes aligns server.ovpn write and read limits so Render/Build never produces an unreadable file.
	MaxServerConfigBytes = 256 * 1024
)

var dangerousServerOVPNDirectives = map[string]struct{}{
	"plugin":                   {},
	"up":                       {},
	"down":                     {},
	"tls-verify":               {},
	"tls-crypt-v2-verify":      {},
	"client-connect":           {},
	"client-disconnect":        {},
	"client-crresponse":        {},
	"learn-address":            {},
	"ipchange":                 {},
	"route-up":                 {},
	"route-pre-down":           {},
	"chroot":                   {},
	"cd":                       {},
	"config":                   {},
	"management-up-down":       {},
	"management-client-auth":   {},
	"management-external-key":  {},
	"management-external-cert": {},
	"setenv-safe":              {},
	"askpass":                  {},
	"auth-user-pass":           {},
	"cipher":                   {},
	"ncp-ciphers":              {},
	"data-ciphers-fallback":    {},
	"disable-dco":              {},
	"providers":                {},
	"engine":                   {},
	"pkcs11-providers":         {},
	"cryptoapicert":            {},
	"tls-cipher":               {},
	"tls-ciphersuites":         {},
	"tls-cert-profile":         {},
}

var allowedServerDataCiphers = map[string]struct{}{
	"AES-256-GCM":       {},
	"AES-128-GCM":       {},
	"CHACHA20-POLY1305": {},
}

func isAbsOVPNExePath(p string) bool {
	s := strings.TrimSpace(p)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "/") {
		return len(s) > 1
	}
	if len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return len(s) > 3
	}
	return false
}

// ExtractServerOVPNAuthVerify inspects text for an auth-user-pass-verify directive, validating its
// syntax, absolute executable path, auth-verify subcommand, and explicit data-dir binding (either
// inline --data-dir or setenv OVPN_AUTH_DATA_DIR for long paths under OpenVPN's 256-byte line cap).
func ExtractServerOVPNAuthVerify(text string) (authExe string, authDataDir string, present bool, err error) {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	var (
		inlineDataDir string
		envDataDir    string
		seenEnvData   bool
	)
	for _, rawLine := range strings.Split(normalized, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		tokens, terr := tokenizeOVPNLine(rawLine)
		if terr != nil {
			return "", "", false, terr
		}
		if len(tokens) == 0 {
			continue
		}
		dir := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(tokens[0])), "--")
		switch dir {
		case "setenv":
			if len(tokens) == 3 && tokens[1] == AuthDataDirEnvKey {
				val := strings.TrimSpace(tokens[2])
				if val == "" {
					return "", "", false, newConfigDriftError("server.ovpn setenv OVPN_AUTH_DATA_DIR 不能为空。")
				}
				if seenEnvData && envDataDir != val {
					return "", "", false, newConfigDriftError("server.ovpn 包含冲突的 setenv OVPN_AUTH_DATA_DIR 指令。")
				}
				seenEnvData = true
				envDataDir = val
			}
		case "auth-user-pass-verify":
			if present {
				return "", "", false, newConfigDriftError("server.ovpn 包含重复的 auth-user-pass-verify 指令。")
			}
			if len(tokens) != 3 || !strings.EqualFold(tokens[2], "via-file") {
				return "", "", false, newConfigDriftError("server.ovpn auth-user-pass-verify 指令格式无效（仅允许 via-file 模式）。")
			}
			cmdTokens, cerr := tokenizeOVPNLine(tokens[1])
			if cerr != nil {
				return "", "", false, cerr
			}
			if len(cmdTokens) < 2 || !isAbsOVPNExePath(cmdTokens[0]) || cmdTokens[1] != AuthVerifySubcommand || (len(cmdTokens)-2)%2 != 0 {
				return "", "", false, newConfigDriftError("server.ovpn auth-user-pass-verify 指令必须以绝对路径调用 auth-verify 子命令。")
			}
			var seenDataDir, seenOpenVPNDir bool
			for i := 2; i < len(cmdTokens); i += 2 {
				flagName := cmdTokens[i]
				val := strings.TrimSpace(cmdTokens[i+1])
				if val == "" {
					return "", "", false, newConfigDriftError("server.ovpn auth-user-pass-verify 指令参数值不能为空。")
				}
				switch flagName {
				case "--data-dir":
					if seenDataDir {
						return "", "", false, newConfigDriftError("server.ovpn auth-user-pass-verify 包含重复的 --data-dir 参数。")
					}
					seenDataDir = true
					inlineDataDir = val
				case "--openvpn-dir":
					if seenOpenVPNDir {
						return "", "", false, newConfigDriftError("server.ovpn auth-user-pass-verify 包含重复的 --openvpn-dir 参数。")
					}
					seenOpenVPNDir = true
				default:
					return "", "", false, newConfigDriftError("server.ovpn auth-user-pass-verify 指令包含不受支持的参数。")
				}
			}
			authExe = strings.TrimSpace(cmdTokens[0])
			present = true
		}
	}
	if !present {
		return "", "", false, nil
	}
	if inlineDataDir != "" && envDataDir != "" && inlineDataDir != envDataDir {
		return "", "", false, newConfigDriftError("server.ovpn --data-dir 与 setenv OVPN_AUTH_DATA_DIR 不一致。")
	}
	authDataDir = inlineDataDir
	if authDataDir == "" {
		authDataDir = envDataDir
	}
	if authDataDir == "" {
		return "", "", false, newConfigDriftError("server.ovpn auth-user-pass-verify 必须通过 --data-dir 或 setenv OVPN_AUTH_DATA_DIR 指定数据目录。")
	}
	return authExe, authDataDir, true, nil
}

// ValidateServerOVPNDirectives enforces the single security policy for both online server.ovpn
// loading and backup archive validation, rejecting code-execution directives and weakened crypto.
func ValidateServerOVPNDirectives(text string) error {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	var sawVerifyClientCertNone bool
	var sawAuthVerify bool
	for _, rawLine := range strings.Split(normalized, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		tokens, err := tokenizeOVPNLine(rawLine)
		if err != nil {
			return err
		}
		if len(tokens) == 0 {
			continue
		}
		dir := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(tokens[0])), "--")
		if _, forbidden := dangerousServerOVPNDirectives[dir]; forbidden {
			return newConfigDriftError(fmt.Sprintf("server.ovpn 包含被安全策略禁止的指令：%s", dir))
		}
		switch dir {
		case "script-security":
			if len(tokens) != 2 || tokens[1] != "2" {
				return newConfigDriftError("server.ovpn 包含非受控 script-security 级别（仅允许 script-security 2）。")
			}
		case "setenv":
			if len(tokens) < 2 || (tokens[1] != AuthDataDirEnvKey && tokens[1] != AuthOpenVPNDirEnvKey) {
				return newConfigDriftError("server.ovpn 包含未授权的 setenv 指令。")
			}
		case "verify-client-cert":
			if len(tokens) >= 2 && strings.EqualFold(strings.TrimSpace(tokens[1]), "none") {
				sawVerifyClientCertNone = true
			}
		case "auth-user-pass-verify":
			sawAuthVerify = true
		case "tls-groups":
			if len(tokens) < 2 || strings.TrimSpace(tokens[1]) != version.TLSGroups {
				return newConfigDriftError(fmt.Sprintf("server.ovpn tls-groups 必须为 %s。", version.TLSGroups))
			}
		case "tls-version-min":
			if len(tokens) < 2 || strings.TrimSpace(tokens[1]) != version.TLSVersionMin {
				return newConfigDriftError(fmt.Sprintf("server.ovpn tls-version-min 必须为 %s。", version.TLSVersionMin))
			}
		case "data-ciphers":
			if len(tokens) < 2 || strings.TrimSpace(tokens[1]) == "" {
				return newConfigDriftError("server.ovpn data-ciphers 不能为空。")
			}
			for _, part := range strings.Split(tokens[1], ":") {
				cipher := strings.ToUpper(strings.TrimSpace(part))
				if _, ok := allowedServerDataCiphers[cipher]; !ok {
					return newConfigDriftError(fmt.Sprintf("server.ovpn data-ciphers 包含不受允许的弱加密套件：%s", part))
				}
			}
		}
	}
	if _, _, _, err := ExtractServerOVPNAuthVerify(text); err != nil {
		return err
	}
	if sawVerifyClientCertNone && !sawAuthVerify {
		return newConfigDriftError("server.ovpn 启用了 verify-client-cert none 但缺少受控 auth-user-pass-verify 指令。")
	}
	return nil
}

func escapeOVPNPath(raw, field string) (string, error) {
	if raw == "" {
		return "", newValidationError(field, "OpenVPN 配置路径不能为空。")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '"' {
			return "", newValidationError(field, fmt.Sprintf("OpenVPN 配置路径包含非法引号或控制字符：%q", raw))
		}
	}
	return strings.ReplaceAll(raw, `\`, `\\`), nil
}

// formatAuthVerifyDirectives applies two-pass escaping matching OpenVPN options_parse.c + argv_parse_cmd
// so executable, data-dir, and optional openvpn-dir paths containing spaces and Windows backslashes invoke
// `<exe> auth-verify --data-dir <data-dir> [--openvpn-dir <openvpn-dir>] <cred-file>` cleanly while respecting
// OpenVPN's 256-byte OPTION_LINE_SIZE limit for long custom directories.
func formatAuthVerifyDirectives(authExe, authDataDir, authOpenVPNDir string) ([]string, error) {
	pass2Exe, err := escapeOVPNPath(authExe, "auth_exe")
	if err != nil {
		return nil, err
	}
	pass2DataDir, err := escapeOVPNPath(authDataDir, "auth_data_dir")
	if err != nil {
		return nil, err
	}
	trimmedOpenVPNDir := strings.TrimSpace(authOpenVPNDir)
	pass2OpenVPNDir := ""
	if trimmedOpenVPNDir != "" {
		pass2OpenVPNDir, err = escapeOVPNPath(trimmedOpenVPNDir, "auth_openvpn_dir")
		if err != nil {
			return nil, err
		}
	}

	pass2Cmd := fmt.Sprintf(`"%s" %s --data-dir "%s"`, pass2Exe, AuthVerifySubcommand, pass2DataDir)
	if pass2OpenVPNDir != "" {
		pass2Cmd += fmt.Sprintf(` --openvpn-dir "%s"`, pass2OpenVPNDir)
	}
	pass1Esc := strings.ReplaceAll(pass2Cmd, `\`, `\\`)
	pass1Esc = strings.ReplaceAll(pass1Esc, `"`, `\"`)
	inlineLine := fmt.Sprintf(`auth-user-pass-verify "%s" via-file`, pass1Esc)
	if len(inlineLine) <= maxOVPNOptionLineLen {
		return []string{inlineLine}, nil
	}

	setenvDataLine := fmt.Sprintf(`setenv %s "%s"`, AuthDataDirEnvKey, pass2DataDir)
	lines := []string{setenvDataLine}
	if len(setenvDataLine) > maxOVPNOptionLineLen {
		return nil, newValidationError("auth_data_dir", "服务端可执行文件、数据目录或 OpenVPN 目录路径过长，超出 OpenVPN 256 字节配置行长度上限。")
	}
	if pass2OpenVPNDir != "" {
		setenvOvpnLine := fmt.Sprintf(`setenv %s "%s"`, AuthOpenVPNDirEnvKey, pass2OpenVPNDir)
		if len(setenvOvpnLine) > maxOVPNOptionLineLen {
			return nil, newValidationError("auth_openvpn_dir", "服务端可执行文件、数据目录或 OpenVPN 目录路径过长，超出 OpenVPN 256 字节配置行长度上限。")
		}
		lines = append(lines, setenvOvpnLine)
	}
	shortCmd := fmt.Sprintf(`"%s" %s`, pass2Exe, AuthVerifySubcommand)
	shortEsc := strings.ReplaceAll(shortCmd, `\`, `\\`)
	shortEsc = strings.ReplaceAll(shortEsc, `"`, `\"`)
	shortLine := fmt.Sprintf(`auth-user-pass-verify "%s" via-file`, shortEsc)
	if len(shortLine) > maxOVPNOptionLineLen {
		return nil, newValidationError("auth_exe", "服务端可执行文件、数据目录或 OpenVPN 目录路径过长，超出 OpenVPN 256 字节配置行长度上限。")
	}
	lines = append(lines, shortLine)
	return lines, nil
}

func sortPrefixes(pfxs []netip.Prefix) {
	sort.Slice(pfxs, func(i, j int) bool {
		ai := ipv4ToUint32(pfxs[i].Addr())
		aj := ipv4ToUint32(pfxs[j].Addr())
		if ai != aj {
			return ai < aj
		}
		return pfxs[i].Bits() < pfxs[j].Bits()
	})
}

func normalizeClientIRoutes(raw []string, vpnPfx netip.Prefix, pushRoutes []string) ([]netip.Prefix, error) {
	pushPfxs := make([]netip.Prefix, 0, len(pushRoutes))
	for _, pr := range pushRoutes {
		pfx, err := netip.ParsePrefix(pr)
		if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
			return nil, newValidationError("push_routes", fmt.Sprintf("推送路由 %q 无效。", pr))
		}
		pushPfxs = append(pushPfxs, pfx)
	}

	seen := make(map[netip.Prefix]struct{}, len(raw))
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		cleaned := strings.TrimSpace(item)
		if cleaned == "" {
			continue
		}
		if !strings.ContainsRune(cleaned, '/') {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %q 缺少掩码前缀。", cleaned))
		}
		pfx, err := netip.ParsePrefix(cleaned)
		if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %q 不是合法归零 IPv4 网段。", cleaned))
		}
		if pfx.Bits() < 8 || pfx.Bits() > 30 {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %s 掩码长度必须在 /8 到 /30 之间。", pfx))
		}
		if !isWithinRFC1918(pfx) {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %s 必须属于 RFC 1918 私有地址段。", pfx))
		}
		if prefixesOverlap(pfx, vpnPfx) {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %s 与 VPN 虚拟网段 %s 重叠。", pfx, vpnPfx))
		}
		for _, pp := range pushPfxs {
			if prefixesOverlap(pfx, pp) {
				return nil, newValidationError("push_routes", fmt.Sprintf("节点子网 iroute %s 与推送内网路由 %s 重叠。", pfx, pp))
			}
		}
		if _, dup := seen[pfx]; !dup {
			seen[pfx] = struct{}{}
			out = append(out, pfx)
		}
	}
	sortPrefixes(out)
	return out, nil
}

// BuildServerConfig renders server.ovpn losslessly from validated paths, network config, and client iroutes.
func BuildServerConfig(paths ServerPaths, cfg ServerNetworkConfig, mgmtPort int, clientIRoutes []string) (string, error) {
	validated, err := ValidateServerNetworkConfig(cfg)
	if err != nil {
		return "", err
	}
	if mgmtPort < 1 || mgmtPort > 65535 || mgmtPort == validated.Port {
		return "", newValidationError("mgmt_port", "管理接口端口无效或与业务端口冲突。")
	}

	caCrt, err := escapeOVPNPath(paths.CACert, "ca_cert")
	if err != nil {
		return "", err
	}
	srvCrt, err := escapeOVPNPath(paths.ServerCert, "server_cert")
	if err != nil {
		return "", err
	}
	srvKey, err := escapeOVPNPath(paths.ServerKey, "server_key")
	if err != nil {
		return "", err
	}
	taKey, err := escapeOVPNPath(paths.TAKey, "ta_key")
	if err != nil {
		return "", err
	}
	tmpDir, err := escapeOVPNPath(paths.TmpDir, "tmp_dir")
	if err != nil {
		return "", err
	}
	authVerifyLines, err := formatAuthVerifyDirectives(paths.AuthExe, paths.AuthDataDir, paths.AuthOpenVPNDir)
	if err != nil {
		return "", err
	}
	ccdDir, err := escapeOVPNPath(paths.CCDDir, "ccd_dir")
	if err != nil {
		return "", err
	}
	statusLog, err := escapeOVPNPath(paths.StatusLog, "status_log")
	if err != nil {
		return "", err
	}
	serverLog, err := escapeOVPNPath(paths.ServerLog, "server_log")
	if err != nil {
		return "", err
	}
	mgmtPW, err := escapeOVPNPath(paths.MgmtPasswordFile, "mgmt_password_file")
	if err != nil {
		return "", err
	}

	layout, err := ComputePoolLayout(validated.VPNNetwork)
	if err != nil {
		return "", err
	}
	sortedIRoutes, err := normalizeClientIRoutes(clientIRoutes, layout.Network, validated.PushRoutes)
	if err != nil {
		return "", err
	}

	bindIsIPv6 := false
	if validated.BindIP != "" {
		addr, parseErr := netip.ParseAddr(validated.BindIP)
		if parseErr == nil && addr.Is6() {
			bindIsIPv6 = true
		}
	}
	serverProto := string(validated.Proto)
	if bindIsIPv6 {
		if validated.Proto == ProtoUDP {
			serverProto = "udp6"
		} else {
			serverProto = "tcp6-server"
		}
	}

	var lines []string
	if validated.BindIP != "" {
		lines = append(lines, fmt.Sprintf("local %s", validated.BindIP))
	}
	lines = append(lines,
		fmt.Sprintf("port %d", validated.Port),
		fmt.Sprintf("proto %s", serverProto),
		"dev tun",
		"topology subnet",
		fmt.Sprintf("server %s %s nopool", layout.Network.Addr(), layout.Netmask),
		fmt.Sprintf("ifconfig-pool %s %s %s", layout.DynamicMin, layout.DynamicMax, layout.Netmask),
		"",
		fmt.Sprintf(`ca "%s"`, caCrt),
		fmt.Sprintf(`cert "%s"`, srvCrt),
		fmt.Sprintf(`key "%s"`, srvKey),
		"dh none",
		fmt.Sprintf("tls-groups %s", version.TLSGroups),
		fmt.Sprintf(`tls-crypt "%s"`, taKey),
		fmt.Sprintf("tls-version-min %s", version.TLSVersionMin),
		fmt.Sprintf("data-ciphers %s", version.DataCiphers),
		"",
		"verify-client-cert none",
		"username-as-common-name",
		"script-security 2",
		fmt.Sprintf(`tmp-dir "%s"`, tmpDir),
	)
	lines = append(lines, authVerifyLines...)
	lines = append(lines,
		fmt.Sprintf("auth-gen-token %d external-auth", validated.AuthTokenSeconds()),
		"",
		fmt.Sprintf(`client-config-dir "%s"`, ccdDir),
	)

	if validated.ClientToClient {
		lines = append(lines, "client-to-client")
	}
	if validated.DuplicateCN {
		lines = append(lines, "duplicate-cn")
	}

	for _, ir := range sortedIRoutes {
		mask := prefixToNetmask(ir.Bits())
		lines = append(lines,
			fmt.Sprintf("route %s %s", ir.Addr(), mask),
			fmt.Sprintf(`push "route %s %s"`, ir.Addr(), mask),
		)
	}
	for _, prStr := range validated.PushRoutes {
		pr := netip.MustParsePrefix(prStr)
		mask := prefixToNetmask(pr.Bits())
		lines = append(lines, fmt.Sprintf(`push "route %s %s"`, pr.Addr(), mask))
	}

	if validated.RedirectGateway {
		lines = append(lines, `push "redirect-gateway def1"`)
		if len(validated.DNSServers) > 0 {
			lines = append(lines, `push "block-outside-dns"`)
		}
	}
	for _, dnsIP := range validated.DNSServers {
		lines = append(lines, fmt.Sprintf(`push "dhcp-option DNS %s"`, dnsIP))
	}
	if validated.DNSDomain != "" {
		lines = append(lines, fmt.Sprintf(`push "dhcp-option DOMAIN %s"`, validated.DNSDomain))
	}

	lines = append(lines, "keepalive 10 30")
	if validated.Proto == ProtoUDP {
		lines = append(lines, "explicit-exit-notify 1", "connect-freq 10 10")
		if validated.MSSFix > 0 {
			lines = append(lines, fmt.Sprintf("mssfix %d", validated.MSSFix))
		}
	}

	lines = append(lines,
		fmt.Sprintf("max-clients %d", validated.MaxClients),
		"persist-tun",
		"",
		fmt.Sprintf(`status "%s"`, statusLog),
		"status-version 3",
		fmt.Sprintf(`log-append "%s"`, serverLog),
		fmt.Sprintf(`management %s %d "%s"`, version.MgmtHost, mgmtPort, mgmtPW),
		fmt.Sprintf("verb %d", validated.Verb),
		"",
	)
	for _, line := range lines {
		if len(line) > maxOVPNLineBytes {
			return "", newValidationError("server_config", fmt.Sprintf("生成的 server.ovpn 配置行超过 OpenVPN %d 字节安全行长度上限（当前 %d 字节），请缩短数据目录、OpenVPN 目录或 DNS 搜索域长度。", maxOVPNLineBytes, len(line)))
		}
	}
	rendered := strings.Join(lines, "\n")
	if len(rendered) > MaxServerConfigBytes {
		return "", newValidationError("server_config", fmt.Sprintf("生成的 server.ovpn 超过 %d 字节上限（当前 %d 字节）。", MaxServerConfigBytes, len(rendered)))
	}
	return rendered, nil
}

func tokenizeOVPNLine(line string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inDouble := false
	inSingle := false
	escape := false
	hasToken := false

	for _, r := range line {
		if inSingle {
			if r == '\'' {
				inSingle = false
				continue
			}
			cur.WriteRune(r)
			hasToken = true
			continue
		}
		if escape {
			cur.WriteRune(r)
			escape = false
			hasToken = true
			continue
		}
		if r == '\\' {
			escape = true
			continue
		}
		if !inDouble && r == '\'' {
			inSingle = true
			hasToken = true
			continue
		}
		if r == '"' {
			inDouble = !inDouble
			hasToken = true
			continue
		}
		if !inDouble && (r == '#' || r == ';') {
			break
		}
		if !inDouble && unicode.IsSpace(r) {
			if hasToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteRune(r)
		hasToken = true
	}
	if escape {
		cur.WriteByte('\\')
		hasToken = true
	}
	if inDouble || inSingle {
		return nil, newConfigDriftError("server.ovpn 包含未闭合的引号字符串。")
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

func parseRouteTokens(netTok, maskTok string) (netip.Prefix, error) {
	addr, err := netip.ParseAddr(netTok)
	if err != nil || !addr.Is4() {
		return netip.Prefix{}, newConfigDriftError(fmt.Sprintf("路由网络地址无效：%q", netTok))
	}
	bits := 32
	if maskTok != "" {
		maskAddr, err := netip.ParseAddr(maskTok)
		if err != nil || !maskAddr.Is4() {
			return netip.Prefix{}, newConfigDriftError(fmt.Sprintf("路由掩码无效：%q", maskTok))
		}
		var ok bool
		bits, ok = netmaskToBits(maskAddr)
		if !ok {
			return netip.Prefix{}, newConfigDriftError(fmt.Sprintf("路由掩码非连续掩码：%q", maskTok))
		}
	}
	pfx := netip.PrefixFrom(addr, bits)
	if pfx != pfx.Masked() {
		return netip.Prefix{}, newConfigDriftError(fmt.Sprintf("路由网段主机位未归零：%s/%d", addr, bits))
	}
	return pfx, nil
}

// ParseServerConfig reverses BuildServerConfig and recovers all 14 network settings, paths, and iroutes.
func ParseServerConfig(text string) (*ParsedServerConfig, error) {
	if strings.TrimSpace(text) == "" {
		return nil, newConfigDriftError("server.ovpn 内容为空。")
	}
	if len(text) > MaxServerConfigBytes {
		return nil, newConfigDriftError(fmt.Sprintf("server.ovpn 超过 %d 字节上限。", MaxServerConfigBytes))
	}
	if err := ValidateServerOVPNDirectives(text); err != nil {
		return nil, err
	}

	var (
		hasPort   bool
		hasProto  bool
		hasSubnet bool

		port             int
		proto            Proto
		bindIP           string
		vpnNetwork       string
		clientToClient   bool
		duplicateCN      bool
		redirectGateway  bool
		dnsServers       []string
		dnsDomain        string
		mssfix           int
		maxClients       = version.DefaultMaxClients
		authTokenSeconds = version.DefaultAuthTokenSeconds
		verb             = version.DefaultVerb

		topRoutes       []netip.Prefix
		pushedRoutesAll []netip.Prefix

		paths    ServerPaths
		mgmtHost string
		mgmtPort int
	)

	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	for _, rawLine := range strings.Split(normalized, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		tokens, err := tokenizeOVPNLine(rawLine)
		if err != nil {
			return nil, err
		}
		if len(tokens) == 0 {
			continue
		}

		dir := strings.ToLower(tokens[0])
		switch dir {
		case "local":
			if len(tokens) >= 2 {
				bindIP = tokens[1]
			}
		case "port":
			if len(tokens) >= 2 {
				v, err := strconv.Atoi(tokens[1])
				if err != nil {
					return nil, newConfigDriftError(fmt.Sprintf("server.ovpn 端口无效：%q", tokens[1]))
				}
				port = v
				hasPort = true
			}
		case "proto":
			if len(tokens) >= 2 {
				pVal := strings.ToLower(tokens[1])
				switch pVal {
				case "udp", "udp4", "udp6":
					proto = ProtoUDP
					hasProto = true
				case "tcp", "tcp4", "tcp6", "tcp-server", "tcp4-server", "tcp6-server":
					proto = ProtoTCP
					hasProto = true
				default:
					return nil, newConfigDriftError(fmt.Sprintf("server.ovpn 协议不受支持：%q", tokens[1]))
				}
			}
		case "server":
			if len(tokens) >= 3 {
				pfx, err := parseRouteTokens(tokens[1], tokens[2])
				if err != nil {
					return nil, err
				}
				vpnNetwork = pfx.String()
				hasSubnet = true
			}
		case "client-to-client":
			clientToClient = true
		case "disable-dco":
			return nil, newConfigDriftError("server.ovpn 包含不支持的 disable-dco 指令，请重新应用服务端网络配置。")
		case "duplicate-cn":
			duplicateCN = true
		case "mssfix":
			if len(tokens) >= 2 {
				v, err := strconv.Atoi(tokens[1])
				if err != nil {
					return nil, newConfigDriftError(fmt.Sprintf("server.ovpn mssfix 无效：%q", tokens[1]))
				}
				mssfix = v
			}
		case "max-clients":
			if len(tokens) >= 2 {
				v, err := strconv.Atoi(tokens[1])
				if err != nil {
					return nil, newConfigDriftError(fmt.Sprintf("server.ovpn max-clients 无效：%q", tokens[1]))
				}
				maxClients = v
			}
		case "auth-gen-token":
			if len(tokens) >= 2 {
				v, err := strconv.Atoi(tokens[1])
				if err != nil {
					return nil, newConfigDriftError(fmt.Sprintf("server.ovpn auth-gen-token 无效：%q", tokens[1]))
				}
				authTokenSeconds = v
			}
		case "verb":
			if len(tokens) >= 2 {
				v, err := strconv.Atoi(tokens[1])
				if err != nil {
					return nil, newConfigDriftError(fmt.Sprintf("server.ovpn verb 无效：%q", tokens[1]))
				}
				verb = v
			}
		case "keepalive":
			if len(tokens) < 3 {
				return nil, newConfigDriftError("server.ovpn keepalive 缺少间隔或超时参数。")
			}
			interval, err1 := strconv.Atoi(tokens[1])
			timeout, err2 := strconv.Atoi(tokens[2])
			if err1 != nil || err2 != nil || interval <= 0 || timeout <= interval {
				return nil, newConfigDriftError(fmt.Sprintf("server.ovpn keepalive 参数无效：%s %s", tokens[1], tokens[2]))
			}
		case "route":
			if len(tokens) >= 2 {
				maskTok := ""
				if len(tokens) >= 3 {
					maskTok = tokens[2]
				}
				pfx, err := parseRouteTokens(tokens[1], maskTok)
				if err != nil {
					return nil, err
				}
				topRoutes = append(topRoutes, pfx)
			}
		case "push":
			if len(tokens) >= 2 {
				inner, err := tokenizeOVPNLine(tokens[1])
				if err != nil {
					return nil, err
				}
				if len(inner) == 0 {
					continue
				}
				switch strings.ToLower(inner[0]) {
				case "route":
					if len(inner) >= 2 {
						maskTok := ""
						if len(inner) >= 3 {
							maskTok = inner[2]
						}
						pfx, err := parseRouteTokens(inner[1], maskTok)
						if err != nil {
							return nil, err
						}
						pushedRoutesAll = append(pushedRoutesAll, pfx)
					}
				case "redirect-gateway":
					redirectGateway = true
				case "dhcp-option":
					if len(inner) >= 3 {
						switch strings.ToUpper(inner[1]) {
						case "DNS":
							dnsServers = append(dnsServers, inner[2])
						case "DOMAIN":
							dnsDomain = inner[2]
						}
					}
				}
			}
		case "setenv":
			if len(tokens) >= 3 {
				switch tokens[1] {
				case AuthDataDirEnvKey:
					paths.AuthDataDir = tokens[2]
				case AuthOpenVPNDirEnvKey:
					paths.AuthOpenVPNDir = tokens[2]
				}
			}
		case "auth-user-pass-verify":
			if len(tokens) >= 2 {
				cmdTokens, err := tokenizeOVPNLine(tokens[1])
				if err != nil {
					return nil, err
				}
				if len(cmdTokens) < 2 || strings.TrimSpace(cmdTokens[0]) == "" || cmdTokens[1] != AuthVerifySubcommand || (len(cmdTokens)-2)%2 != 0 {
					return nil, newConfigDriftError("server.ovpn auth-user-pass-verify 指令必须调用 auth-verify 子命令。")
				}
				var seenDataDir, seenOpenVPNDir bool
				for i := 2; i < len(cmdTokens); i += 2 {
					flagName := cmdTokens[i]
					val := cmdTokens[i+1]
					if strings.TrimSpace(val) == "" {
						return nil, newConfigDriftError("server.ovpn auth-user-pass-verify 参数值不能为空。")
					}
					switch flagName {
					case "--data-dir":
						if seenDataDir {
							return nil, newConfigDriftError("server.ovpn auth-user-pass-verify 包含重复的 --data-dir 参数。")
						}
						seenDataDir = true
						paths.AuthDataDir = val
					case "--openvpn-dir":
						if seenOpenVPNDir {
							return nil, newConfigDriftError("server.ovpn auth-user-pass-verify 包含重复的 --openvpn-dir 参数。")
						}
						seenOpenVPNDir = true
						paths.AuthOpenVPNDir = val
					default:
						return nil, newConfigDriftError("server.ovpn auth-user-pass-verify 指令包含不受支持的参数。")
					}
				}
				paths.AuthExe = cmdTokens[0]
			}
		case "management":
			if len(tokens) >= 3 {
				mgmtHost = tokens[1]
				v, err := strconv.Atoi(tokens[2])
				if err != nil {
					return nil, newConfigDriftError(fmt.Sprintf("server.ovpn management 端口无效：%q", tokens[2]))
				}
				mgmtPort = v
				if len(tokens) >= 4 {
					paths.MgmtPasswordFile = tokens[3]
				}
			}
		case "client-config-dir":
			if len(tokens) >= 2 {
				paths.CCDDir = tokens[1]
			}
		case "tmp-dir":
			if len(tokens) >= 2 {
				paths.TmpDir = tokens[1]
			}
		case "ca":
			if len(tokens) >= 2 {
				paths.CACert = tokens[1]
			}
		case "cert":
			if len(tokens) >= 2 {
				paths.ServerCert = tokens[1]
			}
		case "key":
			if len(tokens) >= 2 {
				paths.ServerKey = tokens[1]
			}
		case "tls-crypt":
			if len(tokens) >= 2 {
				paths.TAKey = tokens[1]
			}
		case "status":
			if len(tokens) >= 2 {
				paths.StatusLog = tokens[1]
			}
		case "log-append", "log":
			if len(tokens) >= 2 {
				paths.ServerLog = tokens[1]
			}
		}
	}

	if !hasPort || !hasProto || !hasSubnet {
		return nil, newConfigDriftError("server.ovpn 缺少关键网络指令（port / proto / server）。")
	}
	if mgmtPort > 0 && mgmtPort == port {
		return nil, newConfigDriftError("server.ovpn management 端口不能与 VPN 业务端口相同。")
	}
	if authTokenSeconds < 3600 || authTokenSeconds > 604800 || authTokenSeconds%3600 != 0 {
		return nil, newConfigDriftError(fmt.Sprintf("server.ovpn auth-gen-token 秒数必须是 3600–604800 的整小时倍数：%d", authTokenSeconds))
	}

	appliedSet := make(map[netip.Prefix]struct{}, len(topRoutes))
	var appliedPfxs []netip.Prefix
	for _, r := range topRoutes {
		if _, exists := appliedSet[r]; !exists {
			appliedSet[r] = struct{}{}
			appliedPfxs = append(appliedPfxs, r)
		}
	}
	sortPrefixes(appliedPfxs)

	appliedStrs := make([]string, len(appliedPfxs))
	for i, pfx := range appliedPfxs {
		appliedStrs[i] = pfx.String()
	}

	var ownPushRoutes []string
	for _, pr := range pushedRoutesAll {
		if _, isIRoute := appliedSet[pr]; !isIRoute {
			ownPushRoutes = append(ownPushRoutes, pr.String())
		}
	}

	rawCfg := ServerNetworkConfig{
		Port:            port,
		Proto:           proto,
		BindIP:          bindIP,
		VPNNetwork:      vpnNetwork,
		PushRoutes:      ownPushRoutes,
		RedirectGateway: redirectGateway,
		DNSServers:      dnsServers,
		DNSDomain:       dnsDomain,
		ClientToClient:  clientToClient,
		DuplicateCN:     duplicateCN,
		MSSFix:          mssfix,
		MaxClients:      maxClients,
		AuthTokenHours:  authTokenSeconds / 3600,
		Verb:            verb,
	}

	validated, err := ValidateServerNetworkConfig(rawCfg)
	if err != nil {
		return nil, newConfigDriftError(fmt.Sprintf("server.ovpn 网络参数无效：%v", err))
	}
	vpnPfx := netip.MustParsePrefix(validated.VPNNetwork)
	if _, err := normalizeClientIRoutes(appliedStrs, vpnPfx, validated.PushRoutes); err != nil {
		return nil, newConfigDriftError(fmt.Sprintf("server.ovpn 节点回程路由无效：%v", err))
	}

	return &ParsedServerConfig{
		Network:       validated,
		Paths:         paths,
		MgmtHost:      mgmtHost,
		MgmtPort:      mgmtPort,
		ClientIRoutes: appliedStrs,
	}, nil
}

// RenderCCDFile generates ccd/<username> contents containing ifconfig-push and iroute directives.
func RenderCCDFile(acct Account, vpnNetwork string) (string, bool, error) {
	if acct.FixedIP == "" && len(acct.IRoutes) == 0 {
		return "", false, nil
	}
	if err := ValidateUsername(acct.Username); err != nil {
		return "", false, err
	}
	layout, err := ComputePoolLayout(vpnNetwork)
	if err != nil {
		return "", false, err
	}

	var lines []string
	if acct.FixedIP != "" {
		addr, err := netip.ParseAddr(acct.FixedIP)
		if err != nil || !addr.Is4() || !layout.Network.Contains(addr) {
			return "", false, newValidationError("fixed_ip", fmt.Sprintf("账号 %s 的固定 IP %q 不属于网段 %s。", acct.Username, acct.FixedIP, layout.Network))
		}
		v := ipv4ToUint32(addr)
		if v < ipv4ToUint32(layout.StaticMin) || v > ipv4ToUint32(layout.StaticMax) {
			return "", false, newValidationError("fixed_ip", fmt.Sprintf("账号 %s 的固定 IP %s 必须位于静态地址池 %s 范围内（不可占用网络号、网关、广播或动态地址池）。", acct.Username, addr, layout.StaticRangeText()))
		}
		lines = append(lines, fmt.Sprintf("ifconfig-push %s %s", addr, layout.Netmask))
	}

	for _, rawIR := range acct.IRoutes {
		pfx, err := netip.ParsePrefix(rawIR)
		if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
			return "", false, newValidationError("iroutes", fmt.Sprintf("账号 %s 的 iroute %q 格式无效。", acct.Username, rawIR))
		}
		if pfx.Bits() < 8 || pfx.Bits() > 30 || !isWithinRFC1918(pfx) {
			return "", false, newValidationError("iroutes", fmt.Sprintf("账号 %s 的 iroute %s 不符合 RFC 1918 /8–/30 约束。", acct.Username, pfx))
		}
		if prefixesOverlap(pfx, layout.Network) {
			return "", false, newValidationError("iroutes", fmt.Sprintf("账号 %s 的 iroute %s 与 VPN 网段 %s 重叠。", acct.Username, pfx, layout.Network))
		}
		lines = append(lines, fmt.Sprintf("iroute %s %s", pfx.Addr(), prefixToNetmask(pfx.Bits())))
	}
	return strings.Join(lines, "\n") + "\n", true, nil
}

// BuildCCDMap produces the full desired filename-to-content map for config/ccd.
func BuildCCDMap(accounts []Account, vpnNetwork string) (map[string]string, error) {
	out := make(map[string]string)
	for _, acct := range accounts {
		content, needed, err := RenderCCDFile(acct, vpnNetwork)
		if err != nil {
			return nil, err
		}
		if needed {
			out[acct.Username] = content
		}
	}
	return out, nil
}

// CollectActiveClientIRoutes aggregates deduplicated, canonically sorted iroutes across enabled, unexpired accounts.
func CollectActiveClientIRoutes(accounts []Account, now time.Time) []string {
	seen := make(map[netip.Prefix]struct{})
	var pfxs []netip.Prefix
	for _, acct := range accounts {
		if !acct.Enabled || acct.IsExpired(now) {
			continue
		}
		for _, raw := range acct.IRoutes {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
				continue
			}
			if _, dup := seen[pfx]; !dup {
				seen[pfx] = struct{}{}
				pfxs = append(pfxs, pfx)
			}
		}
	}
	sortPrefixes(pfxs)
	out := make([]string, len(pfxs))
	for i, pfx := range pfxs {
		out[i] = pfx.String()
	}
	return out
}

// CollectClientIRoutes aggregates deduplicated, canonically sorted iroutes across currently enabled, unexpired accounts.
func CollectClientIRoutes(accounts []Account) []string {
	return CollectActiveClientIRoutes(accounts, time.Now())
}

func ParseStatusV3(text string) []OnlineSession {
	colMap := map[string]int{
		"Common Name":          0,
		"Real Address":         1,
		"Virtual Address":      2,
		"Virtual IPv6 Address": 3,
		"Bytes Received":       4,
		"Bytes Sent":           5,
		"Connected Since":      6,
		"Client ID":            9,
	}
	getCol := func(values []string, name string) string {
		idx, ok := colMap[name]
		if !ok || idx < 0 || idx >= len(values) {
			return ""
		}
		return values[idx]
	}
	parseNonNeg := func(s string) int64 {
		v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil || v < 0 {
			return 0
		}
		return v
	}

	sessions := make([]OnlineSession, 0)
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) >= 3 && parts[0] == "HEADER" && parts[1] == "CLIENT_LIST" {
			colMap = make(map[string]int, len(parts)-2)
			for i, name := range parts[2:] {
				colMap[strings.TrimSpace(name)] = i
			}
			continue
		}
		if parts[0] != "CLIENT_LIST" {
			continue
		}
		values := parts[1:]
		cn := strings.TrimSpace(getCol(values, "Common Name"))
		if cn == "" || strings.EqualFold(cn, "UNDEF") {
			if userCol := strings.TrimSpace(getCol(values, "Username")); userCol != "" && !strings.EqualFold(userCol, "UNDEF") {
				cn = userCol
			}
		}
		// Filter unauthenticated / failed-handshake UNDEF slots retained temporarily by OpenVPN 2.7.
		if cn == "" || strings.EqualFold(cn, "UNDEF") {
			continue
		}
		vip := strings.TrimSpace(getCol(values, "Virtual Address"))
		if vip == "" {
			vip = strings.TrimSpace(getCol(values, "Virtual IPv6 Address"))
		}
		if vip == "" {
			vip = "-"
		}
		sessions = append(sessions, OnlineSession{
			CN:             cn,
			RealAddr:       strings.TrimSpace(getCol(values, "Real Address")),
			VirtualIP:      vip,
			BytesRx:        parseNonNeg(getCol(values, "Bytes Received")),
			BytesTx:        parseNonNeg(getCol(values, "Bytes Sent")),
			ConnectedSince: strings.TrimSpace(getCol(values, "Connected Since")),
			ClientID:       strings.TrimSpace(getCol(values, "Client ID")),
		})
	}
	return sessions
}
