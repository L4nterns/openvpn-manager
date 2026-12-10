package clientengine

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// PushedConfig captures network options pushed by the OpenVPN server in PUSH_REPLY.
type PushedConfig struct {
	Routes          []string
	DNS             []string
	DNSDomain       string
	RedirectGateway bool
	VirtualIP       string
}

func netmaskToPrefixBits(mask netip.Addr) (int, bool) {
	if !mask.Is4() {
		return 0, false
	}
	b := mask.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	if v == 0 {
		return 0, true
	}
	// Valid IPv4 netmask has contiguous leading 1-bits followed by 0-bits.
	inv := ^v
	if (inv & (inv + 1)) != 0 {
		return 0, false
	}
	bits := 0
	for i := 31; i >= 0; i-- {
		if (v>>uint(i))&1 == 1 {
			bits++
		} else {
			break
		}
	}
	return bits, true
}

func appendUniqueString(slice []string, v string) []string {
	for _, item := range slice {
		if item == v {
			return slice
		}
	}
	return append(slice, v)
}

func isValidDNSDomain(domain string) bool {
	if domain == "" {
		return false
	}
	if strings.HasSuffix(domain, ".") {
		domain = domain[:len(domain)-1]
	}
	if domain == "" || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// ParsePushReplyLog parses an OpenVPN management/log PUSH_REPLY line such as:
// "PUSH: Received control message: 'PUSH_REPLY,route 10.20.0.0 255.255.255.0,dhcp-option DNS 10.99.0.53,dhcp-option DOMAIN corp.internal,redirect-gateway def1 bypass-dhcp,...'"
func ParsePushReplyLog(msg string) (PushedConfig, bool) {
	idx := strings.Index(msg, "PUSH_REPLY,")
	if idx < 0 {
		return PushedConfig{}, false
	}
	body := msg[idx+len("PUSH_REPLY,"):]
	if endQuote := strings.IndexByte(body, '\''); endQuote >= 0 {
		body = body[:endQuote]
	}

	var cfg PushedConfig
	for _, rawOpt := range strings.Split(body, ",") {
		opt := strings.TrimSpace(rawOpt)
		if opt == "" {
			continue
		}
		fields := strings.Fields(opt)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "redirect-gateway":
			cfg.RedirectGateway = true

		case "route":
			if len(fields) >= 2 && len(cfg.Routes) < 128 {
				ip, err := netip.ParseAddr(fields[1])
				if err != nil || !ip.Is4() {
					continue
				}
				bits := 32
				if len(fields) >= 3 {
					maskAddr, merr := netip.ParseAddr(fields[2])
					if merr != nil {
						continue
					}
					b, ok := netmaskToPrefixBits(maskAddr)
					if !ok {
						continue
					}
					bits = b
				}
				pfx := netip.PrefixFrom(ip, bits).Masked()
				cfg.Routes = appendUniqueString(cfg.Routes, pfx.String())
			}

		case "route-ipv6":
			if len(fields) >= 2 && len(cfg.Routes) < 128 {
				if pfx, err := netip.ParsePrefix(fields[1]); err == nil && pfx.Addr().Is6() {
					cfg.Routes = appendUniqueString(cfg.Routes, pfx.Masked().String())
				} else if ip, err := netip.ParseAddr(fields[1]); err == nil && ip.Is6() {
					cfg.Routes = appendUniqueString(cfg.Routes, netip.PrefixFrom(ip, 128).String())
				}
			}

		case "dhcp-option":
			if len(fields) < 3 {
				continue
			}
			switch strings.ToUpper(fields[1]) {
			case "DNS", "DNS6":
				if len(cfg.DNS) < 32 {
					if ip, err := netip.ParseAddr(fields[2]); err == nil && ip.IsValid() {
						cfg.DNS = appendUniqueString(cfg.DNS, ip.Unmap().String())
					}
				}
			case "DOMAIN", "DOMAIN-SEARCH":
				dom := strings.Trim(strings.TrimSpace(fields[2]), ".")
				if isValidDNSDomain(dom) && cfg.DNSDomain == "" {
					cfg.DNSDomain = dom
				}
			}

		case "dns":
			// OpenVPN 2.7 modern --dns push format:
			// "dns server <n> address <ip>" / "dns search-domains <domain>"
			if len(fields) >= 5 && strings.EqualFold(fields[1], "server") && strings.EqualFold(fields[3], "address") {
				for _, tok := range fields[4:] {
					if len(cfg.DNS) >= 32 {
						break
					}
					host := tok
					if strings.HasPrefix(tok, "[") {
						if closeIdx := strings.IndexByte(tok, ']'); closeIdx > 1 {
							host = tok[1:closeIdx]
						}
					} else if colon := strings.LastIndexByte(tok, ':'); colon > 0 && strings.Count(tok, ":") == 1 {
						host = tok[:colon]
					}
					if ip, err := netip.ParseAddr(host); err == nil && ip.IsValid() {
						cfg.DNS = appendUniqueString(cfg.DNS, ip.Unmap().String())
					}
				}
			} else if len(fields) >= 3 && strings.EqualFold(fields[1], "search-domains") {
				for _, rawDom := range fields[2:] {
					dom := strings.Trim(strings.TrimSpace(rawDom), ".")
					if isValidDNSDomain(dom) && cfg.DNSDomain == "" {
						cfg.DNSDomain = dom
						break
					}
				}
			}
		}
	}
	return cfg, true
}

func sanitizeDarwinDNSSlug(slug string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(slug)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

// DarwinDNSServiceKey returns the macOS DynamicStore DNS service key for a tunnel session.
func DarwinDNSServiceKey(slug string) string {
	return "State:/Network/Service/EnterpriseVPN-" + sanitizeDarwinDNSSlug(slug) + "/DNS"
}

// BuildDarwinScutilSetDNSCommands builds the stdin command stream for `/usr/sbin/scutil`
// to register pushed VPN DNS resolvers in macOS mDNSResponder without writing the invalid
// string-typed SupplementalMatchOrders key.
func BuildDarwinScutilSetDNSCommands(slug string, cfg PushedConfig) (string, bool) {
	var validDNS []string
	for _, raw := range cfg.DNS {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err == nil && ip.IsValid() {
			validDNS = appendUniqueString(validDNS, ip.Unmap().String())
		}
	}
	if len(validDNS) == 0 {
		return "", false
	}

	domain := strings.Trim(strings.TrimSpace(cfg.DNSDomain), ".")
	if !isValidDNSDomain(domain) {
		domain = ""
	}

	var lines []string
	lines = append(lines, "d.init")
	lines = append(lines, "d.add ServerAddresses * "+strings.Join(validDNS, " "))
	if domain != "" {
		lines = append(lines, "d.add DomainName "+domain)
		lines = append(lines, "d.add SearchDomains * "+domain)
	}

	var matchDomains []string
	if cfg.RedirectGateway || domain == "" {
		matchDomains = append(matchDomains, `""`)
	}
	if domain != "" {
		matchDomains = append(matchDomains, domain)
	}
	lines = append(lines, "d.add SupplementalMatchDomains * "+strings.Join(matchDomains, " "))
	lines = append(lines, "set "+DarwinDNSServiceKey(slug))
	lines = append(lines, "quit")
	return strings.Join(lines, "\n") + "\n", true
}

// BuildDarwinScutilRemoveDNSCommands builds the `/usr/sbin/scutil` stdin stream to remove a tunnel DNS key.
func BuildDarwinScutilRemoveDNSCommands(slug string) string {
	return fmt.Sprintf("remove %s\nquit\n", DarwinDNSServiceKey(slug))
}

// ParseDarwinScutilStaleDNSKeys extracts all State:/Network/Service/EnterpriseVPN-*/DNS keys
// from `scutil <<< "list State:/Network/Service/EnterpriseVPN-.*"` output.
func ParseDarwinScutilStaleDNSKeys(listOutput string) []string {
	var keys []string
	for _, raw := range strings.Split(strings.ReplaceAll(listOutput, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[eq+1:])
		if strings.HasPrefix(key, "State:/Network/Service/EnterpriseVPN-") && strings.HasSuffix(key, "/DNS") {
			keys = appendUniqueString(keys, key)
		}
	}
	return keys
}

// RenderDarwinClientLaunchdPlistWithAutoStart builds the macOS LaunchDaemon plist with an explicit
// RunAtLoad boolean so upgrades preserve a previously configured autostart setting.
// Per launchd.plist(5), KeepAlive.SuccessfulExit implies RunAtLoad=true on boot; therefore
// KeepAlive is omitted whenever runAtLoad is false so disabled services never auto-start on reboot.
func RenderDarwinClientLaunchdPlistWithAutoStart(label, exePath string, runAtLoad bool) (string, error) {
	label = strings.TrimSpace(label)
	exePath = strings.TrimSpace(exePath)
	if label == "" || strings.ContainsAny(label, "\r\n\x00") {
		return "", fmt.Errorf("无效的 macOS launchd 服务标签: %q", label)
	}
	if exePath == "" || strings.ContainsAny(exePath, "\r\n\x00") {
		return "", fmt.Errorf("无效的 macOS 客户端托管二进制路径: %q", exePath)
	}
	escapeXML := func(s string) (string, error) {
		var buf bytes.Buffer
		if err := xml.EscapeText(&buf, []byte(s)); err != nil {
			return "", err
		}
		return buf.String(), nil
	}
	escLabel, err := escapeXML(label)
	if err != nil {
		return "", err
	}
	escExe, err := escapeXML(exePath)
	if err != nil {
		return "", err
	}
	runAtLoadTag := "<false/>"
	if runAtLoad {
		runAtLoadTag = "<true/>"
	}
	lines := []string{
		`<?xml version="1.0" encoding="UTF-8"?>`,
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`,
		`<plist version="1.0">`,
		`<dict>`,
		"\t<key>Label</key>",
		"\t<string>" + escLabel + "</string>",
		"\t<key>ProgramArguments</key>",
		"\t<array>",
		"\t\t<string>" + escExe + "</string>",
		"\t\t<string>service</string>",
		"\t\t<string>run</string>",
		"\t</array>",
		"\t<key>RunAtLoad</key>",
		"\t" + runAtLoadTag,
	}
	if runAtLoad {
		lines = append(lines,
			"\t<key>KeepAlive</key>",
			"\t<dict>",
			"\t\t<key>SuccessfulExit</key>",
			"\t\t<false/>",
			"\t</dict>",
		)
	}
	lines = append(lines,
		"\t<key>ThrottleInterval</key>",
		"\t<integer>5</integer>",
		"\t<key>ProcessType</key>",
		"\t<string>Background</string>",
		"\t<key>StandardOutPath</key>",
		"\t<string>/dev/null</string>",
		"\t<key>StandardErrorPath</key>",
		"\t<string>/dev/null</string>",
		`</dict>`,
		`</plist>`,
		"",
	)
	return strings.Join(lines, "\n"), nil
}

// ParseDarwinLaunchdRunAtLoad extracts whether a macOS launchd XML plist will auto-start at boot.
// Per launchd.plist(5), presence of <key>SuccessfulExit</key> inside KeepAlive implies RunAtLoad=true.
func ParseDarwinLaunchdRunAtLoad(plistText string) (bool, bool) {
	dec := xml.NewDecoder(strings.NewReader(plistText))
	dictDepth := 0
	sawRootDict := false
	awaitRunAtLoad := false
	runAtLoadVal := false
	hasSuccessfulExit := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF && sawRootDict {
				if hasSuccessfulExit {
					return true, true
				}
				return runAtLoadVal, true
			}
			return false, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				dictDepth++
				if dictDepth == 1 {
					sawRootDict = true
				}
				awaitRunAtLoad = false
			case "key":
				var key string
				if derr := dec.DecodeElement(&key, &t); derr != nil {
					return false, false
				}
				k := strings.TrimSpace(key)
				if dictDepth == 1 {
					awaitRunAtLoad = k == "RunAtLoad"
				} else if k == "SuccessfulExit" {
					hasSuccessfulExit = true
				}
			case "true":
				if dictDepth == 1 && awaitRunAtLoad {
					runAtLoadVal = true
				}
				awaitRunAtLoad = false
			case "false":
				if dictDepth == 1 && awaitRunAtLoad {
					runAtLoadVal = false
				}
				awaitRunAtLoad = false
			default:
				if dictDepth == 1 {
					awaitRunAtLoad = false
				}
			}
		case xml.EndElement:
			if t.Name.Local == "dict" && dictDepth > 0 {
				dictDepth--
			}
		}
	}
}

type darwinTCPSocketRecord struct {
	PID        int
	LocalHost  string
	LocalPort  int
	RemoteHost string
	RemotePort int
	State      string
}

func parseHostPortColon(s string) (string, int, bool) {
	s = strings.TrimSpace(s)
	colon := strings.LastIndexByte(s, ':')
	if colon <= 0 || colon >= len(s)-1 {
		return "", 0, false
	}
	host := strings.Trim(s[:colon], "[]")
	p, err := strconv.Atoi(s[colon+1:])
	if err != nil || p < 1 || p > 65535 {
		return "", 0, false
	}
	return host, p, true
}

// ParseDarwinLsofTCPSockets parses `/usr/sbin/lsof -nP -a -F pTn -iTCP:<port>` output.
func ParseDarwinLsofTCPSockets(output string) []darwinTCPSocketRecord {
	var records []darwinTCPSocketRecord
	curPID := 0
	var cur *darwinTCPSocketRecord
	flush := func() {
		if cur != nil && cur.PID > 0 && cur.LocalPort > 0 {
			records = append(records, *cur)
		}
		cur = nil
	}
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			flush()
			if pid, err := strconv.Atoi(line[1:]); err == nil && pid > 0 {
				curPID = pid
			} else {
				curPID = 0
			}
		case 'f':
			flush()
			if curPID > 0 {
				cur = &darwinTCPSocketRecord{PID: curPID}
			}
		case 'n':
			if cur == nil && curPID > 0 {
				cur = &darwinTCPSocketRecord{PID: curPID}
			}
			if cur == nil {
				continue
			}
			spec := line[1:]
			if arrow := strings.Index(spec, "->"); arrow > 0 {
				lh, lp, ok1 := parseHostPortColon(spec[:arrow])
				rh, rp, ok2 := parseHostPortColon(spec[arrow+2:])
				if ok1 && ok2 {
					cur.LocalHost, cur.LocalPort = lh, lp
					cur.RemoteHost, cur.RemotePort = rh, rp
				}
			} else if lh, lp, ok := parseHostPortColon(spec); ok {
				cur.LocalHost, cur.LocalPort = lh, lp
			}
		case 'T':
			if cur != nil && strings.HasPrefix(line, "TST=") {
				cur.State = strings.ToUpper(strings.TrimPrefix(line, "TST="))
			}
		}
	}
	flush()
	return records
}

func parseDarwinNetstatDotAddrPort(tok string) (string, int, bool) {
	dot := strings.LastIndexByte(tok, '.')
	if dot <= 0 || dot >= len(tok)-1 {
		return "", 0, false
	}
	p, err := strconv.Atoi(tok[dot+1:])
	if err != nil || p < 1 || p > 65535 {
		return "", 0, false
	}
	return tok[:dot], p, true
}

// ParseDarwinNetstatTCPSockets parses `/usr/sbin/netstat -anv -p tcp` lines for loopback TCP entries.
func ParseDarwinNetstatTCPSockets(output string) []darwinTCPSocketRecord {
	var records []darwinTCPSocketRecord
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 7 || !strings.HasPrefix(strings.ToLower(fields[0]), "tcp") {
			continue
		}
		state := strings.ToUpper(fields[5])
		if state != "LISTEN" && state != "ESTABLISHED" {
			continue
		}
		lh, lp, ok := parseDarwinNetstatDotAddrPort(fields[3])
		if !ok {
			continue
		}
		var rh string
		var rp int
		if state == "ESTABLISHED" {
			rh, rp, _ = parseDarwinNetstatDotAddrPort(fields[4])
		}
		pid := 0
		for i := 6; i < len(fields); i++ {
			tok := fields[i]
			if strings.Count(tok, ":") == 1 && !strings.ContainsAny(tok, "/[]") {
				c := strings.LastIndexByte(tok, ':')
				if v, err := strconv.Atoi(tok[c+1:]); err == nil && v > 0 {
					pid = v
					break
				}
			}
		}
		records = append(records, darwinTCPSocketRecord{
			PID:        pid,
			LocalHost:  lh,
			LocalPort:  lp,
			RemoteHost: rh,
			RemotePort: rp,
			State:      state,
		})
	}
	return records
}

var darwinIPv4LoopbackAddr = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// isDarwinLoopbackHost matches ONLY exact IPv4 127.0.0.1 (including IPv4-mapped ::ffff:127.0.0.1),
// explicitly excluding ::1, localhost, and 127.0.0.2+ so unrelated local listeners cannot trigger
// false-positive errMgmtPortHijacked errors on 127.0.0.1 management sockets.
func isDarwinLoopbackHost(h string) bool {
	trimmed := strings.Trim(strings.TrimSpace(h), "[]")
	if trimmed == "" {
		return false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return false
	}
	return addr.Unmap() == darwinIPv4LoopbackAddr
}

func isDarwinWildcardHost(h string) bool {
	trimmed := strings.Trim(strings.TrimSpace(h), "[]")
	if trimmed == "*" {
		return true
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return false
	}
	return addr.Unmap().IsUnspecified()
}

func evaluateDarwinMgmtListener(records []darwinTCPSocketRecord, port int, expectedPID int) error {
	var foundExpected bool
	var hasForeignWildcard bool
	for _, r := range records {
		if r.State != "LISTEN" || r.LocalPort != port {
			continue
		}
		if isDarwinLoopbackHost(r.LocalHost) {
			if r.PID != expectedPID {
				return fmt.Errorf("%w (127.0.0.1:%d 监听进程 PID=%d != expected=%d)", errMgmtPortHijacked, port, r.PID, expectedPID)
			}
			foundExpected = true
		} else if isDarwinWildcardHost(r.LocalHost) && r.PID != expectedPID {
			hasForeignWildcard = true
		}
	}
	if foundExpected {
		return nil
	}
	if hasForeignWildcard {
		return fmt.Errorf("%w (0.0.0.0:%d 被其他进程监听，expected_pid=%d)", errMgmtPortHijacked, port, expectedPID)
	}
	return errMgmtPortNotListening
}

func evaluateDarwinMgmtPeer(records []darwinTCPSocketRecord, mgmtPort int, clientLocalPort int, expectedPID int) error {
	var foundPeer bool
	var foundListener bool
	var hasForeignWildcard bool
	for _, r := range records {
		if r.State == "ESTABLISHED" &&
			isDarwinLoopbackHost(r.LocalHost) && r.LocalPort == mgmtPort &&
			isDarwinLoopbackHost(r.RemoteHost) && r.RemotePort == clientLocalPort {
			if r.PID != expectedPID {
				return fmt.Errorf("%w (peer 127.0.0.1:%d PID=%d != expected=%d)", errMgmtPortHijacked, mgmtPort, r.PID, expectedPID)
			}
			foundPeer = true
		}
		if r.State == "LISTEN" && r.LocalPort == mgmtPort {
			if isDarwinLoopbackHost(r.LocalHost) {
				if r.PID != expectedPID {
					return fmt.Errorf("%w (listener 127.0.0.1:%d PID=%d != expected=%d)", errMgmtPortHijacked, mgmtPort, r.PID, expectedPID)
				}
				foundListener = true
			} else if isDarwinWildcardHost(r.LocalHost) && r.PID != expectedPID {
				hasForeignWildcard = true
			}
		}
	}
	if foundPeer {
		return nil
	}
	if hasForeignWildcard {
		return fmt.Errorf("%w (0.0.0.0:%d 被其他进程监听，expected_pid=%d)", errMgmtPortHijacked, mgmtPort, expectedPID)
	}
	if foundListener {
		return fmt.Errorf("%w (已检测到 PID=%d 监听 127.0.0.1:%d，但 ESTABLISHED 套接字尚未归属确认)", errMgmtPeerNotFound, expectedPID, mgmtPort)
	}
	return fmt.Errorf("%w (未找到目标进程 PID=%d 在 127.0.0.1:%d 的管理通道连接)", errMgmtPeerNotFound, expectedPID, mgmtPort)
}

func evaluateDarwinMgmtClientPeer(records []darwinTCPSocketRecord, listenPort int, peerPort int, expectedPID int) error {
	for _, r := range records {
		if r.State != "ESTABLISHED" {
			continue
		}
		if isDarwinLoopbackHost(r.LocalHost) && r.LocalPort == peerPort &&
			isDarwinLoopbackHost(r.RemoteHost) && r.RemotePort == listenPort {
			if r.PID != expectedPID {
				return fmt.Errorf("%w (mgmt-client peer 127.0.0.1:%d->:%d PID=%d != expected=%d)", errMgmtPortHijacked, peerPort, listenPort, r.PID, expectedPID)
			}
			return nil
		}
	}
	return fmt.Errorf("%w (未找到目标进程 PID=%d 连接到 127.0.0.1:%d 的反向管理通道)", errMgmtPeerNotFound, expectedPID, listenPort)
}

func quoteDarwinPOSIXArg(arg string) string {
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

func quoteDarwinAppleScriptString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\r', '\n', 0:
			continue
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// BuildDarwinClientElevateScript builds an injection-safe AppleScript administrator prompt command.
// Optional envPairs (such as "SUDO_UID=501", "SUDO_GID=20") are injected via `/usr/bin/env`
// so intentional GUI/CLI elevation cleanly carries the invoking desktop user's identity.
func BuildDarwinClientElevateScript(exePath string, args []string, envPairs ...string) (string, error) {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" || strings.ContainsAny(exePath, "\r\n\x00") {
		return "", fmt.Errorf("提权目标程序路径无效")
	}
	var validEnv []string
	for _, kv := range envPairs {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		if strings.ContainsAny(kv, "\r\n\x00") {
			return "", fmt.Errorf("提权环境变量包含非法控制字符")
		}
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return "", fmt.Errorf("提权环境变量格式无效: %q", kv)
		}
		key := kv[:eq]
		for i, r := range key {
			ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (i > 0 && r >= '0' && r <= '9')
			if !ok {
				return "", fmt.Errorf("提权环境变量名无效: %q", key)
			}
		}
		validEnv = append(validEnv, kv)
	}
	parts := make([]string, 0, len(validEnv)+len(args)+4)
	if len(validEnv) > 0 {
		parts = append(parts, "/usr/bin/env")
		for _, kv := range validEnv {
			parts = append(parts, quoteDarwinPOSIXArg(kv))
		}
		if strings.ContainsRune(exePath, '=') {
			parts = append(parts, "/bin/sh", "-c", quoteDarwinPOSIXArg(`exec "$0" "$@"`))
		}
	}
	parts = append(parts, quoteDarwinPOSIXArg(exePath))
	for _, a := range args {
		if strings.ContainsAny(a, "\r\n\x00") {
			return "", fmt.Errorf("提权参数包含非法控制字符")
		}
		parts = append(parts, quoteDarwinPOSIXArg(a))
	}
	shellCmd := strings.Join(parts, " ") + " >/dev/null 2>&1 </dev/null &"
	return "do shell script " + quoteDarwinAppleScriptString(shellCmd) + " with administrator privileges", nil
}
