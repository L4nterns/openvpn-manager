package domain

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"ovpn-manager/internal/version"
)

const (
	dateLayout           = "2006-01-02"
	maxUsernameBytes     = 64
	maxProfileNameRunes  = 48
	maxPushRoutes        = 32
	maxDNSServers        = 4
	maxIRoutesPerAccount = 16
	maxClientsUpperCap   = 4096
)

var openvpnReservedNames = map[string]struct{}{
	"default": {},
	"undef":   {},
	"server":  {},
	"ca":      {},
	"client":  {},
	"all":     {},
}

var windowsReservedStems = map[string]struct{}{
	"con":  {},
	"prn":  {},
	"aux":  {},
	"nul":  {},
	"com1": {},
	"com2": {},
	"com3": {},
	"com4": {},
	"com5": {},
	"com6": {},
	"com7": {},
	"com8": {},
	"com9": {},
	"lpt1": {},
	"lpt2": {},
	"lpt3": {},
	"lpt4": {},
	"lpt5": {},
	"lpt6": {},
	"lpt7": {},
	"lpt8": {},
	"lpt9": {},
}

var rfc1918Networks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

type forbiddenBlock struct {
	prefix netip.Prefix
	desc   string
}

var forbiddenUnicastIPv4Blocks = []forbiddenBlock{
	{netip.MustParsePrefix("0.0.0.0/8"), "未指定/保留本网段（0.0.0.0/8）"},
	{netip.MustParsePrefix("127.0.0.0/8"), "本机回环网段（127.0.0.0/8）"},
	{netip.MustParsePrefix("169.254.0.0/16"), "链路本地网段（169.254.0.0/16）"},
	{netip.MustParsePrefix("224.0.0.0/4"), "组播地址段（224.0.0.0/4）"},
	{netip.MustParsePrefix("240.0.0.0/4"), "保留或广播地址段（240.0.0.0/4）"},
}

func ipv4ToUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func prefixToNetmask(bits int) netip.Addr {
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	return uint32ToIPv4(mask)
}

func netmaskToBits(mask netip.Addr) (int, bool) {
	if !mask.Is4() {
		return 0, false
	}
	m := ipv4ToUint32(mask)
	// Valid IPv4 netmasks have contiguous 1-bits followed by 0-bits.
	inv := ^m
	if inv&(inv+1) != 0 {
		return 0, false
	}
	bits := 0
	for m != 0 {
		bits++
		m <<= 1
	}
	return bits, true
}

func prefixContainedIn(child, parent netip.Prefix) bool {
	if !child.Addr().Is4() || !parent.Addr().Is4() {
		return false
	}
	return child.Bits() >= parent.Bits() && parent.Contains(child.Addr())
}

func prefixesOverlap(a, b netip.Prefix) bool {
	return a.Overlaps(b)
}

func isWithinRFC1918(pfx netip.Prefix) bool {
	for _, priv := range rfc1918Networks {
		if prefixContainedIn(pfx, priv) {
			return true
		}
	}
	return false
}

func hasControlSpaceOrQuote(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
		if unicode.IsSpace(r) || r == '"' || r == '\'' || r == '\\' {
			return true
		}
	}
	return false
}

func isValidDNSLabel(label string) bool {
	if len(label) < 1 || len(label) > 63 {
		return false
	}
	isAlphaNum := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
	}
	if !isAlphaNum(label[0]) || !isAlphaNum(label[len(label)-1]) {
		return false
	}
	for i := 1; i < len(label)-1; i++ {
		c := label[i]
		if !isAlphaNum(c) && c != '-' {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func ValidateUsername(username string) error {
	if len(username) < 1 || len(username) > maxUsernameBytes {
		return newValidationError("username", "用户名长度须在 1–64 位之间。")
	}
	c0 := username[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return newValidationError("username", "用户名仅允许小写字母、数字及 ._-，须以小写字母或数字开头，且不含空格。")
	}
	if username[len(username)-1] == '.' {
		return newValidationError("username", "用户名不能以点号（.）结尾。")
	}
	for i := 1; i < len(username); i++ {
		c := username[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return newValidationError("username", "用户名仅允许小写字母、数字及 ._-，须以小写字母或数字开头，且不含空格。")
		}
	}

	lower := strings.ToLower(username)
	if _, reserved := openvpnReservedNames[lower]; reserved {
		return newValidationError("username", fmt.Sprintf("用户名 %s 为 OpenVPN 协议保留词，请更换其他名称。", username))
	}
	stem := lower
	if dot := strings.IndexByte(lower, '.'); dot >= 0 {
		stem = lower[:dot]
	}
	if _, reserved := windowsReservedStems[stem]; reserved {
		return newValidationError("username", fmt.Sprintf("用户名 %s 与 Windows 系统保留设备名冲突，请更换其他名称。", username))
	}
	return nil
}

func isProfileHeadRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || (r >= 0x4e00 && r <= 0x9fff)
}

func ValidateProfileName(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", newValidationError("profile_name", "请填写客户端配置名称。")
	}
	runes := []rune(cleaned)
	if len(runes) > maxProfileNameRunes {
		return "", newValidationError("profile_name", "配置名称长度不能超过 48 位。")
	}
	if !isProfileHeadRune(runes[0]) {
		return "", newValidationError("profile_name", "配置名称仅允许中文、字母、数字及 ._-，须以中文、字母或数字开头。")
	}
	if runes[len(runes)-1] == '.' {
		return "", newValidationError("profile_name", "配置名称不能以点号（.）结尾。")
	}
	for _, r := range runes[1:] {
		if !isProfileHeadRune(r) && r != '.' && r != '_' && r != '-' {
			return "", newValidationError("profile_name", "配置名称仅允许中文、字母、数字及 ._-，须以中文、字母或数字开头。")
		}
	}

	lower := strings.ToLower(cleaned)
	if lower == "server" {
		return "", newValidationError("profile_name", "配置名称不能为 server。")
	}
	stem := lower
	if dot := strings.IndexByte(lower, '.'); dot >= 0 {
		stem = lower[:dot]
	}
	if _, reserved := windowsReservedStems[stem]; reserved {
		return "", newValidationError("profile_name", fmt.Sprintf("配置名称 %s 与 Windows 系统保留设备名冲突。", cleaned))
	}
	return cleaned, nil
}

func validatePublicIPAddr(addr netip.Addr) (string, error) {
	check := addr.Unmap()
	if check.IsUnspecified() {
		return "", newValidationError("public_host", "客户端连接地址不能使用未指定地址（0.0.0.0 或 ::）。")
	}
	if check.IsLoopback() {
		return "", newValidationError("public_host", "客户端连接地址不能使用本机回环地址。")
	}
	if check.IsMulticast() {
		return "", newValidationError("public_host", "客户端连接地址不能使用组播地址。")
	}
	if check.IsLinkLocalUnicast() || check.IsLinkLocalMulticast() {
		return "", newValidationError("public_host", "客户端连接地址不能使用链路本地地址。")
	}
	if check.Is4() && check == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return "", newValidationError("public_host", "客户端连接地址不能使用受限广播地址。")
	}
	return addr.String(), nil
}

func ValidatePublicHost(host string) (string, error) {
	if host == "" {
		return "", newValidationError("public_host", "请填写客户端连接地址（公网 IP 或域名）。")
	}
	if hasControlSpaceOrQuote(host) {
		return "", newValidationError("public_host", "客户端连接地址不能包含空格、引号或控制字符。")
	}
	if strings.ContainsRune(host, '%') {
		return "", newValidationError("public_host", "IPv6 连接地址不支持附加网卡作用域（%zone）。")
	}

	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		inner := host[1 : len(host)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() {
			return "", newValidationError("public_host", "方括号内的 IPv6 地址格式无效。")
		}
		return validatePublicIPAddr(addr)
	}

	if strings.ContainsRune(host, ':') {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return "", newValidationError("public_host", "客户端连接地址格式无效（请填写不带端口的 IPv4、IPv6 或域名）。")
		}
		return validatePublicIPAddr(addr)
	}

	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
		return validatePublicIPAddr(addr)
	}

	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", newValidationError("public_host", "域名格式无效，请检查长度与点号位置。")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return "", newValidationError("public_host", "域名仅允许字母、数字与连字符（RFC 1123），且各段首尾须为字母或数字。")
		}
	}
	if isAllDigits(labels[len(labels)-1]) {
		return "", newValidationError("public_host", "域名顶级域不能为纯数字。")
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return "", newValidationError("public_host", "客户端连接地址不能使用本机回环域名 localhost。")
	}
	return lower, nil
}

func ValidateBindIP(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", nil
	}
	if hasControlSpaceOrQuote(cleaned) {
		return "", newValidationError("bind_ip", "绑定监听 IP 不能包含空白、引号或控制字符。")
	}
	if strings.ContainsRune(cleaned, '%') {
		return "", newValidationError("bind_ip", "绑定监听 IP 不支持附加网卡作用域（%zone）。")
	}
	if strings.HasPrefix(cleaned, "[") && strings.HasSuffix(cleaned, "]") {
		cleaned = cleaned[1 : len(cleaned)-1]
	}
	addr, err := netip.ParseAddr(cleaned)
	if err != nil {
		return "", newValidationError("bind_ip", "绑定监听 IP 格式无效（请填写合法 IPv4 或 IPv6 地址，留空监听全部网卡）。")
	}
	check := addr.Unmap()
	if check.IsUnspecified() {
		return "", newValidationError("bind_ip", "无需填写 0.0.0.0 或 ::，留空即监听全部网卡。")
	}
	if check.IsMulticast() {
		return "", newValidationError("bind_ip", "绑定监听 IP 不能使用组播地址。")
	}
	if check.Is4() && check == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return "", newValidationError("bind_ip", "绑定监听 IP 不能使用受限广播地址（255.255.255.255）。")
	}
	return addr.String(), nil
}

func validateExpiresAtExact(s string) error {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return newValidationError("expires_at", "到期日必须严格为 YYYY-MM-DD 格式（如 2026-12-31）。")
	}
	for i := 0; i < 10; i++ {
		if i == 4 || i == 7 {
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return newValidationError("expires_at", "到期日必须严格为 YYYY-MM-DD 格式（如 2026-12-31）。")
		}
	}
	t, err := time.Parse(dateLayout, s)
	if err != nil || t.Year() < 1 || t.Format(dateLayout) != s {
		return newValidationError("expires_at", fmt.Sprintf("到期日不是合法日历日期：%s", s))
	}
	return nil
}

func ValidateExpiresAt(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", nil
	}
	if err := validateExpiresAtExact(cleaned); err != nil {
		return "", err
	}
	return cleaned, nil
}

func ParseRFC1918Subnet(raw string) (netip.Prefix, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return netip.Prefix{}, newValidationError("vpn_network", "请填写虚拟网段（如 10.8.0.0/24 或 10.8.0.0/22）。")
	}
	if !strings.ContainsRune(cleaned, '/') {
		cleaned += "/24"
	}
	pfx, err := netip.ParsePrefix(cleaned)
	if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
		return netip.Prefix{}, newValidationError("vpn_network", "虚拟网段必须是主机位归零的合法 IPv4 网络地址（如 10.8.0.0/24）。")
	}
	if pfx.Bits() < 16 || pfx.Bits() > 24 {
		return netip.Prefix{}, newValidationError("vpn_network", "虚拟网段掩码长度必须在 /16 到 /24 之间。")
	}
	if !isWithinRFC1918(pfx) {
		return netip.Prefix{}, newValidationError("vpn_network", "虚拟网段必须属于 RFC 1918 私有地址段（10.0.0.0/8、172.16.0.0/12 或 192.168.0.0/16）。")
	}
	return pfx, nil
}

func ComputePoolLayout(vpnNetwork string) (PoolLayout, error) {
	pfx, err := ParseRFC1918Subnet(vpnNetwork)
	if err != nil {
		return PoolLayout{}, err
	}
	total := uint32(1) << (32 - pfx.Bits())
	var staticEnd uint32
	if pfx.Bits() == 24 {
		staticEnd = version.StaticHostMaxSlash24
	} else {
		quarter := total/4 - 1
		if quarter < version.StaticHostMaxSlash24 {
			quarter = version.StaticHostMaxSlash24
		}
		if quarter > version.StaticHostMaxCap {
			quarter = version.StaticHostMaxCap
		}
		staticEnd = quarter
	}

	base := ipv4ToUint32(pfx.Addr())
	maxCap := int(total) - 3
	if maxCap > maxClientsUpperCap {
		maxCap = maxClientsUpperCap
	}
	return PoolLayout{
		Network:         pfx,
		Netmask:         prefixToNetmask(pfx.Bits()),
		Gateway:         uint32ToIPv4(base + 1),
		StaticMin:       uint32ToIPv4(base + version.StaticHostMin),
		StaticMax:       uint32ToIPv4(base + staticEnd),
		DynamicMin:      uint32ToIPv4(base + staticEnd + 1),
		DynamicMax:      uint32ToIPv4(base + total - 2),
		StaticEndOffset: staticEnd,
		TotalCapacity:   int(total) - 3,
		MaxClientsCap:   maxCap,
	}, nil
}

// ParseTokenList splits comma, semicolon, or whitespace separated input tokens.
func ParseTokenList(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
}

func flattenTokens(items []string) []string {
	var out []string
	for _, item := range items {
		out = append(out, ParseTokenList(item)...)
	}
	return out
}

func ValidatePushRoutes(raw []string, vpnNetwork string) ([]string, error) {
	vpnPfx, err := ParseRFC1918Subnet(vpnNetwork)
	if err != nil {
		return nil, err
	}
	tokens := flattenTokens(raw)
	result := make([]string, 0, len(tokens))
	seen := make(map[netip.Prefix]struct{}, len(tokens))

	for _, tok := range tokens {
		if !strings.ContainsRune(tok, '/') {
			return nil, newValidationError("push_routes", fmt.Sprintf("推送路由 %q 缺少掩码前缀。", tok))
		}
		pfx, err := netip.ParsePrefix(tok)
		if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
			return nil, newValidationError("push_routes", fmt.Sprintf("推送路由 %q 不是主机位归零的合法 IPv4 CIDR 网段。", tok))
		}
		if pfx.Bits() == 0 {
			return nil, newValidationError("push_routes", "推送路由禁止填写 0.0.0.0/0，请启用全局流量转发（redirect-gateway）。")
		}
		if pfx.Bits() < 8 || pfx.Bits() > 32 {
			return nil, newValidationError("push_routes", fmt.Sprintf("推送路由 %s 掩码长度必须在 /8 到 /32 之间。", pfx))
		}
		for _, fb := range forbiddenUnicastIPv4Blocks {
			if prefixesOverlap(pfx, fb.prefix) {
				return nil, newValidationError("push_routes", fmt.Sprintf("推送路由 %s 不能包含%s。", pfx, fb.desc))
			}
		}
		if prefixesOverlap(pfx, vpnPfx) {
			return nil, newValidationError("push_routes", fmt.Sprintf("推送路由 %s 不能与 VPN 虚拟网段 %s 重叠。", pfx, vpnPfx))
		}
		if _, dup := seen[pfx]; !dup {
			seen[pfx] = struct{}{}
			result = append(result, pfx.String())
		}
	}

	if len(result) > maxPushRoutes {
		return nil, newValidationError("push_routes", fmt.Sprintf("推送内网路由最多支持 %d 条。", maxPushRoutes))
	}
	return result, nil
}

func ValidateDNSServers(raw []string) ([]string, error) {
	tokens := flattenTokens(raw)
	result := make([]string, 0, len(tokens))
	seen := make(map[string]struct{}, len(tokens))

	for _, tok := range tokens {
		addr, err := netip.ParseAddr(tok)
		if err != nil || !addr.Is4() {
			return nil, newValidationError("dns_servers", fmt.Sprintf("推送 DNS 地址无效（须为合法单播 IPv4 地址）：%q", tok))
		}
		for _, fb := range forbiddenUnicastIPv4Blocks {
			if fb.prefix.Contains(addr) {
				return nil, newValidationError("dns_servers", fmt.Sprintf("推送 DNS 地址 %s 不能使用%s。", addr, fb.desc))
			}
		}
		norm := addr.String()
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			result = append(result, norm)
		}
	}

	if len(result) > maxDNSServers {
		return nil, newValidationError("dns_servers", fmt.Sprintf("推送 DNS 服务器最多支持 %d 个。", maxDNSServers))
	}
	return result, nil
}

func ValidateDNSDomain(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", nil
	}
	if hasControlSpaceOrQuote(cleaned) {
		return "", newValidationError("dns_domain", "内网搜索域不能包含空白、引号或控制字符。")
	}
	if len(cleaned) > 128 || strings.HasPrefix(cleaned, ".") || strings.HasSuffix(cleaned, ".") || strings.Contains(cleaned, "..") {
		return "", newValidationError("dns_domain", "内网搜索域须为不超过 128 字符的 RFC 1123 域名。")
	}
	if strings.ContainsRune(cleaned, ':') {
		return "", newValidationError("dns_domain", "内网搜索域不能填写 IPv6 地址。")
	}
	labels := strings.Split(cleaned, ".")
	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return "", newValidationError("dns_domain", "内网搜索域仅允许字母、数字与连字符（RFC 1123），且各段首尾须为字母或数字。")
		}
	}
	if isAllDigits(labels[len(labels)-1]) {
		return "", newValidationError("dns_domain", "内网搜索域顶级标签不能为纯数字。")
	}
	lower := strings.ToLower(cleaned)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return "", newValidationError("dns_domain", "内网搜索域不能使用保留回环域名 localhost。")
	}
	return lower, nil
}

func ValidateIRoutes(raw []string, username, vpnNetwork string, pushRoutes []string, existing []Account) ([]string, error) {
	vpnPfx, err := ParseRFC1918Subnet(vpnNetwork)
	if err != nil {
		return nil, err
	}
	tokens := flattenTokens(raw)
	if len(tokens) == 0 {
		return nil, nil
	}

	pushPfxs := make([]netip.Prefix, 0, len(pushRoutes))
	for _, pr := range pushRoutes {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(pr))
		if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
			return nil, newValidationError("push_routes", fmt.Sprintf("推送路由 %q 格式无效。", pr))
		}
		pushPfxs = append(pushPfxs, pfx)
	}

	unameLower := strings.ToLower(strings.TrimSpace(username))
	parsed := make([]netip.Prefix, 0, len(tokens))
	seen := make(map[netip.Prefix]struct{}, len(tokens))

	for _, tok := range tokens {
		if !strings.ContainsRune(tok, '/') {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %q 缺少掩码前缀。", tok))
		}
		pfx, err := netip.ParsePrefix(tok)
		if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %q 必须是主机位归零的合法 IPv4 网段。", tok))
		}
		if pfx.Bits() < 8 || pfx.Bits() > 30 {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %s 掩码长度必须在 /8 到 /30 之间。", pfx))
		}
		if !isWithinRFC1918(pfx) {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %s 必须属于 RFC 1918 私有地址段。", pfx))
		}
		if prefixesOverlap(pfx, vpnPfx) {
			return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %s 不能与 VPN 虚拟网段 %s 重叠。", pfx, vpnPfx))
		}
		for _, pp := range pushPfxs {
			if prefixesOverlap(pfx, pp) {
				return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %s 与推送内网路由 %s 重叠。", pfx, pp))
			}
		}
		if _, dup := seen[pfx]; dup {
			continue
		}
		if len(parsed) >= maxIRoutesPerAccount {
			return nil, newValidationError("iroutes", fmt.Sprintf("单个账号最多支持配置 %d 条节点子网 iroute。", maxIRoutesPerAccount))
		}
		for _, prev := range parsed {
			if prefixesOverlap(pfx, prev) {
				return nil, newValidationError("iroutes", fmt.Sprintf("同一账号的节点子网 iroute 存在重叠（%s 与 %s）。", prev, pfx))
			}
		}
		for _, acct := range existing {
			if strings.ToLower(acct.Username) == unameLower {
				continue
			}
			for _, otherRaw := range acct.IRoutes {
				otherPfx, err := netip.ParsePrefix(otherRaw)
				if err != nil || !otherPfx.IsValid() || !otherPfx.Addr().Is4() {
					continue
				}
				if prefixesOverlap(pfx, otherPfx) {
					return nil, newValidationError("iroutes", fmt.Sprintf("节点子网 iroute %s 与账号 %s 的 %s 重叠。", pfx, acct.Username, otherPfx))
				}
			}
		}
		seen[pfx] = struct{}{}
		parsed = append(parsed, pfx)
	}

	out := make([]string, len(parsed))
	for i, pfx := range parsed {
		out[i] = pfx.String()
	}
	return out, nil
}

func ValidateServerNetworkConfig(cfg ServerNetworkConfig) (ServerNetworkConfig, error) {
	if cfg.Port < 1 || cfg.Port > 65535 {
		return ServerNetworkConfig{}, newValidationError("port", "监听端口必须在 1–65535 之间。")
	}
	if cfg.Port == version.MgmtPort {
		return ServerNetworkConfig{}, newValidationError("port", fmt.Sprintf("监听端口不能占用本地管理接口保留端口 %d。", version.MgmtPort))
	}

	protoClean := Proto(strings.ToLower(strings.TrimSpace(string(cfg.Proto))))
	if protoClean != ProtoUDP && protoClean != ProtoTCP {
		return ServerNetworkConfig{}, newValidationError("proto", "传输协议只能是 udp 或 tcp。")
	}

	layout, err := ComputePoolLayout(cfg.VPNNetwork)
	if err != nil {
		return ServerNetworkConfig{}, err
	}

	bindIP, err := ValidateBindIP(cfg.BindIP)
	if err != nil {
		return ServerNetworkConfig{}, err
	}
	pushRoutes, err := ValidatePushRoutes(cfg.PushRoutes, layout.Network.String())
	if err != nil {
		return ServerNetworkConfig{}, err
	}
	dnsServers, err := ValidateDNSServers(cfg.DNSServers)
	if err != nil {
		return ServerNetworkConfig{}, err
	}
	dnsDomain, err := ValidateDNSDomain(cfg.DNSDomain)
	if err != nil {
		return ServerNetworkConfig{}, err
	}

	mssfix := cfg.MSSFix
	if protoClean == ProtoTCP {
		mssfix = 0
	} else if mssfix != 0 && (mssfix < 1200 || mssfix > 1472) {
		return ServerNetworkConfig{}, newValidationError("mssfix", "UDP 分片钳制 mssfix 必须为 0（关闭）或介于 1200–1472 之间。")
	}

	if cfg.MaxClients < 1 || cfg.MaxClients > layout.MaxClientsCap {
		return ServerNetworkConfig{}, newValidationError("max_clients", fmt.Sprintf("最大并发连接数必须在 1–%d 之间。", layout.MaxClientsCap))
	}

	if cfg.AuthTokenHours < 1 || cfg.AuthTokenHours > 168 {
		return ServerNetworkConfig{}, newValidationError("auth_token_hours", "免重登令牌时长必须在 1–168 小时之间。")
	}

	if cfg.Verb < 1 || cfg.Verb > 4 {
		return ServerNetworkConfig{}, newValidationError("verb", "运行日志级别必须在 1–4 之间。")
	}

	return ServerNetworkConfig{
		Port:            cfg.Port,
		Proto:           protoClean,
		BindIP:          bindIP,
		VPNNetwork:      layout.Network.String(),
		PushRoutes:      pushRoutes,
		RedirectGateway: cfg.RedirectGateway,
		DNSServers:      dnsServers,
		DNSDomain:       dnsDomain,
		ClientToClient:  cfg.ClientToClient,
		DuplicateCN:     cfg.DuplicateCN,
		MSSFix:          mssfix,
		MaxClients:      cfg.MaxClients,
		AuthTokenHours:  cfg.AuthTokenHours,
		Verb:            cfg.Verb,
	}, nil
}

func ValidateFixedIP(ipRaw, username, vpnNetwork string, existing []Account) (string, error) {
	cleaned := strings.TrimSpace(ipRaw)
	if cleaned == "" {
		return "", nil
	}
	layout, err := ComputePoolLayout(vpnNetwork)
	if err != nil {
		return "", err
	}
	addr, err := netip.ParseAddr(cleaned)
	if err != nil || !addr.Is4() {
		return "", newValidationError("fixed_ip", "固定虚拟 IP 格式不正确。")
	}
	if !layout.Network.Contains(addr) {
		return "", newValidationError("fixed_ip", fmt.Sprintf("固定虚拟 IP 必须属于网段 %s。", layout.Network))
	}
	v := ipv4ToUint32(addr)
	base := ipv4ToUint32(layout.Network.Addr())
	broadcast := base + (uint32(1) << (32 - layout.Network.Bits())) - 1
	if v == base || v == broadcast {
		return "", newValidationError("fixed_ip", "不能使用网络地址或广播地址。")
	}
	if addr == layout.Gateway {
		return "", newValidationError("fixed_ip", fmt.Sprintf("不能占用服务端网关地址 %s。", layout.Gateway))
	}
	if v < ipv4ToUint32(layout.StaticMin) || v > ipv4ToUint32(layout.StaticMax) {
		return "", newValidationError("fixed_ip", fmt.Sprintf("固定虚拟 IP 必须位于静态保留区间 %s（%s 为动态分配池）。", layout.StaticRangeText(), layout.DynamicRangeText()))
	}

	unameLower := strings.ToLower(username)
	for _, acct := range existing {
		if strings.ToLower(acct.Username) == unameLower || acct.FixedIP == "" {
			continue
		}
		other, err := netip.ParseAddr(acct.FixedIP)
		if err != nil || !other.Is4() {
			continue
		}
		if other == addr {
			return "", newValidationError("fixed_ip", fmt.Sprintf("固定虚拟 IP %s 已分配给账号 %s。", addr, acct.Username))
		}
	}
	return addr.String(), nil
}

func inferOldSubnetForAccounts(accounts []Account) (netip.Prefix, bool) {
	var addrs []netip.Addr
	for _, acct := range accounts {
		if acct.FixedIP == "" {
			continue
		}
		addr, err := netip.ParseAddr(acct.FixedIP)
		if err != nil || !addr.Is4() {
			continue
		}
		inPriv := false
		for _, priv := range rfc1918Networks {
			if priv.Contains(addr) {
				inPriv = true
				break
			}
		}
		if inPriv {
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) == 0 {
		return netip.Prefix{}, false
	}

	first := addrs[0]
	for bits := 24; bits >= 16; bits-- {
		cand := netip.PrefixFrom(first, bits).Masked()
		if !isWithinRFC1918(cand) {
			continue
		}
		base := ipv4ToUint32(cand.Addr())
		allFit := true
		for _, a := range addrs {
			if !cand.Contains(a) || ipv4ToUint32(a)-base < version.StaticHostMin {
				allFit = false
				break
			}
		}
		if allFit {
			return cand, true
		}
	}
	return netip.Prefix{}, false
}

func ComputeSubnetConflicts(accounts []Account, targetSubnet, oldSubnet string) ([]SubnetConflict, error) {
	layout, err := ComputePoolLayout(targetSubnet)
	if err != nil {
		return nil, err
	}

	var resolvedOld netip.Prefix
	var hasOld bool
	if strings.TrimSpace(oldSubnet) != "" {
		resolvedOld, err = ParseRFC1918Subnet(oldSubnet)
		if err != nil {
			return nil, err
		}
		hasOld = true
	} else {
		resolvedOld, hasOld = inferOldSubnetForAccounts(accounts)
	}

	minStatic := ipv4ToUint32(layout.StaticMin)
	maxStatic := ipv4ToUint32(layout.StaticMax)
	targetBase := ipv4ToUint32(layout.Network.Addr())

	var conflicts []SubnetConflict
	for _, acct := range accounts {
		if acct.FixedIP == "" {
			continue
		}
		oldAddr, err := netip.ParseAddr(acct.FixedIP)
		if err != nil || !oldAddr.Is4() {
			conflicts = append(conflicts, SubnetConflict{
				Username: acct.Username,
				OldIP:    acct.FixedIP,
			})
			continue
		}
		oldVal := ipv4ToUint32(oldAddr)
		if oldVal >= minStatic && oldVal <= maxStatic {
			continue
		}

		var offset uint32
		if hasOld && resolvedOld.Contains(oldAddr) {
			offset = oldVal - ipv4ToUint32(resolvedOld.Addr())
		} else {
			fallback := netip.PrefixFrom(oldAddr, 24).Masked()
			offset = oldVal - ipv4ToUint32(fallback.Addr())
		}

		remapped := ""
		if offset >= version.StaticHostMin && offset <= layout.StaticEndOffset {
			remapped = uint32ToIPv4(targetBase + offset).String()
		}
		conflicts = append(conflicts, SubnetConflict{
			Username:   acct.Username,
			OldIP:      acct.FixedIP,
			RemappedIP: remapped,
		})
	}
	return conflicts, nil
}

func ApplySubnetMigration(accounts []Account, targetSubnet string, strategy SubnetChangeStrategy, oldSubnet string) ([]Account, error) {
	layout, err := ComputePoolLayout(targetSubnet)
	if err != nil {
		return nil, err
	}
	conflicts, err := ComputeSubnetConflicts(accounts, layout.Network.String(), oldSubnet)
	if err != nil {
		return nil, err
	}

	switch strategy {
	case SubnetStrategyAbort, SubnetStrategyRemapOffset, SubnetStrategyClear:
	default:
		return nil, newValidationError("vpn_network", fmt.Sprintf("未知的网段迁移策略：%s。", strategy))
	}

	cloned := make([]Account, len(accounts))
	for i, acct := range accounts {
		cp := acct
		if len(acct.IRoutes) > 0 {
			cp.IRoutes = append([]string(nil), acct.IRoutes...)
		}
		cloned[i] = cp
	}
	if len(conflicts) == 0 {
		return cloned, nil
	}

	if strategy == SubnetStrategyAbort {
		limit := len(conflicts)
		if limit > 10 {
			limit = 10
		}
		samples := make([]string, limit)
		for i := 0; i < limit; i++ {
			samples[i] = fmt.Sprintf("%s(%s)", conflicts[i].Username, conflicts[i].OldIP)
		}
		return nil, newValidationError("vpn_network", fmt.Sprintf("以下账号的固定虚拟 IP 与目标网段 %s 不兼容：%s。", layout.Network, strings.Join(samples, "、")))
	}

	conflictMap := make(map[string]SubnetConflict, len(conflicts))
	for _, c := range conflicts {
		conflictMap[c.Username] = c
	}

	for i := range cloned {
		c, ok := conflictMap[cloned[i].Username]
		if !ok {
			continue
		}
		switch strategy {
		case SubnetStrategyClear:
			cloned[i].FixedIP = ""
		case SubnetStrategyRemapOffset:
			if c.RemappedIP == "" {
				return nil, newValidationError("vpn_network", fmt.Sprintf("账号 %s 的原固定 IP（%s）相对偏移超出目标静态池 %s，无法自动平移。", cloned[i].Username, cloned[i].FixedIP, layout.StaticRangeText()))
			}
			cloned[i].FixedIP = c.RemappedIP
		default:
			return nil, newValidationError("vpn_network", fmt.Sprintf("未知的网段迁移策略：%s。", strategy))
		}
	}

	for _, acct := range cloned {
		if acct.FixedIP != "" {
			if _, err := ValidateFixedIP(acct.FixedIP, acct.Username, layout.Network.String(), cloned); err != nil {
				return nil, err
			}
		}
	}
	return cloned, nil
}

func FormatBytes(numBytes int64) string {
	if numBytes <= 0 {
		return "0 B"
	}
	if numBytes < 1024 {
		return fmt.Sprintf("%d B", numBytes)
	}
	scaled := float64(numBytes)
	units := []string{"KB", "MB", "GB", "TB"}
	for _, unit := range units {
		scaled /= 1024.0
		if scaled < 1024.0 || unit == "TB" {
			return fmt.Sprintf("%.1f %s", scaled, unit)
		}
	}
	return fmt.Sprintf("%d B", numBytes)
}

func normalizeFirewallProto(proto Proto) (lower, upper string) {
	if strings.EqualFold(strings.TrimSpace(string(proto)), "tcp") {
		return "tcp", "TCP"
	}
	return "udp", "UDP"
}

func resolveFirewallPort(port int) int {
	if port < 1 || port > 65535 {
		return version.DefaultPort
	}
	return port
}

func resolveFirewallVPNNetwork(cfg ServerNetworkConfig) string {
	if pfx, err := ParseRFC1918Subnet(cfg.VPNNetwork); err == nil {
		return pfx.String()
	}
	return version.DefaultVPNNetwork
}

func BuildFirewallCommands(cfg ServerNetworkConfig, hasIRoutes bool) string {
	_, protoUpper := normalizeFirewallProto(cfg.Proto)
	port := resolveFirewallPort(cfg.Port)
	inbound := fmt.Sprintf(`netsh advfirewall firewall add rule name="EnterpriseVPN-Service-%s-%d" dir=in action=allow protocol=%s localport=%d`, protoUpper, port, protoUpper, port)
	needsNAT := len(cfg.PushRoutes) > 0 || cfg.RedirectGateway || hasIRoutes
	if !needsNAT && !cfg.ClientToClient {
		return strings.Join([]string{
			"# 放行 OpenVPN 服务端入站端口（管理员 PowerShell 执行）",
			inbound,
		}, "\n")
	}
	vpnNet := resolveFirewallVPNNetwork(cfg)
	lines := []string{
		"# 放行 OpenVPN 服务端入站端口（管理员 PowerShell 执行）",
		inbound,
		"",
		"# 开启 Windows IPv4 内核转发（推送路由、全局转发、节点 iroute 或允许节点互通必需）",
		"Set-NetIPInterface -AddressFamily IPv4 -Forwarding Enabled",
		`Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "IPEnableRouter" -Value 1`,
	}
	if cfg.ClientToClient {
		lines = append(lines,
			"",
			"# 放行 VPN 虚拟网段内部节点互访（client-to-client）",
			fmt.Sprintf(`netsh advfirewall firewall add rule name="EnterpriseVPN-ClientToClient" dir=in action=allow remoteip=%s localip=%s`, vpnNet, vpnNet),
		)
	}
	if needsNAT {
		lines = append(lines,
			"",
			"# 按需配置源地址转换 NAT（目标内网未配置回程静态路由或开启全局流量转发时执行）",
			fmt.Sprintf(`New-NetNat -Name "EnterpriseVPN-NAT" -InternalIPInterfaceAddressPrefix "%s"`, vpnNet),
		)
	}
	return strings.Join(lines, "\n")
}

// BuildLinuxUFWCommands renders directly runnable UFW and sysctl/NAT commands for Ubuntu / Debian hosts.
func BuildLinuxUFWCommands(cfg ServerNetworkConfig, hasIRoutes bool) string {
	protoLower, _ := normalizeFirewallProto(cfg.Proto)
	port := resolveFirewallPort(cfg.Port)
	needsNAT := len(cfg.PushRoutes) > 0 || cfg.RedirectGateway || hasIRoutes
	lines := []string{
		"# 放行 OpenVPN 服务端入站端口（Ubuntu / Debian，root 执行）",
		fmt.Sprintf("ufw allow %d/%s", port, protoLower),
	}
	if !needsNAT && !cfg.ClientToClient {
		return strings.Join(lines, "\n")
	}
	vpnNet := resolveFirewallVPNNetwork(cfg)
	lines = append(lines,
		"",
		"# 开启 Linux 内核 IPv4 转发并持久化",
		"sysctl -w net.ipv4.ip_forward=1",
		`echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-openvpn-forward.conf`,
		"sysctl --system",
	)
	if cfg.ClientToClient {
		lines = append(lines,
			"",
			"# 放行 VPN 虚拟网段内部节点互访（client-to-client）",
			fmt.Sprintf("ufw route allow from %s to %s", vpnNet, vpnNet),
			fmt.Sprintf("iptables -I FORWARD -s %s -d %s -j ACCEPT", vpnNet, vpnNet),
		)
	}
	if needsNAT {
		lines = append(lines,
			"",
			"# 放行隧道转发并配置源地址转换 NAT（将 <出口网卡> 替换为实际网卡名，如 eth0）",
			fmt.Sprintf("ufw route allow from %s", vpnNet),
			fmt.Sprintf("iptables -t nat -A POSTROUTING -s %s -o <出口网卡> -j MASQUERADE", vpnNet),
		)
	}
	lines = append(lines,
		"",
		"# 重启持久化：可将 NAT/转发规则写入 /etc/ufw/before.rules，或使用 netfilter-persistent save 保存",
		"netfilter-persistent save",
	)
	return strings.Join(lines, "\n")
}

// BuildLinuxFirewalldCommands renders directly runnable firewalld and sysctl commands for CentOS / RHEL / Rocky hosts.
func BuildLinuxFirewalldCommands(cfg ServerNetworkConfig, hasIRoutes bool) string {
	protoLower, _ := normalizeFirewallProto(cfg.Proto)
	port := resolveFirewallPort(cfg.Port)
	needsNAT := len(cfg.PushRoutes) > 0 || cfg.RedirectGateway || hasIRoutes
	vpnNet := resolveFirewallVPNNetwork(cfg)
	lines := []string{
		"# 放行 OpenVPN 服务端入站端口（CentOS / RHEL / Rocky，root 执行）",
		fmt.Sprintf("firewall-cmd --permanent --add-port=%d/%s", port, protoLower),
	}
	if cfg.ClientToClient {
		lines = append(lines,
			"",
			"# 放行 VPN 虚拟网段内部节点互访（client-to-client）",
			fmt.Sprintf(`firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="%s" destination address="%s" accept'`, vpnNet, vpnNet),
		)
	}
	if needsNAT {
		lines = append(lines,
			"",
			"# 配置源地址转换 NAT（masquerade）",
			"firewall-cmd --permanent --add-masquerade",
		)
	}
	if needsNAT || cfg.ClientToClient {
		lines = append(lines, "", "# 重载 firewalld 规则使其生效")
	}
	lines = append(lines, "firewall-cmd --reload")
	if needsNAT || cfg.ClientToClient {
		lines = append(lines,
			"",
			"# 开启 Linux 内核 IPv4 转发并持久化",
			"sysctl -w net.ipv4.ip_forward=1",
			`echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-openvpn-forward.conf`,
			"sysctl --system",
		)
	}
	return strings.Join(lines, "\n")
}

// BuildLinuxIptablesCommands renders directly runnable iptables/ip6tables and sysctl forwarding commands for Linux hosts.
func BuildLinuxIptablesCommands(cfg ServerNetworkConfig, hasIRoutes bool) string {
	protoLower, _ := normalizeFirewallProto(cfg.Proto)
	iptBin := "iptables"
	if addr, err := netip.ParseAddr(strings.TrimSpace(cfg.BindIP)); err == nil && addr.Is6() {
		iptBin = "ip6tables"
	}
	needsNAT := len(cfg.PushRoutes) > 0 || cfg.RedirectGateway || hasIRoutes
	lines := []string{
		"# 放行 OpenVPN 服务端入站端口（通用 iptables，root 执行）",
		fmt.Sprintf("%s -I INPUT -p %s --dport %d -j ACCEPT", iptBin, protoLower, cfg.Port),
	}
	if !needsNAT && !cfg.ClientToClient {
		saveBin := iptBin + "-save"
		savePath := "/etc/sysconfig/" + iptBin
		lines = append(lines,
			"",
			"# 重启持久化规则（Debian/Ubuntu 执行 netfilter-persistent save；RHEL/CentOS 执行 "+saveBin+" > "+savePath+"）",
		)
		return strings.Join(lines, "\n")
	}
	vpnNet := resolveFirewallVPNNetwork(cfg)
	lines = append(lines,
		"",
		"# 开启 Linux 内核 IPv4 转发并持久化",
		"sysctl -w net.ipv4.ip_forward=1",
		`echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-openvpn-forward.conf`,
		"sysctl --system",
	)
	if cfg.ClientToClient {
		lines = append(lines,
			"",
			"# 放行 VPN 虚拟网段内部节点互访（client-to-client）",
			fmt.Sprintf("iptables -I FORWARD -s %s -d %s -j ACCEPT", vpnNet, vpnNet),
		)
	}
	if needsNAT {
		lines = append(lines,
			"",
			"# 放行隧道转发并按需配置源地址转换 NAT（将 <出口网卡> 替换为实际网卡名，如 eth0）",
			fmt.Sprintf("iptables -I FORWARD -s %s -j ACCEPT", vpnNet),
			"iptables -I FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
			fmt.Sprintf("iptables -t nat -A POSTROUTING -s %s -o <出口网卡> -j MASQUERADE", vpnNet),
		)
	}
	saveBin := iptBin + "-save"
	savePath := "/etc/sysconfig/" + iptBin
	lines = append(lines,
		"",
		"# 重启持久化规则（Debian/Ubuntu 执行 netfilter-persistent save；RHEL/CentOS 执行 "+saveBin+" > "+savePath+"）",
	)
	return strings.Join(lines, "\n")
}

// BuildLinuxFirewallCommands renders generic iptables/ip6tables and sysctl forwarding commands for Linux hosts.
func BuildLinuxFirewallCommands(cfg ServerNetworkConfig, hasIRoutes bool) string {
	return BuildLinuxIptablesCommands(cfg, hasIRoutes)
}

// BuildDarwinFirewallNote returns explanatory guidance when macOS requires no in-OS port firewall commands.
func BuildDarwinFirewallNote(cfg ServerNetworkConfig, hasIRoutes bool) string {
	needsNAT := len(cfg.PushRoutes) > 0 || cfg.RedirectGateway || hasIRoutes
	if needsNAT || cfg.ClientToClient {
		return ""
	}
	_, protoUpper := normalizeFirewallProto(cfg.Proto)
	return "macOS 默认未启用按端口拦截的防火墙，无需在系统内执行端口放行命令。只需在路由器或云安全组放行 " + protoUpper + " " + strconv.Itoa(cfg.Port) + " 端口；如手动开启了系统「防火墙」，允许服务端程序入站即可。"
}

// BuildDarwinFirewallCommands renders macOS sysctl IPv4 forwarding and pf (Packet Filter) commands when forwarding/NAT is needed.
func BuildDarwinFirewallCommands(cfg ServerNetworkConfig, hasIRoutes bool) string {
	needsNAT := len(cfg.PushRoutes) > 0 || cfg.RedirectGateway || hasIRoutes
	if !needsNAT && !cfg.ClientToClient {
		return ""
	}
	protoLower, _ := normalizeFirewallProto(cfg.Proto)
	vpnNet := resolveFirewallVPNNetwork(cfg)

	lines := []string{
		"# 开启 macOS 内核 IPv4 转发（如需重启后生效，可将 net.inet.ip.forwarding=1 写入 /etc/sysctl.conf）",
		"sudo /usr/sbin/sysctl -w net.inet.ip.forwarding=1",
	}
	if needsNAT {
		anchorRules := fmt.Sprintf(`nat on en0 from %s to any -> (en0)\npass in proto %s from any to any port %d\n`, vpnNet, protoLower, cfg.Port)
		if cfg.ClientToClient {
			anchorRules = fmt.Sprintf(`nat on en0 from %s to any -> (en0)\npass in proto %s from any to any port %d\npass quick from %s to %s\n`, vpnNet, protoLower, cfg.Port, vpnNet, vpnNet)
		}
		lines = append(lines,
			"",
			"# 配置 macOS pf 源地址转换 NAT（将 en0 替换为实际出口网卡，可通过 route -n get default 查看）",
			fmt.Sprintf(`printf '%s' | sudo tee /etc/pf.anchors/enterprisevpn`, anchorRules),
			`# 在 /etc/pf.conf 中挂载 nat-anchor "enterprisevpn" 与 load anchor "enterprisevpn" from "/etc/pf.anchors/enterprisevpn" 后执行：`,
			"sudo /sbin/pfctl -f /etc/pf.conf && sudo /sbin/pfctl -e",
			"# 重启持久化：macOS 重启后不会自动启用 pf，建议配置 LaunchDaemon 在开机时执行 /sbin/pfctl -e -f /etc/pf.conf",
		)
	}
	return strings.Join(lines, "\n")
}
