package domain

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxUsersCSVBytes = 4 * 1024 * 1024
	usersCSVColumns  = 6
)

var UsersCSVHeader = []string{
	"username",
	"password_hash",
	"enabled",
	"fixed_ip",
	"expires_at",
	"iroutes",
}

func parseCSVIRoutes(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for _, tok := range parts {
		if tok == "" || strings.IndexFunc(tok, unicode.IsSpace) >= 0 {
			return nil, ErrInvalidCSV
		}
		pfx, err := netip.ParsePrefix(tok)
		if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
			return nil, ErrInvalidCSV
		}
		bits := pfx.Bits()
		if bits < 8 || bits > 30 {
			return nil, ErrInvalidCSV
		}
		out = append(out, pfx.String())
	}
	return out, nil
}

// ParseUsersCSV parses a strict BOM-free six-column UTF-8 users.csv stream.
// Any malformed header, column count, duplicate username, or corrupt field fails closed.
func ParseUsersCSV(r io.Reader) ([]Account, error) {
	data, err := readLimited(r, MaxUsersCSVBytes)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return []Account{}, nil
	}
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) {
		return nil, fmt.Errorf("%w: 包含 UTF-8 BOM", ErrInvalidCSV)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: 非合法 UTF-8 编码", ErrInvalidCSV)
	}
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.ContainsRune(normalized, '\r') {
		return nil, fmt.Errorf("%w: 包含孤立回车符", ErrInvalidCSV)
	}

	reader := csv.NewReader(strings.NewReader(normalized))
	reader.FieldsPerRecord = usersCSVColumns
	records, err := reader.ReadAll()
	if err != nil || len(records) == 0 {
		return nil, ErrInvalidCSV
	}

	hdr := records[0]
	if len(hdr) != usersCSVColumns {
		return nil, ErrInvalidCSV
	}
	for i, want := range UsersCSVHeader {
		if hdr[i] != want {
			return nil, fmt.Errorf("%w: 表头不匹配", ErrInvalidCSV)
		}
	}

	accounts := make([]Account, 0, len(records)-1)
	seenUsers := make(map[string]struct{}, len(records)-1)

	for _, rec := range records[1:] {
		if len(rec) != usersCSVColumns {
			return nil, ErrInvalidCSV
		}

		uname := rec[0]
		if err := ValidateUsername(uname); err != nil {
			return nil, fmt.Errorf("%w: 用户名无效", ErrInvalidCSV)
		}
		lower := strings.ToLower(uname)
		if _, dup := seenUsers[lower]; dup {
			return nil, fmt.Errorf("%w: 用户名重复 %s", ErrInvalidCSV, uname)
		}
		seenUsers[lower] = struct{}{}

		if _, err := ParsePasswordHash(rec[1]); err != nil {
			return nil, fmt.Errorf("%w: 密码哈希无效", ErrInvalidCSV)
		}

		var enabled bool
		switch rec[2] {
		case "1":
			enabled = true
		case "0":
			enabled = false
		default:
			return nil, fmt.Errorf("%w: enabled 字段无效", ErrInvalidCSV)
		}

		fixedIP := rec[3]
		if fixedIP != "" {
			if fixedIP != strings.TrimSpace(fixedIP) {
				return nil, fmt.Errorf("%w: fixed_ip 包含空白", ErrInvalidCSV)
			}
			addr, err := netip.ParseAddr(fixedIP)
			if err != nil || !addr.Is4() {
				return nil, fmt.Errorf("%w: fixed_ip 不是合法 IPv4", ErrInvalidCSV)
			}
			fixedIP = addr.String()
		}

		expiresAt := rec[4]
		if expiresAt != "" {
			if err := validateExpiresAtExact(expiresAt); err != nil {
				return nil, fmt.Errorf("%w: expires_at 无效", ErrInvalidCSV)
			}
		}

		iroutes, err := parseCSVIRoutes(rec[5])
		if err != nil {
			return nil, fmt.Errorf("%w: iroutes 无效", ErrInvalidCSV)
		}

		accounts = append(accounts, Account{
			Username:     uname,
			PasswordHash: rec[1],
			Enabled:      enabled,
			FixedIP:      fixedIP,
			ExpiresAt:    expiresAt,
			IRoutes:      iroutes,
		})
	}

	return accounts, nil
}

// ValidateAccountsForStore checks full management-plane invariants across all accounts,
// including unique fixed IPs and non-overlapping RFC 1918 iroutes.
func ValidateAccountsForStore(accounts []Account) error {
	seenUsers := make(map[string]struct{}, len(accounts))
	seenIPs := make(map[string]string, len(accounts))
	type ownedRoute struct {
		prefix netip.Prefix
		start  uint32
		end    uint32
		owner  string
	}
	var allIRoutes []ownedRoute

	for _, acct := range accounts {
		if err := ValidateUsername(acct.Username); err != nil {
			return newAccountStoreError(fmt.Sprintf("账号 %q 用户名无效：%v", acct.Username, err))
		}
		lower := strings.ToLower(acct.Username)
		if _, dup := seenUsers[lower]; dup {
			return newAccountStoreError(fmt.Sprintf("存在重复用户名：%s", acct.Username))
		}
		seenUsers[lower] = struct{}{}

		if err := ValidatePasswordHashFormat(acct.PasswordHash); err != nil {
			return newAccountStoreError(fmt.Sprintf("账号 %s 密码哈希无效：%v", acct.Username, err))
		}

		if acct.FixedIP != "" {
			if acct.FixedIP != strings.TrimSpace(acct.FixedIP) {
				return newAccountStoreError(fmt.Sprintf("账号 %s 的 fixed_ip 包含非法空白。", acct.Username))
			}
			addr, err := netip.ParseAddr(acct.FixedIP)
			if err != nil || !addr.Is4() {
				return newAccountStoreError(fmt.Sprintf("账号 %s 的 fixed_ip 不是合法 IPv4：%q", acct.Username, acct.FixedIP))
			}
			canon := addr.String()
			if owner, dup := seenIPs[canon]; dup {
				return newAccountStoreError(fmt.Sprintf("固定 IP %s 重复分配给账号 %s 与 %s。", canon, owner, acct.Username))
			}
			seenIPs[canon] = acct.Username
		}

		if acct.ExpiresAt != "" {
			if err := validateExpiresAtExact(acct.ExpiresAt); err != nil {
				return newAccountStoreError(fmt.Sprintf("账号 %s 的 expires_at 无效：%q", acct.Username, acct.ExpiresAt))
			}
		}

		if len(acct.IRoutes) > maxIRoutesPerAccount {
			return newAccountStoreError(fmt.Sprintf("账号 %s 的 iroutes 超过 %d 条上限。", acct.Username, maxIRoutesPerAccount))
		}
		for _, tok := range acct.IRoutes {
			if tok == "" || strings.IndexFunc(tok, unicode.IsSpace) >= 0 {
				return newAccountStoreError(fmt.Sprintf("账号 %s 的 iroutes 包含空项或空白：%q", acct.Username, tok))
			}
			pfx, err := netip.ParsePrefix(tok)
			if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
				return newAccountStoreError(fmt.Sprintf("账号 %s 的 iroute %q 不是严格归零的 IPv4 网段。", acct.Username, tok))
			}
			if pfx.Bits() < 8 || pfx.Bits() > 30 {
				return newAccountStoreError(fmt.Sprintf("账号 %s 的 iroute %s 掩码长度必须在 /8 到 /30 之间。", acct.Username, pfx))
			}
			if !isWithinRFC1918(pfx) {
				return newAccountStoreError(fmt.Sprintf("账号 %s 的 iroute %s 不属于 RFC 1918 私有地址段。", acct.Username, pfx))
			}
			start := ipv4ToUint32(pfx.Addr())
			end := start + (uint32(1) << (32 - pfx.Bits())) - 1
			allIRoutes = append(allIRoutes, ownedRoute{
				prefix: pfx,
				start:  start,
				end:    end,
				owner:  acct.Username,
			})
		}
	}

	if len(allIRoutes) > 1 {
		sort.Slice(allIRoutes, func(i, j int) bool {
			if allIRoutes[i].start != allIRoutes[j].start {
				return allIRoutes[i].start < allIRoutes[j].start
			}
			return allIRoutes[i].end > allIRoutes[j].end
		})
		prev := allIRoutes[0]
		for _, cur := range allIRoutes[1:] {
			if cur.start <= prev.end {
				return newAccountStoreError(fmt.Sprintf("账号 %s 的 iroute %s 与账号 %s 的 %s 重叠。", cur.owner, cur.prefix, prev.owner, prev.prefix))
			}
			if cur.end > prev.end {
				prev = cur
			}
		}
	}

	return nil
}

// EncodeUsersCSV validates accounts and serializes them into BOM-free UTF-8 CSV with LF newlines.
func EncodeUsersCSV(accounts []Account) ([]byte, error) {
	if err := ValidateAccountsForStore(accounts); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(UsersCSVHeader); err != nil {
		return nil, err
	}

	for _, acct := range accounts {
		enabledStr := "0"
		if acct.Enabled {
			enabledStr = "1"
		}
		fixedIP := ""
		if acct.FixedIP != "" {
			addr, _ := netip.ParseAddr(acct.FixedIP)
			fixedIP = addr.String()
		}
		normIRoutes := make([]string, 0, len(acct.IRoutes))
		for _, tok := range acct.IRoutes {
			pfx, _ := netip.ParsePrefix(tok)
			normIRoutes = append(normIRoutes, pfx.String())
		}
		row := []string{
			acct.Username,
			acct.PasswordHash,
			enabledStr,
			fixedIP,
			acct.ExpiresAt,
			strings.Join(normIRoutes, ";"),
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	if buf.Len() > MaxUsersCSVBytes {
		return nil, newAccountStoreError(fmt.Sprintf("账号数据编码后超过 %d 字节上限（当前 %d 字节），已拒绝写入不可读的 users.csv。", MaxUsersCSVBytes, buf.Len()))
	}
	return buf.Bytes(), nil
}
