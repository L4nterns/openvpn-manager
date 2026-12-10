package infra

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

type MgmtClient struct {
	Host            string
	Port            int
	PasswordFile    string
	ExpectedExePath string
	NetInspector    NetworkInspector
	DialTimeout     time.Duration
	IOTimeout       time.Duration
}

func (c *MgmtClient) host() string {
	if c.Host != "" {
		return c.Host
	}
	return version.MgmtHost
}

func (c *MgmtClient) port() int {
	if c.Port > 0 {
		return c.Port
	}
	return version.MgmtPort
}

func (c *MgmtClient) dialTimeout() time.Duration {
	if c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return 3 * time.Second
}

func (c *MgmtClient) ioTimeout() time.Duration {
	if c.IOTimeout > 0 {
		return c.IOTimeout
	}
	return 5 * time.Second
}

func (c *MgmtClient) readPassword() (string, error) {
	if strings.TrimSpace(c.PasswordFile) == "" {
		return "", nil
	}
	raw, err := ReadRegularFile(c.PasswordFile, 4096)
	if err != nil {
		return "", &ManagementError{Message: fmt.Sprintf("读取管理接口口令文件失败：%v", err), Cause: err}
	}
	pw := strings.TrimSpace(string(raw))
	if pw == "" || strings.ContainsAny(pw, "\r\n") {
		return "", &ManagementError{Message: "管理接口口令文件内容无效。"}
	}
	return pw, nil
}

const (
	maxMgmtLineBytes = 64 * 1024
	maxMgmtBodyBytes = 8 * 1024 * 1024
)

func readMgmtLineBounded(r *bufio.Reader, maxLen int) (string, error) {
	if maxLen <= 0 {
		maxLen = maxMgmtLineBytes
	}
	var line []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if len(chunk) > 0 {
			if len(line)+len(chunk) > maxLen {
				return "", &ManagementError{Message: "管理接口单行响应超出安全长度上限。"}
			}
			line = append(line, chunk...)
		}
		if err != nil {
			return "", err
		}
		if !isPrefix {
			return string(line), nil
		}
	}
}

func (c *MgmtClient) openSession() (net.Conn, *bufio.Reader, error) {
	host := strings.TrimSpace(c.host())
	if addr, err := netip.ParseAddr(host); err != nil || !addr.IsLoopback() {
		return nil, nil, &ManagementError{Message: fmt.Sprintf("管理接口仅允许连接本机回环地址，已拒绝非回环主机：%q", host)}
	}
	if c.NetInspector != nil {
		if strings.TrimSpace(c.ExpectedExePath) == "" {
			return nil, nil, &ManagementError{Message: "未解析到受信任的 OpenVPN 可执行路径，已拒绝连接管理接口。"}
		}
		if err := c.NetInspector.VerifyLocalTCPPortOwner(c.port(), c.ExpectedExePath); err != nil {
			return nil, nil, err
		}
	}

	pw, err := c.readPassword()
	if err != nil {
		return nil, nil, err
	}

	addr := net.JoinHostPort(host, strconv.Itoa(c.port()))
	conn, err := net.DialTimeout("tcp", addr, c.dialTimeout())
	if err != nil {
		return nil, nil, &ManagementError{Message: fmt.Sprintf("连接管理接口 %s 失败：%v", addr, err), Cause: err}
	}
	_ = conn.SetDeadline(time.Now().Add(c.ioTimeout()))

	r := bufio.NewReader(conn)
	if err := c.handshake(conn, r, pw); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, r, nil
}

// handshake handles fragmented TCP reads, prompts without trailing newlines ("ENTER PASSWORD:"),
// and interleaved async ">INFO:" lines emitted by OpenVPN 2.6/2.7 management servers.
func (c *MgmtClient) handshake(conn net.Conn, r *bufio.Reader, password string) error {
	var acc bytes.Buffer
	tmp := make([]byte, 512)
	prompted := false

	for acc.Len() < 8192 {
		n, err := r.Read(tmp)
		if n > 0 {
			acc.Write(tmp[:n])
			cur := acc.String()
			if strings.Contains(cur, "ENTER PASSWORD:") {
				prompted = true
				break
			}
			if strings.Contains(cur, ">INFO:OpenVPN Management Interface") && strings.Contains(cur, "\n") {
				return nil
			}
		}
		if err != nil {
			return &ManagementError{Message: fmt.Sprintf("读取管理接口握手数据失败：%v", err), Cause: err}
		}
	}

	if !prompted {
		return &ManagementError{Message: "管理接口握手异常：未收到预期协议提示。"}
	}
	if password == "" {
		return &ManagementError{Message: "管理接口要求口令认证，但未提供口令文件。", Cause: ErrMgmtAuthFailed}
	}
	if _, err := io.WriteString(conn, password+"\n"); err != nil {
		return &ManagementError{Message: fmt.Sprintf("发送管理接口口令失败：%v", err), Cause: err}
	}

	for i := 0; i < 64; i++ {
		line, err := readMgmtLineBounded(r, maxMgmtLineBytes)
		if err != nil {
			return &ManagementError{Message: fmt.Sprintf("读取管理接口认证响应失败：%v", err), Cause: err}
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, ">") {
			continue
		}
		if strings.HasPrefix(trimmed, "SUCCESS:") {
			return nil
		}
		if strings.HasPrefix(trimmed, "ERROR:") {
			return &ManagementError{Message: fmt.Sprintf("管理接口认证被拒绝：%s", trimmed), Cause: ErrMgmtAuthFailed}
		}
	}
	return &ManagementError{Message: "管理接口认证响应超时或超出预期行数。", Cause: ErrMgmtAuthFailed}
}

func (c *MgmtClient) sendSingleLineCommand(cmd string) (string, error) {
	conn, r, err := c.openSession()
	if err != nil {
		return "", err
	}
	defer func() {
		_, _ = io.WriteString(conn, "quit\n")
		_ = conn.Close()
	}()

	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		return "", &ManagementError{Message: fmt.Sprintf("发送管理命令失败：%v", err), Cause: err}
	}
	for i := 0; i < 128; i++ {
		line, err := readMgmtLineBounded(r, maxMgmtLineBytes)
		if err != nil {
			return "", &ManagementError{Message: fmt.Sprintf("读取管理命令响应失败：%v", err), Cause: err}
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, ">") {
			continue
		}
		if strings.HasPrefix(trimmed, "SUCCESS:") {
			return trimmed, nil
		}
		if strings.HasPrefix(trimmed, "ERROR:") {
			return "", &ManagementError{Message: trimmed}
		}
	}
	return "", &ManagementError{Message: "管理接口未返回有效响应。"}
}

func (c *MgmtClient) sendMultiLineCommand(cmd string) (string, error) {
	conn, r, err := c.openSession()
	if err != nil {
		return "", err
	}
	defer func() {
		_, _ = io.WriteString(conn, "quit\n")
		_ = conn.Close()
	}()

	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		return "", &ManagementError{Message: fmt.Sprintf("发送管理命令失败：%v", err), Cause: err}
	}

	var out strings.Builder
	for i := 0; i < 16384; i++ {
		line, err := readMgmtLineBounded(r, maxMgmtLineBytes)
		if err != nil {
			return "", &ManagementError{Message: fmt.Sprintf("读取管理接口多行响应失败：%v", err), Cause: err}
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, ">") {
			continue
		}
		if trimmed == "END" {
			return out.String(), nil
		}
		if strings.HasPrefix(trimmed, "ERROR:") {
			return "", &ManagementError{Message: trimmed}
		}
		if out.Len()+len(trimmed)+1 > maxMgmtBodyBytes {
			return "", &ManagementError{Message: "管理接口多行响应体积超出安全上限。"}
		}
		out.WriteString(trimmed)
		out.WriteByte('\n')
	}
	return "", &ManagementError{Message: "管理接口多行响应超出上限。"}
}

func (c *MgmtClient) Ping() error {
	_, err := c.sendMultiLineCommand("version")
	return err
}

func (c *MgmtClient) FetchStatusV3() ([]domain.OnlineSession, error) {
	body, err := c.sendMultiLineCommand("status 3")
	if err != nil {
		return nil, err
	}
	return domain.ParseStatusV3(body), nil
}

func validateMgmtToken(val, label string) error {
	if val == "" {
		return &ManagementError{Message: fmt.Sprintf("%s 不能为空。", label)}
	}
	for _, r := range val {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || r == '"' || r == '\'' {
			return &ManagementError{Message: fmt.Sprintf("%s 包含非法空白或控制字符。", label)}
		}
	}
	return nil
}

func (c *MgmtClient) KillClientID(cid, reason string) error {
	trimmedCID := strings.TrimSpace(cid)
	if !isValidClientID(trimmedCID) {
		return &ManagementError{Message: fmt.Sprintf("客户端会话 ID 无效：%q", cid)}
	}
	cmd := "client-kill " + trimmedCID
	trimmedReason := strings.TrimSpace(reason)
	if trimmedReason != "" {
		if err := validateMgmtToken(trimmedReason, "下线原因"); err != nil {
			return err
		}
		cmd += " " + trimmedReason
	}
	_, err := c.sendSingleLineCommand(cmd)
	return err
}

func (c *MgmtClient) KillCommonName(cn string) error {
	return c.KillCommonNameWithReason(cn, MgmtHaltAdminKick)
}

func (c *MgmtClient) KillCommonNameWithReason(cn, reason string) error {
	trimmedCN := strings.TrimSpace(cn)
	if err := validateMgmtToken(trimmedCN, "账号名称"); err != nil {
		return err
	}
	if sessions, err := c.FetchStatusV3(); err == nil {
		var matchedCIDs []string
		for _, s := range sessions {
			if strings.EqualFold(strings.TrimSpace(s.CN), trimmedCN) && isValidClientID(s.ClientID) {
				matchedCIDs = append(matchedCIDs, strings.TrimSpace(s.ClientID))
			}
		}
		if len(matchedCIDs) > 0 {
			var firstErr error
			for _, cid := range matchedCIDs {
				if kerr := c.KillClientID(cid, reason); kerr != nil && firstErr == nil {
					firstErr = kerr
				}
			}
			return firstErr
		}
	}
	_, err := c.sendSingleLineCommand("kill " + trimmedCN)
	return err
}

func stripMgmtAddrProtoPrefix(addr string) string {
	trimmed := strings.TrimSpace(addr)
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{
		"udp4:", "udp6:", "udp:",
		"tcp4-server:", "tcp6-server:", "tcp4:", "tcp6:", "tcp:",
	} {
		if strings.HasPrefix(lower, prefix) {
			return trimmed[len(prefix):]
		}
	}
	return trimmed
}

func normalizeMgmtKillAddress(addr string) string {
	trimmed := strings.TrimSpace(addr)
	lower := strings.ToLower(trimmed)
	for _, pair := range []struct {
		from string
		to   string
	}{
		{"udp4:", "udp:"},
		{"udp6:", "udp:"},
		{"tcp4-server:", "tcp:"},
		{"tcp6-server:", "tcp:"},
		{"tcp4:", "tcp:"},
		{"tcp6:", "tcp:"},
	} {
		if strings.HasPrefix(lower, pair.from) {
			return pair.to + trimmed[len(pair.from):]
		}
	}
	return trimmed
}

func isValidClientID(cid string) bool {
	if cid == "" {
		return false
	}
	for _, r := range cid {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func matchSessionByRealAddr(sessions []domain.OnlineSession, realAddr string) (domain.OnlineSession, bool) {
	wantRaw := strings.TrimSpace(realAddr)
	wantStripped := stripMgmtAddrProtoPrefix(wantRaw)
	for _, s := range sessions {
		if strings.EqualFold(strings.TrimSpace(s.RealAddr), wantRaw) {
			return s, true
		}
	}
	for _, s := range sessions {
		if strings.EqualFold(stripMgmtAddrProtoPrefix(s.RealAddr), wantStripped) {
			return s, true
		}
	}
	return domain.OnlineSession{}, false
}

func (c *MgmtClient) KillAddress(realAddr string) error {
	return c.KillAddressWithReason(realAddr, MgmtHaltAdminKick)
}

func (c *MgmtClient) KillAddressWithReason(realAddr, reason string) error {
	if err := validateMgmtToken(realAddr, "会话来源地址"); err != nil {
		return err
	}
	// OpenVPN 2.7 status 3 reports Real Address with socket prefixes (e.g. udp6:IP:PORT, tcp4-server:IP:PORT)
	// that `kill` rejects; resolve the session's Client ID via status 3 and issue `client-kill <CID> <reason>`.
	if sessions, err := c.FetchStatusV3(); err == nil {
		if matched, ok := matchSessionByRealAddr(sessions, realAddr); ok && isValidClientID(matched.ClientID) {
			return c.KillClientID(matched.ClientID, reason)
		}
	}
	_, err := c.sendSingleLineCommand("kill " + normalizeMgmtKillAddress(realAddr))
	return err
}

func (c *MgmtClient) SignalSIGTERM() error {
	_, err := c.sendSingleLineCommand("signal SIGTERM")
	return err
}
