package domain

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"path/filepath"
	"strings"

	"ovpn-manager/internal/version"
)

const (
	// ClientOverlayMagic marks the trailing 16 bytes of a self-contained PE/ELF/Mach-O client overlay.
	ClientOverlayMagic = "OVPNMGR_CLIENTV1"
	// MaxClientOverlayBytes bounds the JSON payload embedded in the binary or external profile file.
	MaxClientOverlayBytes = 256 * 1024
	// ClientProfileFilename is the standalone profile filename placed beside the binary.
	ClientProfileFilename = "client.profile"

	overlayLenBytes    = 4
	overlayDigestBytes = sha256.Size
	overlayMagicBytes  = len(ClientOverlayMagic)
	overlayFooterBytes = overlayLenBytes + overlayDigestBytes + overlayMagicBytes
)

// ClientProfileSource reports where a client loaded its connection profile from.
type ClientProfileSource string

const (
	ProfileSourceOverlay ClientProfileSource = "overlay"
	ProfileSourceSidecar ClientProfileSource = "sidecar"
)

// ClientOverlayProfile is the deterministic JSON payload embedded in PE/ELF/Mach-O overlays or client.profile files.
type ClientOverlayProfile struct {
	ProfileName string `json:"profile_name"`
	ServerHost  string `json:"server_host"`
	Port        int    `json:"port"`
	Proto       Proto  `json:"proto"`
	CACertPEM   string `json:"ca_cert_pem"`
	TLSKeyPEM   string `json:"tls_key_pem"`
}

func validateInlinePEM(pemText, label, closeTag string) (string, error) {
	cleaned := strings.TrimSpace(pemText)
	if cleaned == "" || !strings.Contains(cleaned, "-----BEGIN ") || !strings.Contains(cleaned, "-----END ") {
		return "", newPKIError(fmt.Sprintf("%s 内容为空或不是有效的 PEM 格式。", label))
	}
	if strings.Contains(strings.ToLower(cleaned), strings.ToLower(closeTag)) {
		return "", newPKIError(fmt.Sprintf("%s 内容包含非法内嵌闭合标签 %s。", label, closeTag))
	}
	return cleaned, nil
}

// BuildClientOVPN renders a standard client .ovpn profile with inline CA and tls-crypt blocks.
func BuildClientOVPN(publicHost string, port int, proto Proto, caPEM, taKeyPEM string) (string, error) {
	host, err := ValidatePublicHost(publicHost)
	if err != nil {
		return "", err
	}
	if port < 1 || port > 65535 {
		return "", newValidationError("port", "连接端口必须在 1–65535 之间。")
	}
	protoClean := Proto(strings.ToLower(strings.TrimSpace(string(proto))))
	if protoClean != ProtoUDP && protoClean != ProtoTCP {
		return "", newValidationError("proto", "传输协议只能是 udp 或 tcp。")
	}
	caBlock, err := validateInlinePEM(caPEM, "CA 证书", "</ca>")
	if err != nil {
		return "", err
	}
	taBlock, err := validateInlinePEM(taKeyPEM, "tls-crypt 密钥", "</tls-crypt>")
	if err != nil {
		return "", err
	}

	isIPv6 := false
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil && addr.Is6() {
		isIPv6 = true
	}

	var clientProto string
	if protoClean == ProtoTCP {
		if isIPv6 {
			clientProto = "tcp6-client"
		} else {
			clientProto = "tcp-client"
		}
	} else {
		if isIPv6 {
			clientProto = "udp6"
		} else {
			clientProto = "udp"
		}
	}

	optionLines := []string{
		"client",
		"dev tun",
		fmt.Sprintf("proto %s", clientProto),
		fmt.Sprintf("remote %s %d", host, port),
		"resolv-retry infinite",
		"connect-retry 2 10",
		"nobind",
		"persist-tun",
		"remote-cert-tls server",
		"verify-x509-name server name",
		fmt.Sprintf("tls-version-min %s", version.TLSVersionMin),
		fmt.Sprintf("data-ciphers %s", version.DataCiphers),
		"auth-user-pass",
		"auth-nocache",
		"verb 3",
	}
	for _, line := range optionLines {
		if len(line) > maxOVPNLineBytes {
			return "", newValidationError("public_host", fmt.Sprintf("生成的客户端 .ovpn 配置行超过 OpenVPN %d 字节安全行长度上限（当前 %d 字节），请缩短接入网关域名长度。", maxOVPNLineBytes, len(line)))
		}
	}
	lines := make([]string, 0, len(optionLines)+9)
	lines = append(lines, optionLines...)
	lines = append(lines,
		"",
		"<ca>",
		caBlock,
		"</ca>",
		"",
		"<tls-crypt>",
		taBlock,
		"</tls-crypt>",
		"",
	)
	return strings.Join(lines, "\n"), nil
}

func ValidateClientOverlayProfile(profile ClientOverlayProfile) (ClientOverlayProfile, error) {
	name, err := ValidateProfileName(profile.ProfileName)
	if err != nil {
		return ClientOverlayProfile{}, err
	}
	host := strings.TrimSpace(profile.ServerHost)
	if host != "" {
		var err error
		host, err = ValidatePublicHost(host)
		if err != nil {
			return ClientOverlayProfile{}, err
		}
	}
	if profile.Port < 1 || profile.Port > 65535 {
		return ClientOverlayProfile{}, newValidationError("port", "连接端口必须在 1–65535 之间。")
	}
	if host != "" {
		if remoteLine := fmt.Sprintf("remote %s %d", host, profile.Port); len(remoteLine) > maxOVPNLineBytes {
			return ClientOverlayProfile{}, newValidationError("public_host", fmt.Sprintf("生成的客户端 remote 指令超过 OpenVPN %d 字节安全行长度上限（当前 %d 字节），请缩短接入网关域名长度。", maxOVPNLineBytes, len(remoteLine)))
		}
	}
	protoClean := Proto(strings.ToLower(strings.TrimSpace(string(profile.Proto))))
	if protoClean != ProtoUDP && protoClean != ProtoTCP {
		return ClientOverlayProfile{}, newValidationError("proto", "传输协议只能是 udp 或 tcp。")
	}
	caPEM, err := validateInlinePEM(profile.CACertPEM, "CA 证书", "</ca>")
	if err != nil {
		return ClientOverlayProfile{}, err
	}
	taPEM, err := validateInlinePEM(profile.TLSKeyPEM, "tls-crypt 密钥", "</tls-crypt>")
	if err != nil {
		return ClientOverlayProfile{}, err
	}
	return ClientOverlayProfile{
		ProfileName: name,
		ServerHost:  host,
		Port:        profile.Port,
		Proto:       protoClean,
		CACertPEM:   caPEM,
		TLSKeyPEM:   taPEM,
	}, nil
}

func decodeProfileJSONStrict(payload []byte) (*ClientOverlayProfile, error) {
	if len(payload) == 0 || len(payload) > MaxClientOverlayBytes {
		return nil, &OverlayError{Message: "客户端配置载荷长度异常。", Cause: ErrOverlayCorrupt}
	}
	var raw ClientOverlayProfile
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, &OverlayError{Message: "客户端配置 JSON 解析失败。", Cause: ErrOverlayCorrupt}
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, &OverlayError{Message: "客户端配置 JSON 包含多余尾部数据。", Cause: ErrOverlayCorrupt}
	}
	validated, err := ValidateClientOverlayProfile(raw)
	if err != nil {
		return nil, &OverlayError{Message: fmt.Sprintf("客户端配置字段无效：%v", err), Cause: ErrOverlayCorrupt}
	}
	return &validated, nil
}

// EncodeClientProfileFile serializes a validated ClientOverlayProfile for standalone client.profile storage.
func EncodeClientProfileFile(profile ClientOverlayProfile) ([]byte, error) {
	validated, err := ValidateClientOverlayProfile(profile)
	if err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(validated, "", "  ")
	if err != nil {
		return nil, &OverlayError{Message: "序列化客户端配置文件失败。", Cause: err}
	}
	data = append(data, '\n')
	if len(data) > MaxClientOverlayBytes {
		return nil, &OverlayError{Message: "客户端配置文件超出长度上限。", Cause: ErrInputTooLarge}
	}
	return data, nil
}

// DecodeClientProfileFile parses and strictly validates a standalone client.profile file.
func DecodeClientProfileFile(data []byte) (*ClientOverlayProfile, error) {
	return decodeProfileJSONStrict(data)
}

// AppendOverlayToExecutable appends [JSON UTF-8 payload][uint32 LE payload_len][SHA-256(payload)][Magic]
// to Windows PE or Linux ELF client executables, or injects it into __LINKEDIT with a fresh pure-Go
// ad-hoc LC_CODE_SIGNATURE for 64-bit macOS Mach-O executables.
func AppendOverlayToExecutable(stubExe []byte, profile ClientOverlayProfile) ([]byte, error) {
	if len(stubExe) == 0 {
		return nil, &OverlayError{Message: "客户端模板可执行文件为空。", Cause: ErrOverlayCorrupt}
	}
	validated, err := ValidateClientOverlayProfile(profile)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(validated)
	if err != nil {
		return nil, &OverlayError{Message: "序列化客户端配置载荷失败。", Cause: err}
	}
	if len(payload) == 0 || len(payload) > MaxClientOverlayBytes {
		return nil, &OverlayError{Message: "客户端配置载荷超出长度上限。", Cause: ErrInputTooLarge}
	}

	sum := sha256.Sum256(payload)
	var lenBuf [overlayLenBytes]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(payload)))

	overlayBlob := make([]byte, 0, len(payload)+overlayFooterBytes)
	overlayBlob = append(overlayBlob, payload...)
	overlayBlob = append(overlayBlob, lenBuf[:]...)
	overlayBlob = append(overlayBlob, sum[:]...)
	overlayBlob = append(overlayBlob, ClientOverlayMagic...)

	if IsMachO64(stubExe) {
		signed, err := EmbedMachOOverlayAndSign(stubExe, overlayBlob, DefaultMachOIdentifier)
		if err != nil {
			return nil, &OverlayError{Message: fmt.Sprintf("写入 macOS Mach-O 配置载荷并重签名失败：%v", err), Cause: err}
		}
		return signed, nil
	}

	out := make([]byte, 0, len(stubExe)+len(overlayBlob))
	out = append(out, stubExe...)
	out = append(out, overlayBlob...)
	return out, nil
}

func hasOverlayAtTail(buf []byte) bool {
	if len(buf) < overlayFooterBytes {
		return false
	}
	return bytes.Equal(buf[len(buf)-overlayMagicBytes:], []byte(ClientOverlayMagic))
}

func readOverlayFromTail(buf []byte) (*ClientOverlayProfile, error) {
	n := len(buf)
	if n < overlayFooterBytes || !bytes.Equal(buf[n-overlayMagicBytes:], []byte(ClientOverlayMagic)) {
		return nil, &OverlayError{Message: "未检测到内嵌客户端配置载荷。", Cause: ErrOverlayNotFound}
	}

	digestStart := n - overlayMagicBytes - overlayDigestBytes
	lenStart := digestStart - overlayLenBytes
	expectedDigest := buf[digestStart : n-overlayMagicBytes]
	payloadLen := binary.LittleEndian.Uint32(buf[lenStart:digestStart])

	if payloadLen == 0 || payloadLen > MaxClientOverlayBytes || uint64(payloadLen)+uint64(overlayFooterBytes) > uint64(n) {
		return nil, &OverlayError{Message: "内嵌客户端配置载荷长度异常。", Cause: ErrOverlayCorrupt}
	}

	payloadStart := lenStart - int(payloadLen)
	payload := buf[payloadStart:lenStart]
	actualDigest := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(actualDigest[:], expectedDigest) != 1 {
		return nil, &OverlayError{Message: "内嵌客户端配置载荷 SHA-256 校验失败。", Cause: ErrOverlayCorrupt}
	}

	return decodeProfileJSONStrict(payload)
}

// ReadOverlayFromExecutable extracts and integrity-checks the client overlay from PE/ELF EOF
// or from the __LINKEDIT region immediately preceding LC_CODE_SIGNATURE in 64-bit Mach-O executables.
// For 64-bit Mach-O executables, EOF tail overlays outside LC_CODE_SIGNATURE are strictly rejected
// and the pure-Go ad-hoc LC_CODE_SIGNATURE page hashes are always verified fail-closed.
func ReadOverlayFromExecutable(exeBytes []byte) (*ClientOverlayProfile, error) {
	if IsMachO64(exeBytes) {
		prefix, ok, mErr := MachOOverlayRegion(exeBytes)
		if mErr != nil {
			return nil, &OverlayError{Message: fmt.Sprintf("解析 Mach-O 代码签名位置失败：%v", mErr), Cause: ErrOverlayCorrupt}
		}
		if !ok {
			if hasOverlayAtTail(exeBytes) {
				return nil, &OverlayError{Message: "检测到未签名的 Mach-O 尾部非法附加载荷。", Cause: ErrOverlayCorrupt}
			}
			return nil, &OverlayError{Message: "未检测到内嵌客户端配置载荷。", Cause: ErrOverlayNotFound}
		}
		if !hasOverlayAtTail(prefix) {
			if hasOverlayAtTail(exeBytes) {
				return nil, &OverlayError{Message: "检测到 Mach-O 签名之后的尾部非法附加载荷。", Cause: ErrOverlayCorrupt}
			}
			return nil, &OverlayError{Message: "未检测到内嵌客户端配置载荷。", Cause: ErrOverlayNotFound}
		}
		if _, sigErr := VerifyMachOAdHocSignature(exeBytes); sigErr != nil {
			return nil, &OverlayError{Message: fmt.Sprintf("Mach-O 代码签名完整性校验失败：%v", sigErr), Cause: ErrOverlayCorrupt}
		}
		return readOverlayFromTail(prefix)
	}
	return readOverlayFromTail(exeBytes)
}

// VerifyClientBinary verifies that exeBytes is a supported PE, ELF, or 64-bit Mach-O executable
// carrying a valid embedded client profile overlay (and valid Mach-O ad-hoc signature when Mach-O).
func VerifyClientBinary(exeBytes []byte) (*ClientOverlayProfile, ClientProfileSource, error) {
	isPE := len(exeBytes) >= 64 && exeBytes[0] == 'M' && exeBytes[1] == 'Z'
	isELF := len(exeBytes) >= 64 && bytes.HasPrefix(exeBytes, []byte{0x7f, 'E', 'L', 'F'})
	isMachO := IsMachO64(exeBytes)
	if !isPE && !isELF && !isMachO {
		return nil, "", &OverlayError{Message: "非法的 PE / ELF / Mach-O 可执行文件格式。", Cause: ErrOverlayCorrupt}
	}
	if isMachO {
		if _, err := VerifyMachOAdHocSignature(exeBytes); err != nil {
			return nil, "", &OverlayError{Message: fmt.Sprintf("macOS Mach-O 代码签名校验失败：%v", err), Cause: ErrOverlayCorrupt}
		}
	}
	return LoadClientProfile(exeBytes, "", nil)
}

// ResolveClientProfileCandidates returns ordered external profile lookup paths relative to the executable directory:
// <exeDir>/client.profile (co-located sidecar).
func ResolveClientProfileCandidates(exeDir string) []string {
	if strings.TrimSpace(exeDir) == "" {
		return []string{ClientProfileFilename}
	}
	return []string{
		filepath.Join(exeDir, ClientProfileFilename),
	}
}

// LoadClientProfile resolves client configuration in strict priority order:
// 1) self-binary embedded overlay (trailing EOF for Windows PE / Linux ELF, or __LINKEDIT before LC_CODE_SIGNATURE for 64-bit macOS Mach-O),
// 2) <exeDir>/client.profile (sidecar fallback).
// Corrupt overlay or corrupt profile files fail closed instead of silently falling through.
func LoadClientProfile(exeBytes []byte, exeDir string, readFile func(path string) ([]byte, error)) (*ClientOverlayProfile, ClientProfileSource, error) {
	if len(exeBytes) > 0 {
		prof, err := ReadOverlayFromExecutable(exeBytes)
		if err == nil {
			return prof, ProfileSourceOverlay, nil
		}
		if !errors.Is(err, ErrOverlayNotFound) {
			return nil, "", err
		}
	}

	if readFile != nil {
		candidates := ResolveClientProfileCandidates(exeDir)
		for _, candidate := range candidates {
			data, err := readFile(candidate)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return nil, "", &OverlayError{
					Message: fmt.Sprintf("读取客户端配置文件 %s 失败：%v", candidate, err),
					Cause:   err,
				}
			}
			prof, err := DecodeClientProfileFile(data)
			if err != nil {
				return nil, "", err
			}
			return prof, ProfileSourceSidecar, nil
		}
	}

	return nil, "", &OverlayError{Message: "未检测到内嵌载荷或随包 client.profile 配置。", Cause: ErrOverlayNotFound}
}

// BuildClientOVPNFromOverlay converts an embedded client overlay profile into a runtime OpenVPN config.
func BuildClientOVPNFromOverlay(profile ClientOverlayProfile) (string, error) {
	validated, err := ValidateClientOverlayProfile(profile)
	if err != nil {
		return "", err
	}
	if validated.ServerHost == "" {
		return "", newValidationError("public_host", "请先填写接入网关地址（IP 或域名）。")
	}
	return BuildClientOVPN(
		validated.ServerHost,
		validated.Port,
		validated.Proto,
		validated.CACertPEM,
		validated.TLSKeyPEM,
	)
}
