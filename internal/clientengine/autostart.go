package clientengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"

	"ovpn-manager/internal/domain"
)

type AutostartStatusInfo struct {
	Enabled    bool   `json:"enabled"`
	Name       string `json:"name,omitempty"`
	TargetPath string `json:"target_path,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

type AutostartEnableOptions struct {
	Profile        LoadedProfile
	ExecutablePath string
}

type AutostartManager interface {
	EntryName(profile LoadedProfile) string
	Enable(ctx context.Context, opts AutostartEnableOptions) error
	Disable(ctx context.Context, profile LoadedProfile) error
	Status(ctx context.Context, profile LoadedProfile) (AutostartStatusInfo, error)
}

func escapeXMLText(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func encodeUTF16LEWithBOM(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(units)*2)
	out[0] = 0xFF
	out[1] = 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2+i*2:], u)
	}
	return out
}

func decodePossibleUTF16LE(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		data := raw[2:]
		n := len(data) / 2
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.LittleEndian.Uint16(data[i*2:])
		}
		return string(utf16.Decode(u16))
	}
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		data := raw[2:]
		n := len(data) / 2
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.BigEndian.Uint16(data[i*2:])
		}
		return string(utf16.Decode(u16))
	}
	if len(raw) >= 2 && bytes.IndexByte(raw[:minInt(len(raw), 64)], 0) >= 0 && len(raw)%2 == 0 {
		n := len(raw) / 2
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.LittleEndian.Uint16(raw[i*2:])
		}
		return string(utf16.Decode(u16))
	}
	return string(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// RenderWindowsAutostartTaskXML builds a UTF-16LE Task Scheduler 1.2 XML definition
// bound to the interactive logon user SID with HighestAvailable run level.
func RenderWindowsAutostartTaskXML(profileName, userSID, exePath string) ([]byte, error) {
	profileName = strings.TrimSpace(profileName)
	userSID = strings.TrimSpace(userSID)
	exePath = strings.TrimSpace(exePath)
	if userSID == "" || strings.ContainsAny(userSID, "\r\n\x00<>\"&") {
		return nil, fmt.Errorf("无效的 Windows 用户 SID: %q", userSID)
	}
	if exePath == "" || strings.ContainsAny(exePath, "\r\n\x00\"") {
		return nil, fmt.Errorf("无效的托管程序路径: %q", exePath)
	}
	desc := "安全接入客户端开机自启"
	if profileName != "" {
		cleanName := strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(profileName)
		desc = fmt.Sprintf("安全接入客户端开机自启 (%s)", cleanName)
	}
	escDesc, err := escapeXMLText(desc)
	if err != nil {
		return nil, err
	}
	escSID, err := escapeXMLText(userSID)
	if err != nil {
		return nil, err
	}
	escExe, err := escapeXMLText(exePath)
	if err != nil {
		return nil, err
	}
	escCmd := `"` + escExe + `"`

	lines := []string{
		`<?xml version="1.0" encoding="UTF-16"?>`,
		`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">`,
		`  <RegistrationInfo>`,
		`    <Description>` + escDesc + `</Description>`,
		`  </RegistrationInfo>`,
		`  <Triggers>`,
		`    <LogonTrigger>`,
		`      <Enabled>true</Enabled>`,
		`      <UserId>` + escSID + `</UserId>`,
		`    </LogonTrigger>`,
		`  </Triggers>`,
		`  <Principals>`,
		`    <Principal id="Author">`,
		`      <UserId>` + escSID + `</UserId>`,
		`      <LogonType>InteractiveToken</LogonType>`,
		`      <RunLevel>HighestAvailable</RunLevel>`,
		`    </Principal>`,
		`  </Principals>`,
		`  <Settings>`,
		`    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>`,
		`    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`,
		`    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`,
		`    <AllowHardTerminate>true</AllowHardTerminate>`,
		`    <StartWhenAvailable>false</StartWhenAvailable>`,
		`    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>`,
		`    <AllowStartOnDemand>true</AllowStartOnDemand>`,
		`    <Enabled>true</Enabled>`,
		`    <Hidden>false</Hidden>`,
		`    <RunOnlyIfIdle>false</RunOnlyIfIdle>`,
		`    <WakeToRun>false</WakeToRun>`,
		`    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`,
		`    <Priority>7</Priority>`,
		`  </Settings>`,
		`  <Actions Context="Author">`,
		`    <Exec>`,
		`      <Command>` + escCmd + `</Command>`,
		`      <Arguments>--autostart</Arguments>`,
		`    </Exec>`,
		`  </Actions>`,
		`</Task>`,
		"",
	}
	return encodeUTF16LEWithBOM(strings.Join(lines, "\r\n")), nil
}

type winTaskQueryDoc struct {
	Triggers struct {
		LogonTriggers []struct {
			Enabled *bool `xml:"Enabled"`
		} `xml:"LogonTrigger"`
	} `xml:"Triggers"`
	Settings struct {
		Enabled *bool `xml:"Enabled"`
	} `xml:"Settings"`
}

// ParseWindowsAutostartTaskQueryXML parses locale-independent `schtasks /Query /XML` output
// (including UTF-16LE/BE, UTF-8, or legacy ANSI/CP936 GBK output under -H=windowsgui)
// and reports whether the task XML is valid and enabled.
func ParseWindowsAutostartTaskQueryXML(raw []byte) (exists bool, enabled bool) {
	text := strings.TrimSpace(decodeWindowsTaskQueryBytes(raw))
	text = strings.ToValidUTF8(text, "\uFFFD")
	if text == "" || !strings.Contains(text, "<Task") {
		return false, false
	}
	// Strip XML declaration encoding="UTF-16" since text is now decoded to UTF-8.
	if idx := strings.Index(text, "<Task"); idx > 0 {
		text = text[idx:]
	}
	var doc winTaskQueryDoc
	if err := xml.Unmarshal([]byte(text), &doc); err != nil {
		return false, false
	}
	settingsEnabled := true
	if doc.Settings.Enabled != nil {
		settingsEnabled = *doc.Settings.Enabled
	}
	if !settingsEnabled {
		return true, false
	}
	if len(doc.Triggers.LogonTriggers) > 0 {
		anyEnabled := false
		for _, tr := range doc.Triggers.LogonTriggers {
			if tr.Enabled == nil || *tr.Enabled {
				anyEnabled = true
				break
			}
		}
		return true, anyEnabled
	}
	return true, true
}

// RenderDarwinClientLaunchAgentPlist renders a per-user macOS LaunchAgent plist that launches
// the desktop client with --autostart on Aqua GUI login without KeepAlive respawn loops.
func RenderDarwinClientLaunchAgentPlist(label, exePath string) (string, error) {
	label = strings.TrimSpace(label)
	exePath = strings.TrimSpace(exePath)
	if label == "" || strings.ContainsAny(label, "\r\n\x00") {
		return "", fmt.Errorf("无效的 macOS LaunchAgent 标签: %q", label)
	}
	if exePath == "" || strings.ContainsAny(exePath, "\r\n\x00") {
		return "", fmt.Errorf("无效的 macOS 客户端托管程序路径: %q", exePath)
	}
	escLabel, err := escapeXMLText(label)
	if err != nil {
		return "", err
	}
	escExe, err := escapeXMLText(exePath)
	if err != nil {
		return "", err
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
		"\t\t<string>--autostart</string>",
		"\t</array>",
		"\t<key>RunAtLoad</key>",
		"\t<true/>",
		"\t<key>LimitLoadToSessionType</key>",
		"\t<string>Aqua</string>",
		"\t<key>StandardOutPath</key>",
		"\t<string>/dev/null</string>",
		"\t<key>StandardErrorPath</key>",
		"\t<string>/dev/null</string>",
		`</dict>`,
		`</plist>`,
		"",
	}
	return strings.Join(lines, "\n"), nil
}

// ParseDarwinLaunchAgentEnabled reports whether a LaunchAgent plist enables RunAtLoad.
func ParseDarwinLaunchAgentEnabled(plistText string) bool {
	if !strings.Contains(plistText, "<key>RunAtLoad</key>") {
		return false
	}
	idx := strings.Index(plistText, "<key>RunAtLoad</key>")
	rest := strings.TrimSpace(plistText[idx+len("<key>RunAtLoad</key>"):])
	return strings.HasPrefix(rest, "<true/>") || strings.HasPrefix(rest, "<true />")
}

func escapeDesktopExecQuotedArg(s string) string {
	s = strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(s)
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"', '`', '$':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		case '%':
			b.WriteString("%%")
		default:
			b.WriteByte(s[i])
		}
	}
	return `"` + b.String() + `"`
}

func sanitizeDesktopValue(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(s))
}

// RenderLinuxDesktopAutostart renders an XDG Autostart .desktop entry launching the client with --autostart.
func RenderLinuxDesktopAutostart(profileName, exePath string) (string, error) {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" || strings.ContainsAny(exePath, "\r\n\x00") {
		return "", fmt.Errorf("无效的 Linux 客户端托管程序路径: %q", exePath)
	}
	name := "安全接入客户端"
	if clean := sanitizeDesktopValue(profileName); clean != "" {
		name = fmt.Sprintf("安全接入客户端 (%s)", clean)
	}
	lines := []string{
		"[Desktop Entry]",
		"Type=Application",
		"Version=1.0",
		"Name=" + name,
		"Comment=安全接入客户端开机自启",
		"Exec=" + escapeDesktopExecQuotedArg(exePath) + " --autostart",
		"Terminal=false",
		"X-GNOME-Autostart-enabled=true",
		"",
	}
	return strings.Join(lines, "\n"), nil
}

// ParseLinuxDesktopAutostartEnabled checks whether a .desktop autostart file is active.
func ParseLinuxDesktopAutostartEnabled(content string) bool {
	hasExec := false
	for _, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.EqualFold(line, "Hidden=true") || strings.EqualFold(line, "X-GNOME-Autostart-enabled=false") {
			return false
		}
		if strings.HasPrefix(line, "Exec=") && strings.TrimSpace(strings.TrimPrefix(line, "Exec=")) != "" {
			hasExec = true
		}
	}
	return hasExec
}

// verifyStagedMachOSignatureIfNeeded validates Mach-O ad-hoc signature when the staged binary is a 64-bit Mach-O.
func verifyStagedMachOSignatureIfNeeded(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return nil
	}
	if !domain.IsMachO64(append(hdr[:], make([]byte, 28)...)) {
		return nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxManagedClientBinaryBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxManagedClientBinaryBytes {
		return errors.New("托管客户端副本超出允许大小上限")
	}
	if _, err := domain.VerifyMachOAdHocSignature(raw); err != nil {
		return fmt.Errorf("托管客户端副本 Mach-O 代码签名校验失败: %w", err)
	}
	return nil
}
