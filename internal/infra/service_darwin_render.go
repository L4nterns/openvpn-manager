package infra

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"ovpn-manager/internal/version"
)

const (
	ManagedDarwinLaunchdLabel     = version.DarwinServiceName
	ManagedDarwinLaunchdPlistPath = "/Library/LaunchDaemons/" + ManagedDarwinLaunchdLabel + ".plist"
)

func xmlEscapePlistText(s string) (string, error) {
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0 {
			return "", &ServiceError{Message: fmt.Sprintf("launchd plist 参数包含非法控制字符：%q", s)}
		}
	}
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// RenderManagedLaunchdPlist builds the macOS launchd daemon plist that runs the
// self-hosted Go server supervisor (`enterprise-vpn-server service run --data-dir <dir>`).
// Per launchd.plist(5), KeepAlive.SuccessfulExit implicitly forces RunAtLoad=true; therefore
// KeepAlive is emitted ONLY when autoStart is true, and omitted when autoStart is false so
// disabling autostart strictly prevents boot-time launch across reboots.
func RenderManagedLaunchdPlist(serviceExe, dataDir, openvpnDir string, autoStart bool) (string, error) {
	serviceExe = filepath.ToSlash(strings.TrimSpace(serviceExe))
	dataDir = filepath.ToSlash(strings.TrimSpace(dataDir))
	openvpnDir = filepath.ToSlash(strings.TrimSpace(openvpnDir))
	if serviceExe == "" {
		return "", &ServiceError{Message: "macOS 服务可执行路径不能为空。"}
	}
	if dataDir == "" {
		return "", &ServiceError{Message: "macOS 服务端数据目录不能为空。"}
	}

	args := []string{serviceExe, "service", "run", "--data-dir", dataDir}
	if openvpnDir != "" {
		args = append(args, "--openvpn-dir", openvpnDir)
	}

	escLabel, err := xmlEscapePlistText(ManagedDarwinLaunchdLabel)
	if err != nil {
		return "", err
	}
	escWorkDir, err := xmlEscapePlistText(dataDir)
	if err != nil {
		return "", err
	}

	var argLines []string
	for _, a := range args {
		esc, aerr := xmlEscapePlistText(a)
		if aerr != nil {
			return "", aerr
		}
		argLines = append(argLines, "\t\t<string>"+esc+"</string>")
	}

	runAtLoadTag := "<false/>"
	if autoStart {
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
		strings.Join(argLines, "\n"),
		"\t</array>",
		"\t<key>WorkingDirectory</key>",
		"\t<string>" + escWorkDir + "</string>",
		"\t<key>RunAtLoad</key>",
		"\t" + runAtLoadTag,
	}
	if autoStart {
		lines = append(lines,
			"\t<key>KeepAlive</key>",
			"\t<dict>",
			"\t\t<key>SuccessfulExit</key>",
			"\t\t<false/>",
			"\t</dict>",
		)
	}
	lines = append(lines,
		"\t<key>ProcessType</key>",
		"\t<string>Background</string>",
		"\t<key>ThrottleInterval</key>",
		"\t<integer>5</integer>",
		"\t<key>SoftResourceLimits</key>",
		"\t<dict>",
		"\t\t<key>NumberOfFiles</key>",
		"\t\t<integer>65536</integer>",
		"\t</dict>",
		"\t<key>HardResourceLimits</key>",
		"\t<dict>",
		"\t\t<key>NumberOfFiles</key>",
		"\t\t<integer>65536</integer>",
		"\t</dict>",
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

// ParseLaunchdRunAtLoad extracts the boolean value of <key>RunAtLoad</key> from a launchd plist.
// Also respects launchd.plist(5): presence of <key>SuccessfulExit</key> inside KeepAlive implies RunAtLoad=true.
func ParseLaunchdRunAtLoad(plistText string) bool {
	if strings.Contains(plistText, "<key>SuccessfulExit</key>") {
		return true
	}
	idx := strings.Index(plistText, "<key>RunAtLoad</key>")
	if idx < 0 {
		return false
	}
	rest := strings.TrimSpace(plistText[idx+len("<key>RunAtLoad</key>"):])
	return strings.HasPrefix(rest, "<true/>")
}

// ParseLaunchdProgramArgs extracts the ProgramArguments string elements from a launchd plist XML
// so SetAutoStart can update RunAtLoad/KeepAlive without clobbering custom --data-dir / --openvpn-dir.
func ParseLaunchdProgramArgs(plistText string) (serviceExe, dataDir, openvpnDir string, ok bool) {
	dec := xml.NewDecoder(strings.NewReader(plistText))
	inProgArgs := false
	inArray := false
	var args []string
	var lastKey string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				var k string
				if dec.DecodeElement(&k, &t) == nil {
					lastKey = strings.TrimSpace(k)
				}
			case "array":
				if lastKey == "ProgramArguments" {
					inProgArgs = true
					inArray = true
				}
			case "string":
				if inProgArgs && inArray {
					var s string
					if dec.DecodeElement(&s, &t) == nil {
						args = append(args, s)
					}
				}
			}
		case xml.EndElement:
			if t.Name.Local == "array" && inArray {
				inArray = false
				inProgArgs = false
			}
		}
	}
	if len(args) == 0 {
		return "", "", "", false
	}
	serviceExe = args[0]
	for i := 1; i < len(args)-1; i++ {
		switch args[i] {
		case "--data-dir":
			dataDir = args[i+1]
			i++
		case "--openvpn-dir":
			openvpnDir = args[i+1]
			i++
		}
	}
	return serviceExe, dataDir, openvpnDir, serviceExe != "" && dataDir != ""
}

// ParseLaunchctlDisabled inspects `launchctl print-disabled system` output for label.
func ParseLaunchctlDisabled(output, label string) (disabled bool, found bool) {
	quoted := `"` + strings.TrimSpace(label) + `"`
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, quoted) {
			continue
		}
		parts := strings.SplitN(line, "=>", 2)
		if len(parts) != 2 {
			continue
		}
		val := strings.ToLower(strings.TrimSpace(parts[1]))
		if val == "true" || val == "disabled" {
			return true, true
		}
		if val == "false" || val == "enabled" {
			return false, true
		}
	}
	return false, false
}

// ParseLaunchctlPrintState parses `launchctl print system/<label>` output into (loaded, state, pid).
func ParseLaunchctlPrintState(output string, exitCode int) (loaded bool, state string, pid int) {
	if exitCode != 0 {
		return false, "", 0
	}
	loaded = true
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "state = ") {
			state = strings.TrimSpace(strings.TrimPrefix(line, "state = "))
		} else if strings.HasPrefix(line, "pid = ") {
			if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "pid = "))); err == nil && v > 0 {
				pid = v
			}
		}
	}
	return loaded, state, pid
}

// QuotePOSIXShellArg wraps an argument in POSIX single quotes so /bin/sh treats it completely literally.
func QuotePOSIXShellArg(arg string) string {
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

// QuoteAppleScriptString safely escapes a string for inclusion inside AppleScript double quotes.
func QuoteAppleScriptString(s string) string {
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

// BuildDarwinOsascriptElevate builds an injection-safe AppleScript `do shell script ... with administrator privileges`
// invocation that launches exePath with args in the background so osascript returns promptly after user authorization.
// Optional envPairs (such as "SUDO_UID=501", "SUDO_GID=20") are injected via `/usr/bin/env` so the elevated
// macOS server console inherits the real desktop user's UID/GID instead of falling back to `/dev/console`.
func BuildDarwinOsascriptElevate(exePath string, args []string, envPairs ...string) (string, error) {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" || strings.ContainsAny(exePath, "\r\n\x00") {
		return "", &EnvironmentError{Message: "提权目标路径无效。"}
	}
	var validEnv []string
	for _, kv := range envPairs {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		if strings.ContainsAny(kv, "\r\n\x00") {
			return "", &EnvironmentError{Message: "提权环境变量包含非法控制字符。"}
		}
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return "", &EnvironmentError{Message: fmt.Sprintf("提权环境变量格式无效：%q", kv)}
		}
		key := kv[:eq]
		for i, r := range key {
			ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (i > 0 && r >= '0' && r <= '9')
			if !ok {
				return "", &EnvironmentError{Message: fmt.Sprintf("提权环境变量名无效：%q", key)}
			}
		}
		validEnv = append(validEnv, kv)
	}
	parts := make([]string, 0, len(validEnv)+len(args)+5)
	if len(validEnv) > 0 {
		parts = append(parts, "/usr/bin/env")
		for _, kv := range validEnv {
			parts = append(parts, QuotePOSIXShellArg(kv))
		}
		if strings.ContainsRune(exePath, '=') {
			parts = append(parts, "/bin/sh", "-c", QuotePOSIXShellArg(`exec "$0" "$@"`))
		}
	}
	parts = append(parts, QuotePOSIXShellArg(exePath))
	for _, a := range args {
		if strings.ContainsAny(a, "\r\n\x00") {
			return "", &EnvironmentError{Message: "提权参数包含非法控制字符。"}
		}
		parts = append(parts, QuotePOSIXShellArg(a))
	}
	shellCmd := strings.Join(parts, " ") + " >/dev/null 2>&1 </dev/null &"
	return "do shell script " + QuoteAppleScriptString(shellCmd) + " with administrator privileges", nil
}
