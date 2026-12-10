package infra

import (
	"path/filepath"
	"strings"

	"ovpn-manager/internal/version"
)

const (
	ManagedSystemdUnitName        = version.LinuxServiceName
	ManagedSystemdUnitPath        = "/etc/systemd/system/" + ManagedSystemdUnitName
	DefaultLinuxEnterpriseRootDir = "/var/lib/enterprise-vpn"
	DefaultLinuxServerDataDir     = DefaultLinuxEnterpriseRootDir + "/server"
	DefaultLinuxServerBinDir      = DefaultLinuxEnterpriseRootDir + "/bin"
	DefaultLinuxServerServiceExe  = DefaultLinuxServerBinDir + "/" + version.ServerBinaryName
)

// EscapeSystemdExecArg quotes and escapes an argument for a systemd ExecStart= directive,
// stripping ASCII control bytes (\r, \n, \x00) and escaping specifiers (%) and env vars ($)
// to prevent unit line injection and unintended expansion.
func EscapeSystemdExecArg(arg string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range arg {
		switch r {
		case '\r', '\n', 0:
			continue
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '%':
			b.WriteString(`%%`)
		case '$':
			b.WriteString(`$$`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// escapeSystemdPathValue formats a raw absolute path for directives such as WorkingDirectory=
// that natively accept spaces and reject surrounding double quotes per systemd.exec(5).
func escapeSystemdPathValue(p string) string {
	var b strings.Builder
	for _, r := range p {
		switch r {
		case '\r', '\n', 0:
			continue
		case '%':
			b.WriteString(`%%`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// RenderManagedSystemdUnit builds a dedicated systemd service unit invoking the self-hosted
// `enterprise-vpn-server service run` supervisor (providing startup stability gate, backoff self-healing,
// and in-process 20 MiB log rotation independent of external logrotate).
func RenderManagedSystemdUnit(paths RuntimePaths) (string, error) {
	if strings.TrimSpace(paths.OpenVPNExe) == "" {
		return "", &ServiceError{Message: "未检测到 openvpn 可执行文件。", Cause: ErrOpenVPNNotReady}
	}
	cfgPath := filepath.ToSlash(paths.ServerOVPN())
	if strings.TrimSpace(cfgPath) == "" {
		return "", &ServiceError{Message: "server.ovpn 路径未就绪。"}
	}
	serviceExe := strings.TrimSpace(paths.ServiceExe)
	if serviceExe == "" {
		serviceExe = DefaultLinuxServerServiceExe
	}
	dataDir := strings.TrimSpace(paths.DataDir)
	if dataDir == "" {
		dataDir = filepath.Dir(filepath.Dir(cfgPath))
	}
	dataDirSlash := filepath.ToSlash(dataDir)

	execParts := []string{
		EscapeSystemdExecArg(filepath.ToSlash(serviceExe)),
		"service",
		"run",
		"--data-dir",
		EscapeSystemdExecArg(dataDirSlash),
	}
	if paths.ExplicitOpenVPNDir && strings.TrimSpace(paths.OpenVPNDir) != "" {
		execParts = append(execParts, "--openvpn-dir", EscapeSystemdExecArg(filepath.ToSlash(strings.TrimSpace(paths.OpenVPNDir))))
	}
	execLine := strings.Join(execParts, " ")

	lines := []string{
		"[Unit]",
		"Description=Enterprise OpenVPN Managed Server",
		"After=network-online.target",
		"Wants=network-online.target",
		"",
		"[Service]",
		"Type=notify",
		"NotifyAccess=main",
		"TimeoutStartSec=30",
		"WorkingDirectory=" + escapeSystemdPathValue(dataDirSlash),
		"ExecStart=" + execLine,
		"Restart=on-failure",
		"RestartSec=5s",
		"KillMode=mixed",
		"TimeoutStopSec=15s",
		"LimitNOFILE=65536",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	}
	return strings.Join(lines, "\n"), nil
}

// ParseSystemdUnitArgs parses the ExecStart= line from a managed systemd unit file so
// re-running `service install` without `--data-dir` / `--openvpn-dir` preserves an
// existing custom deployment's paths rather than overwriting them with defaults.
func ParseSystemdUnitArgs(unitText string) (serviceExe, dataDir, openvpnDir string, ok bool) {
	inService := false
	for _, rawLine := range strings.Split(unitText, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inService = strings.EqualFold(line, "[Service]")
			continue
		}
		if !inService || !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
		if val == "" {
			continue
		}
		// Strip optional systemd ExecStart prefixes (-, @, +, !, !!, :) before tokenization.
		val = strings.TrimLeft(val, "-@+!:")
		args := splitSystemdExecArgs(val)
		if len(args) == 0 {
			return "", "", "", false
		}
		serviceExe = strings.TrimSpace(args[0])
		for i := 1; i < len(args); i++ {
			switch {
			case args[i] == "--data-dir" && i+1 < len(args):
				dataDir = strings.TrimSpace(args[i+1])
				i++
			case strings.HasPrefix(args[i], "--data-dir="):
				dataDir = strings.TrimSpace(strings.TrimPrefix(args[i], "--data-dir="))
			case args[i] == "--openvpn-dir" && i+1 < len(args):
				openvpnDir = strings.TrimSpace(args[i+1])
				i++
			case strings.HasPrefix(args[i], "--openvpn-dir="):
				openvpnDir = strings.TrimSpace(strings.TrimPrefix(args[i], "--openvpn-dir="))
			}
		}
		return serviceExe, dataDir, openvpnDir, serviceExe != "" && dataDir != ""
	}
	return "", "", "", false
}

func splitSystemdExecArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote := byte(0)
	hasToken := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(s) && inQuote == '"' {
				next := s[i+1]
				if next == '\\' || next == '"' {
					cur.WriteByte(next)
					i++
					continue
				}
			}
			if ch == inQuote {
				inQuote = 0
				continue
			}
			if (ch == '%' || ch == '$') && i+1 < len(s) && s[i+1] == ch {
				cur.WriteByte(ch)
				i++
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case ' ', '\t':
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		case '"', '\'':
			inQuote = ch
			hasToken = true
		case '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				hasToken = true
			}
		case '%', '$':
			hasToken = true
			if i+1 < len(s) && s[i+1] == ch {
				cur.WriteByte(ch)
				i++
			} else {
				cur.WriteByte(ch)
			}
		default:
			cur.WriteByte(ch)
			hasToken = true
		}
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}
