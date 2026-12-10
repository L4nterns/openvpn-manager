//go:build windows

package infra

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/bundled"
)

const (
	// WindowsDCOMinBuild is the minimum Windows 10 / Windows Server build required by ovpn-dco 2.8.x
	// (imports ExAllocatePool2 and NetAdapterCx 2.0, introduced in Windows 10 2004 / Build 19041
	// and Windows Server 2022 / Build 20348). Older builds such as Windows Server 2016 (14393) and
	// Windows Server 2019 (17763) automatically use the bundled Microsoft WHQL-signed tap-windows6 driver.
	WindowsDCOMinBuild uint32 = 19041
)

// WindowsDriverMode identifies the active Windows virtual tunnel driver selected for the host OS build.
type WindowsDriverMode string

const (
	WindowsDriverDCO WindowsDriverMode = "ovpn-dco"
	WindowsDriverTAP WindowsDriverMode = "tap-windows6"
)

var windowsNtVersionFn = windows.RtlGetNtVersionNumbers

// DetectWindowsDriverModeForVersion selects ovpn-dco on Windows 10 2004+ / Win11 / Server 2022+
// and tap-windows6 on older Windows Server 2016 / 2019 / early Windows 10 builds.
func DetectWindowsDriverModeForVersion(major, build uint32) WindowsDriverMode {
	realBuild := build & 0xFFFF
	if major > 10 || (major == 10 && realBuild >= WindowsDCOMinBuild) {
		return WindowsDriverDCO
	}
	return WindowsDriverTAP
}

// DetectWindowsDriverMode detects the appropriate Windows tunnel driver for the running OS build.
func DetectWindowsDriverMode() WindowsDriverMode {
	fn := windowsNtVersionFn
	if fn == nil {
		fn = windows.RtlGetNtVersionNumbers
	}
	major, _, build := fn()
	return DetectWindowsDriverModeForVersion(major, build)
}

// IsWindowsTAPMode reports whether the host Windows build requires tap-windows6 compatibility mode.
func IsWindowsTAPMode() bool {
	return DetectWindowsDriverMode() == WindowsDriverTAP
}

// WindowsOSVersionString returns the true Windows NT major.minor.build version string.
func WindowsOSVersionString() string {
	fn := windowsNtVersionFn
	if fn == nil {
		fn = windows.RtlGetNtVersionNumbers
	}
	major, minor, build := fn()
	return fmt.Sprintf("%d.%d.%d", major, minor, build&0xFFFF)
}

// IsTAP reports whether this driver mode is tap-windows6.
func (m WindowsDriverMode) IsTAP() bool {
	return m == WindowsDriverTAP
}

// HWID returns the tapctl --hwid hardware ID for this driver mode.
func (m WindowsDriverMode) HWID() string {
	if m == WindowsDriverTAP {
		return `root\tap0901`
	}
	return "ovpn-dco"
}

// InfFileName returns the lowercase original INF file name in Windows DriverStore / pnputil.
func (m WindowsDriverMode) InfFileName() string {
	if m == WindowsDriverTAP {
		return "oemvista.inf"
	}
	return "ovpn-dco.inf"
}

// RelDriverInf returns the relative INF path inside the bundled Windows runtime archive.
func (m WindowsDriverMode) RelDriverInf() string {
	if m == WindowsDriverTAP {
		return bundled.RelTapDriverInf
	}
	return bundled.RelDriverInf
}

// DisplayName returns the concise driver display name shown in logs and UI.
func (m WindowsDriverMode) DisplayName() string {
	if m == WindowsDriverTAP {
		return "tap-windows6"
	}
	return "ovpn-dco"
}

// MatchesAdapterDriver checks whether a tapctl / openvpn --show-adapters driver column matches this mode.
func (m WindowsDriverMode) MatchesAdapterDriver(driver string) bool {
	drv := strings.ToLower(strings.TrimSpace(driver))
	if drv == "" {
		return false
	}
	if m == WindowsDriverTAP {
		if strings.Contains(drv, "visctap") || strings.Contains(drv, "viscosity") {
			return false
		}
		return strings.Contains(drv, "tap0901") || strings.Contains(drv, "tap-windows") || strings.Contains(drv, "tap-win")
	}
	return strings.Contains(drv, "ovpn-dco") || strings.Contains(drv, "ovpn_dco")
}

// FormatWindowsCmdError returns a non-empty human-readable failure detail for a failed Windows command,
// falling back to the exit code (hex + decimal) or Go error (e.g. timeout / spawn failure) when stdout/stderr is empty.
func FormatWindowsCmdError(out []byte, err error) string {
	if msg := strings.TrimSpace(string(out)); msg != "" {
		return msg
	}
	if err == nil {
		return "未知错误"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		return fmt.Sprintf("命令异常退出（退出码 0x%X / %d）", uint32(code), code)
	}
	return err.Error()
}

func splitPnputilKeyValue(line string) (string, bool) {
	if idx := strings.IndexByte(line, ':'); idx >= 0 {
		return strings.TrimSpace(line[idx+1:]), true
	}
	if idx := strings.Index(line, "："); idx >= 0 {
		return strings.TrimSpace(line[idx+len("："):]), true
	}
	return "", false
}

func isExactOEMInfName(val string) bool {
	s := strings.ToLower(strings.TrimSpace(val))
	if !strings.HasPrefix(s, "oem") || !strings.HasSuffix(s, ".inf") {
		return false
	}
	digits := s[len("oem") : len(s)-len(".inf")]
	if len(digits) == 0 {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

func isOfficialTAPWindowsProvider(val string) bool {
	low := strings.ToLower(strings.TrimSpace(val))
	return strings.Contains(low, "tap-windows provider") || strings.Contains(low, "openvpn")
}

// ParsePnputilDriverInfsForMode extracts published oemXX.inf names associated with mode
// across English and localized Windows pnputil /enum-drivers outputs.
// Matching uses exact Original Name equality and, for tap-windows6 (OemVista.inf), requires
// a positive official TAP-Windows / OpenVPN Provider match so third-party VPN drivers that reuse
// the generic OemVista.inf filename with custom providers/HWIDs (e.g. SparkLabs VPN, NordVPN, PIA)
// are never touched or mistaken for official root\tap0901.
func ParsePnputilDriverInfsForMode(out string, mode WindowsDriverMode) []string {
	targetInf := mode.InfFileName()
	normalized := strings.ReplaceAll(out, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	seen := make(map[string]struct{})
	var infs []string

	var (
		curPublished       string
		curMatchedInf      bool
		curMatchedProvider bool
	)
	flush := func() {
		if curPublished != "" && curMatchedInf && (mode != WindowsDriverTAP || curMatchedProvider) {
			if _, dup := seen[curPublished]; !dup {
				seen[curPublished] = struct{}{}
				infs = append(infs, curPublished)
			}
		}
		curPublished = ""
		curMatchedInf = false
		curMatchedProvider = false
	}

	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			flush()
			continue
		}
		val, ok := splitPnputilKeyValue(line)
		if !ok || val == "" {
			continue
		}
		if isExactOEMInfName(val) {
			if curPublished != "" {
				flush()
			}
			curPublished = strings.ToLower(val)
			continue
		}
		if strings.EqualFold(val, targetInf) {
			curMatchedInf = true
			continue
		}
		if mode == WindowsDriverTAP && isOfficialTAPWindowsProvider(val) {
			curMatchedProvider = true
		}
	}
	flush()
	return infs
}

// CheckWindowsDriverInFileRepository scans Windows DriverStore\FileRepository read-only for mode's
// authentic driver binary (ovpn-dco.inf_*\ovpn-dco.sys or oemvista.inf_*\tap0901.sys with official
// TAP-Windows / OpenVPN provider metadata in OemVista.inf).
// Returning readable=false indicates DriverStore itself could not be read.
func CheckWindowsDriverInFileRepository(mode WindowsDriverMode, driverStoreDir string) (installed bool, readable bool) {
	if mode == "" {
		mode = DetectWindowsDriverMode()
	}
	dir := strings.TrimSpace(driverStoreDir)
	if dir == "" {
		dir = filepath.Join(ResolveWindowsSystemRootDir(), "System32", "DriverStore", "FileRepository")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, false
	}
	infPrefix := "ovpn-dco.inf_"
	sysName := "ovpn-dco.sys"
	if mode.IsTAP() {
		infPrefix = "oemvista.inf_"
		sysName = "tap0901.sys"
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(entry.Name()), infPrefix) {
			continue
		}
		pkgDir := filepath.Join(dir, entry.Name())
		sysPath := filepath.Join(pkgDir, sysName)
		info, statErr := os.Stat(sysPath)
		if statErr != nil || info.IsDir() || info.Size() == 0 {
			continue
		}
		if mode.IsTAP() {
			infRaw, rerr := ReadRegularFile(filepath.Join(pkgDir, "OemVista.inf"), 64*1024)
			if rerr != nil {
				continue
			}
			lowInf := strings.ToLower(string(infRaw))
			if !strings.Contains(lowInf, "tap0901") ||
				(!strings.Contains(lowInf, "tap-windows provider") && !strings.Contains(lowInf, "openvpn")) {
				continue
			}
		}
		return true, true
	}
	return false, true
}
