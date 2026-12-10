package infra

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

const (
	ManagedRuntimeMarkerFile     = ".enterprise-vpn-managed"
	ManagedServerRuntimeRoleFile = ".enterprise-vpn-server-managed"
	ManagedClientRuntimeRoleFile = ".enterprise-vpn-client-managed"
)

// RuntimePaths holds resolved application data and OpenVPN engine paths.
type RuntimePaths struct {
	AppDir                  string `json:"app_dir"`
	DataDir                 string `json:"data_dir"`
	OpenVPNDir              string `json:"openvpn_dir"`
	BinDir                  string `json:"bin_dir"`
	ConfigDir               string `json:"config_dir"`
	LogDir                  string `json:"log_dir"`
	OpenVPNExe              string `json:"openvpn_exe"`
	ServiceExe              string `json:"service_exe,omitempty"`
	AuthExeOverride         string `json:"-"`
	UnderUserProfile        bool   `json:"under_user_profile"`
	BundledRuntimeAvailable bool   `json:"bundled_runtime_available"`
	OpenVPNInstalled        bool   `json:"openvpn_installed"`
	ExplicitOpenVPNDir      bool   `json:"-"`
}

func (p RuntimePaths) PKIDir() string       { return filepath.Join(p.DataDir, "pki") }
func (p RuntimePaths) BackupDir() string    { return filepath.Join(p.DataDir, "backup") }
func (p RuntimePaths) TmpDir() string       { return filepath.Join(p.DataDir, "tmp") }
func (p RuntimePaths) UsersCSV() string     { return filepath.Join(p.DataDir, "users.csv") }
func (p RuntimePaths) MgmtPWFile() string   { return filepath.Join(p.DataDir, "management.pw") }
func (p RuntimePaths) SettingsFile() string { return filepath.Join(p.DataDir, "settings.json") }
func (p RuntimePaths) PIDFile() string      { return filepath.Join(p.DataDir, "openvpn.pid") }
func (p RuntimePaths) PKILockFile() string {
	if strings.TrimSpace(p.DataDir) == "" {
		return ""
	}
	return filepath.Join(p.DataDir, PKILockFileName)
}
func (p RuntimePaths) ActiveSessionsFile() string {
	if strings.TrimSpace(p.DataDir) == "" {
		return ""
	}
	return filepath.Join(p.DataDir, ActiveSessionsFileName)
}
func (p RuntimePaths) SessionsLockFile() string {
	if strings.TrimSpace(p.DataDir) == "" {
		return ""
	}
	return filepath.Join(p.DataDir, SessionsLockFileName)
}

func (p RuntimePaths) AuthExe() string {
	if s := strings.TrimSpace(p.ServiceExe); s != "" {
		return s
	}
	if s := strings.TrimSpace(p.AuthExeOverride); s != "" {
		return s
	}
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		if realExe, rerr := filepath.EvalSymlinks(exe); rerr == nil && realExe != "" {
			exe = realExe
		}
		return exe
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(p.AppDir, version.ServerBinaryName+".exe")
	}
	return filepath.Join(p.AppDir, version.ServerBinaryName)
}

func (p RuntimePaths) ServerOVPN() string {
	if p.ConfigDir == "" {
		return ""
	}
	return filepath.Join(p.ConfigDir, "server.ovpn")
}

func (p RuntimePaths) CCDDir() string {
	if p.ConfigDir == "" {
		return ""
	}
	return filepath.Join(p.ConfigDir, "ccd")
}

func (p RuntimePaths) ServerLog() string {
	if p.LogDir == "" {
		return ""
	}
	return filepath.Join(p.LogDir, "server.log")
}

func (p RuntimePaths) StatusLog() string {
	if p.LogDir == "" {
		return ""
	}
	return filepath.Join(p.LogDir, "openvpn-status.log")
}

func (p RuntimePaths) ToDomainServerPaths() domain.ServerPaths {
	authOpenVPNDir := ""
	if p.ExplicitOpenVPNDir {
		authOpenVPNDir = strings.TrimSpace(p.OpenVPNDir)
	}
	return domain.ServerPaths{
		CACert:           filepath.Join(p.ConfigDir, "ca.crt"),
		ServerCert:       filepath.Join(p.ConfigDir, "server.crt"),
		ServerKey:        filepath.Join(p.ConfigDir, "server.key"),
		TAKey:            filepath.Join(p.ConfigDir, "ta.key"),
		TmpDir:           p.TmpDir(),
		AuthExe:          p.AuthExe(),
		AuthDataDir:      p.DataDir,
		AuthOpenVPNDir:   authOpenVPNDir,
		CCDDir:           p.CCDDir(),
		StatusLog:        p.StatusLog(),
		ServerLog:        p.ServerLog(),
		MgmtPasswordFile: p.MgmtPWFile(),
	}
}

type DeployRuntimeResult struct {
	TargetDir     string   `json:"target_dir"`
	DriverVersion string   `json:"driver_version"`
	Fingerprint   string   `json:"fingerprint"`
	Steps         []string `json:"steps"`
}

type RuntimeCleanupResult struct {
	Steps   []string `json:"steps"`
	Warning string   `json:"warning,omitempty"`
}

// PlatformServiceName returns the OS-native managed server service name.
func PlatformServiceName() string {
	switch runtime.GOOS {
	case "windows":
		return version.ServiceName
	case "linux":
		return version.LinuxServiceName
	case "darwin":
		return version.DarwinServiceName
	default:
		return version.ServiceName
	}
}

func hasVerifiedManagedMarkerFile(dir, filename string) bool {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(filename) == "" {
		return false
	}
	markerPath := filepath.Join(dir, filename)
	if err := CheckNotReparsePoint(markerPath); err != nil {
		return false
	}
	info, ok := isSingleLinkRegularFile(markerPath)
	if !ok {
		return false
	}
	raw, err := ReadRegularFile(markerPath, 4096)
	if err != nil {
		return false
	}
	var hasManagedBy, hasFingerprint bool
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if trimmed == "managed_by=EnterpriseVPN" {
			hasManagedBy = true
		} else if strings.HasPrefix(trimmed, "fingerprint=") && strings.TrimSpace(strings.TrimPrefix(trimmed, "fingerprint=")) != "" {
			hasFingerprint = true
		}
	}
	if !hasManagedBy || !hasFingerprint {
		return false
	}
	return verifyManagedMarkerOwnership(markerPath, info)
}

// HasManagedRuntimeMarker reports whether dir contains a genuine, single-link,
// properly structured and privilege-owned marker written by DeployBundledServerRuntime.
func HasManagedRuntimeMarker(dir string) bool {
	return hasVerifiedManagedMarkerFile(dir, ManagedRuntimeMarkerFile)
}

// HasRuntimeRoleMarker reports whether dir contains a genuine, single-link, properly structured
// and privilege-owned role marker file (server or client).
func HasRuntimeRoleMarker(dir, roleFile string) bool {
	return hasVerifiedManagedMarkerFile(dir, roleFile)
}

// WriteRuntimeRoleMarker writes a server or client ownership role marker inside dir so
// co-located server and client installs never prune each other's fingerprint directories.
func WriteRuntimeRoleMarker(dir, roleFile, fingerprint string) error {
	content := fmt.Sprintf("managed_by=EnterpriseVPN\nfingerprint=%s\n", strings.TrimSpace(fingerprint))
	return AtomicWriteText(filepath.Join(dir, roleFile), content, 0o644, nil)
}

// WriteManagedRuntimeMarker writes the managed runtime marker file inside dir.
func WriteManagedRuntimeMarker(dir, fingerprint string) error {
	content := fmt.Sprintf("managed_by=EnterpriseVPN\nfingerprint=%s\n", strings.TrimSpace(fingerprint))
	return AtomicWriteText(filepath.Join(dir, ManagedRuntimeMarkerFile), content, 0o644, nil)
}

// IsManagedBrandParentDir checks whether parentDir is the platform brand root folder (EnterpriseVPN or enterprise-vpn).
func IsManagedBrandParentDir(parentDir string) bool {
	base := filepath.Base(filepath.Clean(parentDir))
	switch runtime.GOOS {
	case "windows":
		return strings.EqualFold(base, "EnterpriseVPN")
	case "linux":
		return base == "enterprise-vpn"
	case "darwin":
		return base == "EnterpriseVPN"
	default:
		return base == "enterprise-vpn"
	}
}

// RemoveDirIfEmpty removes dir only when it exists, is not a reparse point, and has zero entries.
func RemoveDirIfEmpty(dir string) (bool, error) {
	if strings.TrimSpace(dir) == "" {
		return false, nil
	}
	if err := CheckNotReparsePoint(dir); err != nil {
		return false, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if len(entries) != 0 {
		return false, nil
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	return true, nil
}

// buildAdminRelaunchArgs prepends `--wait-exit-pid <currentPID>` while stripping any
// stale `--wait-exit-pid` / `-wait-exit-pid` flags before `--` so an elevated relaunch
// waits for the exiting process to release explicit `--listen` sockets.
func buildAdminRelaunchArgs(args []string, currentPID int) []string {
	filtered := make([]string, 0, len(args)+2)
	if currentPID > 0 {
		filtered = append(filtered, "--wait-exit-pid", strconv.Itoa(currentPID))
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			filtered = append(filtered, args[i:]...)
			break
		}
		if arg == "--wait-exit-pid" || arg == "-wait-exit-pid" {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "--wait-exit-pid=") || strings.HasPrefix(arg, "-wait-exit-pid=") {
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered
}

// isUnixSystemBinaryDir reports whether p is a standard read-only/system Unix binary directory
// where server config and log subdirectories must never be created.
func isUnixSystemBinaryDir(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(trimmed))
	switch clean {
	case "/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin",
		"/usr/local", "/usr/local/bin", "/usr/local/sbin",
		"/opt/homebrew", "/opt/homebrew/bin", "/opt/homebrew/sbin",
		"/opt/local", "/opt/local/bin", "/opt/local/sbin":
		return true
	default:
		return false
	}
}

// useDataDirForExplicitUnixOpenVPN reports whether an explicit Unix --openvpn-dir value points
// to a regular file (e.g. /usr/sbin/openvpn) or a system binary directory, in which case
// ConfigDir and LogDir must remain under DataDir rather than <absOvpn>/config and <absOvpn>/log.
func useDataDirForExplicitUnixOpenVPN(absOvpn string) bool {
	if isUnixSystemBinaryDir(absOvpn) {
		return true
	}
	if info, err := os.Stat(absOvpn); err == nil && !info.IsDir() {
		return true
	}
	if realPath, err := filepath.EvalSymlinks(absOvpn); err == nil && isUnixSystemBinaryDir(realPath) {
		return true
	}
	return false
}
