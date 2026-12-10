package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

type Options struct {
	Paths             infra.RuntimePaths
	Payloads          EmbeddedPayloads
	SelfExePath       string
	ACL               infra.ACLManager
	ServiceCtl        infra.ServiceController
	NetInspector      infra.NetworkInspector
	DeployRuntimeFn   func(targetDir string, acl infra.ACLManager) (infra.DeployRuntimeResult, error)
	CleanupRuntimeFn  func(paths infra.RuntimePaths) (infra.RuntimeCleanupResult, error)
	MgmtPort          int
	AllowUserProfile  bool
	Offline           bool
	SkipPostStartWait bool
	Now               func() time.Time
}

// Services coordinates PKI, configuration deployment, account CRUD, exports, and live session control.
type Services struct {
	mu                    sync.Mutex
	paths                 infra.RuntimePaths
	payloads              EmbeddedPayloads
	selfExePath           string
	acl                   infra.ACLManager
	serviceCtl            infra.ServiceController
	customServiceCtl      bool
	netInspector          infra.NetworkInspector
	deployRuntimeFn       func(targetDir string, acl infra.ACLManager) (infra.DeployRuntimeResult, error)
	cleanupRuntimeFn      func(paths infra.RuntimePaths) (infra.RuntimeCleanupResult, error)
	pkiStore              *infra.PKIStore
	accountRepo           *infra.AccountRepository
	settingsRepo          *infra.SettingsRepository
	settings              infra.ServerSettings
	mgmtPort              int
	allowUserProfile      bool
	offline               bool
	skipPostStartWait     bool
	postStartWaitTimeout  time.Duration
	postStartPollInterval time.Duration
	nowFn                 func() time.Time

	sessionsCache   []domain.OnlineSession
	sessionsCacheAt time.Time
	sessionsCacheOK bool

	// onListAccounts is an optional test hook invoked whenever users.csv is loaded.
	onListAccounts func()
}

const (
	sessionsStatusCacheTTL = 4500 * time.Millisecond
	maxServerOVPNBackups   = 10
)

var (
	isCurrentProcessAdminFn         = infra.IsCurrentProcessAdmin
	verifyAdminOwnedWindowsFn       = infra.VerifyAdminOwnedWindows
	ensureTrustedWindowsSystemDirFn = infra.EnsureTrustedWindowsSystemDir
)

func isSettingsSourceAdminTrusted(dataDir, settingsPath string) bool {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(settingsPath) == "" {
		return false
	}
	cleanData := filepath.Clean(dataDir)
	parent := filepath.Dir(cleanData)
	if infra.IsManagedBrandParentDir(parent) {
		if err := verifyAdminOwnedWindowsFn(parent); err != nil {
			return false
		}
	}
	if err := verifyAdminOwnedWindowsFn(cleanData); err != nil {
		return false
	}
	if err := verifyAdminOwnedWindowsFn(settingsPath); err != nil {
		return false
	}
	return true
}

func (s *Services) invalidateSessionsCacheLocked() {
	s.sessionsCache = nil
	s.sessionsCacheAt = time.Time{}
	s.sessionsCacheOK = false
}

func (s *Services) fetchOnlineSessionsLocked() ([]domain.OnlineSession, error) {
	now := s.nowFn()
	if s.sessionsCacheOK && !s.sessionsCacheAt.IsZero() && now.Sub(s.sessionsCacheAt) < sessionsStatusCacheTTL {
		out := make([]domain.OnlineSession, len(s.sessionsCache))
		copy(out, s.sessionsCache)
		return out, nil
	}
	sessions, err := s.mgmtClientLocked().FetchStatusV3()
	if err != nil {
		s.invalidateSessionsCacheLocked()
		return nil, err
	}
	s.sessionsCache = make([]domain.OnlineSession, len(sessions))
	copy(s.sessionsCache, sessions)
	s.sessionsCacheAt = now
	s.sessionsCacheOK = true
	return sessions, nil
}

func NewServices(opts Options) *Services {
	acl := opts.ACL
	if acl == nil {
		acl = infra.NewSystemACLManager()
	}
	customServiceCtl := opts.ServiceCtl != nil
	isAdmin := infra.IsCurrentProcessAdmin()
	if opts.ServiceCtl != nil {
		isAdmin = opts.ServiceCtl.IsAdmin()
	}
	netInsp := opts.NetInspector
	if netInsp == nil {
		netInsp = infra.NewSystemNetworkInspector()
	}
	deployFn := opts.DeployRuntimeFn
	if deployFn == nil {
		deployFn = infra.DeployBundledServerRuntime
	}
	cleanupFn := opts.CleanupRuntimeFn
	if cleanupFn == nil {
		cleanupFn = infra.CleanupBundledServerRuntime
	}
	mgmtPort := opts.MgmtPort
	if mgmtPort <= 0 {
		mgmtPort = version.MgmtPort
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	settingsPath := opts.Paths.SettingsFile()
	settingsRepo := &infra.SettingsRepository{Path: settingsPath, ACL: acl}
	settingsAdminTrustRequired := !opts.Offline && !opts.AllowUserProfile && isCurrentProcessAdminFn()
	settingsTrusted := true
	if settingsAdminTrustRequired {
		if _, statErr := os.Lstat(settingsPath); statErr == nil {
			settingsTrusted = isSettingsSourceAdminTrusted(opts.Paths.DataDir, settingsPath)
		}
	}

	var loadedSettings infra.ServerSettings
	if settingsTrusted {
		var err error
		loadedSettings, _, err = settingsRepo.LoadOrQuarantine(opts.Paths.BackupDir(), isAdmin)
		if err != nil {
			loadedSettings = infra.DefaultServerSettings()
		}
	} else {
		loadedSettings = infra.DefaultServerSettings()
	}

	paths := opts.Paths
	if opts.Offline {
		paths.ServiceExe = ""
	} else if loadedSettings.OpenVPNDir != "" && !paths.ExplicitOpenVPNDir {
		if settingsAdminTrustRequired && !isSettingsSourceAdminTrusted(paths.DataDir, settingsPath) {
			loadedSettings.OpenVPNDir = ""
		} else {
			paths = infra.ResolveRuntimePaths(paths.AppDir, paths.DataDir, loadedSettings.OpenVPNDir)
			paths.ExplicitOpenVPNDir = false
		}
	}
	if strings.TrimSpace(opts.SelfExePath) != "" && strings.TrimSpace(paths.ServiceExe) == "" {
		selfCanonical := strings.TrimSpace(opts.SelfExePath)
		if realExe, rerr := filepath.EvalSymlinks(selfCanonical); rerr == nil && realExe != "" {
			selfCanonical = realExe
		}
		paths.AuthExeOverride = selfCanonical
	}

	serviceCtl := opts.ServiceCtl
	if serviceCtl == nil {
		serviceCtl = infra.NewSystemServiceController(paths)
	}

	return &Services{
		paths:             paths,
		payloads:          opts.Payloads,
		selfExePath:       strings.TrimSpace(opts.SelfExePath),
		acl:               acl,
		serviceCtl:        serviceCtl,
		customServiceCtl:  customServiceCtl,
		netInspector:      netInsp,
		deployRuntimeFn:   deployFn,
		cleanupRuntimeFn:  cleanupFn,
		pkiStore:          &infra.PKIStore{ACL: acl, Now: nowFn},
		accountRepo:       &infra.AccountRepository{CSVPath: paths.UsersCSV(), ACL: acl},
		settingsRepo:      settingsRepo,
		settings:          loadedSettings,
		mgmtPort:          mgmtPort,
		allowUserProfile:  opts.AllowUserProfile,
		offline:           opts.Offline,
		skipPostStartWait: opts.SkipPostStartWait,
		nowFn:             nowFn,
	}
}

func (s *Services) refreshServiceCtlLocked() {
	if s.offline {
		s.paths.ServiceExe = ""
	}
	if strings.TrimSpace(s.selfExePath) != "" && strings.TrimSpace(s.paths.ServiceExe) == "" {
		selfCanonical := strings.TrimSpace(s.selfExePath)
		if realExe, rerr := filepath.EvalSymlinks(selfCanonical); rerr == nil && realExe != "" {
			selfCanonical = realExe
		}
		s.paths.AuthExeOverride = selfCanonical
	}
	if !s.customServiceCtl {
		s.serviceCtl = infra.NewSystemServiceController(s.paths)
	}
}

func (s *Services) mgmtClientLocked() *infra.MgmtClient {
	return &infra.MgmtClient{
		Host:            version.MgmtHost,
		Port:            s.mgmtPort,
		PasswordFile:    s.paths.MgmtPWFile(),
		ExpectedExePath: s.paths.OpenVPNExe,
		NetInspector:    s.netInspector,
	}
}

func (s *Services) readAppliedServerConfigLocked() (*domain.ParsedServerConfig, error) {
	ovpnPath := s.paths.ServerOVPN()
	if ovpnPath == "" {
		return nil, &domain.ConfigDriftError{Message: "OpenVPN 配置目录未就绪。"}
	}
	raw, err := infra.ReadRegularFile(ovpnPath, 512*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, &domain.ConfigDriftError{Message: "尚未部署 server.ovpn 服务端配置文件。"}
		}
		return nil, &domain.ConfigDriftError{Message: fmt.Sprintf("读取 server.ovpn 失败：%v", err)}
	}
	return domain.ParseServerConfig(string(raw))
}

func (s *Services) findConflictingOVPNLocked() []string {
	if s.paths.ConfigDir == "" {
		return nil
	}
	entries, err := os.ReadDir(s.paths.ConfigDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		lower := strings.ToLower(e.Name())
		if strings.HasSuffix(lower, ".ovpn") && lower != "server.ovpn" {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func (s *Services) listAccountsLocked() ([]domain.Account, error) {
	if s.onListAccounts != nil {
		s.onListAccounts()
	}
	return s.accountRepo.ListAll()
}

func samePath(a, b string) bool {
	if a == "" || b == "" {
		return a == b
	}
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	if ca == cb {
		return true
	}
	ra, erra := filepath.EvalSymlinks(ca)
	rb, errb := filepath.EvalSymlinks(cb)
	if erra == nil && errb == nil && ra != "" && rb != "" {
		return filepath.Clean(ra) == filepath.Clean(rb)
	}
	return false
}

func isPathWithinDir(target, base string) bool {
	if strings.TrimSpace(target) == "" || strings.TrimSpace(base) == "" {
		return false
	}
	absTarget, err1 := filepath.Abs(target)
	absBase, err2 := filepath.Abs(base)
	if err1 != nil || err2 != nil {
		return false
	}
	cleanTarget := filepath.Clean(absTarget)
	cleanBase := filepath.Clean(absBase)
	if samePath(cleanTarget, cleanBase) {
		return true
	}
	if runtime.GOOS == "windows" {
		tLower := strings.ToLower(cleanTarget)
		bLower := strings.ToLower(cleanBase)
		if !strings.HasSuffix(bLower, string(filepath.Separator)) {
			bLower += string(filepath.Separator)
		}
		return strings.HasPrefix(tLower, bLower)
	}
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	return rel != ".." && !strings.HasPrefix(rel, "../")
}

// pruneServerOVPNBackups keeps only the newest maxKeep regular server.ovpn-* backup files
// inside backupDir without following symlinks or reparse points, leaving pki-* and other entries intact.
func pruneServerOVPNBackups(backupDir string, maxKeep int) {
	if strings.TrimSpace(backupDir) == "" || maxKeep < 0 {
		return
	}
	if err := infra.CheckNotReparsePoint(backupDir); err != nil {
		return
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return
	}
	type backupItem struct {
		name    string
		path    string
		modTime time.Time
	}
	var items []backupItem
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			continue
		}
		if !strings.HasPrefix(entry.Name(), "server.ovpn-") {
			continue
		}
		full := filepath.Join(backupDir, entry.Name())
		if rp, rerr := infra.IsReparsePoint(full); rerr != nil || rp {
			continue
		}
		info, ierr := entry.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			continue
		}
		items = append(items, backupItem{
			name:    entry.Name(),
			path:    full,
			modTime: info.ModTime(),
		})
	}
	if len(items) <= maxKeep {
		return
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].modTime.Equal(items[j].modTime) {
			return items[i].modTime.After(items[j].modTime)
		}
		return items[i].name > items[j].name
	})
	for _, old := range items[maxKeep:] {
		if rp, rerr := infra.IsReparsePoint(old.path); rerr == nil && !rp {
			_ = os.Remove(old.path)
		}
	}
}

func pathsMatchServerConfig(parsed *domain.ParsedServerConfig, paths infra.RuntimePaths, mgmtPort int) bool {
	want := paths.ToDomainServerPaths()
	return samePath(parsed.Paths.AuthExe, want.AuthExe) &&
		samePath(parsed.Paths.AuthDataDir, want.AuthDataDir) &&
		samePath(parsed.Paths.AuthOpenVPNDir, want.AuthOpenVPNDir) &&
		samePath(parsed.Paths.CCDDir, want.CCDDir) &&
		samePath(parsed.Paths.TmpDir, want.TmpDir) &&
		samePath(parsed.Paths.MgmtPasswordFile, want.MgmtPasswordFile) &&
		samePath(parsed.Paths.CACert, want.CACert) &&
		samePath(parsed.Paths.ServerCert, want.ServerCert) &&
		samePath(parsed.Paths.ServerKey, want.ServerKey) &&
		samePath(parsed.Paths.TAKey, want.TAKey) &&
		samePath(parsed.Paths.StatusLog, want.StatusLog) &&
		samePath(parsed.Paths.ServerLog, want.ServerLog) &&
		parsed.MgmtHost == version.MgmtHost &&
		parsed.MgmtPort == mgmtPort
}

func (s *Services) InspectHealth() HealthSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	snap := HealthSnapshot{
		Version:                 version.Version,
		OS:                      runtime.GOOS,
		Arch:                    runtime.GOARCH,
		IsAdmin:                 s.serviceCtl.IsAdmin(),
		Paths:                   s.paths,
		Settings:                s.settings,
		ServiceName:             infra.PlatformServiceName(),
		CanDeployBundledRuntime: s.paths.BundledRuntimeAvailable,
		HasClientStubWindows:    len(s.payloads.ClientStubWindows) > 0,
		HasClientStubLinux:      len(s.payloads.ClientStubLinux) > 0,
		HasClientStubDarwin:     len(s.payloads.ClientStubDarwin) > 0,
	}

	if st, err := s.serviceCtl.QueryState(); err == nil {
		snap.ServiceState = st
	} else {
		snap.ServiceState = domain.ServiceUnknown
	}
	if snap.ServiceState != domain.ServiceNotInstalled && snap.ServiceState != domain.ServiceUnknown {
		if auto, err := s.serviceCtl.QueryAutoStart(); err == nil {
			snap.ServiceAutoStart = auto
		}
	}

	snap.Cert = s.pkiStore.InspectPKI(s.paths.PKIDir())
	snap.ConflictingOVPNFiles = s.findConflictingOVPNLocked()

	if fwd, err := s.netInspector.IsIPv4ForwardingEnabled(); err == nil {
		snap.IPv4ForwardingEnabled = fwd
	}
	if mgmtUp, err := s.netInspector.IsPortListening(domain.ProtoTCP, s.mgmtPort, version.MgmtHost); err == nil {
		snap.MgmtListening = mgmtUp
	}

	var drifts []domain.DriftFlag
	addDrift := func(f domain.DriftFlag) {
		drifts = append(drifts, f)
	}

	if s.paths.UnderUserProfile && !s.allowUserProfile {
		addDrift(domain.DriftUserProfileDir)
	}
	if !snap.Cert.Present || !snap.Cert.Valid {
		addDrift(domain.DriftPKIMissing)
	}
	if len(snap.ConflictingOVPNFiles) > 0 {
		addDrift(domain.DriftConflictingOVPN)
	}

	accounts, acctErr := s.listAccountsLocked()
	if acctErr == nil {
		snap.Accounts = accounts
	}

	parsed, parseErr := s.readAppliedServerConfigLocked()
	if parseErr != nil {
		addDrift(domain.DriftUnconfigured)
	} else {
		cfgCopy := parsed.Network
		snap.AppliedConfig = &cfgCopy
		snap.AppliedIRoutes = append([]string(nil), parsed.ClientIRoutes...)

		if up, err := s.netInspector.IsPortListening(parsed.Network.Proto, parsed.Network.Port, parsed.Network.BindIP); err == nil {
			snap.PortListening = up
		}
		if !pathsMatchServerConfig(parsed, s.paths, s.mgmtPort) {
			addDrift(domain.DriftPathMismatch)
		}
		if snap.Cert.Valid && s.paths.ConfigDir != "" {
			if matched, err := s.pkiStore.CheckDeployedPKIMatches(s.paths.PKIDir(), s.paths.ConfigDir); err != nil || !matched {
				addDrift(domain.DriftPKIMismatch)
			}
		}
		if acctErr == nil {
			desiredIRoutes := domain.CollectActiveClientIRoutes(accounts, s.nowFn())
			if !reflect.DeepEqual(desiredIRoutes, parsed.ClientIRoutes) {
				addDrift(domain.DriftIRouteUnapplied)
			}
		}
	}

	if snap.ServiceState == domain.ServiceRunning && snap.MgmtListening {
		if sessions, err := s.fetchOnlineSessionsLocked(); err == nil {
			snap.OnlineSessions = sessions
			snap.OnlineCount = len(sessions)
			for _, sess := range sessions {
				snap.TotalBytesRx += sess.BytesRx
				snap.TotalBytesTx += sess.BytesTx
			}
		}
	} else {
		s.invalidateSessionsCacheLocked()
	}

	sort.Slice(drifts, func(i, j int) bool { return drifts[i] < drifts[j] })
	snap.DriftFlags = drifts
	return snap
}

func (s *Services) requireAdminLocked() error {
	if !s.serviceCtl.IsAdmin() {
		return &infra.EnvironmentError{Message: "当前操作需要管理员（root）权限。", Cause: infra.ErrPermissionDenied}
	}
	return nil
}

func (s *Services) requireSafeDataDirLocked() error {
	if s.paths.UnderUserProfile && !s.allowUserProfile {
		return &infra.EnvironmentError{Message: fmt.Sprintf("禁止在用户个人目录或临时目录运行服务端数据存储，请使用默认机器级目录（%s）或通过 --data-dir 指定系统目录。", infra.DefaultServerDataDir())}
	}
	if err := infra.CheckNotReparsePoint(s.paths.DataDir); err != nil {
		return err
	}
	if rp, err := infra.TreeHasReparsePoint(s.paths.DataDir); err != nil {
		return err
	} else if rp {
		return &infra.EnvironmentError{Message: "数据目录内检测到非法符号链接或重解析点。", Cause: infra.ErrReparsePoint}
	}
	return nil
}

func (s *Services) ensureDataDirLocked() error {
	if !s.allowUserProfile && !s.offline && isCurrentProcessAdminFn() {
		if err := ensureTrustedWindowsSystemDirFn(s.paths.DataDir, false); err != nil {
			return err
		}
	} else {
		if _, err := infra.EnsureManagedServerDir(s.paths.DataDir); err != nil {
			return err
		}
	}
	parent := filepath.Dir(filepath.Clean(s.paths.DataDir))
	if infra.IsManagedBrandParentDir(parent) {
		if err := s.acl.RestrictRuntimeDir(parent); err != nil {
			return err
		}
	}
	return s.acl.LockDataRootDir(s.paths.DataDir)
}

func validatePurgeDataDirSafe(dataDir string) error {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return &infra.EnvironmentError{Message: "数据目录路径为空，已拒绝执行清除数据操作。"}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return &infra.EnvironmentError{Message: fmt.Sprintf("解析数据目录路径失败 %s：%v", dataDir, err), Cause: err}
	}
	cleaned := filepath.Clean(abs)
	if filepath.Dir(cleaned) == cleaned {
		return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对磁盘根目录执行清除数据操作：%s", cleaned)}
	}
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	restSlash := strings.Trim(filepath.ToSlash(rest), "/")
	if restSlash == "" {
		return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对磁盘根目录执行清除数据操作：%s", cleaned)}
	}
	parts := strings.Split(restSlash, "/")
	if len(parts) < 2 {
		return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对系统顶层目录执行清除数据操作：%s", cleaned)}
	}
	normLower := strings.ToLower(restSlash)
	protectedExact := map[string]bool{
		"bin": true, "boot": true, "dev": true, "etc": true, "home": true,
		"lib": true, "lib64": true, "media": true, "mnt": true, "opt": true,
		"proc": true, "root": true, "run": true, "sbin": true, "srv": true,
		"sys": true, "tmp": true, "usr": true, "usr/bin": true, "usr/lib": true,
		"usr/local": true, "var": true, "var/lib": true, "var/log": true,
		"var/run": true, "var/tmp": true,
		"windows": true, "windows/system32": true, "windows/syswow64": true,
		"programdata": true, "program files": true, "program files (x86)": true,
		"users": true, "users/public": true, "users/default": true,
		"applications": true, "library": true, "library/application support": true,
		"library/launchdaemons": true, "library/launchagents": true,
		"system": true, "system/library": true, "private": true,
		"private/etc": true, "private/tmp": true, "private/var": true,
	}
	if protectedExact[normLower] {
		return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对系统关键目录执行清除数据操作：%s", cleaned)}
	}
	for _, prefix := range []string{"windows/", "bin/", "boot/", "dev/", "etc/", "lib/", "lib64/", "proc/", "sbin/", "sys/", "usr/", "system/", "private/etc/"} {
		if strings.HasPrefix(normLower, prefix) {
			return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对系统目录子路径执行清除数据操作：%s", cleaned)}
		}
	}
	for _, envKey := range []string{"SystemRoot", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "USERPROFILE", "HOME"} {
		if envVal := strings.TrimSpace(os.Getenv(envKey)); envVal != "" {
			if envAbs, eErr := filepath.Abs(envVal); eErr == nil && samePath(cleaned, envAbs) {
				return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对系统或用户根目录执行清除数据操作：%s", cleaned)}
			}
		}
	}
	if tmpAbs, tErr := filepath.Abs(os.TempDir()); tErr == nil && samePath(cleaned, tmpAbs) {
		return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对系统临时根目录执行清除数据操作：%s", cleaned)}
	}
	if infra.IsManagedBrandParentDir(cleaned) {
		return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对共享品牌根目录执行清除数据操作（会误删同机客户端或共享运行时）：%s", cleaned)}
	}
	brandRoots := []string{
		`C:\ProgramData\EnterpriseVPN`,
		"/var/lib/enterprise-vpn",
		"/Library/Application Support/EnterpriseVPN",
	}
	if defData := strings.TrimSpace(infra.DefaultServerDataDir()); defData != "" {
		if defParent := filepath.Dir(filepath.Clean(defData)); defParent != "" {
			brandRoots = append(brandRoots, defParent)
		}
	}
	for _, brandRoot := range brandRoots {
		if samePath(cleaned, brandRoot) || isPathWithinDir(brandRoot, cleaned) {
			return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对包含共享品牌根目录的路径执行清除数据操作：%s", cleaned)}
		}
	}
	// Reject shared brand subdirectories (runtime, bin, service, sessions, logs, run, etc.)
	// under any managed brand root so a misconfigured --data-dir cannot wipe co-located components.
	reservedBrandSubdirs := map[string]bool{
		"runtime":  true,
		"bin":      true,
		"service":  true,
		"sessions": true,
		"logs":     true,
		"run":      true,
		"client":   true,
		"webview":  true,
		"webview2": true,
	}
	for cur := cleaned; ; {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		parentBase := filepath.Base(parent)
		isBrand := infra.IsManagedBrandParentDir(parent) ||
			strings.EqualFold(parentBase, "EnterpriseVPN") ||
			strings.EqualFold(parentBase, "enterprise-vpn")
		if !isBrand {
			for _, br := range brandRoots {
				if samePath(parent, br) {
					isBrand = true
					break
				}
			}
		}
		if isBrand {
			child := strings.ToLower(filepath.Base(cur))
			if reservedBrandSubdirs[child] {
				return &infra.EnvironmentError{Message: fmt.Sprintf("禁止对品牌根目录下的共享子目录执行清除数据操作（会误删同机客户端或共享运行时）：%s", cleaned)}
			}
		}
		cur = parent
	}
	return nil
}

func (s *Services) deployBundledRuntimeLocked() (MutationResult, error) {
	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	dataDirExistedBefore := false
	if s.paths.DataDir != "" {
		if _, statErr := os.Lstat(s.paths.DataDir); statErr == nil {
			dataDirExistedBefore = true
		}
	}
	if err := s.ensureDataDirLocked(); err != nil {
		if !dataDirExistedBefore {
			s.pruneEmptyFreshDataDirsLocked()
		}
		return MutationResult{}, err
	}
	targetDir := s.settings.OpenVPNDir
	if targetDir == "" && s.paths.ExplicitOpenVPNDir {
		targetDir = s.paths.OpenVPNDir
	}
	res, err := s.deployRuntimeFn(targetDir, s.acl)
	if err != nil {
		if !dataDirExistedBefore {
			s.pruneEmptyFreshDataDirsLocked()
		}
		return MutationResult{}, err
	}

	wasExplicit := s.paths.ExplicitOpenVPNDir
	wasBundled := s.paths.BundledRuntimeAvailable
	resolveOverride := res.TargetDir
	if resolveOverride == "" && wasExplicit {
		resolveOverride = s.paths.OpenVPNDir
	}
	s.paths = infra.ResolveRuntimePaths(s.paths.AppDir, s.paths.DataDir, resolveOverride)
	s.paths.ExplicitOpenVPNDir = wasExplicit
	if wasBundled {
		s.paths.BundledRuntimeAvailable = true
	}
	s.refreshServiceCtlLocked()
	if res.TargetDir != "" {
		s.settings.OpenVPNDir = res.TargetDir
		_ = s.settingsRepo.Save(s.settings)
	}
	return MutationResult{Logs: res.Steps}, nil
}

func (s *Services) DeployBundledRuntime() (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deployBundledRuntimeLocked()
}

func (s *Services) pruneEmptyFreshDataDirsLocked() {
	if strings.TrimSpace(s.paths.DataDir) == "" {
		return
	}
	if lockFile := s.paths.PKILockFile(); lockFile != "" {
		_ = os.Remove(lockFile)
	}
	for _, logFile := range []string{s.paths.ServerLog(), s.paths.StatusLog()} {
		if strings.TrimSpace(logFile) == "" {
			continue
		}
		if info, err := os.Lstat(logFile); err == nil && info.Mode().IsRegular() && info.Size() == 0 {
			_ = os.Remove(logFile)
		}
	}
	for _, dir := range []string{
		s.paths.TmpDir(),
		s.paths.BackupDir(),
		s.paths.CCDDir(),
		s.paths.ConfigDir,
		s.paths.LogDir,
		s.paths.PKIDir(),
		s.paths.DataDir,
	} {
		_, _ = infra.RemoveDirIfEmpty(dir)
	}
	if parent := filepath.Dir(filepath.Clean(s.paths.DataDir)); infra.IsManagedBrandParentDir(parent) {
		_, _ = infra.RemoveDirIfEmpty(parent)
	}
}

// InstallServerService deploys the bundled server runtime and registers the native system service
// (Windows SCM, Linux systemd, or macOS launchd).
func (s *Services) InstallServerService() (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	svcStateBefore, _ := s.serviceCtl.QueryState()
	hadServiceBefore := svcStateBefore != domain.ServiceNotInstalled && svcStateBefore != domain.ServiceUnknown
	rtSnap, rtSnapErr := s.captureRuntimeInstallSnapshotLocked()
	if rtSnapErr != nil {
		return MutationResult{}, rtSnapErr
	}
	deployedRuntimeHere := false
	var logs []string
	if s.paths.ExplicitOpenVPNDir {
		if !s.paths.OpenVPNInstalled {
			return MutationResult{}, &infra.EnvironmentError{
				Message: fmt.Sprintf("显式指定的 OpenVPN 目录未就绪（缺少可执行文件）：%s", s.paths.OpenVPNDir),
				Cause:   infra.ErrOpenVPNNotReady,
			}
		}
	} else if !s.paths.OpenVPNInstalled || s.paths.BundledRuntimeAvailable {
		deployRes, err := s.deployBundledRuntimeLocked()
		if err != nil {
			if !rtSnap.dataDirExisted {
				s.pruneEmptyFreshDataDirsLocked()
			}
			return MutationResult{}, err
		}
		if !hadServiceBefore {
			deployedRuntimeHere = true
		}
		logs = append(logs, deployRes.Logs...)
	}

	rollbackInstall := func() {
		if deployedRuntimeHere {
			logs = append(logs, s.restoreRuntimeInstallSnapshotLocked(rtSnap)...)
		}
		if !rtSnap.dataDirExisted {
			s.pruneEmptyFreshDataDirsLocked()
		}
	}

	installer, ok := s.serviceCtl.(infra.ServiceInstaller)
	if !ok {
		rollbackInstall()
		return MutationResult{Logs: logs}, &infra.EnvironmentError{Message: "当前运行环境不支持自动注册系统服务。"}
	}
	svcLogs, err := installer.Install()
	if err != nil {
		rollbackInstall()
		return MutationResult{Logs: logs}, err
	}
	logs = append(logs, svcLogs...)
	return MutationResult{Logs: logs}, nil
}

const defaultServiceStartTimeout = 35 * time.Second

func (s *Services) postStartTimeoutLocked() time.Duration {
	if s.postStartWaitTimeout > 0 {
		return s.postStartWaitTimeout
	}
	return 15 * time.Second
}

func (s *Services) waitForAppliedPortsReadyLocked(timeout time.Duration) (portOK, mgmtOK bool, warning string) {
	if s.skipPostStartWait {
		return true, true, ""
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	pollInterval := s.postStartPollInterval
	if pollInterval <= 0 {
		pollInterval = 200 * time.Millisecond
	}

	var (
		checkBiz bool
		bizProto domain.Proto
		bizPort  int
		bizBind  string
	)
	if parsed, err := s.readAppliedServerConfigLocked(); err == nil && parsed != nil &&
		parsed.Network.Port >= 1 && parsed.Network.Port <= 65535 {
		checkBiz = true
		bizProto = parsed.Network.Proto
		bizPort = parsed.Network.Port
		bizBind = parsed.Network.BindIP
	}

	deadline := time.Now().Add(timeout)
	for {
		mgmtUp, merr := s.netInspector.IsPortListening(domain.ProtoTCP, s.mgmtPort, version.MgmtHost)
		mgmtOK = merr == nil && mgmtUp
		if checkBiz {
			bizUp, berr := s.netInspector.IsPortListening(bizProto, bizPort, bizBind)
			portOK = berr == nil && bizUp
		} else {
			portOK = true
		}
		if portOK && mgmtOK {
			return true, true, ""
		}
		if st, err := s.serviceCtl.QueryState(); err == nil &&
			(st == domain.ServiceStopped || st == domain.ServiceNotInstalled) {
			break
		}
		if !time.Now().Before(deadline) {
			break
		}
		sleepDur := pollInterval
		if remain := time.Until(deadline); remain < sleepDur {
			if remain <= 0 {
				break
			}
			sleepDur = remain
		}
		time.Sleep(sleepDur)
	}
	return portOK, mgmtOK, fmt.Sprintf("服务已启动，但端口监听探测尚未完全就绪（业务端口=%v，管理端口=%v），请检查服务端运行日志。", portOK, mgmtOK)
}

func (s *Services) StartService() (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	s.invalidateSessionsCacheLocked()
	if err := s.serviceCtl.Start(defaultServiceStartTimeout); err != nil {
		return MutationResult{}, err
	}
	_, _, warning := s.waitForAppliedPortsReadyLocked(s.postStartTimeoutLocked())
	return MutationResult{Warning: warning, Logs: []string{"系统服务已启动"}}, nil
}

func (s *Services) StopService() (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	s.invalidateSessionsCacheLocked()
	if err := s.serviceCtl.Stop(20 * time.Second); err != nil {
		return MutationResult{}, err
	}
	return MutationResult{Logs: []string{"系统服务已停止"}}, nil
}

func (s *Services) RestartService() (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	s.invalidateSessionsCacheLocked()
	if err := s.serviceCtl.Restart(defaultServiceStartTimeout); err != nil {
		return MutationResult{}, err
	}
	_, _, warning := s.waitForAppliedPortsReadyLocked(s.postStartTimeoutLocked())
	return MutationResult{Warning: warning, Logs: []string{"系统服务已重启"}}, nil
}

func (s *Services) SetServiceAutoStart(enabled bool) (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.serviceCtl.SetAutoStart(enabled); err != nil {
		return MutationResult{}, err
	}
	msg := fmt.Sprintf("已关闭系统服务 %s 开机自动启动", infra.PlatformServiceName())
	if enabled {
		msg = fmt.Sprintf("已开启系统服务 %s 开机自动启动", infra.PlatformServiceName())
	}
	return MutationResult{Logs: []string{msg}}, nil
}

// UninstallServer stops and unregisters the system service, cleans managed runtime, adapter,
// idle driver, deployed artifacts, DataDir, and empty brand parent directories cleanly.
// Used by explicit CLI `uninstall --yes` where no GUI backup token is required.
func (s *Services) UninstallServer() (MutationResult, error) {
	return s.UninstallServerWithPurgeFingerprint("", false)
}

func (s *Services) verifyPurgePreconditionLocked(expectedFingerprint string, requireBackup bool) error {
	if expectedFingerprint != "" {
		curFP, fpErr := s.computePurgeDataFingerprintLocked()
		if fpErr != nil {
			return fpErr
		}
		if curFP != expectedFingerprint {
			return &domain.ValidationError{
				Field:   "purge_token",
				Message: "备份导出后服务端数据已发生变更，请重新导出最新备份后再执行彻底清空。",
			}
		}
		return nil
	}
	if requireBackup && s.hasBackupableDataLocked() {
		return &domain.ValidationError{
			Field:   "purge_token",
			Message: "检测到服务端存在可备份数据，彻底清空前必须先导出并保存最新备份。",
		}
	}
	return nil
}

// UninstallServerWithPurgeFingerprint validates expectedFingerprint (or when requireBackup is true
// and expectedFingerprint is empty, verifies no backupable data appeared concurrently) under the
// cross-process PKI lock both before and after stopping the service, preventing TOCTOU or
// cross-process CLI mutations from being purged without an up-to-date backup.
func (s *Services) UninstallServerWithPurgeFingerprint(expectedFingerprint string, requireBackup bool) (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := validatePurgeDataDirSafe(s.paths.DataDir); err != nil {
		return MutationResult{}, err
	}
	if s.paths.AppDir != "" && (samePath(s.paths.DataDir, s.paths.AppDir) || isPathWithinDir(s.paths.AppDir, s.paths.DataDir)) {
		return MutationResult{}, &infra.EnvironmentError{Message: fmt.Sprintf("禁止对包含程序所在目录的路径执行清除数据操作：%s", s.paths.DataDir)}
	}

	// Pre-check disk fingerprint / backupable data under PKI lock BEFORE stopping/unregistering
	// the service so concurrent writes or settings-only configs cannot bypass the backup gate.
	if requireBackup || expectedFingerprint != "" {
		if s.paths.DataDir != "" {
			info, statErr := os.Lstat(s.paths.DataDir)
			if statErr == nil && info.IsDir() {
				preRel, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl)
				if lerr != nil {
					return MutationResult{}, lerr
				}
				verr := s.verifyPurgePreconditionLocked(expectedFingerprint, requireBackup)
				preRel()
				if verr != nil {
					return MutationResult{}, verr
				}
			} else if errors.Is(statErr, fs.ErrNotExist) {
				if verr := s.verifyPurgePreconditionLocked(expectedFingerprint, requireBackup); verr != nil {
					return MutationResult{}, verr
				}
			} else if statErr != nil {
				return MutationResult{}, statErr
			}
		} else if verr := s.verifyPurgePreconditionLocked(expectedFingerprint, requireBackup); verr != nil {
			return MutationResult{}, verr
		}
	}

	prevSvcState, _ := s.serviceCtl.QueryState()
	var logs []string
	var cleanupWarnings []string
	if err := s.serviceCtl.Uninstall(30 * time.Second); err != nil {
		return MutationResult{}, err
	}
	logs = append(logs, fmt.Sprintf("已停止并注销系统服务 %s", infra.PlatformServiceName()))

	var releasePKILock func()
	releasePKINow := func() {
		if releasePKILock != nil {
			fn := releasePKILock
			releasePKILock = nil
			fn()
		}
	}
	defer releasePKINow()

	annotatePostStopAbort := func(err error) (MutationResult, error) {
		var warn string
		if prevSvcState == domain.ServiceRunning || prevSvcState == domain.ServiceStopped {
			warn = "系统服务已在复核前停止并注销，原服务端数据已完整保留未删除；请重新导出最新备份后再执行清空，或重新应用配置以恢复服务。"
		}
		if warn != "" {
			return MutationResult{Warning: warn, Logs: logs}, fmt.Errorf("%w（%s）", err, warn)
		}
		return MutationResult{Logs: logs}, err
	}

	dataDirPresent := false
	if s.paths.DataDir != "" {
		if err := infra.CheckNotReparsePoint(s.paths.DataDir); err != nil {
			return annotatePostStopAbort(err)
		}
		info, statErr := os.Lstat(s.paths.DataDir)
		if statErr == nil && info.IsDir() {
			dataDirPresent = true
			rel, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl)
			if lerr != nil {
				return annotatePostStopAbort(lerr)
			}
			releasePKILock = rel
			if requireBackup || expectedFingerprint != "" {
				if verr := s.verifyPurgePreconditionLocked(expectedFingerprint, requireBackup); verr != nil {
					return annotatePostStopAbort(verr)
				}
			}
		} else if errors.Is(statErr, fs.ErrNotExist) {
			if requireBackup || expectedFingerprint != "" {
				if verr := s.verifyPurgePreconditionLocked(expectedFingerprint, requireBackup); verr != nil {
					return annotatePostStopAbort(verr)
				}
			}
		} else if statErr != nil {
			return annotatePostStopAbort(statErr)
		}
	}

	// Clean deployed config artifacts inside ConfigDir before deleting DataDir (record non-ENOENT failures).
	if s.paths.ConfigDir != "" {
		if err := infra.CheckNotReparsePoint(s.paths.ConfigDir); err != nil {
			return MutationResult{Logs: logs}, err
		}
		if ovpn := s.paths.ServerOVPN(); ovpn != "" {
			if err := infra.CheckNotReparsePoint(ovpn); err != nil {
				cleanupWarnings = append(cleanupWarnings, fmt.Sprintf("跳过异常配置文件 %s：%v", ovpn, err))
			} else if err := os.Remove(ovpn); err == nil {
				logs = append(logs, "已清理已部署配置文件："+ovpn)
			} else if !errors.Is(err, fs.ErrNotExist) {
				cleanupWarnings = append(cleanupWarnings, fmt.Sprintf("清理配置文件 %s 失败：%v", ovpn, err))
			}
		}
		if !samePath(s.paths.ConfigDir, s.paths.PKIDir()) {
			for _, name := range []string{"ca.crt", "server.crt", "server.key", "ta.key"} {
				p := filepath.Join(s.paths.ConfigDir, name)
				if err := infra.CheckNotReparsePoint(p); err != nil {
					cleanupWarnings = append(cleanupWarnings, fmt.Sprintf("跳过异常证书文件 %s：%v", p, err))
				} else if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
					cleanupWarnings = append(cleanupWarnings, fmt.Sprintf("清理外部配置目录证书文件 %s 失败：%v", p, rerr))
				}
			}
		}
		if ccd := s.paths.CCDDir(); ccd != "" {
			if err := infra.CheckNotReparsePoint(ccd); err != nil {
				cleanupWarnings = append(cleanupWarnings, fmt.Sprintf("跳过异常 CCD 目录 %s：%v", ccd, err))
			} else if rp, rperr := infra.TreeHasReparsePoint(ccd); rperr != nil || rp {
				cleanupWarnings = append(cleanupWarnings, fmt.Sprintf("CCD 目录 %s 含重解析点或不可读，未自动删除", ccd))
			} else if rerr := os.RemoveAll(ccd); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
				cleanupWarnings = append(cleanupWarnings, fmt.Sprintf("清理 CCD 目录 %s 失败：%v", ccd, rerr))
			}
		}
	}

	// Clean transient runtime files and session ledger inside DataDir.
	for _, p := range []string{
		s.paths.MgmtPWFile(),
		s.paths.PIDFile(),
		s.paths.ActiveSessionsFile(),
		s.paths.SessionsLockFile(),
	} {
		if p != "" {
			if err := infra.CheckNotReparsePoint(p); err == nil {
				if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
					cleanupWarnings = append(cleanupWarnings, fmt.Sprintf("清理运行状态文件 %s 失败：%v", p, rerr))
				}
			}
		}
	}
	infra.SweepServerAuthTmpDir(s.paths.TmpDir(), 0)
	if svcExe := s.paths.ServiceExe; svcExe != "" {
		_, existedBefore := os.Lstat(svcExe)
		if err := infra.RemoveOrRetireBinary(svcExe); err != nil && !errors.Is(err, fs.ErrNotExist) {
			cleanupWarnings = append(cleanupWarnings, fmt.Sprintf("清理系统服务宿主二进制 %s 失败：%v", svcExe, err))
		} else if err == nil && existedBefore == nil {
			logs = append(logs, "已清理系统服务宿主二进制："+svcExe)
		}
		binDir := filepath.Dir(svcExe)
		if removed, _ := infra.RemoveDirIfEmpty(binDir); removed {
			logs = append(logs, "已清理空服务程序目录："+binDir)
		}
		if parent := filepath.Dir(binDir); infra.IsManagedBrandParentDir(parent) {
			if parentRemoved, _ := infra.RemoveDirIfEmpty(parent); parentRemoved {
				logs = append(logs, "已清理空上级目录："+parent)
			}
		}
	}

	// Ensure in-memory runtime paths and service controller are always re-resolved after
	// runtime/data cleanup begins, even if a later deletion step returns an error.
	wasExplicit := s.paths.ExplicitOpenVPNDir
	overrideDir := ""
	if wasExplicit {
		overrideDir = s.paths.OpenVPNDir
	}
	defer func() {
		s.paths = infra.ResolveRuntimePaths(s.paths.AppDir, s.paths.DataDir, overrideDir)
		s.paths.ExplicitOpenVPNDir = wasExplicit
		s.refreshServiceCtlLocked()
	}()

	// Clean managed OpenVPN runtime, server virtual adapter, and idle driver.
	cleanRes, cleanErr := s.cleanupRuntimeFn(s.paths)
	logs = append(logs, cleanRes.Steps...)
	if cleanRes.Warning != "" {
		cleanupWarnings = append(cleanupWarnings, cleanRes.Warning)
	}
	mergedWarn := strings.Join(cleanupWarnings, "；")
	if cleanErr != nil {
		return MutationResult{Warning: mergedWarn, Logs: logs}, cleanErr
	}

	// When LogDir/ConfigDir live outside DataDir (e.g. external --openvpn-dir), remove only
	// our own log artifacts and prune empty LogDir/ConfigDir without touching user binaries or unrelated files.
	if s.paths.LogDir != "" && !isPathWithinDir(s.paths.LogDir, s.paths.DataDir) {
		if err := infra.CheckNotReparsePoint(s.paths.LogDir); err == nil {
			var ownLogs []string
			if srvLog := s.paths.ServerLog(); srvLog != "" {
				ownLogs = append(ownLogs, srvLog, srvLog+".1")
			}
			if statusLog := s.paths.StatusLog(); statusLog != "" {
				ownLogs = append(ownLogs, statusLog)
			}
			removedAnyLog := false
			for _, logFile := range ownLogs {
				if err := infra.CheckNotReparsePoint(logFile); err != nil {
					continue
				}
				if info, serr := os.Lstat(logFile); serr == nil && info.Mode().IsRegular() {
					if rerr := os.Remove(logFile); rerr == nil {
						removedAnyLog = true
					}
				}
			}
			if removedAnyLog {
				logs = append(logs, "已清理外部运行目录中的服务端日志："+s.paths.LogDir)
			}
			if !samePath(s.paths.LogDir, s.paths.OpenVPNDir) {
				if removed, _ := infra.RemoveDirIfEmpty(s.paths.LogDir); removed {
					logs = append(logs, "已清理空日志目录："+s.paths.LogDir)
				}
			}
		}
	}
	if s.paths.ConfigDir != "" && !isPathWithinDir(s.paths.ConfigDir, s.paths.DataDir) && !samePath(s.paths.ConfigDir, s.paths.OpenVPNDir) {
		if err := infra.CheckNotReparsePoint(s.paths.ConfigDir); err == nil {
			if removed, _ := infra.RemoveDirIfEmpty(s.paths.ConfigDir); removed {
				logs = append(logs, "已清理空配置目录："+s.paths.ConfigDir)
			}
		}
	}
	// Remove all business entries inside DataDir WHILE still holding .pki.lock, then
	// release the lock and remove only the lock file + empty DataDir non-recursively so a
	// concurrent CLI recreating data after unlock is never silently wiped by an unlocked RemoveAll.
	dataDir := s.paths.DataDir
	if dataDirPresent && dataDir != "" {
		if err := infra.CheckNotReparsePoint(dataDir); err != nil {
			return MutationResult{Warning: cleanRes.Warning, Logs: logs}, err
		}
		lockPath := s.paths.PKILockFile()
		lockBase := filepath.Base(lockPath)
		entries, readErr := os.ReadDir(dataDir)
		if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
			return MutationResult{Warning: cleanRes.Warning, Logs: logs}, &infra.EnvironmentError{Message: fmt.Sprintf("读取服务端数据目录 %s 失败：%v", dataDir, readErr), Cause: readErr}
		}
		for _, entry := range entries {
			name := entry.Name()
			if lockBase != "" && (name == lockBase || (runtime.GOOS == "windows" && strings.EqualFold(name, lockBase))) {
				continue
			}
			childPath := filepath.Join(dataDir, name)
			if err := os.RemoveAll(childPath); err != nil {
				return MutationResult{Warning: cleanRes.Warning, Logs: logs}, &infra.EnvironmentError{Message: fmt.Sprintf("清理服务端数据条目 %s 失败：%v", childPath, err), Cause: err}
			}
		}
		releasePKINow()
		if lockPath != "" {
			if err := infra.CheckNotReparsePoint(lockPath); err == nil {
				if rmLockErr := os.Remove(lockPath); rmLockErr != nil && !errors.Is(rmLockErr, fs.ErrNotExist) {
					return MutationResult{Warning: cleanRes.Warning, Logs: logs}, &infra.EnvironmentError{
						Message: fmt.Sprintf("数据目录 %s 在清理期间被并发进程持有锁文件，无法完成最终目录删除：%v", dataDir, rmLockErr),
						Cause:   rmLockErr,
					}
				}
			}
		}
		if rmDirErr := os.Remove(dataDir); rmDirErr != nil && !errors.Is(rmDirErr, fs.ErrNotExist) {
			return MutationResult{Warning: cleanRes.Warning, Logs: logs}, &infra.EnvironmentError{
				Message: fmt.Sprintf("删除服务端数据目录 %s 失败（可能被并发进程访问或写入新数据）：%v", dataDir, rmDirErr),
				Cause:   rmDirErr,
			}
		}
		logs = append(logs, "已彻底删除服务端数据目录："+dataDir)

		parent := filepath.Dir(filepath.Clean(dataDir))
		if infra.IsManagedBrandParentDir(parent) {
			for _, sub := range []string{"bin", "runtime", "sessions", "run", "logs", filepath.Join("service", "logs"), "service"} {
				_, _ = infra.RemoveDirIfEmpty(filepath.Join(parent, sub))
			}
			if removed, _ := infra.RemoveDirIfEmpty(parent); removed {
				logs = append(logs, "已清理空上级目录："+parent)
			}
		}
	} else {
		releasePKINow()
	}
	s.settings = infra.DefaultServerSettings()
	return MutationResult{Warning: mergedWarn, Logs: logs}, nil
}

// HasIRouteDrift compares currently enabled, unexpired account iroutes against deployed server.ovpn top-level routes.
func (s *Services) HasIRouteDrift() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasIRouteDriftLocked()
}

func (s *Services) hasIRouteDriftLocked() bool {
	accts, err := s.accountRepo.ListAll()
	if err != nil {
		return false
	}
	desired := domain.CollectActiveClientIRoutes(accts, s.nowFn())
	parsed, parseErr := s.readAppliedServerConfigLocked()
	if parseErr != nil {
		return len(desired) > 0
	}
	return !reflect.DeepEqual(desired, parsed.ClientIRoutes)
}

func (s *Services) IsAdmin() bool {
	return s.serviceCtl.IsAdmin()
}

func (s *Services) RequestAdminRelaunch(args []string) error {
	return s.serviceCtl.RequestAdminRelaunch(args)
}

func (s *Services) InitPKI(allowOverwrite bool) (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.ensureDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	releasePKILock, err := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl)
	if err != nil {
		return MutationResult{}, err
	}
	pkiLockHeld := true
	releasePKINow := func() {
		if pkiLockHeld {
			pkiLockHeld = false
			releasePKILock()
		}
	}
	defer releasePKINow()

	pkiDir := s.paths.PKIDir()
	hasDeployedOVPN := false
	if s.paths.ConfigDir != "" {
		if _, statErr := os.Stat(s.paths.ServerOVPN()); statErr == nil {
			hasDeployedOVPN = true
		}
	}

	var pkiSnap pkiFileSnapshot
	if allowOverwrite && hasDeployedOVPN {
		var pkiSnapErr error
		pkiSnap, pkiSnapErr = s.capturePKIFilesLocked(
			pkiDir,
			[]string{"ca.crt", "ca.key", "server.crt", "server.key", "ta.key"},
			[]string{"ca.crt", "server.crt", "server.key", "ta.key"},
		)
		if pkiSnapErr != nil {
			return MutationResult{}, pkiSnapErr
		}
	}

	rollbackPKILocked := func(reacquireLock bool) string {
		if reacquireLock && !pkiLockHeld && s.paths.DataDir != "" {
			if rel, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl); lerr == nil {
				releasePKILock = rel
				pkiLockHeld = true
			}
		}
		msg := s.restorePKIFilesLocked(pkiDir, pkiSnap, "PKI 自动回滚部分失败：", "已自动回滚至原 PKI 证书与密钥")
		releasePKINow()
		return msg
	}

	backupPath, err := s.pkiStore.InitPKI(pkiDir, s.paths.BackupDir(), allowOverwrite)
	if err != nil {
		return MutationResult{}, err
	}
	logs := []string{"已生成 ECDSA P-256 CA 根证书（3650 天）、服务端证书（825 天）与 2048 位 ta.key"}
	if backupPath != "" {
		logs = append(logs, "旧证书已自动备份至："+backupPath)
	}

	var warning string
	// Strong consistency: if server.ovpn is already deployed and PKI was overwritten,
	// immediately sync the new PKI to config/ and restart the running service (or roll back atomically).
	if allowOverwrite && hasDeployedOVPN {
		if err := s.pkiStore.SyncPKIToConfigDir(pkiDir, s.paths.ConfigDir); err != nil {
			rbMsg := rollbackPKILocked(false)
			logs = append(logs, rbMsg)
			return MutationResult{BackupPath: backupPath, Logs: logs}, fmt.Errorf("%w（%s）", err, rbMsg)
		}
		logs = append(logs, "已自动同步新 PKI 证书与密钥至配置目录")
		releasePKINow()
		if st, _ := s.serviceCtl.QueryState(); st == domain.ServiceRunning || st == domain.ServiceStartPending {
			s.invalidateSessionsCacheLocked()
			if err := s.serviceCtl.Restart(defaultServiceStartTimeout); err != nil {
				rbMsg := rollbackPKILocked(true)
				if startErr := s.serviceCtl.Start(defaultServiceStartTimeout); startErr == nil {
					rbMsg += "并恢复原服务运行"
				}
				logs = append(logs, rbMsg)
				return MutationResult{BackupPath: backupPath, Logs: logs}, fmt.Errorf("重建 PKI 后重启服务失败：%w（%s）", err, rbMsg)
			}
			logs = append(logs, "已自动重启 OpenVPN 服务使新 PKI 证书立即生效")
			_, _, warning = s.waitForAppliedPortsReadyLocked(s.postStartTimeoutLocked())
		}
	}
	return MutationResult{Warning: warning, BackupPath: backupPath, Logs: logs}, nil
}

func (s *Services) RenewServerCert() (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.ensureDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	releasePKILock, err := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl)
	if err != nil {
		return MutationResult{}, err
	}
	pkiLockHeld := true
	releasePKINow := func() {
		if pkiLockHeld {
			pkiLockHeld = false
			releasePKILock()
		}
	}
	defer releasePKINow()

	// Snapshot current server certificate and key across PKI and ConfigDir for atomic rollback on sync/restart failure.
	pkiDir := s.paths.PKIDir()
	certSnap, certSnapErr := s.capturePKIFilesLocked(pkiDir, []string{"server.crt", "server.key"}, []string{"server.crt", "server.key"})
	if certSnapErr != nil {
		return MutationResult{}, certSnapErr
	}

	rollbackCertsLocked := func(reacquireLock bool) string {
		if reacquireLock && !pkiLockHeld && s.paths.DataDir != "" {
			if rel, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl); lerr == nil {
				releasePKILock = rel
				pkiLockHeld = true
			}
		}
		msg := s.restorePKIFilesLocked(pkiDir, certSnap, "证书自动回滚部分失败：", "已自动回滚至原服务端证书与私钥")
		releasePKINow()
		return msg
	}

	backupPath, err := s.pkiStore.RenewServerCert(pkiDir, s.paths.BackupDir())
	if err != nil {
		return MutationResult{}, err
	}

	logs := []string{"已轮换服务端 ECDSA P-256 私钥并重新签发 825 天服务端证书（CA 与 ta.key 保持不变）"}
	if backupPath != "" {
		logs = append(logs, "旧服务端证书已备份至："+backupPath)
	}
	var warning string
	if s.paths.ConfigDir != "" {
		if _, statErr := os.Stat(s.paths.ServerOVPN()); statErr == nil {
			if err := s.pkiStore.SyncPKIToConfigDir(pkiDir, s.paths.ConfigDir); err != nil {
				rbMsg := rollbackCertsLocked(false)
				logs = append(logs, rbMsg)
				return MutationResult{BackupPath: backupPath, Logs: logs}, fmt.Errorf("%w（%s）", err, rbMsg)
			}
			logs = append(logs, "已同步新服务端证书至配置目录")
			// Release cross-process PKI lock before restarting the service daemon,
			// whose startup check acquires the same lock via AutoRenewServerCertIfNeeded.
			releasePKINow()
			if st, _ := s.serviceCtl.QueryState(); st == domain.ServiceRunning || st == domain.ServiceStartPending {
				s.invalidateSessionsCacheLocked()
				if err := s.serviceCtl.Restart(defaultServiceStartTimeout); err != nil {
					rbMsg := rollbackCertsLocked(true)
					if startErr := s.serviceCtl.Start(defaultServiceStartTimeout); startErr == nil {
						rbMsg += "并恢复原服务运行"
					}
					logs = append(logs, rbMsg)
					return MutationResult{BackupPath: backupPath, Logs: logs}, fmt.Errorf("续签证书后重启服务失败：%w（%s）", err, rbMsg)
				}
				logs = append(logs, "已重启 OpenVPN 服务使新证书立即生效")
				_, _, warning = s.waitForAppliedPortsReadyLocked(s.postStartTimeoutLocked())
			}
		}
	}
	return MutationResult{Warning: warning, BackupPath: backupPath, Logs: logs}, nil
}

func (s *Services) PreviewSubnetChange(newSubnet string) ([]domain.SubnetConflict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	accts, err := s.accountRepo.ListAll()
	if err != nil {
		return nil, err
	}
	oldSubnet := s.lastKnownSubnetLocked()
	return domain.ComputeSubnetConflicts(accts, newSubnet, oldSubnet)
}

func (s *Services) resolveSelfExePathLocked() (string, error) {
	src := s.selfExePath
	if src == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", &infra.EnvironmentError{Message: fmt.Sprintf("定位当前服务端可执行文件失败：%v", err), Cause: err}
		}
		src = exe
	}
	if realExe, err := filepath.EvalSymlinks(src); err == nil {
		src = realExe
	}
	if err := infra.CheckNotReparsePoint(src); err != nil {
		return "", err
	}
	info, err := os.Lstat(src)
	if err != nil || !info.Mode().IsRegular() {
		return "", &infra.EnvironmentError{Message: fmt.Sprintf("服务端可执行文件不可用：%s", src), Cause: err}
	}
	return src, nil
}

func generateManagementPassword() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func ensureLogFileWithACL(path string, acl infra.ACLManager) error {
	if err := infra.CheckNotReparsePoint(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		if err := infra.AtomicWriteBytes(path, nil, 0o600, acl.RestrictServiceRWFile); err != nil {
			return err
		}
		return nil
	}
	return acl.RestrictServiceRWFile(path)
}

type fileSnap struct {
	exists     bool
	unreadable bool
	data       []byte
}

type runtimeInstallSnapshot struct {
	dataDirExisted bool
	prevExplicit   bool
	prevBundled    bool
	prevOpenVPNDir string
	prevSettings   infra.ServerSettings
	prevSettingsF  fileSnap
}

func (s *Services) captureRuntimeInstallSnapshotLocked() (runtimeInstallSnapshot, error) {
	dataDirExisted := false
	if s.paths.DataDir != "" {
		if _, statErr := os.Lstat(s.paths.DataDir); statErr == nil {
			dataDirExisted = true
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			return runtimeInstallSnapshot{}, fmt.Errorf("检查数据目录状态失败：%w", statErr)
		}
	}
	settingsSnap, err := captureFileSnap(s.paths.SettingsFile())
	if err != nil {
		return runtimeInstallSnapshot{}, err
	}
	return runtimeInstallSnapshot{
		dataDirExisted: dataDirExisted,
		prevExplicit:   s.paths.ExplicitOpenVPNDir,
		prevBundled:    s.paths.BundledRuntimeAvailable,
		prevOpenVPNDir: s.paths.OpenVPNDir,
		prevSettings:   s.settings,
		prevSettingsF:  settingsSnap,
	}, nil
}

func (s *Services) restoreRuntimeInstallSnapshotLocked(snap runtimeInstallSnapshot) []string {
	var steps []string
	if cleanRes, cerr := s.cleanupRuntimeFn(s.paths); cerr == nil && len(cleanRes.Steps) > 0 {
		steps = append(steps, cleanRes.Steps...)
	}
	s.settings = snap.prevSettings
	_ = restoreFileSnap(s.paths.SettingsFile(), snap.prevSettingsF, s.acl.LockPrivateFile)
	overrideDir := ""
	if snap.prevExplicit {
		overrideDir = snap.prevOpenVPNDir
	}
	s.paths = infra.ResolveRuntimePaths(s.paths.AppDir, s.paths.DataDir, overrideDir)
	s.paths.ExplicitOpenVPNDir = snap.prevExplicit
	if snap.prevBundled {
		s.paths.BundledRuntimeAvailable = true
	}
	s.refreshServiceCtlLocked()
	return steps
}

type pkiFileSnapshot struct {
	pkiNames []string
	pkiSnaps map[string]fileSnap
	cfgNames []string
	cfgSnaps map[string]fileSnap
}

func (s *Services) capturePKIFilesLocked(pkiDir string, pkiNames, cfgNames []string) (pkiFileSnapshot, error) {
	snap := pkiFileSnapshot{
		pkiNames: pkiNames,
		pkiSnaps: make(map[string]fileSnap, len(pkiNames)),
		cfgNames: cfgNames,
		cfgSnaps: make(map[string]fileSnap, len(cfgNames)),
	}
	for _, name := range pkiNames {
		fsSnap, err := captureFileSnap(filepath.Join(pkiDir, name))
		if err != nil {
			return pkiFileSnapshot{}, err
		}
		snap.pkiSnaps[name] = fsSnap
	}
	if s.paths.ConfigDir != "" {
		for _, name := range cfgNames {
			fsSnap, err := captureFileSnap(filepath.Join(s.paths.ConfigDir, name))
			if err != nil {
				return pkiFileSnapshot{}, err
			}
			snap.cfgSnaps[name] = fsSnap
		}
	}
	return snap, nil
}

func (s *Services) restorePKIFilesLocked(pkiDir string, snap pkiFileSnapshot, failPrefix, okMsg string) string {
	var rbErrs []string
	for _, name := range snap.pkiNames {
		if err := restoreFileSnap(filepath.Join(pkiDir, name), snap.pkiSnaps[name], s.acl.LockPrivateFile); err != nil {
			rbErrs = append(rbErrs, fmt.Sprintf("pki/%s(%v)", name, err))
		}
	}
	if s.paths.ConfigDir != "" {
		for _, name := range snap.cfgNames {
			if err := restoreFileSnap(filepath.Join(s.paths.ConfigDir, name), snap.cfgSnaps[name], s.acl.GrantServiceRead); err != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("config/%s(%v)", name, err))
			}
		}
	}
	if len(rbErrs) > 0 {
		return failPrefix + strings.Join(rbErrs, "；")
	}
	return okMsg
}

type applyRollbackState struct {
	hadPrevConfig bool
	wasRunning    bool
	usersCSV      fileSnap
	mgmtPW        fileSnap
	serverOVPN    fileSnap
	deployedPKI   map[string]fileSnap
	ccdExisted    bool
	ccdFiles      map[string][]byte
}

func captureFileSnap(path string) (fileSnap, error) {
	if strings.TrimSpace(path) == "" {
		return fileSnap{}, nil
	}
	data, err := infra.ReadRegularFile(path, 4*1024*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fileSnap{exists: false}, nil
		}
		return fileSnap{exists: true, unreadable: true}, fmt.Errorf("拍摄回滚快照失败 %s：%w", path, err)
	}
	return fileSnap{exists: true, data: data}, nil
}

func captureCCDFiles(ccdDir string) (existed bool, files map[string][]byte, err error) {
	files = make(map[string][]byte)
	if strings.TrimSpace(ccdDir) == "" {
		return false, files, nil
	}
	info, statErr := os.Lstat(ccdDir)
	if statErr != nil {
		if errors.Is(statErr, fs.ErrNotExist) {
			return false, files, nil
		}
		return false, nil, fmt.Errorf("检查 CCD 目录状态失败 %s：%w", ccdDir, statErr)
	}
	if !info.IsDir() {
		return false, nil, fmt.Errorf("CCD 路径不是目录：%s", ccdDir)
	}
	entries, readErr := os.ReadDir(ccdDir)
	if readErr != nil {
		return true, nil, fmt.Errorf("读取 CCD 目录失败 %s：%w", ccdDir, readErr)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		p := filepath.Join(ccdDir, e.Name())
		raw, rerr := infra.ReadRegularFile(p, 256*1024)
		if rerr != nil {
			return true, nil, fmt.Errorf("拍摄 CCD 回滚快照失败 %s：%w", p, rerr)
		}
		files[e.Name()] = raw
	}
	return true, files, nil
}

func (s *Services) captureApplySnapshotLocked() (applyRollbackState, error) {
	st, _ := s.serviceCtl.QueryState()
	usersSnap, err := captureFileSnap(s.paths.UsersCSV())
	if err != nil {
		return applyRollbackState{}, err
	}
	mgmtSnap, err := captureFileSnap(s.paths.MgmtPWFile())
	if err != nil {
		return applyRollbackState{}, err
	}
	ovpnSnap, err := captureFileSnap(s.paths.ServerOVPN())
	if err != nil {
		return applyRollbackState{}, err
	}
	snap := applyRollbackState{
		wasRunning:  st == domain.ServiceRunning || st == domain.ServiceStartPending,
		usersCSV:    usersSnap,
		mgmtPW:      mgmtSnap,
		serverOVPN:  ovpnSnap,
		deployedPKI: make(map[string]fileSnap, 4),
		ccdFiles:    make(map[string][]byte),
	}
	snap.hadPrevConfig = snap.serverOVPN.exists
	if s.paths.ConfigDir != "" {
		for _, name := range []string{"ca.crt", "server.crt", "server.key", "ta.key"} {
			fsSnap, serr := captureFileSnap(filepath.Join(s.paths.ConfigDir, name))
			if serr != nil {
				return applyRollbackState{}, serr
			}
			snap.deployedPKI[name] = fsSnap
		}
	}
	ccdExisted, ccdFiles, err := captureCCDFiles(s.paths.CCDDir())
	if err != nil {
		return applyRollbackState{}, err
	}
	snap.ccdExisted = ccdExisted
	snap.ccdFiles = ccdFiles
	return snap, nil
}

func restoreFileSnap(path string, snap fileSnap, aclHook func(string) error) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if snap.unreadable {
		return fmt.Errorf("原文件 %s 快照不可读，已拒绝在回滚时删除", path)
	}
	if !snap.exists {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return infra.AtomicWriteBytes(path, snap.data, 0o600, aclHook)
}

func (s *Services) rollbackApplyLocked(snap applyRollbackState, beforeRestart func()) (string, error) {
	var errs []string
	if err := restoreFileSnap(s.paths.UsersCSV(), snap.usersCSV, s.acl.GrantServiceRead); err != nil {
		errs = append(errs, fmt.Sprintf("users.csv(%v)", err))
	}
	if err := restoreFileSnap(s.paths.MgmtPWFile(), snap.mgmtPW, s.acl.GrantServiceRead); err != nil {
		errs = append(errs, fmt.Sprintf("management.pw(%v)", err))
	}
	if s.paths.ConfigDir != "" {
		for _, name := range []string{"ca.crt", "server.crt", "server.key", "ta.key"} {
			if err := restoreFileSnap(filepath.Join(s.paths.ConfigDir, name), snap.deployedPKI[name], s.acl.GrantServiceRead); err != nil {
				errs = append(errs, fmt.Sprintf("%s(%v)", name, err))
			}
		}
	}
	if ccdDir := s.paths.CCDDir(); ccdDir != "" {
		if !snap.ccdExisted {
			_ = os.RemoveAll(ccdDir)
		} else {
			if entries, err := os.ReadDir(ccdDir); err == nil {
				for _, e := range entries {
					if e.Type().IsRegular() {
						if _, keep := snap.ccdFiles[e.Name()]; !keep {
							_ = os.Remove(filepath.Join(ccdDir, e.Name()))
						}
					}
				}
			}
			for name, raw := range snap.ccdFiles {
				if err := infra.AtomicWriteBytes(filepath.Join(ccdDir, name), raw, 0o600, s.acl.GrantServiceRead); err != nil {
					errs = append(errs, fmt.Sprintf("ccd/%s(%v)", name, err))
				}
			}
		}
	}
	if err := restoreFileSnap(s.paths.ServerOVPN(), snap.serverOVPN, s.acl.GrantServiceRead); err != nil {
		errs = append(errs, fmt.Sprintf("server.ovpn(%v)", err))
	}

	if beforeRestart != nil {
		beforeRestart()
	}

	restarted := false
	if snap.hadPrevConfig && snap.wasRunning {
		if err := s.serviceCtl.Start(defaultServiceStartTimeout); err != nil {
			errs = append(errs, fmt.Sprintf("恢复启动原服务失败(%v)", err))
		} else {
			restarted = true
		}
	}

	if len(errs) > 0 {
		return "自动回滚部分失败：" + strings.Join(errs, "；"), errors.New(strings.Join(errs, "; "))
	}
	if restarted {
		return "已自动回滚至原生效配置并恢复服务运行", nil
	}
	if snap.hadPrevConfig {
		return "已自动回滚至原生效配置文件", nil
	}
	return "已自动清理本次未完成的部署残留文件", nil
}

// ApplyNetworkConfig executes the full-stack atomic server provisioning & deployment pipeline
// (auto-converging bundled runtime, PKI, system service registration, config, and start)
// with complete reverse-order rollback on any failure.
func (s *Services) ApplyNetworkConfig(cfg domain.ServerNetworkConfig, strategy domain.SubnetChangeStrategy) (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return MutationResult{}, err
	}

	// Validate inputs BEFORE mutating any runtime, PKI, service, or disk state.
	validatedCfg, err := domain.ValidateServerNetworkConfig(cfg)
	if err != nil {
		return MutationResult{}, err
	}
	selfExe, err := s.resolveSelfExePathLocked()
	if err != nil {
		return MutationResult{}, err
	}
	accounts, err := s.accountRepo.ListAll()
	if err != nil {
		return MutationResult{}, err
	}
	oldSubnet := s.lastKnownSubnetLocked()
	if strategy == "" {
		strategy = domain.SubnetStrategyAbort
	}
	migratedAccounts, err := domain.ApplySubnetMigration(accounts, validatedCfg.VPNNetwork, strategy, oldSubnet)
	if err != nil {
		return MutationResult{}, err
	}
	for _, acct := range migratedAccounts {
		if _, ierr := domain.ValidateIRoutes(acct.IRoutes, acct.Username, validatedCfg.VPNNetwork, validatedCfg.PushRoutes, migratedAccounts); ierr != nil {
			return MutationResult{}, ierr
		}
	}
	clientIRoutes := domain.CollectActiveClientIRoutes(migratedAccounts, s.nowFn())

	// Capture initial full-stack state before auto-provisioning prerequisites.
	rtSnap, rtSnapErr := s.captureRuntimeInstallSnapshotLocked()
	if rtSnapErr != nil {
		return MutationResult{}, rtSnapErr
	}
	snap, snapErr := s.captureApplySnapshotLocked()
	if snapErr != nil {
		return MutationResult{}, snapErr
	}
	svcStateBefore, _ := s.serviceCtl.QueryState()
	hadServiceBefore := svcStateBefore != domain.ServiceNotInstalled && svcStateBefore != domain.ServiceUnknown
	shouldStartService := !hadServiceBefore || !snap.hadPrevConfig || svcStateBefore == domain.ServiceRunning || svcStateBefore == domain.ServiceStartPending
	hadPKIBefore := s.pkiStore.InspectPKI(s.paths.PKIDir()).Present

	var (
		logs                 []string
		backupPath           string
		deployedRuntimeHere  bool
		initializedPKIHere   bool
		installedServiceHere bool
	)

	var releasePKILock func()
	releasePKINow := func() {
		if releasePKILock != nil {
			fn := releasePKILock
			releasePKILock = nil
			fn()
		}
	}
	defer releasePKINow()

	rollbackFullStack := func(cause error, stopFirst bool) (MutationResult, error) {
		if stopFirst {
			_ = s.serviceCtl.Stop(15 * time.Second)
		}
		if releasePKILock == nil && s.paths.DataDir != "" && (snap.hadPrevConfig || hadPKIBefore || initializedPKIHere) {
			if rel, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl); lerr == nil {
				releasePKILock = rel
			}
		}
		if initializedPKIHere && !hadPKIBefore {
			_ = os.RemoveAll(s.paths.PKIDir())
		}
		rbMsg, _ := s.rollbackApplyLocked(snap, releasePKINow)
		if installedServiceHere {
			_ = s.serviceCtl.Uninstall(15 * time.Second)
			if s.paths.ServiceExe != "" {
				_ = infra.RemoveOrRetireBinary(s.paths.ServiceExe)
				binDir := filepath.Dir(s.paths.ServiceExe)
				_, _ = infra.RemoveDirIfEmpty(binDir)
				if parent := filepath.Dir(binDir); infra.IsManagedBrandParentDir(parent) {
					_, _ = infra.RemoveDirIfEmpty(parent)
				}
			}
		}
		if deployedRuntimeHere {
			_ = s.restoreRuntimeInstallSnapshotLocked(rtSnap)
		}
		releasePKINow()
		if !rtSnap.dataDirExisted && !snap.hadPrevConfig && !hadPKIBefore {
			s.pruneEmptyFreshDataDirsLocked()
		}
		logs = append(logs, rbMsg)
		return MutationResult{BackupPath: backupPath, Logs: logs}, fmt.Errorf("%w（%s）", cause, rbMsg)
	}

	// Step 1: Auto-deploy the bundled OpenVPN runtime unless --openvpn-dir is explicit or offline.
	if !s.offline && !s.paths.ExplicitOpenVPNDir && (!s.paths.OpenVPNInstalled || !hadServiceBefore) && s.paths.BundledRuntimeAvailable {
		deployRes, derr := s.deployBundledRuntimeLocked()
		if derr != nil {
			if !rtSnap.dataDirExisted && !snap.hadPrevConfig && !hadPKIBefore {
				s.pruneEmptyFreshDataDirsLocked()
			}
			return MutationResult{}, derr
		}
		deployedRuntimeHere = !hadServiceBefore
		logs = append(logs, deployRes.Logs...)
	}
	if !s.paths.OpenVPNInstalled || s.paths.ConfigDir == "" || s.paths.LogDir == "" {
		return rollbackFullStack(&infra.EnvironmentError{Message: "OpenVPN 核心引擎未就绪，请先部署内置核心或配置有效安装目录。", Cause: infra.ErrOpenVPNNotReady}, false)
	}
	if err := infra.CheckNotReparsePoint(s.paths.ConfigDir); err != nil {
		return rollbackFullStack(err, false)
	}
	if err := infra.CheckNotReparsePoint(s.paths.LogDir); err != nil {
		return rollbackFullStack(err, false)
	}
	if strings.TrimSpace(s.paths.ServiceExe) == "" {
		s.paths.AuthExeOverride = selfExe
	}

	// Step 2: Auto-initialize PKI when absent; reject existing invalid or expired PKI.
	certSummary := s.pkiStore.InspectPKI(s.paths.PKIDir())
	if !certSummary.Present {
		if err := s.ensureDataDirLocked(); err != nil {
			return rollbackFullStack(err, false)
		}
		rel, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl)
		if lerr != nil {
			return rollbackFullStack(lerr, false)
		}
		releasePKILock = rel
		if _, perr := s.pkiStore.InitPKI(s.paths.PKIDir(), s.paths.BackupDir(), false); perr != nil {
			return rollbackFullStack(perr, false)
		}
		initializedPKIHere = true
		logs = append(logs, "已自动初始化 ECDSA P-256 CA 根证书、服务端证书与 2048 位 ta.key")
		releasePKINow()
	} else if !certSummary.Valid {
		return rollbackFullStack(&infra.PKIStoreError{Message: fmt.Sprintf("现有 PKI 证书已失效，请续签或重建证书：%s", certSummary.Detail)}, false)
	}

	// Step 3: Auto-register the native system service when not yet installed.
	if !hadServiceBefore {
		if installer, ok := s.serviceCtl.(infra.ServiceInstaller); ok {
			installLogs, ierr := installer.Install()
			if ierr != nil {
				return rollbackFullStack(ierr, false)
			}
			installedServiceHere = true
			logs = append(logs, installLogs...)
		}
	}

	// Pre-render server.ovpn before stopping an existing live service so validation errors never interrupt traffic.
	ovpnContent, err := domain.BuildServerConfig(
		s.paths.ToDomainServerPaths(),
		validatedCfg,
		s.mgmtPort,
		clientIRoutes,
	)
	if err != nil {
		return rollbackFullStack(err, false)
	}

	if snap.hadPrevConfig && s.paths.BackupDir() != "" {
		if bp, berr := infra.BackupPath(s.paths.ServerOVPN(), s.paths.BackupDir(), "server.ovpn", s.acl.LockPrivateDir); berr == nil {
			backupPath = bp
			logs = append(logs, "已自动备份变更前 server.ovpn 至："+bp)
			pruneServerOVPNBackups(s.paths.BackupDir(), maxServerOVPNBackups)
		}
	}

	if hadServiceBefore && (svcStateBefore == domain.ServiceRunning || svcStateBefore == domain.ServiceStartPending) {
		if err := s.serviceCtl.Stop(20 * time.Second); err != nil {
			return rollbackFullStack(err, false)
		}
		logs = append(logs, "已停止 OpenVPN 服务进入事务部署")
	}

	failWithRollback := rollbackFullStack

	// Ensure and tighten directory ACLs without recursive /T.
	if err := s.ensureDataDirLocked(); err != nil {
		return failWithRollback(err, false)
	}
	if rel, err := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl); err != nil {
		return failWithRollback(err, false)
	} else {
		releasePKILock = rel
	}

	// Re-read accounts and refresh file snapshots under the cross-process lock so concurrent
	// account CRUD writes from another process are never silently overwritten or lost on rollback.
	if uSnap, uErr := captureFileSnap(s.paths.UsersCSV()); uErr != nil {
		return failWithRollback(uErr, false)
	} else {
		snap.usersCSV = uSnap
	}
	if oSnap, oErr := captureFileSnap(s.paths.ServerOVPN()); oErr != nil {
		return failWithRollback(oErr, false)
	} else {
		snap.serverOVPN = oSnap
	}
	snap.hadPrevConfig = snap.serverOVPN.exists
	if ccdExisted, ccdFiles, ccdErr := captureCCDFiles(s.paths.CCDDir()); ccdErr != nil {
		return failWithRollback(ccdErr, false)
	} else {
		snap.ccdExisted = ccdExisted
		snap.ccdFiles = ccdFiles
	}
	oldSubnet = s.lastKnownSubnetLocked()
	accounts, err = s.accountRepo.ListAll()
	if err != nil {
		return failWithRollback(err, false)
	}
	migratedAccounts, err = domain.ApplySubnetMigration(accounts, validatedCfg.VPNNetwork, strategy, oldSubnet)
	if err != nil {
		return failWithRollback(err, false)
	}
	for _, acct := range migratedAccounts {
		if _, ierr := domain.ValidateIRoutes(acct.IRoutes, acct.Username, validatedCfg.VPNNetwork, validatedCfg.PushRoutes, migratedAccounts); ierr != nil {
			return failWithRollback(ierr, false)
		}
	}
	clientIRoutes = domain.CollectActiveClientIRoutes(migratedAccounts, s.nowFn())
	ovpnContent, err = domain.BuildServerConfig(
		s.paths.ToDomainServerPaths(),
		validatedCfg,
		s.mgmtPort,
		clientIRoutes,
	)
	if err != nil {
		return failWithRollback(err, false)
	}
	for _, dir := range []string{s.paths.TmpDir(), s.paths.PKIDir(), s.paths.BackupDir(), s.paths.ConfigDir, s.paths.CCDDir(), s.paths.LogDir} {
		if _, err := infra.EnsureManagedServerDir(dir); err != nil {
			return failWithRollback(err, false)
		}
	}
	if err := s.acl.LockPrivateDir(s.paths.PKIDir()); err != nil {
		return failWithRollback(err, false)
	}
	if err := s.acl.LockPrivateDir(s.paths.BackupDir()); err != nil {
		return failWithRollback(err, false)
	}
	if err := s.acl.GrantServiceRWDir(s.paths.TmpDir()); err != nil {
		return failWithRollback(err, false)
	}
	if err := s.acl.GrantServiceDirTraverse(s.paths.ConfigDir); err != nil {
		return failWithRollback(err, false)
	}
	if err := s.acl.GrantServiceDirTraverse(s.paths.CCDDir()); err != nil {
		return failWithRollback(err, false)
	}
	if err := s.acl.EnsureLogDirAccess(s.paths.LogDir); err != nil {
		return failWithRollback(err, false)
	}
	logs = append(logs, "已收紧数据、配置、CCD 与日志目录访问权限")

	// Synchronize hardened system service host binary (bin/enterprise-vpn-server) used both by the
	// service supervisor and by OpenVPN `auth-user-pass-verify ... auth-verify --data-dir`.
	if !s.offline {
		if stagedSvc, err := infra.SyncServerServiceExe(selfExe, s.paths, s.acl); err != nil {
			return failWithRollback(err, false)
		} else if stagedSvc != "" {
			logs = append(logs, "已同步系统服务与认证宿主二进制："+stagedSvc)
		}
	}

	// Persist users.csv and reconcile CCD files.
	if err := s.accountRepo.SaveAll(migratedAccounts); err != nil {
		return failWithRollback(err, false)
	}
	if err := s.accountRepo.ReconcileCCD(migratedAccounts, validatedCfg.VPNNetwork, s.paths.CCDDir()); err != nil {
		return failWithRollback(err, false)
	}
	logs = append(logs, fmt.Sprintf("已同步 %d 个账号与 CCD 派生目录", len(migratedAccounts)))

	// Sync PKI (ca.crt, server.crt, server.key, ta.key) without ca.key.
	if err := s.pkiStore.SyncPKIToConfigDir(s.paths.PKIDir(), s.paths.ConfigDir); err != nil {
		return failWithRollback(err, false)
	}
	logs = append(logs, "已同步服务端证书与 ta.key 至配置目录")

	// Generate fresh management password.
	mgmtPW, err := generateManagementPassword()
	if err != nil {
		return failWithRollback(err, false)
	}
	if err := infra.AtomicWriteText(s.paths.MgmtPWFile(), mgmtPW+"\n", 0o600, s.acl.GrantServiceRead); err != nil {
		return failWithRollback(err, false)
	}

	if rotated, _ := infra.RotateLogFileIfNeeded(s.paths.ServerLog(), infra.DefaultMaxLogFileBytes, false, s.acl.RestrictServiceRWFile); rotated {
		logs = append(logs, "已按 20 MiB 上限轮转服务端历史日志文件")
	}
	if err := ensureLogFileWithACL(s.paths.ServerLog(), s.acl); err != nil {
		return failWithRollback(err, false)
	}
	if err := ensureLogFileWithACL(s.paths.StatusLog(), s.acl); err != nil {
		return failWithRollback(err, false)
	}

	tailer := infra.NewLogTailer(s.paths.ServerLog())
	if err := infra.AtomicWriteText(s.paths.ServerOVPN(), ovpnContent, 0o600, s.acl.GrantServiceRead); err != nil {
		return failWithRollback(err, false)
	}
	logs = append(logs, "已原子写入 server.ovpn 配置文件")

	// Release cross-process PKI lock before starting the service daemon, whose
	// startup certificate check acquires the same lock.
	releasePKINow()

	var warning string
	if s.offline {
		logs = append(logs, "离线模式：网络配置已保存，未启动系统服务。")
	} else if shouldStartService {
		if err := s.serviceCtl.Start(defaultServiceStartTimeout); err != nil {
			return failWithRollback(err, true)
		}
		logs = append(logs, "已启动 OpenVPN 服务")

		if !s.skipPostStartWait {
			_, _, portWarn := s.waitForAppliedPortsReadyLocked(s.postStartTimeoutLocked())
			if chunk, readErr := tailer.ReadNew(32 * 1024); readErr == nil && chunk != "" {
				if strings.Contains(chunk, "Options error:") || strings.Contains(chunk, "Exiting due to fatal error") {
					return failWithRollback(&infra.ServiceError{
						Message: fmt.Sprintf("服务启动日志检测到致命错误：%s", strings.TrimSpace(chunk)),
					}, true)
				}
			}
			if st, qErr := s.serviceCtl.QueryState(); qErr == nil &&
				(st == domain.ServiceStopped || st == domain.ServiceNotInstalled) {
				return failWithRollback(&infra.ServiceError{
					Message: fmt.Sprintf("服务启动后异常退出（当前状态：%s），请检查服务端运行日志。", st),
				}, true)
			}
			warning = portWarn
		}
	} else {
		logs = append(logs, "网络配置已保存；服务当前处于停止状态，启动服务后即可生效。")
	}

	if (len(validatedCfg.PushRoutes) > 0 || validatedCfg.RedirectGateway || len(clientIRoutes) > 0 || validatedCfg.ClientToClient) && warning == "" {
		if fwd, err := s.netInspector.IsIPv4ForwardingEnabled(); err == nil && !fwd {
			warning = "当前配置包含内网路由、全局流量转发或允许节点互通，但宿主机尚未开启 IPv4 内核转发，请查看防火墙与转发配置命令。"
		}
	}

	return MutationResult{Warning: warning, BackupPath: backupPath, Logs: logs}, nil
}

func (s *Services) lastKnownSubnetLocked() string {
	if parsed, err := s.readAppliedServerConfigLocked(); err == nil {
		return parsed.Network.VPNNetwork
	}
	return ""
}

func (s *Services) activeSubnetLocked() string {
	if subnet := s.lastKnownSubnetLocked(); subnet != "" {
		return subnet
	}
	return version.DefaultVPNNetwork
}

func (s *Services) activePushRoutesLocked() []string {
	if parsed, err := s.readAppliedServerConfigLocked(); err == nil {
		return parsed.Network.PushRoutes
	}
	return nil
}

func (s *Services) reconcileCCDIfReadyLocked(accounts []domain.Account, vpnNetwork string) error {
	if s.paths.ConfigDir == "" {
		return nil
	}
	if _, err := os.Stat(s.paths.ConfigDir); err != nil {
		return nil
	}
	return s.accountRepo.ReconcileCCD(accounts, vpnNetwork, s.paths.CCDDir())
}

func (s *Services) ListAccounts() ([]domain.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listAccountsLocked()
}

type accountTxSnapshot struct {
	usersCSV   fileSnap
	serverOVPN fileSnap
	ccdExisted bool
	ccdFiles   map[string][]byte
	wasRunning bool
}

func (s *Services) captureAccountTxSnapshotLocked() (accountTxSnapshot, error) {
	st, _ := s.serviceCtl.QueryState()
	usersSnap, err := captureFileSnap(s.paths.UsersCSV())
	if err != nil {
		return accountTxSnapshot{}, err
	}
	ovpnSnap, err := captureFileSnap(s.paths.ServerOVPN())
	if err != nil {
		return accountTxSnapshot{}, err
	}
	ccdExisted, ccdFiles, err := captureCCDFiles(s.paths.CCDDir())
	if err != nil {
		return accountTxSnapshot{}, err
	}
	return accountTxSnapshot{
		usersCSV:   usersSnap,
		serverOVPN: ovpnSnap,
		ccdExisted: ccdExisted,
		ccdFiles:   ccdFiles,
		wasRunning: st == domain.ServiceRunning || st == domain.ServiceStartPending,
	}, nil
}

func (s *Services) acquireAccountLockLocked() (releaseNow func(), reacquire func(), err error) {
	rel, err := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl)
	if err != nil {
		return nil, nil, err
	}
	held := true
	releaseNow = func() {
		if held {
			held = false
			rel()
		}
	}
	reacquire = func() {
		if !held && s.paths.DataDir != "" {
			if nextRel, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl); lerr == nil {
				rel = nextRel
				held = true
			}
		}
	}
	return releaseNow, reacquire, nil
}

func (s *Services) rollbackAccountTxLocked(snap accountTxSnapshot, beforeRestart func()) []string {
	var rbErrs []string
	if err := restoreFileSnap(s.paths.UsersCSV(), snap.usersCSV, s.acl.GrantServiceRead); err != nil {
		rbErrs = append(rbErrs, fmt.Sprintf("恢复 users.csv 失败(%v)", err))
	}
	if ccdDir := s.paths.CCDDir(); ccdDir != "" {
		if !snap.ccdExisted {
			if err := os.RemoveAll(ccdDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
				rbErrs = append(rbErrs, fmt.Sprintf("移除新建 CCD 目录失败(%v)", err))
			}
		} else {
			if entries, err := os.ReadDir(ccdDir); err == nil {
				for _, e := range entries {
					if e.Type().IsRegular() {
						if _, keep := snap.ccdFiles[e.Name()]; !keep {
							if rerr := os.Remove(filepath.Join(ccdDir, e.Name())); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
								rbErrs = append(rbErrs, fmt.Sprintf("清理新建 CCD 文件 %s 失败(%v)", e.Name(), rerr))
							}
						}
					}
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				rbErrs = append(rbErrs, fmt.Sprintf("读取 CCD 目录失败(%v)", err))
			}
			for name, raw := range snap.ccdFiles {
				if werr := infra.AtomicWriteBytes(filepath.Join(ccdDir, name), raw, 0o600, s.acl.GrantServiceRead); werr != nil {
					rbErrs = append(rbErrs, fmt.Sprintf("恢复 CCD 文件 %s 失败(%v)", name, werr))
				}
			}
		}
	}
	if err := restoreFileSnap(s.paths.ServerOVPN(), snap.serverOVPN, s.acl.GrantServiceRead); err != nil {
		rbErrs = append(rbErrs, fmt.Sprintf("恢复 server.ovpn 失败(%v)", err))
	}
	if beforeRestart != nil {
		beforeRestart()
	}
	if snap.wasRunning && snap.serverOVPN.exists {
		if st, _ := s.serviceCtl.QueryState(); st != domain.ServiceRunning {
			if serr := s.serviceCtl.Start(defaultServiceStartTimeout); serr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("恢复启动原服务失败(%v)", serr))
			}
		}
	}
	return rbErrs
}

func formatAccountRollbackErr(prefix string, cause error, rbErrs []string) error {
	if len(rbErrs) > 0 {
		return fmt.Errorf("%s（自动回滚部分失败：%s）：%w", prefix, strings.Join(rbErrs, "；"), cause)
	}
	return fmt.Errorf("%s（已自动回滚账号变更）：%w", prefix, cause)
}

// commitAccountChangeLocked atomically persists users.csv, reconciles ccd/, and whenever an
// already-deployed server.ovpn's active ClientIRoutes set changes, re-renders server.ovpn and
// restarts the running service inside the same transaction (rolling back everything on failure).
func (s *Services) commitAccountChangeLocked(
	nextAccounts []domain.Account,
	subnet string,
	oldActiveIRoutes []string,
	releaseLock func(),
	reacquireLock func(),
) (iroutesSynced bool, err error) {
	snap, snapErr := s.captureAccountTxSnapshotLocked()
	if snapErr != nil {
		return false, snapErr
	}
	if err := s.accountRepo.SaveAll(nextAccounts); err != nil {
		return false, err
	}
	if err := s.reconcileCCDIfReadyLocked(nextAccounts, subnet); err != nil {
		if rbErrs := s.rollbackAccountTxLocked(snap, releaseLock); len(rbErrs) > 0 {
			return false, formatAccountRollbackErr("同步账号 CCD 配置失败", err, rbErrs)
		}
		return false, err
	}

	newActiveIRoutes := domain.CollectActiveClientIRoutes(nextAccounts, s.nowFn())
	if snap.serverOVPN.exists && !reflect.DeepEqual(oldActiveIRoutes, newActiveIRoutes) {
		parsed, parseErr := s.readAppliedServerConfigLocked()
		if parseErr == nil {
			ovpnContent, berr := domain.BuildServerConfig(
				parsed.Paths,
				parsed.Network,
				parsed.MgmtPort,
				newActiveIRoutes,
			)
			if berr != nil {
				if rbErrs := s.rollbackAccountTxLocked(snap, releaseLock); len(rbErrs) > 0 {
					return false, formatAccountRollbackErr("渲染 server.ovpn 失败", berr, rbErrs)
				}
				return false, berr
			}
			if werr := infra.AtomicWriteText(s.paths.ServerOVPN(), ovpnContent, 0o600, s.acl.GrantServiceRead); werr != nil {
				if rbErrs := s.rollbackAccountTxLocked(snap, releaseLock); len(rbErrs) > 0 {
					return false, formatAccountRollbackErr("写入 server.ovpn 失败", werr, rbErrs)
				}
				return false, werr
			}
			if snap.wasRunning {
				s.invalidateSessionsCacheLocked()
				if releaseLock != nil {
					releaseLock()
				}
				if rerr := s.serviceCtl.Restart(defaultServiceStartTimeout); rerr != nil {
					if reacquireLock != nil {
						reacquireLock()
					}
					rbErrs := s.rollbackAccountTxLocked(snap, releaseLock)
					return false, formatAccountRollbackErr("同步节点子网回程路由并重启服务失败", rerr, rbErrs)
				}
				_, _, _ = s.waitForAppliedPortsReadyLocked(s.postStartTimeoutLocked())
			}
			return true, nil
		}
	}
	return false, nil
}

func (s *Services) bestEffortSoftRestartSessionLocked(username string) string {
	st, err := s.serviceCtl.QueryState()
	if err != nil || st != domain.ServiceRunning {
		return ""
	}
	// Empty reason sends plain `client-kill <CID>` (RESTART, no HALT) without marking ledger kicked,
	// so the online client reconnects within ~1s via UV_RECONNECT=1 and receives its updated FixedIP.
	if err := s.mgmtClientLocked().KillCommonNameWithReason(username, ""); err != nil {
		if strings.Contains(err.Error(), "common name") || strings.Contains(err.Error(), "not found") {
			return ""
		}
		return fmt.Sprintf("账号固定 IP 已保存，但触发在线终端刷新未成功：%v", err)
	}
	return ""
}

func (s *Services) CreateAccount(in CreateAccountInput) (domain.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return domain.Account{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return domain.Account{}, err
	}
	if err := s.ensureDataDirLocked(); err != nil {
		return domain.Account{}, err
	}
	if err := domain.ValidateUsername(in.Username); err != nil {
		return domain.Account{}, err
	}
	releasePKINow, reacquirePKI, err := s.acquireAccountLockLocked()
	if err != nil {
		return domain.Account{}, err
	}
	defer releasePKINow()

	accounts, err := s.accountRepo.ListAll()
	if err != nil {
		return domain.Account{}, err
	}
	for _, existing := range accounts {
		if strings.EqualFold(existing.Username, in.Username) {
			return domain.Account{}, &domain.ValidationError{Field: "username", Message: fmt.Sprintf("账号 %s 已存在。", in.Username)}
		}
	}

	subnet := s.activeSubnetLocked()
	pushRoutes := s.activePushRoutesLocked()
	fixedIP, err := domain.ValidateFixedIP(in.FixedIP, in.Username, subnet, accounts)
	if err != nil {
		return domain.Account{}, err
	}
	expiresAt, err := domain.ValidateExpiresAt(in.ExpiresAt)
	if err != nil {
		return domain.Account{}, err
	}
	iroutes, err := domain.ValidateIRoutes(in.IRoutes, in.Username, subnet, pushRoutes, accounts)
	if err != nil {
		return domain.Account{}, err
	}
	pwHash, err := domain.HashPassword(in.Password, domain.DefaultIterations)
	if err != nil {
		return domain.Account{}, err
	}

	now := s.nowFn()
	oldActiveIRoutes := domain.CollectActiveClientIRoutes(accounts, now)
	created := domain.Account{
		Username:     in.Username,
		PasswordHash: pwHash,
		Enabled:      in.Enabled,
		FixedIP:      fixedIP,
		ExpiresAt:    expiresAt,
		IRoutes:      iroutes,
	}
	next := append(accounts, created)
	// Record a revocation floor for the newly created username BEFORE committing users.csv
	// so recreating a previously deleted username can never accept lingering old auth-gen-tokens.
	if lerr := s.markSessionKickedLocked(created.Username); lerr != nil {
		return domain.Account{}, &infra.EnvironmentError{
			Message: fmt.Sprintf("创建账号 %s 前初始化会话撤销基线失败：%v", created.Username, lerr),
			Cause:   lerr,
		}
	}
	if _, err := s.commitAccountChangeLocked(next, subnet, oldActiveIRoutes, releasePKINow, reacquirePKI); err != nil {
		return domain.Account{}, err
	}
	releasePKINow()
	return created, nil
}

func (s *Services) markSessionKickedLocked(username string) error {
	u := strings.TrimSpace(username)
	if u == "" || strings.TrimSpace(s.paths.DataDir) == "" {
		return nil
	}
	var validUsers map[string]struct{}
	if accts, err := s.accountRepo.ListAll(); err == nil {
		validUsers = make(map[string]struct{}, len(accts))
		for _, a := range accts {
			validUsers[strings.ToLower(strings.TrimSpace(a.Username))] = struct{}{}
		}
	}
	ledger := &infra.ActiveSessionLedger{
		DataDir: s.paths.DataDir,
		ACL:     s.acl,
		Now:     s.nowFn,
	}
	return ledger.MarkKicked(u, validUsers)
}

func (s *Services) bestEffortKillOnlineLocked(username string) string {
	st, err := s.serviceCtl.QueryState()
	if err == nil && st == domain.ServiceRunning {
		if kerr := s.mgmtClientLocked().KillCommonName(username); kerr != nil {
			if !strings.Contains(kerr.Error(), "common name") && !strings.Contains(kerr.Error(), "not found") {
				return fmt.Sprintf("账号已更新，但实时断开在线会话未成功：%v", kerr)
			}
		}
	}
	return ""
}

func (s *Services) bestEffortKickLocked(username string) string {
	var warns []string
	if lerr := s.markSessionKickedLocked(username); lerr != nil {
		warns = append(warns, fmt.Sprintf("写入会话撤销账本失败：%v", lerr))
	}
	st, err := s.serviceCtl.QueryState()
	if err == nil && st == domain.ServiceRunning {
		if kerr := s.mgmtClientLocked().KillCommonName(username); kerr != nil {
			if !strings.Contains(kerr.Error(), "common name") && !strings.Contains(kerr.Error(), "not found") {
				warns = append(warns, fmt.Sprintf("实时断开在线会话未成功：%v", kerr))
			}
		}
	}
	if len(warns) == 0 {
		return ""
	}
	return "账号已更新，但" + strings.Join(warns, "；")
}

func (s *Services) UpdateAccount(in UpdateAccountInput) (domain.Account, MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return domain.Account{}, MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return domain.Account{}, MutationResult{}, err
	}
	if err := s.ensureDataDirLocked(); err != nil {
		return domain.Account{}, MutationResult{}, err
	}
	releasePKINow, reacquirePKI, err := s.acquireAccountLockLocked()
	if err != nil {
		return domain.Account{}, MutationResult{}, err
	}
	defer releasePKINow()

	accounts, err := s.accountRepo.ListAll()
	if err != nil {
		return domain.Account{}, MutationResult{}, err
	}
	idx := -1
	for i, a := range accounts {
		if strings.EqualFold(a.Username, in.Username) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return domain.Account{}, MutationResult{}, &domain.ValidationError{Field: "username", Message: fmt.Sprintf("账号 %s 不存在。", in.Username)}
	}

	old := accounts[idx]
	subnet := s.activeSubnetLocked()
	pushRoutes := s.activePushRoutesLocked()
	fixedIP, err := domain.ValidateFixedIP(in.FixedIP, old.Username, subnet, accounts)
	if err != nil {
		return domain.Account{}, MutationResult{}, err
	}
	expiresAt, err := domain.ValidateExpiresAt(in.ExpiresAt)
	if err != nil {
		return domain.Account{}, MutationResult{}, err
	}
	iroutes, err := domain.ValidateIRoutes(in.IRoutes, old.Username, subnet, pushRoutes, accounts)
	if err != nil {
		return domain.Account{}, MutationResult{}, err
	}

	pwHash := old.PasswordHash
	if in.Password != "" {
		pwHash, err = domain.HashPassword(in.Password, domain.DefaultIterations)
		if err != nil {
			return domain.Account{}, MutationResult{}, err
		}
	}

	updated := domain.Account{
		Username:     old.Username,
		PasswordHash: pwHash,
		Enabled:      in.Enabled,
		FixedIP:      fixedIP,
		ExpiresAt:    expiresAt,
		IRoutes:      iroutes,
	}
	now := s.nowFn()
	oldActiveIRoutes := domain.CollectActiveClientIRoutes(accounts, now)
	accounts[idx] = updated

	// For password resets, bump revocation epoch BEFORE committing users.csv (fail-closed)
	// AND bump again AFTER committing users.csv (still under PKI lock) so no concurrent old-password
	// PBKDF2 login in any interleaving can clear the kick or whitelist an old token.
	if in.Password != "" {
		if lerr := s.markSessionKickedLocked(updated.Username); lerr != nil {
			return domain.Account{}, MutationResult{}, &infra.EnvironmentError{
				Message: fmt.Sprintf("重置账号 %s 密码前写入会话撤销账本失败，已中止密码更新以防止旧令牌继续重连：%v", updated.Username, lerr),
				Cause:   lerr,
			}
		}
	}

	iroutesSynced, err := s.commitAccountChangeLocked(accounts, subnet, oldActiveIRoutes, releasePKINow, reacquirePKI)
	if err != nil {
		return domain.Account{}, MutationResult{}, err
	}
	var postResetLedgerWarn string
	if in.Password != "" {
		if lerr := s.markSessionKickedLocked(updated.Username); lerr != nil {
			postResetLedgerWarn = fmt.Sprintf("密码已提交，但二次刷新会话撤销账本失败：%v", lerr)
		}
	}
	releasePKINow()

	var (
		logs     []string
		warnings []string
	)
	if postResetLedgerWarn != "" {
		warnings = append(warnings, postResetLedgerWarn)
	}
	if iroutesSynced {
		logs = append(logs, "已自动同步节点子网回程路由至 server.ovpn 并使配置即时生效")
	}
	shouldHardKick := (old.Enabled && !updated.Enabled) || in.Password != "" || updated.IsExpired(now)
	if in.Password != "" {
		if w := s.bestEffortKillOnlineLocked(updated.Username); w != "" {
			warnings = append(warnings, w)
		}
	} else if shouldHardKick {
		if w := s.bestEffortKickLocked(updated.Username); w != "" {
			warnings = append(warnings, w)
		}
	} else if updated.Enabled && !updated.IsExpired(now) && old.FixedIP != updated.FixedIP && !iroutesSynced {
		if w := s.bestEffortSoftRestartSessionLocked(updated.Username); w != "" {
			warnings = append(warnings, w)
		}
	}
	return updated, MutationResult{Warning: strings.Join(warnings, " "), Logs: logs}, nil
}

func (s *Services) SetAccountEnabled(username string, enabled bool) (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.ensureDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	releasePKINow, reacquirePKI, err := s.acquireAccountLockLocked()
	if err != nil {
		return MutationResult{}, err
	}
	defer releasePKINow()

	accounts, err := s.accountRepo.ListAll()
	if err != nil {
		return MutationResult{}, err
	}
	idx := -1
	for i, a := range accounts {
		if strings.EqualFold(a.Username, username) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return MutationResult{}, &domain.ValidationError{Field: "username", Message: fmt.Sprintf("账号 %s 不存在。", username)}
	}
	now := s.nowFn()
	oldActiveIRoutes := domain.CollectActiveClientIRoutes(accounts, now)
	accounts[idx].Enabled = enabled
	iroutesSynced, err := s.commitAccountChangeLocked(accounts, s.activeSubnetLocked(), oldActiveIRoutes, releasePKINow, reacquirePKI)
	if err != nil {
		return MutationResult{}, err
	}
	releasePKINow()
	var (
		logs     []string
		warnings []string
	)
	if iroutesSynced {
		logs = append(logs, "已自动同步节点子网回程路由至 server.ovpn 并使配置即时生效")
	}
	if !enabled {
		if w := s.bestEffortKickLocked(accounts[idx].Username); w != "" {
			warnings = append(warnings, w)
		}
	}
	return MutationResult{Warning: strings.Join(warnings, " "), Logs: logs}, nil
}

func (s *Services) DeleteAccount(username string) (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.ensureDataDirLocked(); err != nil {
		return MutationResult{}, err
	}
	releasePKINow, reacquirePKI, err := s.acquireAccountLockLocked()
	if err != nil {
		return MutationResult{}, err
	}
	defer releasePKINow()

	accounts, err := s.accountRepo.ListAll()
	if err != nil {
		return MutationResult{}, err
	}
	idx := -1
	for i, a := range accounts {
		if strings.EqualFold(a.Username, username) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return MutationResult{}, &domain.ValidationError{Field: "username", Message: fmt.Sprintf("账号 %s 不存在。", username)}
	}
	oldActiveIRoutes := domain.CollectActiveClientIRoutes(accounts, s.nowFn())
	removed := accounts[idx]
	next := append(accounts[:idx], accounts[idx+1:]...)
	// Write revocation tombstone BEFORE committing deletion (fail-closed) and refresh after commit
	// so any in-flight login or future same-name account recreation cannot reuse old auth-gen-tokens.
	if lerr := s.markSessionKickedLocked(removed.Username); lerr != nil {
		return MutationResult{}, &infra.EnvironmentError{
			Message: fmt.Sprintf("删除账号 %s 前写入会话撤销墓碑失败：%v", removed.Username, lerr),
			Cause:   lerr,
		}
	}
	iroutesSynced, err := s.commitAccountChangeLocked(next, s.activeSubnetLocked(), oldActiveIRoutes, releasePKINow, reacquirePKI)
	if err != nil {
		return MutationResult{}, err
	}
	var postDelLedgerWarn string
	if lerr := s.markSessionKickedLocked(removed.Username); lerr != nil {
		postDelLedgerWarn = fmt.Sprintf("账号已删除，但二次刷新会话撤销墓碑失败：%v", lerr)
	}
	releasePKINow()

	var (
		logs     []string
		warnings []string
	)
	if postDelLedgerWarn != "" {
		warnings = append(warnings, postDelLedgerWarn)
	}
	if iroutesSynced {
		logs = append(logs, "已自动同步清理 server.ovpn 中该账号对应的节点子网回程路由")
	}
	if w := s.bestEffortKillOnlineLocked(removed.Username); w != "" {
		warnings = append(warnings, w)
	}
	return MutationResult{Warning: strings.Join(warnings, " "), Logs: logs}, nil
}

func (s *Services) GetSettings() infra.ServerSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

func (s *Services) SaveSettings(in infra.ServerSettings) (infra.ServerSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return infra.ServerSettings{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return infra.ServerSettings{}, err
	}

	cleanedOpenVPNDir := strings.TrimSpace(in.OpenVPNDir)
	if cleanedOpenVPNDir != "" {
		if err := infra.CheckNotReparsePoint(cleanedOpenVPNDir); err != nil {
			return infra.ServerSettings{}, err
		}
		if !s.allowUserProfile && (s.serviceCtl.IsAdmin() || infra.IsCurrentProcessAdmin()) && infra.IsUnderUserProfile(cleanedOpenVPNDir) {
			return infra.ServerSettings{}, &infra.EnvironmentError{
				Message: fmt.Sprintf("禁止将 OpenVPN 运行目录配置在用户个人目录或临时目录中：%s", cleanedOpenVPNDir),
			}
		}
	}

	cleanedHost := strings.TrimSpace(in.PublicHost)
	if cleanedHost != "" {
		validHost, err := domain.ValidatePublicHost(cleanedHost)
		if err != nil {
			return infra.ServerSettings{}, err
		}
		cleanedHost = validHost
	}
	profileName := version.DefaultProfileName
	if strings.TrimSpace(in.ProfileName) != "" {
		validName, err := domain.ValidateProfileName(in.ProfileName)
		if err != nil {
			return infra.ServerSettings{}, err
		}
		profileName = validName
	}

	if err := s.ensureDataDirLocked(); err != nil {
		return infra.ServerSettings{}, err
	}

	next := infra.ServerSettings{
		OpenVPNDir:  cleanedOpenVPNDir,
		PublicHost:  cleanedHost,
		ProfileName: profileName,
	}
	if err := s.settingsRepo.Save(next); err != nil {
		return infra.ServerSettings{}, err
	}
	prevOpenVPNDir := s.settings.OpenVPNDir
	s.settings = next
	if !s.offline && !s.paths.ExplicitOpenVPNDir &&
		(next.OpenVPNDir != prevOpenVPNDir || (next.OpenVPNDir != "" && !samePath(s.paths.OpenVPNDir, next.OpenVPNDir))) {
		wasBundled := s.paths.BundledRuntimeAvailable
		s.paths = infra.ResolveRuntimePaths(s.paths.AppDir, s.paths.DataDir, next.OpenVPNDir)
		s.paths.ExplicitOpenVPNDir = false
		if wasBundled {
			s.paths.BundledRuntimeAvailable = true
		}
		s.refreshServiceCtlLocked()
	}
	return s.settings, nil
}

func (s *Services) prepareOverlayLocked(publicHost string, explicitPublicHost bool, profileName string) (domain.ClientOverlayProfile, domain.ServerNetworkConfig, error) {
	parsed, err := s.readAppliedServerConfigLocked()
	if err != nil {
		return domain.ClientOverlayProfile{}, domain.ServerNetworkConfig{}, err
	}
	if !pathsMatchServerConfig(parsed, s.paths, s.mgmtPort) {
		return domain.ClientOverlayProfile{}, domain.ServerNetworkConfig{}, &domain.ConfigDriftError{Message: "当前 server.ovpn 路径与数据目录存在漂移，请先重新应用服务端配置后再导出。"}
	}
	matched, err := s.pkiStore.CheckDeployedPKIMatches(s.paths.PKIDir(), s.paths.ConfigDir)
	if err != nil || !matched {
		return domain.ClientOverlayProfile{}, domain.ServerNetworkConfig{}, &domain.ConfigDriftError{Message: "已部署证书与最新 PKI 不一致，请先重新应用服务端配置后再导出。"}
	}
	caPEM, taPEM, err := s.pkiStore.ReadClientPKIMaterials(s.paths.PKIDir())
	if err != nil {
		return domain.ClientOverlayProfile{}, domain.ServerNetworkConfig{}, err
	}

	host := strings.TrimSpace(publicHost)
	if !explicitPublicHost && host == "" {
		host = strings.TrimSpace(s.settings.PublicHost)
	}
	validHost := ""
	if host != "" {
		var err error
		validHost, err = domain.ValidatePublicHost(host)
		if err != nil {
			return domain.ClientOverlayProfile{}, domain.ServerNetworkConfig{}, err
		}
	}

	name := strings.TrimSpace(profileName)
	if name == "" {
		name = s.settings.ProfileName
	}
	if name == "" {
		name = version.DefaultProfileName
	}
	validName, err := domain.ValidateProfileName(name)
	if err != nil {
		return domain.ClientOverlayProfile{}, domain.ServerNetworkConfig{}, err
	}

	prof := domain.ClientOverlayProfile{
		ProfileName: validName,
		ServerHost:  validHost,
		Port:        parsed.Network.Port,
		Proto:       parsed.Network.Proto,
		CACertPEM:   caPEM,
		TLSKeyPEM:   taPEM,
	}
	return prof, parsed.Network, nil
}

func makeArtifact(filename, mime string, data []byte) ExportArtifact {
	sum := sha256.Sum256(data)
	return ExportArtifact{
		Filename: filename,
		Data:     data,
		SHA256:   hex.EncodeToString(sum[:]),
		MIMEType: mime,
	}
}

// ExportClientBinary builds a single-file self-contained client executable for windows-amd64, linux-amd64, or darwin-arm64.
func (s *Services) ExportClientBinary(platform, publicHost, profileName string) (ExportArtifact, error) {
	return s.ExportClientBinaryWithExplicitHost(platform, publicHost, false, profileName)
}

// ExportClientBinaryWithExplicitHost builds a single-file client executable; when explicitPublicHost is true,
// an empty publicHost intentionally clears the default gateway host instead of falling back to saved settings.
func (s *Services) ExportClientBinaryWithExplicitHost(platform, publicHost string, explicitPublicHost bool, profileName string) (ExportArtifact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	prof, _, err := s.prepareOverlayLocked(publicHost, explicitPublicHost, profileName)
	if err != nil {
		return ExportArtifact{}, err
	}

	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "windows-amd64":
		if len(s.payloads.ClientStubWindows) == 0 {
			return ExportArtifact{}, &infra.EnvironmentError{Message: "当前构建未包含 Windows 客户端模板二进制。"}
		}
		out, err := domain.AppendOverlayToExecutable(s.payloads.ClientStubWindows, prof)
		if err != nil {
			return ExportArtifact{}, err
		}
		return makeArtifact(fmt.Sprintf("%s-%s-windows-amd64.exe", version.ClientBinaryName, prof.ProfileName), "application/vnd.microsoft.portable-executable", out), nil

	case "linux-amd64":
		if len(s.payloads.ClientStubLinux) == 0 {
			return ExportArtifact{}, &infra.EnvironmentError{Message: "当前构建未包含 Linux 客户端模板二进制。"}
		}
		out, err := domain.AppendOverlayToExecutable(s.payloads.ClientStubLinux, prof)
		if err != nil {
			return ExportArtifact{}, err
		}
		return makeArtifact(fmt.Sprintf("%s-%s-linux-amd64", version.ClientBinaryName, prof.ProfileName), "application/octet-stream", out), nil

	case "darwin-arm64":
		if len(s.payloads.ClientStubDarwin) == 0 {
			return ExportArtifact{}, &infra.EnvironmentError{Message: "当前构建未包含 macOS 客户端模板二进制。"}
		}
		out, err := domain.AppendOverlayToExecutable(s.payloads.ClientStubDarwin, prof)
		if err != nil {
			return ExportArtifact{}, err
		}
		return makeArtifact(fmt.Sprintf("%s-%s-darwin-arm64", version.ClientBinaryName, prof.ProfileName), "application/octet-stream", out), nil

	default:
		return ExportArtifact{}, &domain.ValidationError{
			Field:   "platform",
			Message: fmt.Sprintf("不支持的目标平台 %q（仅支持 windows-amd64、linux-amd64、darwin-arm64）。", platform),
		}
	}
}

func (s *Services) ExportStandardOVPN(publicHost, profileName string) (ExportArtifact, error) {
	return s.ExportStandardOVPNWithExplicitHost(publicHost, false, profileName)
}

func (s *Services) ExportStandardOVPNWithExplicitHost(publicHost string, explicitPublicHost bool, profileName string) (ExportArtifact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	prof, _, err := s.prepareOverlayLocked(publicHost, explicitPublicHost, profileName)
	if err != nil {
		return ExportArtifact{}, err
	}
	if prof.ServerHost == "" {
		return ExportArtifact{}, &domain.ValidationError{
			Field:   "public_host",
			Message: "导出通用 .ovpn 配置文件需填写连接地址（Windows / Linux / macOS 单文件客户端可留空导出，由终端自行填写）",
		}
	}
	text, err := domain.BuildClientOVPNFromOverlay(prof)
	if err != nil {
		return ExportArtifact{}, err
	}
	return makeArtifact(prof.ProfileName+".ovpn", "application/x-openvpn-profile", []byte(text)), nil
}

func (s *Services) SaveArtifactToDisk(destPath string, artifact ExportArtifact, adminOnly bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var hook func(string) error
	lowerName := strings.ToLower(artifact.Filename)
	isNonExec := strings.HasSuffix(lowerName, ".ovpn") || strings.HasSuffix(lowerName, ".zip") || strings.HasSuffix(lowerName, ".exe")
	mode := os.FileMode(0o644)
	if adminOnly {
		if isNonExec {
			mode = 0o600
			hook = s.acl.LockPrivateFile
		} else {
			// On Unix, LockPrivateFile enforces 0600, which would strip +x from exported
			// Linux/macOS client binaries. Restore owner-only 0700 right after locking.
			mode = 0o700
			hook = func(tmpPath string) error {
				if err := s.acl.LockPrivateFile(tmpPath); err != nil {
					return err
				}
				if runtime.GOOS != "windows" {
					return os.Chmod(tmpPath, 0o700)
				}
				return nil
			}
		}
	} else if !isNonExec {
		mode = 0o755
	}
	return infra.AtomicWriteBytes(destPath, artifact.Data, mode, hook)
}

func (s *Services) ListOnlineSessions() ([]domain.OnlineSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	st, err := s.serviceCtl.QueryState()
	if err != nil || st != domain.ServiceRunning {
		s.invalidateSessionsCacheLocked()
		return []domain.OnlineSession{}, nil
	}
	mgmtUp, err := s.netInspector.IsPortListening(domain.ProtoTCP, s.mgmtPort, version.MgmtHost)
	if err != nil || !mgmtUp {
		s.invalidateSessionsCacheLocked()
		return []domain.OnlineSession{}, nil
	}
	return s.fetchOnlineSessionsLocked()
}

func (s *Services) KickSession(cn, realAddr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return err
	}
	s.invalidateSessionsCacheLocked()
	trimmedCN := strings.TrimSpace(cn)
	trimmedAddr := strings.TrimSpace(realAddr)
	mgmt := s.mgmtClientLocked()

	// Resolve CN before kicking by RealAddr so the session ledger records admin kick even if the
	// client races with auto-reconnect before receiving HALT,ADMIN_KICK.
	if trimmedCN == "" && trimmedAddr != "" {
		if sessions, err := mgmt.FetchStatusV3(); err == nil {
			for _, sess := range sessions {
				if strings.EqualFold(strings.TrimSpace(sess.RealAddr), trimmedAddr) {
					trimmedCN = strings.TrimSpace(sess.CN)
					break
				}
			}
		}
	}
	if trimmedCN != "" {
		if lerr := s.markSessionKickedLocked(trimmedCN); lerr != nil {
			return fmt.Errorf("写入会话撤销账本失败：%w", lerr)
		}
	}

	if trimmedAddr != "" {
		return mgmt.KillAddress(trimmedAddr)
	}
	return mgmt.KillCommonName(trimmedCN)
}

func (s *Services) ReadServerLogTail(maxLines int) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	logPath := s.paths.ServerLog()
	if logPath == "" {
		return []string{}, nil
	}
	return infra.TailTextLines(logPath, maxLines, 256*1024)
}

func (s *Services) FirewallCommands() (windowsCmds, linuxCmds, darwinCmds string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg := domain.DefaultServerNetworkConfig()
	hasIRoutes := false
	if parsed, parseErr := s.readAppliedServerConfigLocked(); parseErr == nil {
		cfg = parsed.Network
		hasIRoutes = len(parsed.ClientIRoutes) > 0
	} else if accts, acctErr := s.accountRepo.ListAll(); acctErr == nil {
		hasIRoutes = len(domain.CollectActiveClientIRoutes(accts, s.nowFn())) > 0
	}

	windowsCmds = domain.BuildFirewallCommands(cfg, hasIRoutes)
	linuxCmds = domain.BuildLinuxFirewallCommands(cfg, hasIRoutes)
	darwinCmds = domain.BuildDarwinFirewallCommands(cfg, hasIRoutes)
	return windowsCmds, linuxCmds, darwinCmds, nil
}
