package authverify

import (
	"encoding/json"
	"flag"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

const (
	evictHardDeadline = 1500 * time.Millisecond
)

func readSettingsOpenVPNDir(dataDir string) string {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		return ""
	}
	rawSettings, err := infra.ReadRegularFile(filepath.Join(dir, "settings.json"), 64*1024)
	if err != nil {
		return ""
	}
	var settings struct {
		OpenVPNDir string `json:"openvpn_dir"`
	}
	if json.Unmarshal(rawSettings, &settings) != nil {
		return ""
	}
	return strings.TrimSpace(settings.OpenVPNDir)
}

func resolveEffectiveOpenVPNDir(dataDir, explicitOpenVPNDir string) string {
	if ovpn := strings.TrimSpace(explicitOpenVPNDir); ovpn != "" {
		return ovpn
	}
	return readSettingsOpenVPNDir(dataDir)
}

func resolveExpectedOpenVPNExeForEvict(dataDir, explicitOpenVPNDir string) string {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		return ""
	}
	ovpnDir := resolveEffectiveOpenVPNDir(dir, explicitOpenVPNDir)
	paths := infra.ResolveRuntimePaths("", dir, ovpnDir)
	return strings.TrimSpace(paths.OpenVPNExe)
}

func readServerConfigForAuth(dataDir, explicitOpenVPNDir string) (*domain.ParsedServerConfig, bool) {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		return nil, false
	}
	effectiveOvpn := resolveEffectiveOpenVPNDir(dir, explicitOpenVPNDir)
	candidates := make([]string, 0, 2)
	addCandidate := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		for _, existing := range candidates {
			if existing == clean {
				return
			}
		}
		candidates = append(candidates, clean)
	}
	// Resolve server.ovpn directly without running ResolveRuntimePaths (which hashes the full runtime
	// binary on Unix) so the auth-verify hot path stays sub-millisecond.
	if effectiveOvpn != "" {
		addCandidate(filepath.Join(effectiveOvpn, "config", "server.ovpn"))
	}
	addCandidate(filepath.Join(dir, "config", "server.ovpn"))
	for _, cand := range candidates {
		raw, err := infra.ReadRegularFile(cand, domain.MaxServerConfigBytes)
		if err != nil {
			continue
		}
		parsed, err := domain.ParseServerConfig(string(raw))
		if err == nil && parsed != nil {
			return parsed, true
		}
	}
	return nil, false
}

func isPathStrictlyUnderDir(candidate, baseDir string) bool {
	absCand, err := filepath.Abs(strings.TrimSpace(candidate))
	if err != nil {
		return false
	}
	absBase, err := filepath.Abs(strings.TrimSpace(baseDir))
	if err != nil {
		return false
	}
	cleanCand := filepath.Clean(absCand)
	cleanBase := filepath.Clean(absBase)
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(filepath.VolumeName(cleanCand), filepath.VolumeName(cleanBase)) {
			return false
		}
		cleanCand = strings.ToLower(cleanCand)
		cleanBase = strings.ToLower(cleanBase)
	}
	rel, err := filepath.Rel(cleanBase, cleanCand)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func formatUntrustedRealAddr(ip4, ip6, port string) string {
	p := strings.TrimSpace(port)
	if p == "" {
		return ""
	}
	if v4 := strings.TrimSpace(ip4); v4 != "" {
		return net.JoinHostPort(v4, p)
	}
	if v6 := strings.TrimSpace(ip6); v6 != "" {
		return net.JoinHostPort(v6, p)
	}
	return ""
}

func normalizeCompareRealAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"udp4:", "udp6:", "udp:",
		"tcp4-server:", "tcp6-server:", "tcp4:", "tcp6:", "tcp:",
	} {
		if strings.HasPrefix(lower, prefix) {
			s = s[len(prefix):]
			lower = lower[len(prefix):]
			break
		}
	}
	if strings.HasPrefix(lower, "::ffff:") {
		s = s[len("::ffff:"):]
		lower = lower[len("::ffff:"):]
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		cleanHost := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(host)), "::ffff:")
		return cleanHost + ":" + strings.TrimSpace(port)
	}
	s = strings.ReplaceAll(s, "[", "")
	s = strings.ReplaceAll(s, "]", "")
	return strings.ToLower(strings.TrimSpace(s))
}

func sameRealAddr(a, b string) bool {
	na := normalizeCompareRealAddr(a)
	nb := normalizeCompareRealAddr(b)
	return na != "" && nb != "" && na == nb
}

func writeAuthControlFile(controlFile, value string) error {
	p := strings.TrimSpace(controlFile)
	if p == "" {
		return nil
	}
	if err := infra.CheckNotReparsePoint(p); err != nil {
		return err
	}
	if info, err := os.Lstat(p); err == nil && !info.Mode().IsRegular() {
		return errIrregularFile
	}
	f, err := openFileWriteNoFollow(p, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(value)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

type evictOptions struct {
	netInspector    infra.NetworkInspector
	expectedExePath string
}

func evictOtherSessions(
	parsedCfg *domain.ParsedServerConfig,
	dataDir, openvpnDir, username, excludeRealAddr string,
	opts evictOptions,
	deadline time.Time,
) {
	if parsedCfg == nil || parsedCfg.MgmtPort <= 0 || strings.TrimSpace(username) == "" || strings.TrimSpace(dataDir) == "" {
		return
	}

	netInspector := opts.netInspector
	if netInspector == nil {
		netInspector = infra.NewSystemNetworkInspector()
	}
	expectedExePath := strings.TrimSpace(opts.expectedExePath)
	if expectedExePath == "" {
		expectedExePath = resolveExpectedOpenVPNExeForEvict(dataDir, openvpnDir)
	}
	// Fail closed when OpenVPN executable path cannot be verified, so management.pw
	// is never transmitted to an unverified localhost listener.
	if expectedExePath == "" {
		return
	}

	mgmtHost := strings.TrimSpace(parsedCfg.MgmtHost)
	if mgmtHost == "" {
		mgmtHost = version.MgmtHost
	}
	// Fail closed on any non-loopback management host so a tampered server.ovpn can never
	// exfiltrate local files or management.pw to a remote endpoint.
	if addr, err := netip.ParseAddr(mgmtHost); err != nil || !addr.IsLoopback() {
		return
	}
	mgmtPW := strings.TrimSpace(parsedCfg.Paths.MgmtPasswordFile)
	if mgmtPW == "" {
		mgmtPW = filepath.Join(strings.TrimSpace(dataDir), "management.pw")
	}
	if !isPathStrictlyUnderDir(mgmtPW, dataDir) {
		return
	}

	remaining := time.Until(deadline)
	if remaining <= 100*time.Millisecond {
		return
	}
	dialTimeout := 450 * time.Millisecond
	if dialTimeout > remaining/2 {
		dialTimeout = remaining / 2
	}
	ioTimeout := remaining
	if ioTimeout > 900*time.Millisecond {
		ioTimeout = 900 * time.Millisecond
	}

	client := &infra.MgmtClient{
		Host:            mgmtHost,
		Port:            parsedCfg.MgmtPort,
		PasswordFile:    mgmtPW,
		ExpectedExePath: expectedExePath,
		NetInspector:    netInspector,
		DialTimeout:     dialTimeout,
		IOTimeout:       ioTimeout,
	}

	sessions, err := client.FetchStatusV3()
	if err != nil {
		return
	}

	excl := strings.TrimSpace(excludeRealAddr)
	for _, sess := range sessions {
		if time.Now().After(deadline) {
			break
		}
		if !strings.EqualFold(strings.TrimSpace(sess.CN), username) {
			continue
		}
		if excl != "" && sameRealAddr(sess.RealAddr, excl) {
			continue
		}
		if strings.TrimSpace(sess.ClientID) == "" {
			continue
		}
		rem := time.Until(deadline)
		if rem <= 50*time.Millisecond {
			break
		}
		client.IOTimeout = rem
		_ = client.KillClientID(sess.ClientID, infra.MgmtHaltSessionReplaced)
	}
}

func runEvictWithOptions(args []string, opts evictOptions) int {
	fs := flag.NewFlagSet(EvictSubcommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dataDir := fs.String("data-dir", "", "")
	openvpnDir := fs.String("openvpn-dir", "", "")
	user := fs.String("user", "", "")
	controlFile := fs.String("control-file", "", "")
	excludeRealAddr := fs.String("exclude-real-addr", "", "")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	acf := strings.TrimSpace(*controlFile)
	if acf == "" {
		return 1
	}

	wrote := false
	finishAllow := func() {
		if wrote {
			return
		}
		wrote = true
		_ = writeAuthControlFile(acf, "1")
	}
	defer finishAllow()

	username := strings.TrimSpace(*user)
	if username == "" || strings.TrimSpace(*dataDir) == "" {
		return 0
	}

	deadline := time.Now().Add(evictHardDeadline)
	parsedCfg, ok := readServerConfigForAuth(*dataDir, *openvpnDir)
	if !ok || parsedCfg == nil || parsedCfg.MgmtPort <= 0 {
		return 0
	}
	evictOtherSessions(parsedCfg, *dataDir, *openvpnDir, username, *excludeRealAddr, opts, deadline)

	finishAllow()
	return 0
}

// RunEvict executes detached cross-device session eviction for `enterprise-vpn-server auth-evict`:
// it verifies management listener ownership, kills existing sessions for the same CommonName with
// `HALT,SESSION_REPLACED` under a hard 1.5s deadline, and ALWAYS writes "1" to --control-file via
// defer so login is never stalled.
func RunEvict(args []string) int {
	return runEvictWithOptions(args, evictOptions{})
}
