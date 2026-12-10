//go:build linux

package clientengine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	linuxDNSCmdTimeout         = 5 * time.Second
	defaultLinuxResolvConfPath = "/etc/resolv.conf"
	defaultLinuxDNSRunDir      = "/var/lib/enterprise-vpn/run"
	linuxResolvBackupFilename  = "resolv.conf.orig"
	linuxManagedResolvHeader   = "# EnterpriseVPN managed DNS"
	maxLinuxResolvConfBytes    = 64 * 1024
)

type linuxNetInterface struct {
	Name  string
	Addrs []netip.Addr
}

var (
	linuxDNSMu        sync.Mutex
	linuxActiveDNSIfs = map[string]string{}
	linuxActiveResolv = map[string]bool{}

	linuxDNSGetEUIDFn   = os.Geteuid
	linuxDNSLookPathFn  func(string) (string, error)
	linuxDNSRunCmdFn    = runLinuxDNSCmd
	linuxDNSListIfsFn   = listLinuxNetInterfaces
	linuxDNSProbeLockFn = func() (bool, TunnelLockHolder) {
		return ProbeTunnelLock(defaultSessionTempBaseDir())
	}
	linuxResolvConfPath = defaultLinuxResolvConfPath
	linuxDNSRunDir      = defaultLinuxDNSRunDir
)

func runLinuxDNSCmd(ctx context.Context, name string, args ...string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmdCtx, cancel := context.WithTimeout(ctx, linuxDNSCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, name, args...).CombinedOutput()
	return string(out), err
}

func listLinuxNetInterfaces() ([]linuxNetInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	res := make([]linuxNetInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var parsed []netip.Addr
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				parsed = append(parsed, addr.Unmap())
			}
		}
		res = append(res, linuxNetInterface{
			Name:  iface.Name,
			Addrs: parsed,
		})
	}
	return res, nil
}

func isValidLinuxIfaceName(name string) bool {
	if name == "" || len(name) > 15 || strings.HasPrefix(name, "-") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func discoverLinuxTunnelInterface(virtualIP string, ifaces []linuxNetInterface) string {
	targetIP, parseErr := netip.ParseAddr(strings.TrimSpace(virtualIP))
	hasTarget := parseErr == nil && targetIP.IsValid()
	if hasTarget {
		targetIP = targetIP.Unmap()
		// Pass 1: strictly match tun* / ovpn* interfaces carrying VirtualIP.
		// Never fall back to arbitrary physical/WireGuard interfaces (e.g. eth0/wg0)
		// because reverting DNS on a physical interface can wipe the host's DHCP/network resolver.
		for _, iface := range ifaces {
			if !isValidLinuxIfaceName(iface.Name) {
				continue
			}
			lower := strings.ToLower(iface.Name)
			if !strings.HasPrefix(lower, "tun") && !strings.HasPrefix(lower, "ovpn") {
				continue
			}
			for _, addr := range iface.Addrs {
				if addr.Unmap() == targetIP {
					return iface.Name
				}
			}
		}
		return ""
	}

	// If VirtualIP was unavailable, only match when there is an unambiguous single tun[0-9]* interface.
	// Requiring an ASCII digit immediately after "tun" ensures Linux kernel IPIP interfaces such as tunl0 are never matched.
	var singleTun string
	for _, iface := range ifaces {
		if !isValidLinuxIfaceName(iface.Name) {
			continue
		}
		lower := strings.ToLower(iface.Name)
		if len(lower) > 3 && strings.HasPrefix(lower, "tun") && lower[3] >= '0' && lower[3] <= '9' {
			if singleTun != "" {
				return ""
			}
			singleTun = iface.Name
		}
	}
	return singleTun
}

func sanitizeLinuxPushedDNS(cfg PushedConfig) (validDNS []string, domain string) {
	for _, raw := range cfg.DNS {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err == nil && ip.IsValid() {
			validDNS = appendUniqueString(validDNS, ip.Unmap().String())
		}
	}
	dom := strings.Trim(strings.TrimSpace(cfg.DNSDomain), ".")
	if isValidDNSDomain(dom) && !strings.HasPrefix(dom, "-") {
		domain = dom
	}
	return validDNS, domain
}

func readLinuxRegularFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, path)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func atomicWriteLinuxRegularFile(dst string, data []byte, mode fs.FileMode) error {
	if linfo, err := os.Lstat(dst); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, dst)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(dst)
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".evpn-dns-%d-%s.tmp", os.Getpid(), hex.EncodeToString(rnd[:])))
	f, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if os.Geteuid() == 0 {
		_ = f.Chown(0, 0)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Re-verify destination is still not a symlink right before atomic rename.
	if linfo, err := os.Lstat(dst); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, dst)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureLinuxDNSRunDir(runDir string) error {
	if info, err := os.Lstat(runDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, runDir)
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			return err
		}
	} else {
		return err
	}
	if info, err := os.Lstat(runDir); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, runDir)
	}
	_ = os.Chmod(runDir, 0o700)
	if os.Geteuid() == 0 {
		_ = os.Chown(runDir, 0, 0)
	}
	return nil
}

func extractNameserversFromResolvConf(content string) []string {
	var out []string
	for _, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			if ip, err := netip.ParseAddr(fields[1]); err == nil && ip.IsValid() {
				out = appendUniqueString(out, ip.Unmap().String())
			}
		}
	}
	return out
}

func extractSearchDomainsFromResolvConf(content string) []string {
	var out []string
	for _, rawLine := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kw := strings.ToLower(fields[0])
		if kw != "search" && kw != "domain" {
			continue
		}
		for _, tok := range fields[1:] {
			dom := strings.Trim(strings.TrimSpace(tok), ".")
			if isValidDNSDomain(dom) {
				out = appendUniqueString(out, dom)
			}
		}
	}
	return out
}

func renderLinuxManagedResolvConf(validDNS []string, domain string, redirectGateway bool, origContent string) string {
	var b strings.Builder
	b.WriteString(linuxManagedResolvHeader)
	b.WriteByte('\n')
	b.WriteString("# Automatically restored on tunnel disconnect.\n")
	var searchDomains []string
	if domain != "" {
		searchDomains = appendUniqueString(searchDomains, domain)
	}
	// In split-DNS mode, preserve original search/domain entries alongside the pushed VPN domain.
	if !redirectGateway {
		for _, origDom := range extractSearchDomainsFromResolvConf(origContent) {
			searchDomains = appendUniqueString(searchDomains, origDom)
		}
	}
	if len(searchDomains) > 0 {
		b.WriteString("search ")
		b.WriteString(strings.Join(searchDomains, " "))
		b.WriteByte('\n')
	}
	seen := make([]string, 0, len(validDNS)+4)
	for _, ns := range validDNS {
		b.WriteString("nameserver ")
		b.WriteString(ns)
		b.WriteByte('\n')
		seen = appendUniqueString(seen, ns)
	}
	if !redirectGateway {
		for _, origNS := range extractNameserversFromResolvConf(origContent) {
			already := false
			for _, s := range seen {
				if s == origNS {
					already = true
					break
				}
			}
			if !already {
				b.WriteString("nameserver ")
				b.WriteString(origNS)
				b.WriteByte('\n')
				seen = append(seen, origNS)
			}
		}
	}
	return b.String()
}

func applyLinuxResolvectlDNS(slug, resolvectlPath string, validDNS []string, domain string, cfg PushedConfig) (string, error) {
	listIfs := linuxDNSListIfsFn
	if listIfs == nil {
		listIfs = listLinuxNetInterfaces
	}
	ifaces, err := listIfs()
	if err != nil {
		return "", fmt.Errorf("枚举 Linux 网络接口失败: %w", err)
	}
	ifName := discoverLinuxTunnelInterface(cfg.VirtualIP, ifaces)
	if ifName == "" {
		return "", fmt.Errorf("未找到虚拟 IP %s 对应的 Linux 隧道网卡，跳过 systemd-resolved DNS 注入", cfg.VirtualIP)
	}

	runCmd := linuxDNSRunCmdFn
	if runCmd == nil {
		runCmd = runLinuxDNSCmd
	}

	dnsArgs := append([]string{"dns", ifName}, validDNS...)
	if out, err := runCmd(context.Background(), resolvectlPath, dnsArgs...); err != nil {
		return "", fmt.Errorf("通过 resolvectl 写入 Linux 隧道 DNS 失败: %v (%s)", err, strings.TrimSpace(out))
	}

	if domain != "" && !cfg.RedirectGateway {
		// Split-DNS: passing domain without '~' registers it in systemd-resolved as BOTH a
		// routing domain and a search domain, matching the /etc/resolv.conf fallback path.
		if out, err := runCmd(context.Background(), resolvectlPath, "domain", ifName, domain); err != nil {
			_, _ = runCmd(context.Background(), resolvectlPath, "revert", ifName)
			return "", fmt.Errorf("通过 resolvectl 配置 Linux 分流域名失败: %v (%s)", err, strings.TrimSpace(out))
		}
	} else {
		// Full-tunnel (or no explicit split domain): route all DNS queries via the tunnel.
		domArgs := []string{"domain", ifName, "~."}
		if domain != "" {
			domArgs = append(domArgs, domain)
		}
		if out, err := runCmd(context.Background(), resolvectlPath, domArgs...); err != nil {
			_, _ = runCmd(context.Background(), resolvectlPath, "revert", ifName)
			return "", fmt.Errorf("通过 resolvectl 配置 Linux 全局 DNS 路由失败: %v (%s)", err, strings.TrimSpace(out))
		}
		if out, err := runCmd(context.Background(), resolvectlPath, "default-route", ifName, "true"); err != nil {
			_, _ = runCmd(context.Background(), resolvectlPath, "revert", ifName)
			return "", fmt.Errorf("通过 resolvectl 启用 Linux 隧道默认 DNS 路由失败: %v (%s)", err, strings.TrimSpace(out))
		}
	}

	linuxDNSMu.Lock()
	prevResolv := linuxActiveResolv[slug]
	linuxActiveDNSIfs[slug] = ifName
	delete(linuxActiveResolv, slug)
	linuxDNSMu.Unlock()
	// If switching from /etc/resolv.conf fallback to resolvectl, restore the resolv.conf backup.
	if prevResolv {
		restoreLinuxResolvConfBackup()
	}

	summary := fmt.Sprintf("已通过 systemd-resolved (resolvectl) 在 %s 注入推送 DNS：%s", ifName, strings.Join(validDNS, ", "))
	if domain != "" {
		summary += "（搜索域：" + domain + "）"
	}
	return summary, nil
}

func applyLinuxResolvConfFallback(slug string, validDNS []string, domain string, cfg PushedConfig) (string, error) {
	resolvPath := linuxResolvConfPath
	if strings.TrimSpace(resolvPath) == "" {
		resolvPath = defaultLinuxResolvConfPath
	}
	runDir := linuxDNSRunDir
	if strings.TrimSpace(runDir) == "" {
		runDir = defaultLinuxDNSRunDir
	}

	// ONLY touch /etc/resolv.conf when it is a direct regular (non-symlink) file.
	// Never clobber a symlink managed by systemd-resolved or NetworkManager; instead surface an
	// explicit diagnostic error so pushed DNS failure is never silently swallowed.
	linfo, err := os.Lstat(resolvPath)
	if err != nil {
		return "", fmt.Errorf("未检测到可用 resolvectl 且读取 %s 失败，服务端推送的 DNS（%s）未能自动生效: %w", resolvPath, strings.Join(validDNS, ", "), err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return "", fmt.Errorf("未检测到可用 resolvectl 且 %s 为符号链接或非常规文件（已避免覆盖外部 DNS 管理服务），服务端推送的 DNS（%s）未能自动生效，请启用 systemd-resolved 或手工配置 DNS", resolvPath, strings.Join(validDNS, ", "))
	}

	origBytes, err := readLinuxRegularFileNoFollow(resolvPath, maxLinuxResolvConfBytes)
	if err != nil {
		return "", fmt.Errorf("读取 %s 失败: %w", resolvPath, err)
	}

	if err := ensureLinuxDNSRunDir(runDir); err != nil {
		return "", fmt.Errorf("准备 Linux DNS 备份目录失败: %w", err)
	}
	backupPath := filepath.Join(runDir, linuxResolvBackupFilename)

	origForMerge := string(origBytes)
	if binfo, berr := os.Lstat(backupPath); berr == nil {
		if binfo.Mode()&os.ModeSymlink != 0 || !binfo.Mode().IsRegular() {
			return "", fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, backupPath)
		}
		if savedOrig, rerr := readLinuxRegularFileNoFollow(backupPath, maxLinuxResolvConfBytes); rerr == nil {
			origForMerge = string(savedOrig)
		}
	} else if errors.Is(berr, fs.ErrNotExist) {
		if !strings.HasPrefix(strings.TrimSpace(string(origBytes)), linuxManagedResolvHeader) {
			if werr := atomicWriteLinuxRegularFile(backupPath, origBytes, 0o600); werr != nil {
				return "", fmt.Errorf("备份原始 %s 失败: %w", resolvPath, werr)
			}
		}
	} else {
		return "", berr
	}

	managed := renderLinuxManagedResolvConf(validDNS, domain, cfg.RedirectGateway, origForMerge)
	if err := atomicWriteLinuxRegularFile(resolvPath, []byte(managed), 0o644); err != nil {
		return "", fmt.Errorf("写入托管 %s 失败: %w", resolvPath, err)
	}

	linuxDNSMu.Lock()
	prevIfName := linuxActiveDNSIfs[slug]
	linuxActiveResolv[slug] = true
	delete(linuxActiveDNSIfs, slug)
	linuxDNSMu.Unlock()
	// If switching from resolvectl to /etc/resolv.conf fallback, revert the previous per-link DNS.
	if prevIfName != "" {
		if resolvectlPath, ok := resolveTrustedResolvectlPath(); ok {
			runCmd := linuxDNSRunCmdFn
			if runCmd == nil {
				runCmd = runLinuxDNSCmd
			}
			_, _ = runCmd(context.Background(), resolvectlPath, "revert", prevIfName)
		}
	}

	summary := fmt.Sprintf("已通过 %s 注入推送 DNS：%s", resolvPath, strings.Join(validDNS, ", "))
	if domain != "" {
		summary += "（搜索域：" + domain + "）"
	}
	return summary, nil
}

func restoreLinuxResolvConfBackup() {
	resolvPath := linuxResolvConfPath
	if strings.TrimSpace(resolvPath) == "" {
		resolvPath = defaultLinuxResolvConfPath
	}
	runDir := linuxDNSRunDir
	if strings.TrimSpace(runDir) == "" {
		runDir = defaultLinuxDNSRunDir
	}
	backupPath := filepath.Join(runDir, linuxResolvBackupFilename)

	origBytes, err := readLinuxRegularFileNoFollow(backupPath, maxLinuxResolvConfBytes)
	if err != nil {
		return
	}
	removeStaleBackup := func() {
		if binfo, berr := os.Lstat(backupPath); berr == nil && binfo.Mode()&os.ModeSymlink == 0 && binfo.Mode().IsRegular() {
			_ = os.Remove(backupPath)
		}
		_ = os.Remove(runDir)
	}

	linfo, serr := os.Lstat(resolvPath)
	switch {
	case serr == nil:
		if linfo.Mode()&os.ModeSymlink != 0 {
			// Never overwrite a symlink (e.g. systemd-resolved / NetworkManager took over);
			// delete our stale backup so it is never replayed later.
			removeStaleBackup()
			return
		}
		if !linfo.Mode().IsRegular() {
			return
		}
		curBytes, rerr := readLinuxRegularFileNoFollow(resolvPath, maxLinuxResolvConfBytes)
		if rerr != nil {
			if errors.Is(rerr, ErrUnsafeRuntimePath) {
				removeStaleBackup()
				return
			}
			if !errors.Is(rerr, fs.ErrNotExist) {
				return
			}
		} else if !strings.Contains(string(curBytes), linuxManagedResolvHeader) {
			// /etc/resolv.conf was externally replaced (e.g. DHCP / NetworkManager / admin);
			// leave it untouched and clean up our stale backup.
			removeStaleBackup()
			return
		}
	case errors.Is(serr, fs.ErrNotExist):
		// Missing /etc/resolv.conf: restore from our backup.
	default:
		return
	}

	if err := atomicWriteLinuxRegularFile(resolvPath, origBytes, 0o644); err != nil {
		return
	}
	removeStaleBackup()
}

func resolveTrustedResolvectlPath() (string, bool) {
	if linuxDNSLookPathFn != nil {
		p, err := linuxDNSLookPathFn("resolvectl")
		return strings.TrimSpace(p), err == nil && strings.TrimSpace(p) != ""
	}
	for _, cand := range []string{"/usr/bin/resolvectl", "/bin/resolvectl"} {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, true
		}
	}
	return "", false
}

func applyPlatformTunnelDNS(slug string, cfg PushedConfig) (string, error) {
	validDNS, domain := sanitizeLinuxPushedDNS(cfg)
	if len(validDNS) == 0 {
		return "", nil
	}
	getEUID := linuxDNSGetEUIDFn
	if getEUID == nil {
		getEUID = os.Geteuid
	}
	if getEUID() != 0 {
		return "", nil
	}

	runCmd := linuxDNSRunCmdFn
	if runCmd == nil {
		runCmd = runLinuxDNSCmd
	}

	if resolvectlPath, ok := resolveTrustedResolvectlPath(); ok {
		if _, statusErr := runCmd(context.Background(), resolvectlPath, "status"); statusErr == nil {
			return applyLinuxResolvectlDNS(slug, resolvectlPath, validDNS, domain, cfg)
		}
	}

	return applyLinuxResolvConfFallback(slug, validDNS, domain, cfg)
}

func clearPlatformTunnelDNS(slug string) {
	getEUID := linuxDNSGetEUIDFn
	if getEUID == nil {
		getEUID = os.Geteuid
	}
	if getEUID() != 0 {
		return
	}

	linuxDNSMu.Lock()
	ifName := linuxActiveDNSIfs[slug]
	delete(linuxActiveDNSIfs, slug)
	usedResolv := linuxActiveResolv[slug]
	delete(linuxActiveResolv, slug)
	linuxDNSMu.Unlock()

	if ifName != "" {
		runCmd := linuxDNSRunCmdFn
		if runCmd == nil {
			runCmd = runLinuxDNSCmd
		}
		if resolvectlPath, ok := resolveTrustedResolvectlPath(); ok {
			_, _ = runCmd(context.Background(), resolvectlPath, "revert", ifName)
		}
	}
	if usedResolv {
		restoreLinuxResolvConfBackup()
	}
}

// CleanupStaleTunnelDNS restores any leftover /etc/resolv.conf backup left behind by a
// previously crashed Linux client process. If an active tunnel lock is held, cleanup is
// skipped so live tunnel DNS is never disrupted.
func CleanupStaleTunnelDNS() {
	getEUID := linuxDNSGetEUIDFn
	if getEUID == nil {
		getEUID = os.Geteuid
	}
	if getEUID() != 0 {
		return
	}
	probeLock := linuxDNSProbeLockFn
	if probeLock == nil {
		probeLock = func() (bool, TunnelLockHolder) {
			return ProbeTunnelLock(defaultSessionTempBaseDir())
		}
	}
	if busy, _ := probeLock(); busy {
		return
	}
	restoreLinuxResolvConfBackup()
}
