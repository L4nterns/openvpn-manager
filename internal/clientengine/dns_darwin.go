//go:build darwin

package clientengine

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const darwinScutilTimeout = 5 * time.Second

func runDarwinScutil(stdinScript string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinScutilTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader(stdinScript)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func applyPlatformTunnelDNS(slug string, cfg PushedConfig) (string, error) {
	script, ok := BuildDarwinScutilSetDNSCommands(slug, cfg)
	if !ok {
		return "", nil
	}
	if os.Geteuid() != 0 {
		return "", nil
	}
	if out, err := runDarwinScutil(script); err != nil {
		return "", fmt.Errorf("通过 scutil 写入 macOS 隧道 DNS 失败: %v (%s)", err, strings.TrimSpace(out))
	}
	summary := "已通过 macOS DynamicStore (scutil) 注入推送 DNS：" + strings.Join(cfg.DNS, ", ")
	if cfg.DNSDomain != "" {
		summary += "（搜索域：" + cfg.DNSDomain + "）"
	}
	return summary, nil
}

func clearPlatformTunnelDNS(slug string) {
	if os.Geteuid() != 0 {
		return
	}
	_, _ = runDarwinScutil(BuildDarwinScutilRemoveDNSCommands(slug))
}

var (
	darwinScutilRunnerFn = runDarwinScutil
	darwinDNSGetEUIDFn   = os.Geteuid
	darwinDNSProbeLockFn = func() (bool, TunnelLockHolder) {
		return ProbeTunnelLock(defaultSessionTempBaseDir())
	}
)

// CleanupStaleTunnelDNS removes any leftover EnterpriseVPN-* DynamicStore DNS keys
// left behind by previously crashed client processes on macOS.
// If an active tunnel lock is currently held, cleanup is skipped so live tunnel DNS is never wiped.
func CleanupStaleTunnelDNS() {
	getEUID := darwinDNSGetEUIDFn
	if getEUID == nil {
		getEUID = os.Geteuid
	}
	if getEUID() != 0 {
		return
	}
	probeLock := darwinDNSProbeLockFn
	if probeLock == nil {
		probeLock = func() (bool, TunnelLockHolder) {
			return ProbeTunnelLock(defaultSessionTempBaseDir())
		}
	}
	if busy, _ := probeLock(); busy {
		return
	}
	runScutil := darwinScutilRunnerFn
	if runScutil == nil {
		runScutil = runDarwinScutil
	}
	out, err := runScutil("list State:/Network/Service/EnterpriseVPN-.*\nquit\n")
	if err != nil {
		return
	}
	keys := ParseDarwinScutilStaleDNSKeys(out)
	if len(keys) == 0 {
		return
	}
	var b strings.Builder
	for _, k := range keys {
		b.WriteString("remove ")
		b.WriteString(k)
		b.WriteByte('\n')
	}
	b.WriteString("quit\n")
	_, _ = runScutil(b.String())
}
